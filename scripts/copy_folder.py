"""Preview or replace a local folder, keeping the previous tree for recovery."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import unicodedata


def check_path(path):
    """Reject linked components and return the directory identity, or None if missing."""
    if not path.is_absolute() or not path.name or ".." in path.parts:
        raise ValueError(f"Expected an absolute folder path without '..': {path}")
    for part in [*reversed(path.parents), path]:
        try:
            info = part.lstat()
        except FileNotFoundError:
            return None
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"Expected a directory, not a link or file: {part}")
    return info.st_dev, info.st_ino


def check_tree(root, marker, *, require_readable=False):
    for directory, dirs, files in os.walk(root, onerror=raise_error):
        for name in dirs + files:
            path = Path(directory) / name
            mode = path.lstat().st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise ValueError(f"Links and special files are unsupported: {path}")
            if require_readable and stat.S_ISREG(mode) and not os.access(path, os.R_OK):
                raise PermissionError(f"Cannot read file for history: {path}")
    if not (root / marker).is_file():
        raise ValueError(f"Missing required file: {root / marker}")


def raise_error(error):
    raise error


def discard_empty_backup(directory):
    try:
        directory.rmdir()
    except OSError as error:
        print(f"Could not remove backup directory {directory}: {error}", file=sys.stderr)


def publish(staged, target, original):
    """Only attempt rollback into an absent destination. Never clean up a backup tree."""
    if check_path(target) != original:
        raise ValueError(f"Destination changed during copy: {target}")
    if not original:
        staged.rename(target)
        return

    backup = Path(tempfile.mkdtemp(dir=target.parent.parent, prefix=".backup-")) / target.name
    print(f"Moving previous folder to: {backup}", flush=True)
    try:
        target.rename(backup)
    except (OSError, KeyboardInterrupt):
        discard_empty_backup(backup.parent)
        raise
    try:
        staged.rename(target)
    except (OSError, KeyboardInterrupt) as failure:
        reason = str(failure) or type(failure).__name__
        if os.path.lexists(target):
            raise OSError(f"Destination occupied. Previous folder retained at {backup}. "
                          f"Replacement failed: {reason}") from failure
        try:
            backup.rename(target)
        except OSError as error:
            raise OSError(f"Restore failed. Previous folder retained at {backup}: {error}. "
                          f"Replacement failed: {reason}") from error
        print(f"Restored: {target}", flush=True)
        discard_empty_backup(backup.parent)
        raise
    print(f"Backup: {backup}", flush=True)
    return backup


def copy_folder(source, target, marker, *, apply=False, recording=False):
    if not marker or marker in (".", "..") or Path(marker).name != marker:
        raise ValueError("The marker must be a single filename")
    base = target.parent.parent
    if source.name != target.name or base == base.parent:
        raise ValueError("Use matching folder names and a backup location below the filesystem root")
    if not check_path(source):
        raise ValueError(f"Missing source: {source}")
    original = check_path(target)
    if target.parent.exists():
        device = base.stat().st_dev
        if target.parent.stat().st_dev != device or (original and original[0] != device):
            raise ValueError(f"Destination and backup must share a filesystem: {target}, {base}")
    # samefile also handles alternate spellings on case-insensitive volumes.
    for root, other in ((source, target), (target, source)):
        if root.exists() and any(p.exists() and root.samefile(p) for p in (other, *other.parents)):
            raise ValueError("Source and destination must be separate trees")
    check_tree(source, marker)
    if original:
        check_tree(target, marker, require_readable=recording)

    # Keep temporary and old folders out of the destination's discovery directory.
    print(f"{'Replace' if original else 'Create'}: {target}\nFrom: {source}")
    if original:
        print(f"Backup under: {base}")
    if not apply:
        print("Preview only. Use --apply to copy.")
        return

    target.parent.mkdir(parents=True, exist_ok=True)
    work = tempfile.TemporaryDirectory(dir=base, prefix=".copy-")
    try:
        staged = Path(work.name) / target.name
        shutil.copytree(source, staged, symlinks=True)
        check_tree(staged, marker, require_readable=recording)
        backup = publish(staged, target, original)
    finally:
        try:
            work.cleanup()
        except OSError as error:
            print(f"Could not remove staging directory {work.name}: {error}", file=sys.stderr)
    print(f"Copied: {target}")
    return backup


def valid_version(value):
    return isinstance(value, str) and value == value.strip() and value.isprintable() and bool(value)


def fingerprint(root):
    """A rename preserves directory identity. Also detect edits below the root."""
    identity = check_path(root)
    if not identity:
        raise FileNotFoundError(f"Missing folder: {root}")
    digest = hashlib.sha256()
    digest.update(json.dumps(identity).encode())
    for directory, dirs, files in os.walk(root, onerror=raise_error):
        dirs.sort()
        for name in dirs + sorted(files):
            path = Path(directory) / name
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                content = None
            elif stat.S_ISREG(mode):
                with path.open("rb") as stream:
                    content = hashlib.file_digest(stream, "sha256").hexdigest()
            else:
                raise ValueError(f"Unsupported link or special file: {path}")
            digest.update(json.dumps([str(path.relative_to(root)), content]).encode())
    return digest.hexdigest()


def history_state(path):
    if path.parent == path.parent.parent:
        raise ValueError("Use an absolute history path in a directory below the filesystem root")
    if not check_path(path.parent):
        raise ValueError(f"Use an existing history directory: {path.parent}")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError(f"Expected a regular history file without links: {path}")
    return info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size


def check_history_location(path, source, target):
    def normalized(name):
        return unicodedata.normalize("NFC", name.casefold())

    if any(normalized(part).startswith((".backup-", ".copy-")) for part in path.parts):
        raise ValueError("Keep history outside backup and staging folders")
    for root in (source, target):
        if check_path(root) and any(root.samefile(parent) for parent in path.parents):
            raise ValueError(f"History inside copy folder: {root}")
        # Neither leaf may exist yet, including on a case-insensitive filesystem.
        for part in (root, *root.parents):
            if (normalized(part.name) == normalized(path.name) and part.parent.exists()
                    and part.parent.samefile(path.parent)):
                raise ValueError(f"History overlaps copy path: {part}")


def validate_entry(entry):
    fields = {"time", "installed", "version", "fingerprint", "backup", "backup_fingerprint"}
    if not isinstance(entry, dict) or set(entry) != fields:
        raise ValueError("Invalid history entry")
    if not all(isinstance(entry[k], str) for k in ("time", "installed", "fingerprint")):
        raise ValueError("Invalid history fields")
    target = Path(entry["installed"])
    if (not target.is_absolute() or ".." in target.parts or not target.name
            or not valid_version(entry["version"]) or not re.fullmatch("[0-9a-f]{64}", entry["fingerprint"])
            or datetime.fromisoformat(entry["time"]).tzinfo != timezone.utc):
        raise ValueError("Invalid installation record")
    if entry["backup"] is None and entry["backup_fingerprint"] is None:
        return
    if not isinstance(entry["backup"], str) or not isinstance(entry["backup_fingerprint"], str):
        raise ValueError("Invalid backup record")
    backup = Path(entry["backup"])
    if (backup.parent.parent != target.parent.parent or backup.name != target.name
            or not re.fullmatch(r"\.backup-[a-z0-9_]+", backup.parent.name)
            or not re.fullmatch("[0-9a-f]{64}", entry["backup_fingerprint"])):
        raise ValueError("Invalid backup path or fingerprint")


def checksum(entries):
    # Detect accidental edits even when they still parse as valid records.
    return hashlib.sha256(json.dumps(entries, sort_keys=True).encode()).hexdigest()


def load_history(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != {"copy_folder_v1", "checksum"}:
        raise ValueError("Invalid copy history")
    entries = data["copy_folder_v1"]
    if not isinstance(entries, list) or data["checksum"] != checksum(entries):
        raise ValueError("Damaged copy history")
    for entry in entries:
        validate_entry(entry)
    return entries


def save_history(path, state, entries):
    # Publish a complete file in one rename. Never truncate the previous history.
    stream = tempfile.NamedTemporaryFile(dir=path.parent, mode="w", encoding="utf-8",
                                         prefix=".history-", delete=False)
    temp = Path(stream.name)
    try:
        with stream:
            json.dump({"copy_folder_v1": entries, "checksum": checksum(entries)}, stream)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if history_state(path) != state:
            raise ValueError(f"History changed during copy: {path}")
        temp.replace(path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def list_backups(entries, target):
    # The leaf is a lookup key. Recovery must work even if it was replaced.
    if not target.name or target.name == "..":
        raise ValueError("Specify the original destination folder path")
    check_path(target.parent)
    previous = None
    result = []
    for entry in entries:
        if entry["installed"] != str(target):
            continue
        if entry["backup"]:
            version = "unknown"
            backup = Path(entry["backup"])
            try:
                current = fingerprint(backup)
            except FileNotFoundError:
                status = "missing"
            except (OSError, ValueError, RecursionError):
                status = "unavailable"
            else:
                status = "available" if current == entry["backup_fingerprint"] else "changed"
                if status == "available" and previous and current == previous["fingerprint"]:
                    version = previous["version"]
            result.append({"time": entry["time"], "backup": str(backup), "status": status,
                           "backup_version": version, "installed_version": entry["version"]})
        previous = entry
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", type=Path)
    parser.add_argument("target", nargs="?", type=Path)
    parser.add_argument("--marker", help="file required in both folder roots")
    parser.add_argument("--apply", action="store_true", help="write changes after previewing")
    parser.add_argument("--record-version", metavar="VERSION",
                        help="print a JSON receipt with this source version after a successful copy")
    parser.add_argument("--history", type=Path, metavar="FILE", help="private local copy history")
    parser.add_argument("--list-backups", type=Path, metavar="TARGET",
                        help="read backup history for one destination in copy order")
    args = parser.parse_args()
    version = args.record_version
    if args.list_backups:
        if (not args.history or args.source or args.target or args.marker is not None
                or args.apply or version is not None):
            parser.error("use --list-backups TARGET with only --history FILE")
    elif not args.source or not args.target or args.marker is None:
        parser.error("copy requires source, target and --marker")
    elif args.history and version is None:
        parser.error("writing --history needs --record-version")
    if version is not None:
        if not args.apply:
            parser.error("--record-version needs --apply")
        if not valid_version(version):
            parser.error("version must be printable, nonempty and free of surrounding whitespace")
    if args.history:
        try:
            state = history_state(args.history)
            if args.list_backups:
                print(json.dumps(list_backups(load_history(args.history), args.list_backups)))
                return
            check_history_location(args.history, args.source, args.target)
            entries = load_history(args.history) if state else []
            # This preflight cannot rule out a later write or rename failure.
            if not os.access(args.history.parent, os.W_OK | os.X_OK):
                raise PermissionError(f"Cannot write history in {args.history.parent}")
        except (OSError, ValueError, RecursionError) as error:
            parser.exit(1, f"History error: {error}\n")
    try:
        backup = copy_folder(args.source, args.target, args.marker, apply=args.apply,
                             recording=args.history is not None)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Copy failed: {error}\n")
    if version is not None:
        receipt = {"version": version, "installed": str(args.target),
                   "backup": str(backup) if backup else None}
        if args.history:
            try:
                entries.append({**receipt, "time": datetime.now(timezone.utc).isoformat(),
                                "fingerprint": fingerprint(args.target),
                                "backup_fingerprint": fingerprint(backup) if backup else None})
                save_history(args.history, state, entries)
            except (OSError, ValueError, RecursionError, KeyboardInterrupt) as error:
                detail = f" and backup {backup}" if backup else " (no previous folder)"
                parser.exit(1, f"Copy completed but history update failed or was interrupted: "
                               f"{str(error) or type(error).__name__}. Inspect {args.history}, "
                               f"destination {args.target}{detail} before retrying.\n")
        print(json.dumps(receipt))


if __name__ == "__main__":
    main()
