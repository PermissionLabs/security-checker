"""Preview or replace a local folder, keeping the previous tree for recovery."""
import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile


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


def check_tree(root, marker):
    for directory, dirs, files in os.walk(root, onerror=raise_error):
        for name in dirs + files:
            path = Path(directory) / name
            mode = path.lstat().st_mode
            if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
                raise ValueError(f"Links and special files are unsupported: {path}")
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


def copy_folder(source, target, marker, *, apply=False):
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
        check_tree(target, marker)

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
        check_tree(staged, marker)
        backup = publish(staged, target, original)
    finally:
        try:
            work.cleanup()
        except OSError as error:
            print(f"Could not remove staging directory {work.name}: {error}", file=sys.stderr)
    print(f"Copied: {target}")
    return backup


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("target", type=Path)
    parser.add_argument("--marker", required=True, help="file required in both folder roots")
    parser.add_argument("--apply", action="store_true", help="write changes after previewing")
    parser.add_argument("--record-version", metavar="VERSION",
                        help="print a JSON receipt with this source version after a successful copy")
    args = parser.parse_args()
    version = args.record_version
    if version is not None:
        if not args.apply:
            parser.error("--record-version needs --apply")
        if not version or version != version.strip() or not version.isprintable():
            parser.error("version must be printable, nonempty and free of surrounding whitespace")
    try:
        backup = copy_folder(args.source, args.target, args.marker, apply=args.apply)
    except (OSError, ValueError) as error:
        parser.exit(1, f"Copy failed: {error}\n")
    if version is not None:
        print(json.dumps({"version": version, "installed": str(args.target),
                          "backup": str(backup) if backup else None}))


if __name__ == "__main__":
    main()
