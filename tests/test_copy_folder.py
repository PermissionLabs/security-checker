"""Local text fixtures only. No installed folders or application imports."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import copy_folder


class CopyFolderTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "new files" / "sample folder"
        self.base = self.root / "local files"
        self.target = self.base / "folders" / self.source.name
        self.source.mkdir(parents=True)
        (self.source / "index.txt").write_text("new")
        self.log = StringIO()
        self.enterContext(redirect_stdout(self.log))

    def previous(self):
        self.target.mkdir(parents=True)
        (self.target / "index.txt").write_text("old")
        (self.target / ".notes").write_text("local")

    def apply(self, source=None, target=None):
        copy_folder.copy_folder(source or self.source, target or self.target, "index.txt", apply=True)

    def backups(self):
        return set(self.base.glob(".backup-*/sample folder"))

    def assert_previous(self, path):
        self.assertEqual((path / "index.txt").read_text(), "old")
        self.assertEqual((path / ".notes").read_text(), "local")

    def test_cli_preview_then_first_copy(self):
        cmd = [sys.executable, "-B", copy_folder.__file__, self.source, self.target, "--marker", "index.txt"]
        preview = subprocess.check_output(cmd, text=True)
        self.assertIn(str(self.target), preview)
        self.assertFalse(self.base.exists())
        copied = subprocess.check_output([*cmd, "--apply"], text=True)
        self.assertEqual(copied.splitlines()[-1], f"Copied: {self.target}")
        self.assertEqual((self.target / "index.txt").read_text(), "new")
        self.assertFalse(self.backups())

    def test_optional_receipts_follow_each_successful_copy(self):
        self.base = self.root / "로컬 files"
        self.target = self.base / "folders" / self.source.name

        def receipt(source, version):
            cmd = [sys.executable, "-B", copy_folder.__file__, source, self.target,
                   "--marker", "index.txt", "--apply", "--record-version", version]
            return json.loads(subprocess.check_output(cmd, text=True).splitlines()[-1])

        first = receipt(self.source, "one")
        self.assertEqual(first, {"version": "one", "installed": str(self.target), "backup": None})
        (self.source / "index.txt").write_text("updated")
        second = receipt(self.source, "two")
        backup, = self.backups()
        self.assertEqual(second, {"version": "two", "installed": str(self.target), "backup": str(backup)})
        (self.source / "index.txt").write_text("latest")
        third = receipt(self.source, "버전 3")
        self.assertEqual(third["version"], "버전 3")
        self.assertEqual((Path(third["backup"]) / "index.txt").read_text(), "updated")
        restored = receipt(Path(second["backup"]), first["version"])
        self.assertEqual(restored["version"], "one")
        self.assertEqual((self.target / "index.txt").read_text(), "new")
        self.assertEqual((Path(restored["backup"]) / "index.txt").read_text(), "latest")
        self.assertTrue(backup.exists())

    def test_no_receipt_when_publish_fails(self):
        self.previous()
        argv = ["copy_folder", str(self.source), str(self.target), "--marker", "index.txt",
                "--apply", "--record-version", "v2"]
        with (patch.object(sys, "argv", argv), redirect_stderr(StringIO()),
              patch.object(copy_folder, "publish", side_effect=OSError("copy interrupted")),
              self.assertRaises(SystemExit) as error):
            copy_folder.main()
        self.assertEqual(error.exception.code, 1)
        self.assertNotIn('"installed"', self.log.getvalue())
        self.assert_previous(self.target)

    def test_no_receipt_for_preview_or_error(self):
        cmd = [sys.executable, "-B", copy_folder.__file__, self.source, self.target, "--marker", "index.txt"]
        for flags in (["--record-version", "one"], ["--apply", "--record-version", " "],
                      ["--apply", "--record-version", " v1"], ["--apply", "--record-version", "v1 "],
                      ["--apply", "--record-version", "v1\nv2"], ["--apply", "--record-version", "v\t1"],
                      ["--apply", "--record-version", "one", "--marker", "missing.txt"]):
            with self.subTest(flags=flags):
                result = subprocess.run([*cmd, *flags], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertFalse(self.base.exists())

    def test_replace_retry_and_restore(self):
        self.previous()
        copy_folder.copy_folder(self.source, self.target, "index.txt")
        self.assert_previous(self.target)
        self.assertFalse(self.backups())
        self.apply()
        backup, = self.backups()
        self.assertIn(str(backup), self.log.getvalue())
        self.assert_previous(backup)
        self.assertFalse((self.target / ".notes").exists())
        self.apply()
        self.assertEqual(len(self.backups()), 2)
        self.apply(source=backup)
        self.assert_previous(self.target)
        self.assert_previous(backup)
        self.assertEqual(len(self.backups()), 3)

    def test_invalid_paths_leave_existing_files_alone(self):
        self.previous()
        for source, target in [
            (self.root / self.source.name, self.target),
            (self.source, self.source),
            (self.source, self.source / self.source.name),
            (self.source, self.root / ".." / self.source.name),
            (self.source, Path(self.source.name)),
            (self.source, self.target.parent / "different"),
            (self.source, self.target / "index.txt" / self.source.name),
        ]:
            with self.subTest(source=source, target=target), self.assertRaises(ValueError):
                self.apply(source, target)
        for folder in (self.target, self.source):
            marker = folder / "index.txt"
            marker.rename(folder / "other.txt")
            with self.assertRaises(ValueError):
                self.apply()
            (folder / "other.txt").rename(marker)
        self.assert_previous(self.target)
        self.assertFalse(self.backups())

    def test_links_are_rejected(self):
        self.previous()
        alias = self.root / "alias"
        linked_target = self.root / self.target.name
        for link, dest, target in [
            (self.source / "link", self.target, self.target),
            (self.target / "link", self.root / "missing", self.target),
            (alias, self.target.parent, alias / self.source.name),
            (linked_target, self.source, linked_target),
        ]:
            link.symlink_to(dest)
            with self.subTest(link=link), self.assertRaises(ValueError):
                self.apply(target=target)
            link.unlink()
        self.assert_previous(self.target)
        self.assertFalse(self.backups())

    def test_partial_copy_never_replaces_target(self):
        self.previous()

        def fail(source, staged, **kwargs):
            staged.mkdir()
            (staged / "partial.txt").write_text("partial")
            raise OSError("full")

        with patch.object(copy_folder.shutil, "copytree", fail), self.assertRaisesRegex(OSError, "full"):
            self.apply()
        self.assert_previous(self.target)
        self.assertEqual(list(self.base.iterdir()), [self.target.parent])

    def test_destination_replaced_during_staging_is_left_alone(self):
        self.previous()
        old = self.root / "moved"
        copytree = copy_folder.shutil.copytree

        def replace(source, staged, **kwargs):
            copytree(source, staged, **kwargs)
            self.target.rename(old)
            self.target.mkdir()
            (self.target / "index.txt").write_text("other")

        with patch.object(copy_folder.shutil, "copytree", replace), self.assertRaisesRegex(ValueError, "changed"):
            self.apply()
        self.assert_previous(old)
        self.assertEqual((self.target / "index.txt").read_text(), "other")
        self.assertFalse(self.backups())

    def fail_rename(self, *calls):
        rename = Path.rename
        count = 0

        def attempt(path, dest):
            nonlocal count
            count += 1
            if count in calls:
                raise OSError("rename failed")
            return rename(path, dest)

        return patch.object(Path, "rename", attempt)

    def test_backup_or_publish_failure_keeps_previous_folder(self):
        self.previous()
        for call in (1, 2):
            with self.subTest(call=call), self.fail_rename(call), self.assertRaisesRegex(OSError, "rename failed"):
                self.apply()
            self.assert_previous(self.target)
            self.assertEqual(list(self.base.iterdir()), [self.target.parent])

    def test_unexpected_destination_is_never_used_for_rollback(self):
        self.previous()
        rename = Path.rename

        def occupied(path, dest):
            if dest == self.target:
                dest.mkdir()
                (dest / "other.txt").write_text("other")
                raise OSError("occupied")
            return rename(path, dest)

        with patch.object(Path, "rename", occupied), self.assertRaisesRegex(OSError, "occupied"):
            self.apply()
        backup, = self.backups()
        self.assert_previous(backup)
        self.assertEqual((self.target / "other.txt").read_text(), "other")

    def test_failed_rollback_reports_recoverable_backup(self):
        self.previous()
        with self.fail_rename(2, 3), self.assertRaisesRegex(OSError, "Restore failed") as error:
            self.apply()
        backup, = self.backups()
        self.assertIn(str(backup), str(error.exception))
        self.assert_previous(backup)
        self.assertFalse(self.target.exists())
        self.apply(source=backup)
        self.assert_previous(self.target)

    def test_cleanup_error_does_not_mask_replacement_or_restoration(self):
        self.previous()
        warnings = StringIO()
        with (self.fail_rename(2), patch.object(Path, "rmdir", side_effect=OSError("busy")),
              redirect_stderr(warnings), self.assertRaisesRegex(OSError, "rename failed")):
            self.apply()
        self.assert_previous(self.target)
        self.assertIn(f"Restored: {self.target}", self.log.getvalue())
        self.assertIn("busy", warnings.getvalue())
        self.assertNotIn("Backup: ", self.log.getvalue())

    def test_read_only_subfolder_and_interrupted_publish(self):
        self.previous()
        nested = self.source / "nested"
        nested.mkdir()
        (nested / "text").write_text("text")
        nested.chmod(0o555)
        rename = Path.rename

        def interrupt(path, dest):
            if path.parent.name.startswith(".copy-"):
                raise KeyboardInterrupt
            return rename(path, dest)

        with patch.object(Path, "rename", interrupt), self.assertRaises(KeyboardInterrupt):
            self.apply()
        self.assert_previous(self.target)
        self.assertEqual(list(self.base.iterdir()), [self.target.parent])

    def test_cli_invalid_marker_is_a_nonwriting_error(self):
        cmd = [sys.executable, "-B", copy_folder.__file__, self.source, self.target, "--marker", "../index.txt", "--apply"]
        result = subprocess.run(cmd, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Copy failed: The marker", result.stderr)
        self.assertFalse(self.base.exists())

    def test_invalid_destination_and_nested_source(self):
        self.previous()
        nested = self.target / self.target.name
        nested.mkdir()
        (nested / "index.txt").write_text("nested")
        for source, target in [(nested, self.target), (self.source, Path("/folders") / self.source.name)]:
            with self.subTest(target=target), self.assertRaises(ValueError):
                copy_folder.copy_folder(source, target, "index.txt")
        self.assert_previous(self.target)

    def test_preview_checks_backup_device(self):
        self.previous()
        original = copy_folder.check_path

        def other_device(path):
            device, inode = original(path)
            return (device + 1, inode) if path == self.target else (device, inode)

        with patch.object(copy_folder, "check_path", other_device), self.assertRaisesRegex(ValueError, "filesystem"):
            copy_folder.copy_folder(self.source, self.target, "index.txt")
        self.assert_previous(self.target)
        self.assertFalse(self.backups())


class HistoryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.source = self.root / "from" / "자료 folder"
        self.source.mkdir(parents=True)
        self.marker = self.source / "index.txt"
        self.marker.write_text("one")
        self.target = self.root / "local" / "folders" / self.source.name
        self.history = self.root / "기록 file.json"

    def cli(self, *args, error=None):
        out, err = StringIO(), StringIO()
        with (patch.object(sys, "argv", ["copy_folder", *map(str, args)]),
              redirect_stdout(out), redirect_stderr(err)):
            if error is None:
                copy_folder.main()
                self.assertFalse(err.getvalue())
                return json.loads(out.getvalue().splitlines()[-1])
            with self.assertRaises(SystemExit) as raised:
                copy_folder.main()
            self.assertNotEqual(raised.exception.code, 0)
            self.assertIn(error, err.getvalue())
            self.assertNotIn('"installed"', out.getvalue())
            return err.getvalue()

    def record(self, version, *, source=None, target=None, history=None, error=None):
        return self.cli(source or self.source, target or self.target, "--marker", "index.txt",
                        "--apply", "--record-version", version, "--history", history or self.history,
                        error=error)

    def listing(self, target=None, error=None):
        return self.cli("--list-backups", target or self.target, "--history", self.history, error=error)

    def test_listing_does_not_follow_or_replace_destination_leaf(self):
        self.record("v1")
        self.record("v2")
        self.target.rename(self.root / "moved")
        expected = self.listing()
        self.assertEqual(expected[0]["backup_version"], "v1")
        self.target.write_text("unrelated")
        self.assertEqual(self.listing(), expected)
        self.assertEqual(self.target.read_text(), "unrelated")
        self.target.unlink()
        self.target.symlink_to(self.source)
        self.assertEqual(self.listing(), expected)
        self.assertTrue(self.target.is_symlink())
        self.assertEqual(self.marker.read_text(), "one")
        self.listing(self.target / "..", error="History error")

    def test_history_permissions_checked_before_replacement(self):
        self.record("v1")
        saved = self.history.read_bytes()
        self.marker.write_text("two")
        for denied in (self.target / "index.txt", self.history.parent):
            with self.subTest(denied=denied), patch.object(
                    copy_folder.os, "access", side_effect=lambda path, mode: path != denied):
                self.record("v2", error="Cannot")
                self.assertEqual(self.history.read_bytes(), saved)
                self.assertEqual((self.target / "index.txt").read_text(), "one")
                self.assertFalse(list(self.target.parent.parent.glob(".backup-*")))

    def test_history_cli_across_reinstall(self):
        def run(*args):
            return subprocess.run([sys.executable, "-I", copy_folder.__file__, "--history",
                                   self.history, *args], text=True, capture_output=True, check=True).stdout

        for label in ("first", "new", "next"):
            if label == "new":
                self.target.rename(self.root / "moved")
            output = run(self.source, self.target, "--apply", "--marker", "index.txt",
                         "--record-version", label)
            self.assertEqual(json.loads(output.splitlines()[-1])["version"], label)
        row, = json.loads(run("--list-backups", self.target))
        self.assertEqual((row["backup_version"], row["installed_version"]), ("new", "next"))

    def test_history_restore_and_interleaved_destinations(self):
        other = self.root / "other" / "folders" / self.source.name
        self.assertEqual(self.record("v1"), {"version": "v1", "installed": str(self.target), "backup": None})
        self.assertEqual(self.listing(), [])
        self.record("other 1", target=other)
        self.marker.write_text("two")
        second = self.record("v2")
        self.assertEqual(set(second), {"version", "installed", "backup"})
        self.record("other 2", target=other)
        self.marker.write_text("three")
        third = self.record("버전 3")
        first_backup = Path(second["backup"])
        restored = self.record("v1", source=first_backup)
        self.assertEqual((first_backup / "index.txt").read_text(), "one")
        self.assertEqual((self.target / "index.txt").read_text(), "one")
        self.assertEqual((Path(restored["backup"]) / "index.txt").read_text(), "three")
        self.assertEqual(self.marker.read_text(), "three")
        saved = self.history.read_bytes()
        rows = self.listing()
        self.assertEqual([r["backup"] for r in rows], [second["backup"], third["backup"], restored["backup"]])
        self.assertEqual([r["backup_version"] for r in rows], ["v1", "v2", "버전 3"])
        self.assertEqual([r["installed_version"] for r in rows], ["v2", "버전 3", "v1"])
        self.assertTrue(all(r["time"].endswith("+00:00") and r["status"] == "available" for r in rows))
        other_row, = self.listing(other)
        self.assertEqual(other_row["backup_version"], "other 1")
        self.assertEqual(self.history.read_bytes(), saved)
        self.assertEqual(self.history.stat().st_mode & 0o077, 0)

    def test_unrecorded_copies_and_manual_changes_are_unknown(self):
        def unrecorded():
            with redirect_stdout(StringIO()):
                copy_folder.copy_folder(self.source, self.target, "index.txt", apply=True)

        unrecorded()
        self.record("v1")
        unrecorded()  # Even identical content in a different folder breaks continuity.
        self.record("v2")
        (self.target / ".local").write_text("edit")
        self.record("v3")
        self.record("v4")
        self.assertEqual([r["backup_version"] for r in self.listing()], ["unknown"] * 3 + ["v3"])

    def test_listing_marks_missing_edited_and_linked_backups(self):
        self.record("v1")
        backups = [Path(self.record(str(n))["backup"]) for n in range(2, 7)]
        backups[0].rename(self.root / "saved")
        (backups[1] / "index.txt").write_text("changed")
        backups[2].rename(self.root / "saved2")
        backups[2].symlink_to(self.source)
        (backups[3] / "alias").symlink_to(self.marker)
        self.target.rename(self.root / "moved")
        rows = self.listing()
        self.assertEqual([r["status"] for r in rows],
                         ["missing", "changed", "unavailable", "unavailable", "available"])
        self.assertEqual([r["backup_version"] for r in rows], ["unknown"] * 4 + ["5"])
        self.assertFalse(self.target.exists())
        self.assertEqual(self.marker.read_text(), "one")
        self.assertTrue(backups[2].is_symlink())

    def test_invalid_modes_do_not_write(self):
        args = [self.source, self.target, "--marker", "index.txt", "--history", self.history]
        self.cli(*args, "--record-version", "v1", error="needs --apply")
        self.cli(*args, "--apply", error="needs --record-version")
        self.cli(*args, "--list-backups", self.target, error="only --history")
        self.listing(error="History error")
        self.assertFalse(self.history.exists())
        self.assertFalse(self.target.parent.exists())

    def test_overlapping_and_linked_history_before_copy(self):
        self.record("v1")
        linked = self.root / "link"
        linked.symlink_to(self.history)
        parent = self.root / "linked dir"
        parent.symlink_to(self.source)
        hard = self.root / "alias"
        hard.hardlink_to(self.marker)
        saved = self.history.read_bytes()
        for path in (self.marker, self.source / "new", self.target / "new", self.target,
                     self.target.parent, linked, parent / "new", hard, Path("relative.json")):
            with self.subTest(path=path):
                self.record("v2", history=path, error="History error")
        self.assertEqual(self.history.read_bytes(), saved)
        self.assertEqual(self.marker.read_text(), "one")
        self.assertFalse((self.source / "new").exists())
        self.assertFalse((self.target / "new").exists())
        self.assertFalse(list(self.target.parent.parent.glob(".backup-*")))
        missing = self.root / "absent" / self.source.name
        self.record("v2", target=missing, history=missing.parent, error="History error")
        self.assertFalse(missing.parent.exists())

    def test_invalid_history_is_preserved(self):
        self.record("v1")
        edited = self.history.read_bytes().replace(b'"v1"', b'"v9"')
        invalid = json.dumps({"copy_folder_v1": [{}], "checksum": copy_folder.checksum([{}])}).encode()
        for data in (edited, invalid, b"", b"\xff", b'{"copy_folder_v1":', b'{}', b'{"copy_folder_v1":[{}]}'):
            with self.subTest(data=data):
                self.history.write_bytes(data)
                self.record("v2", error="History error")
                self.listing(error="History error")
                self.assertEqual(self.history.read_bytes(), data)
                self.assertFalse(list(self.target.parent.parent.glob(".backup-*")))

    def test_failed_publish_does_not_advance_history(self):
        self.record("v1")
        saved = self.history.read_bytes()
        with patch.object(copy_folder, "publish", side_effect=OSError("stop")):
            self.record("v2", error="Copy failed")
        self.assertEqual(self.history.read_bytes(), saved)
        self.assertEqual(self.listing(), [])

    def test_history_failure_after_copy_keeps_old_history_and_both_trees(self):
        self.record("v1")
        saved = self.history.read_bytes()
        for version, failure in (("v2", OSError("full")), ("v3", KeyboardInterrupt())):
            self.marker.write_text(version)
            with patch.object(Path, "replace", side_effect=failure):
                message = self.record(version, error="Copy completed but history")
            self.assertIn(str(self.target), message)
            self.assertEqual(self.history.read_bytes(), saved)
            self.assertEqual((self.target / "index.txt").read_text(), version)
            self.assertFalse(list(self.root.glob(".history-*")))
        self.record("v4")
        self.assertEqual(self.listing()[0]["backup_version"], "unknown")
        backups = self.target.parent.parent.glob(f".backup-*/{self.source.name}/index.txt")
        self.assertCountEqual([p.read_text() for p in backups], ["one", "v2", "v3"])

    def test_first_write_interruption_leaves_no_partial_history(self):
        with patch.object(copy_folder.os, "fsync", side_effect=KeyboardInterrupt):
            message = self.record("v1", error="KeyboardInterrupt")
        self.assertIn("no previous folder", message)
        self.assertFalse(self.history.exists())
        self.assertFalse(list(self.root.glob(".history-*")))
        self.assertEqual((self.target / "index.txt").read_text(), "one")
        self.record("v2")
        self.assertEqual(self.listing()[0]["backup_version"], "unknown")

    def test_concurrent_history_change_is_not_overwritten(self):
        self.record("v1")

        def change_history(fd):
            self.history.write_text("other writer")

        with patch.object(copy_folder.os, "fsync", change_history):
            self.record("v2", error="History changed")
        self.assertEqual(self.history.read_text(), "other writer")
