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
