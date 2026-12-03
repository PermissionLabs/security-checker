import os
import tempfile
import unittest

from _path import ROOT  # noqa: F401

import leak_check
from collector.manual import ManualInputError, parse_manual


def _join(*parts):
    # Test strings are assembled at runtime so this file does not trip the scanner.
    return "".join(parts)


class LeakCheckTests(unittest.TestCase):
    def rules(self, text, deny=()):
        return {r for _, r in leak_check.scan_text(text, list(deny))}

    def test_generic_rules(self):
        self.assertIn("home-path-mac", self.rules(_join("/Us", "ers/somebody/x")))
        self.assertIn("home-path-linux", self.rules(_join("/ho", "me/somebody/x")))
        self.assertIn("email", self.rules(_join("someone", "@", "company.io")))
        self.assertIn("tailnet-host", self.rules(_join("box.tail1234", ".ts", ".net")))
        self.assertIn("cgnat-ip", self.rules(_join("10", "0.101.2.3")))
        self.assertIn("private-key", self.rules(_join("-----BEGIN ", "OPENSSH PRIVATE KEY-----")))
        self.assertIn("github-token", self.rules(_join("gh", "p_", "a" * 36)))

    def test_allowed_values(self):
        self.assertEqual(self.rules("contact: security@example.com, ip 10.0.0.1, ~/.config"), set())
        self.assertEqual(self.rules(_join("/Us", "ers/x") + "  # leak-check: " + "ignore-line"), set())

    def test_denylist_reports_rule_number_only(self):
        hits = leak_check.scan_text("Project Codename here", ["codename"])
        self.assertEqual(hits, [(1, "denylist#1")])

    def test_missing_denylist_is_config_error(self):
        with tempfile.TemporaryDirectory() as td:
            rc = leak_check.main(["--root", td, "--denylist", os.path.join(td, "nope.txt")])
            self.assertEqual(rc, 2)

    def test_scan_dir(self):
        with tempfile.TemporaryDirectory() as td:
            deny = os.path.join(td, "deny.txt")
            with open(deny, "w") as f:
                f.write("# comment\nsecretword\n")
            sub = os.path.join(td, "repo")
            os.mkdir(sub)
            with open(os.path.join(sub, "a.txt"), "w") as f:
                f.write("hello\nSecretWord inside\n")
            self.assertEqual(leak_check.main(["--root", sub, "--denylist", deny]), 1)
            with open(os.path.join(sub, "a.txt"), "w") as f:
                f.write("clean\n")
            self.assertEqual(leak_check.main(["--root", sub, "--denylist", deny]), 0)


class ManualInputTests(unittest.TestCase):
    def test_parse_ok(self):
        e = parse_manual("entries:\n  - url: https://x.com/a/status/1\n    ids: [CVE-2026-0001]\n")
        self.assertEqual(e, [{"url": "https://x.com/a/status/1", "ids": ["CVE-2026-0001"]}])

    def test_empty(self):
        self.assertEqual(parse_manual("# c\nentries: []\n"), [])

    def test_rejects_text_and_bad_ids(self):
        for bad in ("entries:\n  - url: https://x.com/a\n    text: tweet body\n",
                    "entries:\n  - url: http://x.com/a\n    ids: [CVE-2026-1]\n",
                    "entries:\n  - url: https://x.com/a\n    ids: [rm -rf]\n",
                    "entries:\n  - url: https://x.com/a\n"):
            with self.assertRaises(ManualInputError):
                parse_manual(bad)


if __name__ == "__main__":
    unittest.main()
