"""Load only the plain text formatter, without importing the application."""
from pathlib import Path
import runpy
import unittest


MODULE = Path(__file__).resolve().parents[1] / "skills/security-checker/scripts/checklib/markdown_text.py"
formatter = runpy.run_path(str(MODULE))
esc = formatter["esc"]
esc_sentence = formatter["esc_sentence"]


class MarkdownTextTests(unittest.TestCase):
    def test_short_values(self):
        self.assertEqual(esc(None), "")
        self.assertEqual(esc_sentence(None), "None")
        self.assertEqual(esc(123), "123")
        self.assertEqual(esc("\\|`<>*_[]"), r"\\\|'&lt;&gt;\*\_\[\]")
        self.assertEqual(esc_sentence("\\|`<>*_[]"), r"\\|`&lt;&gt;*_[]")
        for render in (esc, esc_sentence):
            self.assertEqual(render("한글\t🙂\r\nA\x00\x7f"), "한글 🙂  A  ")

    def test_ascii_and_small_limits(self):
        for render, limit in ((esc, 160), (esc_sentence, 300)):
            self.assertEqual(render("a" * limit), "a" * limit)
            self.assertEqual(render("a" * (limit + 1)), "a" * (limit - 1) + "…")
            self.assertEqual(render("abc", -1), "")
            self.assertEqual(render("abc", 0), "")
            self.assertEqual(render("", 1), "")
            self.assertEqual(render("a", 1), "a")
            self.assertEqual(render("ab", 1), "…")

    def test_every_boundary_of_an_escape(self):
        for render in (esc, esc_sentence):
            pairs = [("|", r"\|"), ("<", "&lt;"), (">", "&gt;")]
            if render is esc:
                pairs.extend((ch, "\\" + ch) for ch in "\\*_[]")
            for ch, escaped in pairs:
                prefix = "가🙂"
                text = prefix + ch
                full = prefix + escaped
                with self.subTest(render=render.__name__, ch=ch):
                    self.assertEqual(render(text, len(full)), full)
                    for limit in range(len(prefix) + 1, len(full) + 1):
                        self.assertEqual(render(text + "abc", limit), prefix + "…")
                    self.assertEqual(render(text + "abc", len(full) + 1), full + "…")

    def test_long_repeated_symbols(self):
        for render, limit in ((esc, 160), (esc_sentence, 300)):
            for char, part in (("|", r"\|"), ("<", "&lt;"), (">", "&gt;"), ("🙂", "🙂")):
                with self.subTest(render=render.__name__, char=char):
                    result = render(char * 10000)
                    self.assertEqual(result, part * ((limit - 1) // len(part)) + "…")
                    self.assertLessEqual(len(result), limit)

    def test_backslashes_before_ellipsis(self):
        self.assertEqual(esc("\\" * 200), "\\" * 158 + "…")
        self.assertEqual(esc_sentence("a\\xyz", 3), "a…")
        self.assertEqual(esc_sentence("a\\\\xyz", 4), "a\\\\…")
