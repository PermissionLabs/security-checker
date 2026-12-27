"""Plain text formatting for Markdown, independent of report data."""

_SENTENCE = {"<": "&lt;", ">": "&gt;", "|": r"\|"}
_CELL = {**_SENTENCE, "`": "'", **{ch: "\\" + ch for ch in "\\*_[]"}}


def _escape(text, replacements, limit):
    """Count escaped characters and reserve the ellipsis only on overflow."""
    if limit <= 0:
        return ""
    parts = []
    size = 0
    for ch in text:
        part = " " if ch < " " or ch == "\x7f" else replacements.get(ch, ch)
        if size + len(part) > limit:
            if size == limit:
                parts.pop()
            prefix = "".join(parts)
            # Sentences can also contain literal backslashes.
            if (len(prefix) - len(prefix.rstrip("\\"))) % 2:
                prefix = prefix[:-1]
            return prefix + "…"
        parts.append(part)
        size += len(part)
    return "".join(parts)


def esc(s, limit=160) -> str:
    """Escape plain text for a table cell."""
    return _escape("" if s is None else str(s), _CELL, limit)


def esc_sentence(s, limit=300) -> str:
    """Preserve inline formatting in suggestion sentences."""
    return _escape(str(s), _SENTENCE, limit)
