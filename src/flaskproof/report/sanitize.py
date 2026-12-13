from __future__ import annotations

import re
import textwrap
from xml.sax.saxutils import escape

_BLANK_RUN_RE = re.compile(r"\n{3,}")


def clean_text(text: str, limit: int = 300) -> str:
    if limit <= 0:
        return ""
    cleaned_chars: list[str] = []
    for ch in text:
        if ch == "\r":
            continue
        code = ord(ch)
        if ch == "\n":
            cleaned_chars.append(ch)
        elif code < 32 or code == 127 or (128 <= code <= 159):
            continue
        elif code > 255:
            cleaned_chars.append("?")
        else:
            cleaned_chars.append(ch)
    collapsed = _BLANK_RUN_RE.sub("\n\n", "".join(cleaned_chars))
    if len(collapsed) <= limit:
        return collapsed
    if limit <= 3:
        return collapsed[:limit]
    return collapsed[: limit - 3] + "..."


def escape_markup(text: str) -> str:
    return escape(text, {'"': "&quot;", "'": "&apos;"})


def wrap_lines(text: str, width: int = 90) -> str:
    if width <= 0:
        return text
    out: list[str] = []
    for line in text.split("\n"):
        if len(line) <= width:
            out.append(line)
        else:
            out.extend(
                textwrap.wrap(
                    line,
                    width=width,
                    break_long_words=True,
                    break_on_hyphens=False,
                    replace_whitespace=False,
                    drop_whitespace=False,
                )
            )
    return "\n".join(out)
