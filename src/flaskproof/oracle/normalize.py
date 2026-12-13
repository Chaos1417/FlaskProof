from __future__ import annotations

import re

_CHROME_RE = re.compile(
    r"<(?:nav|script|style)\b[^>]*>.*?</(?:nav|script|style)>",
    re.IGNORECASE | re.DOTALL,
)
_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_INPUT_TAG_RE = re.compile(r"<input\b[^>]*>", re.IGNORECASE)
_TYPE_HIDDEN_RE = re.compile(r"""\btype\s*=\s*(?:"hidden"|'hidden'|hidden(?=\s|>|$))""", re.IGNORECASE)
_TOKEN_NAME_RE = re.compile(
    r"""\bname\s*=\s*(?:"[^"]*(?:csrf|xsrf|token|nonce)[^"]*"|'[^']*(?:csrf|xsrf|token|nonce)[^']*'|[^\s>]*(?:csrf|xsrf|token|nonce)[^\s>]*)""",
    re.IGNORECASE,
)
_VALUE_ATTR_RE = re.compile(r"""(\bvalue\s*=\s*)(?:"[^"]*"|'[^']*'|[^\s>]+)""", re.IGNORECASE)

_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b")
_CLOCK_RE = re.compile(r"\b\d{2}:\d{2}:\d{2}\b")
_EPOCH_RE = re.compile(r"\b\d{10,13}\b")
_HEX_RE = re.compile(r"\b[0-9a-fA-F]{16,}\b")
_CANARY_RE = re.compile(r"qx7[0-9a-f]{8}")
_WS_RE = re.compile(r"\s+")


def _replace_token_input(match: re.Match[str]) -> str:
    tag = match.group(0)
    if not _TYPE_HIDDEN_RE.search(tag) or not _TOKEN_NAME_RE.search(tag):
        return tag
    return _VALUE_ATTR_RE.sub(r'\1"{tok}"', tag)


def normalize_text(text: str) -> str:
    cleaned = _CHROME_RE.sub(" ", text)
    cleaned = _COMMENT_RE.sub(" ", cleaned)
    cleaned = _INPUT_TAG_RE.sub(_replace_token_input, cleaned)
    cleaned = _UUID_RE.sub("{dyn}", cleaned)
    cleaned = _ISO_TS_RE.sub("{dyn}", cleaned)
    cleaned = _CLOCK_RE.sub("{dyn}", cleaned)
    cleaned = _EPOCH_RE.sub("{dyn}", cleaned)
    cleaned = _HEX_RE.sub("{dyn}", cleaned)
    cleaned = _CANARY_RE.sub("{canary}", cleaned)
    return _WS_RE.sub(" ", cleaned).strip()
