from __future__ import annotations

import base64
import re
from collections.abc import Sequence
from urllib.parse import parse_qsl, quote, quote_plus, urlencode, urlsplit, urlunsplit

from flaskproof.contracts.protocols import Redactor
from flaskproof.contracts.scope import (
    REDACT_HEADER_NAMES,
    REDACT_NAME_EXACT,
    REDACT_NAME_SUBSTRINGS,
    REDACTED_VALUE,
)

_HEADER_IN_TEXT_RE = re.compile(
    r"(?i)\b(set-cookie|cookie|authorization|proxy-authorization|x-api-key|x-csrf-token)\s*([:=])\s*[^\r\n]+"
)
_KV_IN_TEXT_RE = re.compile(r"(?i)\b([a-z0-9_.-]+)=([^&\s;\r\n'\"]+)")


def is_sensitive_name(name: str) -> bool:
    lowered = name.strip().lower()
    if lowered in REDACT_NAME_EXACT:
        return True
    return any(sub in lowered for sub in REDACT_NAME_SUBSTRINGS)


def _redact_set_cookie_value(value: str) -> str:
    head, sep, rest = value.partition(";")
    cname, eq, _ = head.partition("=")
    if not eq:
        return REDACTED_VALUE
    return f"{cname.strip()}={REDACTED_VALUE}{sep}{rest}"


class SecretRedactor:
    def __init__(self) -> None:
        self._secrets: set[str] = set()

    def register_secret(self, value: str) -> None:
        if len(value) < 4:
            return
        self._secrets.add(value)
        self._secrets.add(quote(value, safe=""))
        self._secrets.add(quote_plus(value, safe=""))
        encoded = base64.b64encode(value.encode("utf-8")).decode("ascii")
        self._secrets.add(encoded)

    def redact_text(self, text: str) -> str:
        out = text
        for secret in sorted(self._secrets, key=len, reverse=True):
            if secret and secret in out:
                out = out.replace(secret, REDACTED_VALUE)
        out = _HEADER_IN_TEXT_RE.sub(lambda m: f"{m.group(1)}{m.group(2)} {REDACTED_VALUE}", out)
        out = _KV_IN_TEXT_RE.sub(
            lambda m: f"{m.group(1)}={REDACTED_VALUE}" if is_sensitive_name(m.group(1)) else m.group(0),
            out,
        )
        return out

    def redact_headers(self, headers: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
        result: list[tuple[str, str]] = []
        for name, value in headers:
            lowered = name.lower()
            if lowered == "set-cookie":
                result.append((name, _redact_set_cookie_value(value)))
            elif lowered in REDACT_HEADER_NAMES or is_sensitive_name(name):
                result.append((name, REDACTED_VALUE))
            else:
                result.append((name, self.redact_text(value)))
        return tuple(result)

    def redact_pairs(self, pairs: Sequence[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
        result: list[tuple[str, str]] = []
        for name, value in pairs:
            if is_sensitive_name(name):
                result.append((name, REDACTED_VALUE))
            else:
                result.append((name, self.redact_text(value)))
        return tuple(result)


def redact_url(url: str, redactor: Redactor | None = None) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return redactor.redact_text(url) if redactor is not None else url
    if not parsed.query:
        return redactor.redact_text(url) if redactor is not None else url
    pairs = parse_qsl(parsed.query, keep_blank_values=True)
    redacted_pairs: list[tuple[str, str]] = []
    for key, val in pairs:
        if is_sensitive_name(key):
            redacted_pairs.append((key, REDACTED_VALUE))
        elif redactor is not None:
            redacted_pairs.append((key, redactor.redact_text(val)))
        else:
            redacted_pairs.append((key, val))
    rebuilt = urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urlencode(redacted_pairs), parsed.fragment)
    )
    return redactor.redact_text(rebuilt) if redactor is not None else rebuilt
