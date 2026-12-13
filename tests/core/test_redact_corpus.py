from __future__ import annotations

import base64
import json
from urllib.parse import quote, quote_plus

import pytest

from flaskproof.contracts.scope import REDACTED_VALUE
from flaskproof.core.redact import SecretRedactor, is_sensitive_name, redact_url

_SYNTH_PASS = "test-password-not-real"
_SYNTH_TOKEN = "test-token-not-real"
_SYNTH_SPECIAL = "test+secret/val=1&x"


def _make_redactor() -> SecretRedactor:
    redactor = SecretRedactor()
    redactor.register_secret(_SYNTH_PASS)
    redactor.register_secret(_SYNTH_TOKEN)
    redactor.register_secret(_SYNTH_SPECIAL)
    redactor.register_secret(_SYNTH_PASS)
    return redactor


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("password", True),
        ("PASSWORD", True),
        ("user_passwd", True),
        ("pwd", True),
        ("csrf_token", True),
        ("X-API-Key", True),
        ("apikey", True),
        ("session_id", True),
        ("lab_sid", True),
        ("sid", True),
        ("authorization", True),
        ("q", False),
        ("page", False),
        ("search", False),
        ("item_id", False),
    ],
)
def test_sensitive_name_classification(name: str, expected: bool) -> None:
    assert is_sensitive_name(name) is expected


@pytest.mark.parametrize(
    ("raw_text", "forbidden"),
    [
        (f"GET /login?password={_SYNTH_PASS}&q=ok", _SYNTH_PASS),
        (f"GET /cb?token={_SYNTH_TOKEN}&page=1", _SYNTH_TOKEN),
        (f"q={quote(_SYNTH_SPECIAL, safe='')}", quote(_SYNTH_SPECIAL, safe="")),
        (f"q={quote_plus(_SYNTH_SPECIAL, safe='')}", quote_plus(_SYNTH_SPECIAL, safe="")),
        (
            f"auth={base64.b64encode(_SYNTH_TOKEN.encode('utf-8')).decode('ascii')}",
            base64.b64encode(_SYNTH_TOKEN.encode("utf-8")).decode("ascii"),
        ),
        (f"Cookie: lab_sid={_SYNTH_TOKEN}; theme=dark", _SYNTH_TOKEN),
        (f"Set-Cookie: lab_sid={_SYNTH_TOKEN}; Path=/; HttpOnly", _SYNTH_TOKEN),
        ("Authorization: Bearer unregistered-bearer-val", "unregistered-bearer-val"),
        ("X-CSRF-Token: unregistered-csrf-val", "unregistered-csrf-val"),
        (json.dumps({"username": "alice", "password": _SYNTH_PASS}), _SYNTH_PASS),
        (
            json.dumps(
                {
                    "user": {"name": "alice"},
                    "auth": {"token": _SYNTH_TOKEN, "nested": {"secret": _SYNTH_PASS}},
                }
            ),
            _SYNTH_PASS,
        ),
        (f"username=alice&password={_SYNTH_PASS}&token={_SYNTH_TOKEN}", _SYNTH_TOKEN),
        ("sid=unregistered-sid-999&q=hello", "unregistered-sid-999"),
        (f"prefix_{_SYNTH_PASS}_suffix", _SYNTH_PASS),
    ],
)
def test_redact_text_masks_secrets_in_all_contexts(raw_text: str, forbidden: str) -> None:
    redactor = _make_redactor()
    out = redactor.redact_text(raw_text)
    assert forbidden not in out
    assert REDACTED_VALUE in out


def test_longest_secret_replaces_before_shorter_substring() -> None:
    redactor = SecretRedactor()
    short_secret = "test-token"
    long_secret = "test-token-not-real"
    redactor.register_secret(short_secret)
    redactor.register_secret(long_secret)
    out = redactor.redact_text(f"val={long_secret}")
    assert out == f"val={REDACTED_VALUE}"


def test_short_secrets_under_four_chars_ignored() -> None:
    redactor = SecretRedactor()
    redactor.register_secret("abc")
    redactor.register_secret("x")
    assert redactor.redact_text("abc x hello") == "abc x hello"


@pytest.mark.parametrize(
    "harmless",
    [
        "GET /items?q=apples&page=2 HTTP/1.1",
        '{"status": "ok", "count": 42, "items": ["a", "b"]}',
        "Content-Type: text/html; charset=utf-8",
        "search=flask+security&sort=asc",
    ],
)
def test_harmless_text_is_unchanged(harmless: str) -> None:
    redactor = _make_redactor()
    assert redactor.redact_text(harmless) == harmless


@pytest.mark.parametrize(
    ("raw_headers", "expected_headers"),
    [
        (
            (("Cookie", f"lab_sid={_SYNTH_TOKEN}"), ("Content-Type", "text/plain")),
            (("Cookie", REDACTED_VALUE), ("Content-Type", "text/plain")),
        ),
        (
            (("Set-Cookie", f"lab_sid={_SYNTH_TOKEN}; Path=/; HttpOnly; SameSite=Lax"),),
            (("Set-Cookie", f"lab_sid={REDACTED_VALUE}; Path=/; HttpOnly; SameSite=Lax"),),
        ),
        (
            (("Authorization", f"Bearer {_SYNTH_TOKEN}"), ("X-API-Key", _SYNTH_PASS)),
            (("Authorization", REDACTED_VALUE), ("X-API-Key", REDACTED_VALUE)),
        ),
        (
            (("X-Custom", f"ref={_SYNTH_PASS}"), ("X-Ok", "harmless")),
            (("X-Custom", f"ref={REDACTED_VALUE}"), ("X-Ok", "harmless")),
        ),
    ],
)
def test_redact_headers_preserves_cookie_attributes(
    raw_headers: tuple[tuple[str, str], ...],
    expected_headers: tuple[tuple[str, str], ...],
) -> None:
    redactor = _make_redactor()
    assert redactor.redact_headers(raw_headers) == expected_headers


@pytest.mark.parametrize(
    ("url", "must_hide", "must_keep"),
    [
        (f"http://127.0.0.1:5000/login?password={_SYNTH_PASS}&next=/home", _SYNTH_PASS, "next=%2Fhome"),
        (f"http://127.0.0.1:5000/cb?token={_SYNTH_TOKEN}&q=1", _SYNTH_TOKEN, "q=1"),
        (f"http://127.0.0.1:5000/search?q={quote(_SYNTH_PASS, safe='')}", _SYNTH_PASS, "/search"),
        ("http://127.0.0.1:5000/api?sid=raw-sid-123&page=3", "raw-sid-123", "page=3"),
    ],
)
def test_redact_url_masks_query_secrets(url: str, must_hide: str, must_keep: str) -> None:
    redactor = _make_redactor()
    cleaned = redact_url(url, redactor)
    assert must_hide not in cleaned
    assert REDACTED_VALUE in cleaned or quote(REDACTED_VALUE, safe="") in cleaned
    assert must_keep in cleaned


def test_redact_pairs_masks_sensitive_keys_and_registered_values() -> None:
    redactor = _make_redactor()
    pairs = (
        ("password", "any-val"),
        ("q", _SYNTH_TOKEN),
        ("page", "1"),
    )
    out = redactor.redact_pairs(pairs)
    assert out == (("password", REDACTED_VALUE), ("q", REDACTED_VALUE), ("page", "1"))
