from __future__ import annotations

import base64
from urllib.parse import quote_plus

from flaskproof.contracts.scope import REDACTED_VALUE
from flaskproof.core.redact import SecretRedactor, redact_url


def test_redactor_masks_registered_secrets_and_encodings() -> None:
    secret = "test-secret-not-real/123"
    redactor = SecretRedactor()
    redactor.register_secret(secret)
    b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    qp = quote_plus(secret, safe="")
    text = f"raw={secret} b64={b64} qp={qp}"
    redacted = redactor.redact_text(text)
    assert secret not in redacted
    assert b64 not in redacted
    assert qp not in redacted
    assert redacted.count(REDACTED_VALUE) == 3


def test_redactor_headers_pairs_and_url() -> None:
    redactor = SecretRedactor()
    headers = (
        ("Set-Cookie", "lab_sid=secretval; Path=/; HttpOnly"),
        ("Authorization", "Bearer tok123"),
        ("Content-Type", "text/html"),
    )
    out_headers = dict(redactor.redact_headers(headers))
    assert out_headers["Set-Cookie"] == f"lab_sid={REDACTED_VALUE}; Path=/; HttpOnly"
    assert out_headers["Authorization"] == REDACTED_VALUE
    assert out_headers["Content-Type"] == "text/html"
    pairs = redactor.redact_pairs((("password", "test-password-not-real"), ("q", "hello")))
    assert pairs == (("password", REDACTED_VALUE), ("q", "hello"))
    cleaned = redact_url("http://127.0.0.1:5000/login?token=abc&q=1")
    assert "abc" not in cleaned
    assert "q=1" in cleaned
