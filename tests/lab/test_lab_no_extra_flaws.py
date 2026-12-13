from __future__ import annotations

from flask.testing import FlaskClient  # noqa: I001
from lab.app_factory import create_app
from lab.config import LabSettings
from lab.controls import Controls
from lab.db import LabState
from lab.sessions import SessionStore


def make_client(controls: Controls) -> FlaskClient:
    settings = LabSettings(
        secret_key="test-secret-not-real",
        user_a_password="test-password-not-real",
        user_b_password="test-password-not-real",
        admin_password="test-password-not-real",
        canary_token="FPCANARY_test",
    )
    app = create_app(controls, LabState(settings), SessionStore(), settings)
    app.config.update(TESTING=True)
    return app.test_client()


def test_decoys_and_static_pages() -> None:
    for controls in (Controls.vulnerable(), Controls.hardened()):
        client = make_client(controls)
        for path in ("/about", "/status", "/home", "/admin/public-status", "/echo-safe?msg=<b>"):
            assert client.get(path).status_code == 200
        help_response = client.get("/help/errors")
        assert b"Traceback (most recent call last)" in help_response.data
        public = client.get("/api/public")
        assert public.headers["Access-Control-Allow-Origin"] == "*"
        assert "Access-Control-Allow-Credentials" not in public.headers


def test_waf_decoy_and_secure_form() -> None:
    for controls in (Controls.vulnerable(), Controls.hardened()):
        client = make_client(controls)
        assert client.get("/blocked?q=hello").status_code == 200
        blocked = client.get("/blocked?q=<'")
        assert blocked.status_code == 403
        assert blocked.data == b"Request blocked"
        login = client.post("/login", data={"username": "user_a", "password": "test-password-not-real"})
        assert login.status_code == 302
        response = client.post("/profile/secure-form")
        assert response.status_code == 403


def test_no_extra_sql_tracebacks() -> None:
    for controls in (Controls.vulnerable(), Controls.hardened()):
        client = make_client(controls)
        for path in ("/item?id=1", "/products?category=books", "/search?q=lamp", "/articles?author=alice"):
            response = client.get(path)
            assert b"Traceback (most recent call last)" not in response.data
            assert b"File \"/" not in response.data


def test_reset_and_headers() -> None:
    for controls in (Controls.vulnerable(), Controls.hardened()):
        client = make_client(controls)
        response = client.post("/__lab__/reset")
        assert response.status_code == 200
        page = client.get("/")
        assert page.headers["X-Frame-Options"] == "DENY"
        assert page.headers["Referrer-Policy"] == "no-referrer"
        assert page.headers.get("Set-Cookie") is not None
