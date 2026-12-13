from __future__ import annotations

import pytest  # noqa: I001
from flask.testing import FlaskClient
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


def login(client: FlaskClient, username: str = "user_a") -> None:
    response = client.post("/login", data={"username": username, "password": "test-password-not-real"})
    assert response.status_code == 302


def test_csrf_vulnerable_and_hardened() -> None:
    vulnerable = make_client(Controls.vulnerable())
    login(vulnerable)
    assert vulnerable.post("/settings/email", data={"email": "changed@example.invalid"}).status_code in (200, 302)
    hardened = make_client(Controls.hardened())
    login(hardened)
    assert hardened.post("/settings/email", data={"email": "changed@example.invalid"}).status_code == 403


def test_idor_and_forced_browsing() -> None:
    vulnerable = make_client(Controls.vulnerable())
    login(vulnerable)
    assert b"ORDER-B-2-MARKER" in vulnerable.get("/orders/2").data
    assert b"DOC-B-7-MARKER" in vulnerable.get("/documents/view?doc_id=7").data
    assert b"ADMIN-USERS-MARKER" in vulnerable.get("/admin/users").data
    hardened = make_client(Controls.hardened())
    login(hardened)
    assert hardened.get("/orders/2").status_code == 404
    assert hardened.get("/documents/view?doc_id=7").status_code == 404
    assert hardened.get("/admin/users").status_code == 403


def test_cors_error_and_public_routes() -> None:
    vulnerable = make_client(Controls.vulnerable())
    login(vulnerable)
    origin = "https://flaskproof-sentinel.invalid"
    response = vulnerable.get("/api/profile", headers={"Origin": origin})
    assert response.headers.get("Access-Control-Allow-Origin") == origin
    assert response.headers.get("Access-Control-Allow-Credentials") == "true"
    hardened = make_client(Controls.hardened())
    login(hardened)
    response = hardened.get("/api/profile", headers={"Origin": origin})
    assert "Access-Control-Allow-Origin" not in response.headers


def test_session_fixation_and_reset() -> None:
    vulnerable = make_client(Controls.vulnerable())
    vulnerable.get("/")
    before = vulnerable.get_cookie("lab_sid")
    vulnerable.post("/login", data={"username": "user_a", "password": "test-password-not-real"})
    after = vulnerable.get_cookie("lab_sid")
    assert before is not None and after is not None and before.value == after.value
    hardened = make_client(Controls.hardened())
    hardened.get("/")
    before = hardened.get_cookie("lab_sid")
    hardened.post("/login", data={"username": "user_a", "password": "test-password-not-real"})
    after = hardened.get_cookie("lab_sid")
    assert before is not None and after is not None and before.value != after.value


def test_error_leak_and_debug_decoy() -> None:
    vulnerable = make_client(Controls.vulnerable())
    with pytest.raises(ZeroDivisionError):
        vulnerable.get("/report?n=0")
    hardened = make_client(Controls.hardened())
    response = hardened.get("/report?n=0")
    assert response.status_code == 500
    assert b"Something went wrong." in response.data
