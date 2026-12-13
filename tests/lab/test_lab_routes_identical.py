from __future__ import annotations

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


def app_rules(client: FlaskClient) -> tuple[tuple[str, tuple[str, ...]], ...]:
    app = client.application
    rules = []
    for rule in app.url_map.iter_rules():
        methods = tuple(sorted(method for method in rule.methods if method not in {"HEAD", "OPTIONS"}))
        rules.append((str(rule), methods))
    return tuple(sorted(rules))


def test_lab_routes_identical() -> None:
    vulnerable = make_client(Controls.vulnerable())
    hardened = make_client(Controls.hardened())
    assert app_rules(vulnerable) == app_rules(hardened)
