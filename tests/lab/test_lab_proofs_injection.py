from __future__ import annotations

import pytest
from flask.testing import FlaskClient
from lab.app_factory import create_app
from lab.config import LabSettings
from lab.controls import Controls
from lab.db import LabState
from lab.sessions import SessionStore

EXTERNAL_SENTINEL = "https://flaskproof-sentinel.invalid/qx7"


def make_lab(controls: Controls) -> tuple[FlaskClient, LabState, SessionStore, LabSettings]:
    settings = LabSettings(
        secret_key="test-secret-not-real",
        user_a_password="test-password-not-real",
        user_b_password="test-password-not-real",
        admin_password="test-password-not-real",
        canary_token="FPCANARY_testcanary",
    )
    state = LabState(settings)
    store = SessionStore()
    app = create_app(controls, state, store, settings)
    app.config.update(TESTING=True)
    return app.test_client(), state, store, settings


def signed_in(client: FlaskClient, store: SessionStore) -> None:
    sid = store.start()
    store.set_user(sid, "user_a")
    client.set_cookie("lab_sid", sid)


def assert_vulnerable(entry_id: str, client: FlaskClient, state: LabState, store: SessionStore) -> None:
    if entry_id == "GT-01":
        response = client.get("/item?id=1'")
        assert response.status_code == 200
        assert b"syntax" in response.data.lower() or b"near" in response.data.lower() or b"unrecognized" in response.data.lower()
    elif entry_id == "GT-02":
        true_row = client.get("/products?category=books' OR 1=1 --")
        false_row = client.get("/products?category=books' AND 1=2 --")
        assert len(true_row.data) >= len(false_row.data)
    elif entry_id == "GT-03":
        response = client.get("/search?q='")
        assert b"syntax" in response.data.lower() or b"unterminated" in response.data.lower() or b"unrecognized" in response.data.lower()
    elif entry_id == "GT-04":
        response = client.post("/users/lookup", data={"username": "' OR 1=1 --"})
        assert b"user(s) found" in response.data
        assert b"admin" in response.data
    elif entry_id == "GT-05":
        response = client.get("/articles?author=alice\" OR 1=1 --")
        assert b"alice" in response.data or b"bob" in response.data
    elif entry_id == "GT-06":
        response = client.get("/profile/view?uid=1'")
        assert b"syntax" in response.data.lower() or b"near" in response.data.lower() or b"unrecognized" in response.data.lower()
    elif entry_id == "GT-07":
        response = client.get("/greet?name=<qx7greet data-fp=1>")
        assert b"<qx7greet" in response.data
    elif entry_id == "GT-08":
        response = client.get("/feedback?topic=qx7feed\" data-fp=1")
        assert b"data-fp" in response.data
    elif entry_id == "GT-09":
        response = client.get("/promo?code=demo qx7promo=1")
        assert b"qx7promo=1" in response.data
    elif entry_id == "GT-10":
        signed_in(client, store)
        client.post("/guestbook", data={"message": "<qx7stored data-fp=1>"}, follow_redirects=True)
        response = client.get("/guestbook")
        assert b"<qx7stored" in response.data
    elif entry_id == "GT-11":
        settings = state.settings
        canary = settings.canary_token
        state.execute("CREATE TABLE IF NOT EXISTS outside_marker(value TEXT)")
        settings.outside_dir.mkdir(parents=True, exist_ok=True)
        (settings.outside_dir / "canary.txt").write_text(canary, encoding="utf-8")
        response = client.get("/files?name=../outside/canary.txt")
        assert canary.encode("utf-8") in response.data
    elif entry_id == "GT-12":
        response = client.get("/download?file=....//outside/canary.txt")
        assert response.status_code == 200
        assert b"FPCANARY_" in response.data
    elif entry_id == "GT-13":
        response = client.get("/goto", query_string={"url": EXTERNAL_SENTINEL})
        assert response.status_code in (301, 302, 303, 307, 308)
        assert response.headers["Location"] == EXTERNAL_SENTINEL
    elif entry_id == "GT-14":
        response = client.get("/leave", query_string={"target": EXTERNAL_SENTINEL})
        assert response.status_code in (301, 302, 303, 307, 308)
        assert response.headers["Location"] == EXTERNAL_SENTINEL
    elif entry_id == "GT-15":
        response = client.get("/diag/echo?msg=;echo%20qx7echo")
        assert b"qx7echo" in response.data


def assert_hardened(entry_id: str, client: FlaskClient, state: LabState, store: SessionStore) -> None:
    if entry_id == "GT-01":
        response = client.get("/item?id=1'")
        assert response.status_code == 400
    elif entry_id == "GT-02":
        response = client.get("/products?category=books'")
        assert b"No products found" in response.data
    elif entry_id == "GT-03":
        response = client.get("/search?q='")
        assert b"syntax" not in response.data.lower()
    elif entry_id == "GT-04":
        response = client.post("/users/lookup", data={"username": "test-user-not-real"})
        assert b"0 user(s) found" in response.data
    elif entry_id == "GT-05":
        response = client.get("/articles?author=alice\" OR 1=1 --")
        assert b"First post" not in response.data
        assert b"Local lab" not in response.data
    elif entry_id == "GT-06":
        response = client.get("/profile/view?uid=1'")
        assert response.status_code == 400
    elif entry_id in {"GT-07", "GT-08", "GT-09"}:
        paths = {
            "GT-07": ("/greet", {"name": "<qx7greet data-fp=1>"}),
            "GT-08": ("/feedback", {"topic": 'qx7feed" data-fp=1'}),
            "GT-09": ("/promo", {"code": "demo qx7promo=1"}),
        }
        path, data = paths[entry_id]
        response = client.get(path, query_string=data)
        assert b"<qx7" not in response.data
        assert b"&lt;qx7" in response.data or b"&quot;" in response.data or b"&#34;" in response.data or b"qx7promo" in response.data
    elif entry_id == "GT-10":
        signed_in(client, store)
        client.post("/guestbook", data={"message": "<qx7stored data-fp=1>"}, follow_redirects=True)
        response = client.get("/guestbook")
        assert b"<qx7stored" not in response.data
        assert b"&lt;qx7stored" in response.data
    elif entry_id == "GT-11":
        response = client.get("/files?name=../outside/canary.txt")
        assert response.status_code == 404
    elif entry_id == "GT-12":
        response = client.get("/download?file=....//outside/canary.txt")
        assert response.status_code == 404
    elif entry_id in {"GT-13", "GT-14"}:
        parameter = "url" if entry_id == "GT-13" else "target"
        path = "/goto" if entry_id == "GT-13" else "/leave"
        response = client.get(path, query_string={parameter: EXTERNAL_SENTINEL})
        assert response.headers["Location"] == "/home"
    elif entry_id == "GT-15":
        response = client.get("/diag/echo?msg=;echo%20qx7echo")
        assert response.status_code == 400


PROOF_IDS = tuple(f"GT-{number:02d}" for number in range(1, 16))


@pytest.mark.parametrize("entry_id", PROOF_IDS)
def test_injection_proof(entry_id: str) -> None:
    vulnerable_client, vulnerable_state, vulnerable_store, _ = make_lab(Controls.vulnerable())
    assert_vulnerable(entry_id, vulnerable_client, vulnerable_state, vulnerable_store)


@pytest.mark.parametrize("entry_id", PROOF_IDS)
def test_hardened_defeats_injection(entry_id: str) -> None:
    hardened_client, hardened_state, hardened_store, _ = make_lab(Controls.hardened())
    assert_hardened(entry_id, hardened_client, hardened_state, hardened_store)
