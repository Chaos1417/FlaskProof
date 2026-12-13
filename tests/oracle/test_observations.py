from __future__ import annotations

from flaskproof.contracts.enums import HttpMethod, RequestPurpose
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.core.redact import SecretRedactor
from flaskproof.oracle.observations import ObservationRing


def test_observation_ring_caps_items_and_head_bytes() -> None:
    ring = ObservationRing(max_items=2, head_bytes=5)
    for i in range(4):
        req = HttpRequest(
            method=HttpMethod.GET,
            url=f"http://127.0.0.1:5000/p{i}",
            purpose=RequestPurpose.PROBE,
        )
        res = HttpResult(request=req, status=200, body=f"abcdef{i}".encode("ascii"))
        obs = ring.record(req, res, f"anon|GET|/p{i}|")
        assert obs.body_head == "abcde"
        assert obs.purpose is RequestPurpose.PROBE
    items = ring.items()
    assert len(items) == 2
    assert items[0].path == "/p2"
    assert items[1].path == "/p3"


def test_observation_ring_redacts_secrets() -> None:
    redactor = SecretRedactor()
    redactor.register_secret("super-secret-value")
    ring = ObservationRing(redactor=redactor)
    req = HttpRequest(method=HttpMethod.GET, url="http://127.0.0.1:5000/profile")
    res = HttpResult(
        request=req,
        status=200,
        headers=(("Set-Cookie", "lab_sid=super-secret-value; HttpOnly"),),
        body=b"token=super-secret-value",
    )
    obs = ring.record(req, res, "anon|GET|/profile|")
    assert "super-secret-value" not in obs.body_head
    assert "super-secret-value" not in obs.headers[0][1]
    assert "HttpOnly" in obs.headers[0][1]
