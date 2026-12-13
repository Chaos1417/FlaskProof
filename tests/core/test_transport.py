from __future__ import annotations

import pytest

from flaskproof.contracts.enums import HttpMethod, ScanStatus, TransportErrorKind
from flaskproof.contracts.http import HttpRequest
from flaskproof.contracts.profile import MutationRule, TargetProfile
from flaskproof.contracts.scope import BudgetPlan, Origin, SafetyLimits
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.clock import FixedClock
from flaskproof.core.cookies import CookieJar
from flaskproof.core.errors import ScanAborted, ScopeConfigError
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import SecretRedactor
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.transport import GuardedTransport
from tests.support.stub_server import StubResponse, StubServer


def _make_transport(
    origin: Origin,
    limits: SafetyLimits | None = None,
    profile: TargetProfile | None = None,
) -> tuple[GuardedTransport, CookieJar, SecretRedactor, FixedClock]:
    effective_limits = limits if limits is not None else SafetyLimits()
    clock = FixedClock("2026-01-01T00:00:00Z")
    jar = CookieJar()
    redactor = SecretRedactor()
    transport = GuardedTransport(
        origin=origin,
        guard=ScopeGuard(origin, profile=profile),
        budget=BudgetTracker(effective_limits, BudgetPlan(), clock),
        limiter=TokenBucket(5.0, clock),
        jar=jar,
        redactor=redactor,
        clock=clock,
        limits=effective_limits,
    )
    return transport, jar, redactor, clock


def test_transport_get_post_cookies_and_redaction() -> None:
    profile = TargetProfile(
        name="lab",
        mutations=(MutationRule(method=HttpMethod.POST, path="/submit", idempotent=True),),
    )
    with StubServer() as server:
        server.add_route(
            "/hello",
            StubResponse(
                status=200,
                headers=(
                    ("Set-Cookie", "lab_sid=secret-cookie-1234; Path=/; HttpOnly"),
                    ("Set-Cookie", "prefs=light; Path=/"),
                ),
                body=b"hello world",
            ),
        )
        server.add_route("/submit", StubResponse(status=200, body=b"posted"))
        transport, jar, redactor, _ = _make_transport(server.origin, profile=profile)
        res1 = transport.send(
            HttpRequest(
                method=HttpMethod.GET,
                url=f"{server.base_url}/hello",
                query=(("q", "1"),),
                headers=(("User-Agent", "Evil"), ("X-Test", "ok")),
            )
        )
        assert res1.ok
        assert res1.text == "hello world"
        assert jar.get("anonymous", "lab_sid") == "secret-cookie-1234"
        assert redactor.redact_text("val=secret-cookie-1234") == "val=[REDACTED]"
        sent_headers = dict(server.requests[0].headers)
        assert sent_headers["User-Agent"] != "Evil"
        assert sent_headers["X-Test"] == "ok"

        res2 = transport.send(
            HttpRequest(
                method=HttpMethod.POST,
                url=f"{server.base_url}/submit",
                form=(("name", "alice"),),
            )
        )
        assert res2.ok
        assert server.requests[1].body == b"name=alice"
        assert "lab_sid=secret-cookie-1234" in dict(server.requests[1].headers)["Cookie"]


def test_transport_denies_off_scope_and_truncates_and_rejects_gzip() -> None:
    limits = SafetyLimits(max_response_bytes=5)
    with StubServer() as server:
        server.add_route("/big", StubResponse(status=200, body=b"0123456789"))
        server.add_route(
            "/zip",
            StubResponse(status=200, headers=(("Content-Encoding", "gzip"),), body=b"abc"),
        )
        transport, _, _, _ = _make_transport(server.origin, limits=limits)
        denied = transport.send(HttpRequest(method=HttpMethod.GET, url="http://localhost:5000/"))
        assert not denied.ok
        assert denied.error is not None
        assert denied.error.kind is TransportErrorKind.SCOPE_DENIED
        assert len(transport.denials) == 1

        big = transport.send(HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/big"))
        assert big.ok
        assert big.truncated
        assert big.body == b"01234"

        zipped = transport.send(HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/zip"))
        assert not zipped.ok
        assert zipped.error is not None
        assert zipped.error.kind is TransportErrorKind.UNSUPPORTED_ENCODING


def test_transport_aborts_after_three_consecutive_failures_and_requires_ca_for_https() -> None:
    with pytest.raises(ScopeConfigError):
        _make_transport(Origin(scheme="https", host="127.0.0.1", port=8443))

    with StubServer() as server:
        unused_origin = server.origin
    transport, _, _, _ = _make_transport(unused_origin)
    req = HttpRequest(method=HttpMethod.GET, url=f"{unused_origin.base_url}/")
    r1 = transport.send(req)
    assert r1.error is not None and r1.error.kind is TransportErrorKind.CONNECTION
    r2 = transport.send(req)
    assert r2.error is not None and r2.error.kind is TransportErrorKind.CONNECTION
    with pytest.raises(ScanAborted) as exc_info:
        transport.send(req)
    assert exc_info.value.status is ScanStatus.ABORTED_TRANSPORT_FAILURE
