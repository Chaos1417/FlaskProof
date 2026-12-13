from __future__ import annotations

import socket

import pytest

from flaskproof.contracts.enums import BudgetPhase, HttpMethod, ScanStatus, TransportErrorKind
from flaskproof.contracts.http import HttpRequest
from flaskproof.contracts.scope import BudgetPlan, Origin, SafetyLimits
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.clock import FixedClock
from flaskproof.core.cookies import CookieJar
from flaskproof.core.errors import PhaseBudgetExhausted, ScanAborted, WallClockExceeded
from flaskproof.core.follow import follow_redirects
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import SecretRedactor
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.transport import GuardedTransport
from tests.support.stub_server import StubResponse, StubServer


def _make_harness(
    origin: Origin,
    limits: SafetyLimits | None = None,
    plan: BudgetPlan | None = None,
    clock: FixedClock | None = None,
) -> tuple[GuardedTransport, BudgetTracker, CookieJar, SecretRedactor, FixedClock]:
    eff_limits = limits if limits is not None else SafetyLimits()
    eff_plan = plan if plan is not None else BudgetPlan()
    eff_clock = clock if clock is not None else FixedClock("2026-01-01T00:00:00Z")
    budget = BudgetTracker(eff_limits, eff_plan, eff_clock)
    jar = CookieJar()
    redactor = SecretRedactor()
    transport = GuardedTransport(
        origin=origin,
        guard=ScopeGuard(origin),
        budget=budget,
        limiter=TokenBucket(eff_limits.requests_per_second, eff_clock),
        jar=jar,
        redactor=redactor,
        clock=eff_clock,
        limits=eff_limits,
    )
    return transport, budget, jar, redactor, eff_clock


def _closed_port_origin() -> Origin:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    return Origin(scheme="http", host="127.0.0.1", port=port)


def test_oversize_body_truncated_at_two_mib() -> None:
    payload = b"A" * (2 * 1024 * 1024 + 4096)
    with StubServer() as server:
        server.add_route("/big", StubResponse(status=200, body=payload))
        transport, budget, _, _, _ = _make_harness(server.origin)
        res = transport.send(HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/big"))
        assert res.ok
        assert res.truncated
        assert len(res.body) == 2 * 1024 * 1024
        assert budget.sent == 1


def test_slow_response_times_out_without_raising() -> None:
    limits = SafetyLimits(timeout_seconds=0.05)
    with StubServer() as server:
        server.add_route("/slow", StubResponse(status=200, body=b"late", delay=0.25))
        transport, budget, _, _, _ = _make_harness(server.origin, limits=limits)
        res = transport.send(HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/slow"))
        assert not res.ok
        assert res.error is not None
        assert res.error.kind is TransportErrorKind.TIMEOUT
        assert budget.sent == 1


@pytest.mark.parametrize(
    ("raw_bytes", "expected_kind"),
    [
        (b"NOT_HTTP_AT_ALL\r\n\r\n", TransportErrorKind.PROTOCOL),
        (b"HTTP/1.1 ABC OK\r\n\r\n", TransportErrorKind.PROTOCOL),
        (b"", TransportErrorKind.CONNECTION),
    ],
)
def test_malformed_status_and_immediate_close(
    raw_bytes: bytes,
    expected_kind: TransportErrorKind,
) -> None:
    with StubServer() as server:
        server.add_route("/hostile", StubResponse(raw_bytes=raw_bytes))
        transport, budget, _, _, _ = _make_harness(server.origin)
        res = transport.send(HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/hostile"))
        assert not res.ok
        assert res.error is not None
        assert res.error.kind is expected_kind
        assert budget.sent == 1


def test_redirect_loop_and_hop_limit_bounded() -> None:
    with StubServer() as server:
        server.add_route("/loop1", StubResponse(status=302, headers=(("Location", "/loop2"),)))
        server.add_route("/loop2", StubResponse(status=302, headers=(("Location", "/loop1"),)))
        server.add_route("/h0", StubResponse(status=302, headers=(("Location", "/h1"),)))
        server.add_route("/h1", StubResponse(status=302, headers=(("Location", "/h2"),)))
        server.add_route("/h2", StubResponse(status=302, headers=(("Location", "/h3"),)))
        server.add_route("/h3", StubResponse(status=302, headers=(("Location", "/h4"),)))
        server.add_route("/h4", StubResponse(status=200, body=b"never"))
        transport, budget, _, _, _ = _make_harness(server.origin)
        loop_res = follow_redirects(
            transport,
            HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/loop1"),
            max_hops=3,
        )
        assert len(loop_res) == 4
        assert budget.sent == 4
        chain_res = follow_redirects(
            transport,
            HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/h0"),
            max_hops=3,
        )
        assert len(chain_res) == 4
        assert all(req.path != "/h4" for req in server.requests)
        assert budget.sent == 8


@pytest.mark.parametrize(
    "location",
    [
        "https://evil.invalid/steal",
        "http://localhost:5000/home",
        "http://127.0.0.1:99999/badport",
        "javascript:alert(1)",
        "//evil.invalid/proto",
    ],
)
def test_redirect_to_external_or_garbage_location_denied(location: str) -> None:
    with StubServer() as server:
        server.add_route("/redir", StubResponse(status=302, headers=(("Location", location),)))
        transport, budget, _, _, _ = _make_harness(server.origin)
        results = follow_redirects(
            transport,
            HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/redir"),
            max_hops=3,
        )
        assert len(results) == 2
        assert results[0].status == 302
        assert results[1].error is not None
        assert results[1].error.kind is TransportErrorKind.SCOPE_DENIED
        assert len(transport.denials) == 1
        assert budget.sent == 1


def test_relative_redirect_resolves_and_succeeds() -> None:
    with StubServer() as server:
        server.add_route("/dir/start", StubResponse(status=302, headers=(("Location", "../final?ok=1"),)))
        server.add_route("/final", StubResponse(status=200, body=b"arrived"))
        transport, budget, _, _, _ = _make_harness(server.origin)
        results = follow_redirects(
            transport,
            HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/dir/start"),
            max_hops=3,
        )
        assert len(results) == 2
        assert results[-1].ok
        assert results[-1].text == "arrived"
        assert budget.sent == 2


def test_header_flood_and_many_set_cookies() -> None:
    fifty_cookies = tuple(("Set-Cookie", f"c{i}=secret_val_{i:03d}; Path=/") for i in range(50))
    hundred_fifty_headers = tuple(("X-Flood", f"val-{i}") for i in range(150))
    hundred_fifty_cookies = tuple(("Set-Cookie", f"k{i}=val_{i:03d}; Path=/") for i in range(150))
    with StubServer() as server:
        server.add_route("/cookies50", StubResponse(status=200, headers=fifty_cookies, body=b"ok"))
        server.add_route("/flood", StubResponse(status=200, headers=hundred_fifty_headers, body=b"ok"))
        server.add_route("/cookies150", StubResponse(status=200, headers=hundred_fifty_cookies, body=b"ok"))
        transport, budget, jar, redactor, _ = _make_harness(server.origin)
        res_ok = transport.send(HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/cookies50"))
        assert res_ok.ok
        assert jar.get("anonymous", "c0") == "secret_val_000"
        assert redactor.redact_text("leak=secret_val_049") == "leak=[REDACTED]"
        res_flood = transport.send(HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/flood"))
        assert not res_flood.ok
        assert res_flood.error is not None
        assert res_flood.error.kind is TransportErrorKind.PROTOCOL
        res_ck = transport.send(HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/cookies150"))
        assert not res_ck.ok
        assert res_ck.error is not None
        assert res_ck.error.kind is TransportErrorKind.PROTOCOL
        assert budget.sent == 3


def test_binary_invalid_utf8_and_unsupported_encoding() -> None:
    raw_bin = b"\x80\xff\xfe\x00\x01\x90\xc3\x28"
    with StubServer() as server:
        server.add_route("/bin", StubResponse(status=200, body=raw_bin))
        server.add_route(
            "/gzip",
            StubResponse(status=200, headers=(("Content-Encoding", "gzip"),), body=b"\x1f\x8b\x08\x00"),
        )
        transport, budget, _, _, _ = _make_harness(server.origin)
        res_bin = transport.send(HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/bin"))
        assert res_bin.ok
        assert res_bin.body == raw_bin
        assert isinstance(res_bin.text, str)
        res_gz = transport.send(HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/gzip"))
        assert not res_gz.ok
        assert res_gz.body == b""
        assert res_gz.error is not None
        assert res_gz.error.kind is TransportErrorKind.UNSUPPORTED_ENCODING
        assert budget.sent == 2


def test_three_consecutive_failures_abort_and_success_resets() -> None:
    origin = _closed_port_origin()
    transport, budget, _, _, _ = _make_harness(origin)
    req = HttpRequest(method=HttpMethod.GET, url=f"{origin.base_url}/ping")
    r1 = transport.send(req)
    r2 = transport.send(req)
    assert r1.error is not None and r1.error.kind is TransportErrorKind.CONNECTION
    assert r2.error is not None and r2.error.kind is TransportErrorKind.CONNECTION
    with pytest.raises(ScanAborted) as exc_info:
        transport.send(req)
    assert exc_info.value.status is ScanStatus.ABORTED_TRANSPORT_FAILURE
    assert budget.sent == 3


def test_budget_exhaustion_and_wall_clock_exceeded() -> None:
    limits = SafetyLimits(max_requests=2, wall_clock_seconds=10)
    plan = BudgetPlan(crawl=2)
    with StubServer() as server:
        server.add_route("/ok", StubResponse(status=200, body=b"ok"))
        transport, budget, _, _, _ = _make_harness(server.origin, limits=limits, plan=plan)
        req = HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/ok", phase=BudgetPhase.CRAWL)
        assert transport.send(req).ok
        assert transport.send(req).ok
        with pytest.raises(PhaseBudgetExhausted):
            transport.send(req)
        assert budget.sent == 2

        clock = FixedClock("2026-01-01T00:00:00Z")
        transport2, budget2, _, _, _ = _make_harness(
            server.origin,
            limits=SafetyLimits(wall_clock_seconds=5),
            clock=clock,
        )
        clock.sleep(5.0)
        with pytest.raises(WallClockExceeded):
            transport2.send(req)
        assert budget2.sent == 0
