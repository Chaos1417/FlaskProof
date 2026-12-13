from __future__ import annotations

from flaskproof.contracts.enums import HttpMethod, ScopeCode
from flaskproof.contracts.http import HttpRequest
from flaskproof.contracts.scope import BudgetPlan, SafetyLimits
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.clock import FixedClock
from flaskproof.core.cookies import CookieJar
from flaskproof.core.follow import follow_redirects
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import SecretRedactor
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.transport import GuardedTransport
from tests.support.stub_server import StubResponse, StubServer


def _make_transport(server: StubServer) -> GuardedTransport:
    clock = FixedClock("2026-01-01T00:00:00Z")
    return GuardedTransport(
        origin=server.origin,
        guard=ScopeGuard(server.origin),
        budget=BudgetTracker(SafetyLimits(), BudgetPlan(), clock),
        limiter=TokenBucket(5.0, clock),
        jar=CookieJar(),
        redactor=SecretRedactor(),
        clock=clock,
    )


def test_follow_redirects_stops_at_final_and_bounds_hops() -> None:
    with StubServer() as server:
        server.add_route("/start", StubResponse(status=302, headers=(("Location", "/mid"),)))
        server.add_route("/mid", StubResponse(status=302, headers=(("Location", "/end"),)))
        server.add_route("/end", StubResponse(status=200, body=b"done"))
        server.add_route("/loop", StubResponse(status=302, headers=(("Location", "/loop"),)))
        server.add_route(
            "/external",
            StubResponse(status=302, headers=(("Location", "https://example.com/"),)),
        )
        transport = _make_transport(server)
        chain = follow_redirects(
            transport,
            HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/start"),
            max_hops=3,
        )
        assert [r.status for r in chain] == [302, 302, 200]
        assert chain[-1].text == "done"

        bounded = follow_redirects(
            transport,
            HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/loop"),
            max_hops=2,
        )
        assert len(bounded) == 3

        ext = follow_redirects(
            transport,
            HttpRequest(method=HttpMethod.GET, url=f"{server.base_url}/external"),
            max_hops=3,
        )
        assert len(ext) == 2
        assert ext[-1].error is not None
        assert ext[-1].error.detail == ScopeCode.HOST_NOT_LITERAL_LOOPBACK.value
