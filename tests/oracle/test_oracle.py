from __future__ import annotations

from flaskproof.contracts.enums import HttpMethod, ParamLocation, RequestPurpose
from flaskproof.contracts.http import HttpRequest
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.clock import FixedClock
from flaskproof.core.cookies import CookieJar
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import SecretRedactor
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.transport import GuardedTransport
from flaskproof.oracle.oracle import ScanOracle
from tests.support.stub_server import StubResponse, StubServer


def _make_oracle(origin: Origin) -> ScanOracle:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.01)
    guard = ScopeGuard(origin)
    budget = BudgetTracker(HARD_LIMITS, BudgetPlan(), clock)
    limiter = TokenBucket(5.0, clock)
    jar = CookieJar()
    redactor = SecretRedactor()
    transport = GuardedTransport(origin, guard, budget, limiter, jar, redactor, clock)
    return ScanOracle(transport, redactor)


def test_scan_oracle_fetch_baseline_and_observations() -> None:
    with StubServer() as srv:
        srv.add_route(
            "/item",
            StubResponse(
                status=200,
                headers=(("Content-Type", "text/html; charset=utf-8"),),
                body=b"<html><body>Item 1 at 12:30:00</body></html>",
            ),
        )
        srv.add_route(
            "/badutf8",
            StubResponse(
                status=200,
                headers=(("Content-Type", "text/html"),),
                body=b"\xff\xfe<html>bad bytes</html>",
            ),
        )
        oracle = _make_oracle(srv.origin)
        ep = Endpoint(
            role="anonymous",
            method=HttpMethod.GET,
            path="/item",
            url=f"{srv.base_url}/item?id=1",
            parameters=(Parameter(name="id", location=ParamLocation.QUERY, default_value="1"),),
        )
        handle = oracle.baseline(ep)
        assert handle is not None
        assert handle.record.stable is True
        assert handle.record.first.content_type == "text/html"
        assert len(oracle.observations()) == 2
        assert oracle.observations()[0].purpose is RequestPurpose.BASELINE

        bad_res = oracle.fetch(
            HttpRequest(method=HttpMethod.GET, url=f"{srv.base_url}/badutf8")
        )
        assert bad_res.ok
        summary = oracle.summarize(bad_res)
        assert summary.status == 200
        assert oracle.similarity(bad_res, bad_res) == 1.0
