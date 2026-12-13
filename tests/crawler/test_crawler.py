from __future__ import annotations

from flaskproof.contracts.enums import SkipReason
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, SafetyLimits, ScanConfig
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.clock import FixedClock
from flaskproof.core.cookies import CookieJar
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import SecretRedactor
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.transport import GuardedTransport
from flaskproof.crawler.crawler import Crawler
from tests.support.stub_server import StubResponse, StubServer


def _make_crawler(
    origin: Origin,
    limits: SafetyLimits = HARD_LIMITS,
) -> tuple[Crawler, StubServer | None]:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    guard = ScopeGuard(origin)
    budget = BudgetTracker(limits, BudgetPlan(), clock)
    limiter = TokenBucket(5.0, clock)
    jar = CookieJar()
    redactor = SecretRedactor()
    transport = GuardedTransport(origin, guard, budget, limiter, jar, redactor, clock, limits=limits)
    config = ScanConfig(target=origin, limits=limits)
    return Crawler(transport, guard, config, clock), None


def test_crawler_respects_scope_logout_redirects_duplicates_and_non_html() -> None:
    with StubServer() as srv:
        srv.add_route(
            "/",
            StubResponse(
                headers=(("Content-Type", "text/html"),),
                body=(
                    b'<a href="/item?id=1">i1</a>'
                    b'<a href="/item?id=2">i2</a>'
                    b'<a href="/logout">logout</a>'
                    b'<a href="http://example.com/evil">ext</a>'
                    b'<a href="/redir-ext">redir</a>'
                    b'<a href="/data.json">json</a>'
                    b'<a href="/loop">loop</a>'
                ),
            ),
        )
        srv.add_route(
            "/item",
            StubResponse(
                headers=(("Content-Type", "text/html"),),
                body=b"<p>item</p>",
            ),
        )
        srv.add_route(
            "/loop",
            StubResponse(
                headers=(("Content-Type", "text/html"),),
                body=b'<a href="/">home</a>',
            ),
        )
        srv.add_route(
            "/redir-ext",
            StubResponse(
                status=302,
                headers=(("Location", "http://example.com/landing"),),
                body=b"",
            ),
        )
        srv.add_route(
            "/data.json",
            StubResponse(
                headers=(("Content-Type", "application/json"),),
                body=b'{"ok": true}',
            ),
        )
        srv.add_route("/logout", StubResponse(body=b"logged out"))

        crawler, _ = _make_crawler(srv.origin)
        surface = crawler.crawl("anonymous")

        paths = {ep.path for ep in surface.endpoints}
        assert "/" in paths
        assert "/item" in paths
        assert "/data.json" in paths
        assert "/loop" in paths
        assert "/logout" not in paths

        requested_paths = [req.path for req in srv.requests]
        assert "/logout" not in requested_paths
        assert "/item?id=1" in requested_paths
        assert "/item?id=2" not in requested_paths

        reasons = {s.reason for s in surface.skipped}
        assert SkipReason.DESTRUCTIVE_PATH in reasons
        assert SkipReason.SCOPE_DENIED in reasons
        assert SkipReason.DUPLICATE in reasons
        assert surface.stats.stopped_by == "exhausted"


def test_crawler_depth_and_url_limits() -> None:
    with StubServer() as srv:
        srv.add_route(
            "/",
            StubResponse(headers=(("Content-Type", "text/html"),), body=b'<a href="/d1">d1</a>'),
        )
        srv.add_route(
            "/d1",
            StubResponse(headers=(("Content-Type", "text/html"),), body=b'<a href="/d2">d2</a>'),
        )
        srv.add_route(
            "/d2",
            StubResponse(headers=(("Content-Type", "text/html"),), body=b"end"),
        )
        depth_crawler, _ = _make_crawler(srv.origin, SafetyLimits(max_depth=1))
        depth_surface = depth_crawler.crawl("anonymous")
        assert depth_surface.stats.stopped_by == "depth"
        assert "/d2" not in {ep.path for ep in depth_surface.endpoints}

        url_crawler, _ = _make_crawler(srv.origin, SafetyLimits(max_urls=2))
        url_surface = url_crawler.crawl("anonymous")
        assert url_surface.stats.stopped_by == "url_limit"
        assert url_surface.stats.urls_visited == 2
