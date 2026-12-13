from __future__ import annotations

import pytest
from lab.launcher import LabLauncher

from flaskproof.contracts.enums import HttpMethod
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, ScanConfig
from flaskproof.contracts.surface import Endpoint
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.clock import FixedClock
from flaskproof.core.cookies import CookieJar
from flaskproof.core.credentials import AuthFileCredentialSource
from flaskproof.core.profile_io import load_profile
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import SecretRedactor
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.transport import GuardedTransport
from flaskproof.crawler.auth import SessionManager
from flaskproof.crawler.crawler import Crawler
from flaskproof.oracle.oracle import ScanOracle


class _OracleTransport:
    def __init__(self, oracle: ScanOracle) -> None:
        self._oracle = oracle

    def send(self, request: HttpRequest) -> HttpResult:
        return self._oracle.fetch(request)


_EXPECTED_CRAWLED_PATHS = frozenset(
    {
        "/item",
        "/products",
        "/search",
        "/users/lookup",
        "/articles",
        "/profile/view",
        "/greet",
        "/feedback",
        "/promo",
        "/guestbook",
        "/files",
        "/download",
        "/goto",
        "/leave",
        "/diag/echo",
        "/login",
        "/settings/email",
        "/profile/bio",
        "/orders/1",
        "/documents/view",
        "/admin/users",
        "/api/profile",
    }
)


@pytest.mark.parametrize("profile_name", ["vulnerable", "hardened"])
def test_crawl_lab_twins_and_measure_baselines(profile_name: str) -> None:
    target = LabLauncher().start(profile_name=profile_name, rules=None)
    try:
        profile = load_profile(target.profile_path)
        creds = AuthFileCredentialSource().load(profile, target.auth_file)
        clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
        guard = ScopeGuard(target.origin, profile=profile)
        budget = BudgetTracker(HARD_LIMITS, BudgetPlan(), clock)
        limiter = TokenBucket(5.0, clock)
        jar = CookieJar()
        redactor = SecretRedactor()
        transport = GuardedTransport(target.origin, guard, budget, limiter, jar, redactor, clock)
        oracle = ScanOracle(transport, redactor, profile=profile)
        sessions = SessionManager(transport, profile, creds, redactor)
        for account in profile.accounts:
            assert sessions.login(account.role) is True

        config = ScanConfig(target=target.origin, limits=HARD_LIMITS)
        crawler = Crawler(_OracleTransport(oracle), guard, config, clock)
        discovered_paths: set[str] = set()
        for role in sessions.roles():
            surface = crawler.crawl(role)
            discovered_paths.update(ep.path for ep in surface.endpoints)

        missing = _EXPECTED_CRAWLED_PATHS - discovered_paths
        assert not missing, f"missing routes on {profile_name}: {sorted(missing)}"
        assert "/logout" not in discovered_paths
        assert "/__lab__/reset" not in discovered_paths

        item_ep = Endpoint(
            role="anonymous",
            method=HttpMethod.GET,
            path="/item",
            url=f"{target.origin.base_url}/item?id=1",
        )
        item_base = oracle.baseline(item_ep)
        assert item_base is not None
        assert item_base.record.stable is True

        ticker_ep = Endpoint(
            role="anonymous",
            method=HttpMethod.GET,
            path="/ticker",
            url=f"{target.origin.base_url}/ticker",
        )
        ticker_base = oracle.baseline(ticker_ep)
        assert ticker_base is not None

        slow_ep = Endpoint(
            role="anonymous",
            method=HttpMethod.GET,
            path="/slow",
            url=f"{target.origin.base_url}/slow",
        )
        slow_base = oracle.baseline(slow_ep)
        assert slow_base is not None
        assert slow_base.record.stable is True
        assert len(oracle.observations()) > 0
    finally:
        target.stop()
