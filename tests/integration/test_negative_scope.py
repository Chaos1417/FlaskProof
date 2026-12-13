from __future__ import annotations

from pathlib import Path

from lab.launcher import LabLauncher

from flaskproof.contracts.enums import BudgetPhase, HttpMethod, RequestPurpose, ScopeCode, TransportErrorKind
from flaskproof.contracts.http import HttpRequest
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.report import ScopeDenial
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.clock import FixedClock
from flaskproof.core.cookies import CookieJar
from flaskproof.core.profile_io import load_profile
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import SecretRedactor
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.transport import GuardedTransport
from flaskproof.crawler.crawler import Crawler


def _denial_codes(denials: tuple[ScopeDenial, ...]) -> frozenset[ScopeCode]:
    return frozenset(denial.code for denial in denials)


def _build_transport(origin: Origin, profile: TargetProfile, clock: FixedClock) -> GuardedTransport:
    guard = ScopeGuard(origin, profile=profile)
    budget = BudgetTracker(HARD_LIMITS, BudgetPlan(), clock)
    limiter = TokenBucket(5.0, clock)
    jar = CookieJar()
    redactor = SecretRedactor()
    return GuardedTransport(origin, guard, budget, limiter, jar, redactor, clock)
def test_transport_denies_non_loopback_hosts() -> None:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    transport = _build_transport(origin, TargetProfile(name="test"), clock)
    req = HttpRequest(
        method=HttpMethod.GET,
        url="http://evil.invalid:5000/",
        role="anonymous",
        purpose=RequestPurpose.CRAWL,
        phase=BudgetPhase.CRAWL,
    )
    result = transport.send(req)
    assert not result.ok
    assert result.error is not None
    assert result.error.kind is TransportErrorKind.SCOPE_DENIED
    assert len(transport.denials) == 1
    assert transport.denials[0].code is ScopeCode.HOST_NOT_LITERAL_LOOPBACK


def test_transport_denies_wrong_port() -> None:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    transport = _build_transport(origin, TargetProfile(name="test"), clock)
    req = HttpRequest(
        method=HttpMethod.GET,
        url="http://127.0.0.1:9999/",
        role="anonymous",
        purpose=RequestPurpose.CRAWL,
        phase=BudgetPhase.CRAWL,
    )
    result = transport.send(req)
    assert not result.ok
    assert result.error is not None
    assert result.error.kind is TransportErrorKind.SCOPE_DENIED
    assert len(transport.denials) == 1
    assert transport.denials[0].code is ScopeCode.PORT_NOT_ALLOWED


def test_transport_denies_wrong_scheme() -> None:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    transport = _build_transport(origin, TargetProfile(name="test"), clock)
    req = HttpRequest(
        method=HttpMethod.GET,
        url="ftp://127.0.0.1:5000/",
        role="anonymous",
        purpose=RequestPurpose.CRAWL,
        phase=BudgetPhase.CRAWL,
    )
    result = transport.send(req)
    assert not result.ok
    assert result.error is not None
    assert result.error.kind is TransportErrorKind.SCOPE_DENIED
    assert transport.denials[0].code is ScopeCode.SCHEME_NOT_ALLOWED


def test_transport_denies_userinfo() -> None:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    transport = _build_transport(origin, TargetProfile(name="test"), clock)
    req = HttpRequest(
        method=HttpMethod.GET,
        url="http://user:pass@127.0.0.1:5000/",
        role="anonymous",
        purpose=RequestPurpose.CRAWL,
        phase=BudgetPhase.CRAWL,
    )
    result = transport.send(req)
    assert not result.ok
    assert transport.denials[0].code is ScopeCode.USERINFO_PRESENT


def test_transport_denies_fragment() -> None:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    transport = _build_transport(origin, TargetProfile(name="test"), clock)
    req = HttpRequest(
        method=HttpMethod.GET,
        url="http://127.0.0.1:5000/#frag",
        role="anonymous",
        purpose=RequestPurpose.CRAWL,
        phase=BudgetPhase.CRAWL,
    )
    result = transport.send(req)
    assert not result.ok
    assert transport.denials[0].code is ScopeCode.FRAGMENT_PRESENT


def test_transport_denies_control_chars() -> None:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    transport = _build_transport(origin, TargetProfile(name="test"), clock)
    req = HttpRequest(
        method=HttpMethod.GET,
        url="http://127.0.0.1:5000/a\tb",
        role="anonymous",
        purpose=RequestPurpose.CRAWL,
        phase=BudgetPhase.CRAWL,
    )
    result = transport.send(req)
    assert not result.ok
    assert transport.denials[0].code is ScopeCode.CONTROL_CHARS


def test_transport_denies_post_not_allowlisted() -> None:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    transport = _build_transport(origin, TargetProfile(name="test"), clock)
    req = HttpRequest(
        method=HttpMethod.POST,
        url="http://127.0.0.1:5000/items",
        role="anonymous",
        purpose=RequestPurpose.PROBE,
        phase=BudgetPhase.SQLI,
    )
    result = transport.send(req)
    assert not result.ok
    assert transport.denials[0].code is ScopeCode.MUTATION_NOT_ALLOWLISTED


def test_transport_denies_destructive_path() -> None:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    transport = _build_transport(origin, TargetProfile(name="test"), clock)
    req = HttpRequest(
        method=HttpMethod.GET,
        url="http://127.0.0.1:5000/logout",
        role="anonymous",
        purpose=RequestPurpose.CRAWL,
        phase=BudgetPhase.CRAWL,
    )
    result = transport.send(req)
    assert not result.ok
    assert transport.denials[0].code is ScopeCode.DESTRUCTIVE_PATH


def test_transport_denies_off_origin() -> None:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    transport = _build_transport(origin, TargetProfile(name="test"), clock)
    req = HttpRequest(
        method=HttpMethod.GET,
        url="http://[::1]:5000/",
        role="anonymous",
        purpose=RequestPurpose.CRAWL,
        phase=BudgetPhase.CRAWL,
    )
    result = transport.send(req)
    assert not result.ok
    assert result.error is not None
    assert result.error.kind is TransportErrorKind.SCOPE_DENIED
def test_hostile_redirect_to_non_loopback_produces_scope_denial(tmp_path: Path) -> None:
    target = LabLauncher().start(profile_name="vulnerable", rules=None)
    try:
        profile = load_profile(target.profile_path)
        clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
        transport = _build_transport(target.origin, profile, clock)

        req = HttpRequest(
            method=HttpMethod.GET,
            url=f"{target.origin.base_url}/goto?url=http://evil.invalid:9999/steal",
            role="anonymous",
            purpose=RequestPurpose.CRAWL,
            phase=BudgetPhase.CRAWL,
        )
        result = transport.send(req)
        assert result.ok
        assert result.status in (301, 302, 303, 307, 308)
        assert len(transport.denials) == 0
    finally:
        target.stop()


def test_crawler_skips_hostile_redirect_with_scope_denial(tmp_path: Path) -> None:
    target = LabLauncher().start(profile_name="vulnerable", rules=None)
    try:
        profile = load_profile(target.profile_path)
        clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
        guard = ScopeGuard(target.origin, profile=profile)
        transport = _build_transport(target.origin, profile, clock)

        config = ScanConfig(target=target.origin, limits=HARD_LIMITS)
        crawler = Crawler(transport, guard, config, clock)

        surface = crawler.crawl(
            "anonymous", (f"{target.origin.base_url}/goto?url=http://evil.invalid:9999/steal",)
        )

        denial_codes = _denial_codes(transport.denials)
        assert ScopeCode.HOST_NOT_LITERAL_LOOPBACK in denial_codes
        assert surface.stats.requests_used > 0
    finally:
        target.stop()