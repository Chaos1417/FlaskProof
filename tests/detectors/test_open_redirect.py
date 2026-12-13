from __future__ import annotations

from flaskproof.contracts.enums import Confidence, HttpMethod, ParamLocation, TransportErrorKind
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.open_redirect import OpenRedirectDetector
from flaskproof.detectors.payloads import REDIRECT_SENTINEL


class _FakeOracle:
    def __init__(
        self,
        locations: tuple[str, ...],
        *,
        status: int = 302,
        blocked: bool = False,
        error: bool = False,
        random_page: bool = False,
    ) -> None:
        self.locations = locations
        self.status = status
        self.blocked = blocked
        self.error = error
        self.random_page = random_page
        self._calls = 0

    def baseline(self, endpoint: Endpoint) -> None:
        return None

    def fetch(self, request: HttpRequest) -> HttpResult:
        self._calls += 1
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if self.blocked:
            return HttpResult(request=request, status=403, body=b"blocked")
        if self.random_page:
            return HttpResult(request=request, status=200, body=b"random 482913")
        index = min(self._calls - 1, len(self.locations) - 1)
        location = self.locations[index]
        return HttpResult(request=request, status=self.status, headers=(("Location", location),))

    def similarity(self, left: HttpResult, right: HttpResult) -> float:
        return 1.0

    def summarize(self, result: HttpResult) -> ResponseSummary:
        return ResponseSummary(status=result.status, content_type="text/html", length=0, body_hash="x", normalized_hash="x")

    def observations(self) -> tuple[Observation, ...]:
        return ()


class _Sessions:
    def roles(self) -> tuple[str, ...]:
        return ("anonymous",)

    def cookies(self, role: str) -> tuple[tuple[str, str], ...]:
        return ()

    def forget(self, role: str) -> None:
        return None

    def login(self, role: str) -> bool:
        return False


def _context(oracle: _FakeOracle) -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    config = ScanConfig(target=Origin(scheme="http", host="127.0.0.1", port=80))
    return DetectorContext(
        scan_id="scan-test",
        config=config,
        profile=TargetProfile(name="test"),
        oracle=oracle,
        sessions=_Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _endpoint() -> Endpoint:
    param = Parameter(name="url", location=ParamLocation.QUERY, default_value="/home")
    return Endpoint(role="anonymous", method=HttpMethod.GET, path="/goto", url="http://127.0.0.1:80/goto", parameters=(param,))


def test_vulnerable_positive_redirects_to_sentinel_host() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    oracle = _FakeOracle((REDIRECT_SENTINEL, REDIRECT_SENTINEL))
    findings = OpenRedirectDetector().run(_context(oracle), endpoint, param)
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.CONFIRMED_BEHAVIOR
    assert findings[0].sink == "location_header"
    assert findings[0].path == "/goto"
    assert findings[0].param == "url"
    assert oracle._calls == 2


def test_relative_redirect_decoy_is_never_reported() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    relative = _FakeOracle(("/home", "/home"))
    assert OpenRedirectDetector().run(_context(relative), endpoint, param) == ()


def test_hardened_redirect_safety_is_negative() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    hardened = _FakeOracle(("/home", "/home"), status=302)
    assert OpenRedirectDetector().run(_context(hardened), endpoint, param) == ()


def test_blocked_and_transport_error_are_negative() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    blocked = _FakeOracle((REDIRECT_SENTINEL,), blocked=True)
    failed = _FakeOracle((REDIRECT_SENTINEL,), error=True)
    assert OpenRedirectDetector().run(_context(blocked), endpoint, param) == ()
    assert OpenRedirectDetector().run(_context(failed), endpoint, param) == ()


def test_unstable_random_page_is_negative() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    unstable = _FakeOracle((REDIRECT_SENTINEL,), random_page=True)
    assert OpenRedirectDetector().run(_context(unstable), endpoint, param) == ()


def test_repeat_failure_never_confirms() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    flaky = _FakeOracle((REDIRECT_SENTINEL, "/home"))
    assert OpenRedirectDetector().run(_context(flaky), endpoint, param) == ()


def test_applies_to_requires_redirect_hints_or_url_default() -> None:
    detector = OpenRedirectDetector()
    plain = Parameter(name="q", location=ParamLocation.QUERY, default_value="lamp")
    url_like = Parameter(name="next", location=ParamLocation.QUERY, default_value="home")
    slash_default = Parameter(name="page", location=ParamLocation.QUERY, default_value="/about")
    endpoint = _endpoint()
    assert not detector.applies_to(endpoint, plain)
    assert detector.applies_to(endpoint, url_like)
    assert detector.applies_to(endpoint, slash_default)