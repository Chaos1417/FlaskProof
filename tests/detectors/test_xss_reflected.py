from __future__ import annotations

from flaskproof.contracts.enums import Confidence, HttpMethod, ParamLocation
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.oracle import BaselineHandle, Observation, ResponseSummary
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.xss_reflected import XssReflectedDetector


class _FakeOracle:
    def __init__(self, vulnerable: bool, blocked: bool = False) -> None:
        self.vulnerable = vulnerable
        self.blocked = blocked

    def baseline(self, endpoint: Endpoint) -> BaselineHandle | None:
        return None

    def fetch(self, request: HttpRequest) -> HttpResult:
        if self.blocked:
            return HttpResult(request=request, status=403, body=b"blocked")
        value = next((value for name, value in request.query if name == "q"), "")
        if not self.vulnerable:
            return HttpResult(request=request, status=200, body=b"safe page")
        if value.startswith("qx7") or value.startswith("<qx7"):
            if "data-fp" in value:
                canary = value.split()[0].replace("<", "")
                return HttpResult(request=request, status=200, body=f"<{canary} data-fp=\"1\"></{canary}>".encode())
            return HttpResult(request=request, status=200, body=f"<p>{value}</p>".encode())
        return HttpResult(request=request, status=200, body=b"safe")

    def similarity(self, left: HttpResult, right: HttpResult) -> float:
        return 1.0

    def summarize(self, result: HttpResult) -> ResponseSummary:
        return ResponseSummary(status=result.status, content_type="text/html", length=len(result.body), body_hash="x", normalized_hash="x")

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
        scan_id="scan-test", config=config, profile=TargetProfile(name="test"), oracle=oracle,
        sessions=_Sessions(), budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock), clock=clock,
        canaries=SequenceCanaryFactory(), redactor=SecretRedactor(),
    )


def _endpoint() -> Endpoint:
    param = Parameter(name="q", location=ParamLocation.QUERY, default_value="lamp")
    return Endpoint(role="anonymous", method=HttpMethod.GET, path="/greet", url="http://127.0.0.1:80/greet", parameters=(param,))


def test_vulnerable_positive_hardened_and_blocked_negative() -> None:
    endpoint = _endpoint()
    param = endpoint.parameters[0]
    positive = XssReflectedDetector().run(_context(_FakeOracle(True)), endpoint, param)
    negative = XssReflectedDetector().run(_context(_FakeOracle(False)), endpoint, param)
    blocked = XssReflectedDetector().run(_context(_FakeOracle(True, blocked=True)), endpoint, param)
    assert positive and positive[0].confidence is Confidence.CONFIRMED_UNSAFE_CONTEXT
    assert negative == ()
    assert blocked == ()
