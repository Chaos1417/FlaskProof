from __future__ import annotations

from flaskproof.contracts.enums import Confidence, HttpMethod, ParamLocation
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.oracle import BaselineHandle, BaselineRecord, Observation, ResponseSummary
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.sqli_boolean import SqliBooleanDetector


class _FakeOracle:
    def __init__(self, vulnerable: bool, stable: bool = True, blocked: bool = False) -> None:
        self.vulnerable = vulnerable
        self.stable = stable
        self.blocked = blocked

    def baseline(self, endpoint: Endpoint) -> BaselineHandle:
        summary = ResponseSummary(status=200, content_type="text/html", length=6, body_hash="base", normalized_hash="base")
        record = BaselineRecord(endpoint_key=endpoint.key, first=summary, second=summary, similarity=1.0 if self.stable else 0.5, stable=self.stable)
        request = HttpRequest(method=HttpMethod.GET, url=endpoint.url)
        first = HttpResult(request=request, status=200, body=b"base")
        return BaselineHandle(record=record, first=first, second=first)

    def fetch(self, request: HttpRequest) -> HttpResult:
        if self.blocked:
            return HttpResult(request=request, status=403, body=b"blocked")
        value = next((value for name, value in request.query if name == "id"), "")
        if self.vulnerable and "1=1" in value:
            return HttpResult(request=request, status=200, body=b"base")
        if self.vulnerable:
            return HttpResult(request=request, status=200, body=b"false")
        return HttpResult(request=request, status=200, body=b"normal random")

    def similarity(self, left: HttpResult, right: HttpResult) -> float:
        if left.text == "base" and right.text == "base":
            return 1.0
        if left.text == right.text:
            return 1.0
        return 0.5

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
    param = Parameter(name="id", location=ParamLocation.QUERY, default_value="1")
    return Endpoint(role="anonymous", method=HttpMethod.GET, path="/item", url="http://127.0.0.1:80/item", parameters=(param,))


def test_positive_negative_unstable_and_blocked() -> None:
    endpoint = _endpoint()
    param = endpoint.parameters[0]
    positive = SqliBooleanDetector().run(_context(_FakeOracle(True)), endpoint, param)
    negative = SqliBooleanDetector().run(_context(_FakeOracle(False)), endpoint, param)
    unstable = SqliBooleanDetector().run(_context(_FakeOracle(True, stable=False)), endpoint, param)
    blocked = SqliBooleanDetector().run(_context(_FakeOracle(True, blocked=True)), endpoint, param)
    assert positive and positive[0].confidence is Confidence.CONFIRMED_BEHAVIOR
    assert negative == ()
    assert unstable == ()
    assert blocked == ()
