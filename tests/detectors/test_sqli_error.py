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
from flaskproof.detectors.sqli_error import SqliErrorDetector


class _FakeOracle:
    def __init__(self, vulnerable: bool, stable: bool = True, blocked: bool = False) -> None:
        self.vulnerable = vulnerable
        self.stable = stable
        self.blocked = blocked

    def baseline(self, endpoint: Endpoint) -> BaselineHandle:
        body = b"stable page"
        summary = ResponseSummary(status=200, content_type="text/html", length=len(body), body_hash="base", normalized_hash="base")
        record = BaselineRecord(endpoint_key=endpoint.key, first=summary, second=summary, similarity=1.0 if self.stable else 0.5, stable=self.stable)
        request = HttpRequest(method=HttpMethod.GET, url=endpoint.url)
        first = HttpResult(request=request, status=200, body=body)
        return BaselineHandle(record=record, first=first, second=first)

    def fetch(self, request: HttpRequest) -> HttpResult:
        value = next((value for name, value in request.query if name == "id"), "")
        if self.blocked:
            return HttpResult(request=request, status=403, body=b"blocked")
        if self.vulnerable and "'" in value:
            return HttpResult(request=request, status=500, body=b"sqlite3.OperationalError: near unrecognized")
        return HttpResult(request=request, status=200, body=b"normal")

    def similarity(self, left: HttpResult, right: HttpResult) -> float:
        return 1.0

    def summarize(self, result: HttpResult) -> ResponseSummary:
        return ResponseSummary(status=result.status, content_type="text/html", length=len(result.body), body_hash="probe", normalized_hash="probe")

    def observations(self) -> tuple[Observation, ...]:
        return ()


class _FakeSessions:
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
    return DetectorContext(
        scan_id="scan-test",
        config=ScanConfig(target=Origin(scheme="http", host="127.0.0.1", port=80)),
        profile=TargetProfile(name="test"),
        oracle=oracle,
        sessions=_FakeSessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _endpoint() -> Endpoint:
    param = Parameter(name="id", location=ParamLocation.QUERY, default_value="1")
    return Endpoint(role="anonymous", method=HttpMethod.GET, path="/item", url="http://127.0.0.1:80/item", parameters=(param,))


def test_vulnerable_positive_and_hardened_negative() -> None:
    endpoint = _endpoint()
    param = endpoint.parameters[0]
    positive = SqliErrorDetector().run(_context(_FakeOracle(vulnerable=True)), endpoint, param)
    negative = SqliErrorDetector().run(_context(_FakeOracle(vulnerable=False)), endpoint, param)
    assert positive and positive[0].confidence is Confidence.CONFIRMED_BEHAVIOR
    assert negative == ()


def test_unstable_baseline_and_blocked_are_negative() -> None:
    endpoint = _endpoint()
    param = endpoint.parameters[0]
    assert SqliErrorDetector().run(_context(_FakeOracle(True, stable=False)), endpoint, param) == ()
    assert SqliErrorDetector().run(_context(_FakeOracle(True, blocked=True)), endpoint, param) == ()
