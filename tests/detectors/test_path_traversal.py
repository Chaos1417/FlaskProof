from __future__ import annotations

from flaskproof.contracts.enums import Confidence, HttpMethod, ParamLocation, TransportErrorKind
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import BaselineHandle, BaselineRecord, Observation, ResponseSummary
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.path_traversal import PathTraversalDetector

TOKEN = "FPCANARY_testtoken"
RELPATH = "outside/canary.txt"


class _FakeOracle:
    def __init__(
        self,
        vulnerable: bool,
        *,
        stable: bool = True,
        blocked: bool = False,
        error: bool = False,
        baseline_has_token: bool = False,
        fail_repeat: bool = False,
    ) -> None:
        self.vulnerable = vulnerable
        self.stable = stable
        self.blocked = blocked
        self.error = error
        self.baseline_has_token = baseline_has_token
        self.fail_repeat = fail_repeat
        self._probes = 0

    def baseline(self, endpoint: Endpoint) -> BaselineHandle:
        baseline_body = f"readme content {TOKEN}" if self.baseline_has_token else "readme.txt manual page"
        body = baseline_body.encode()
        summary = ResponseSummary(status=200, content_type="text/html", length=len(body), body_hash="base", normalized_hash="base")
        record = BaselineRecord(endpoint_key=endpoint.key, first=summary, second=summary, similarity=1.0 if self.stable else 0.4, stable=self.stable)
        request = HttpRequest(method=HttpMethod.GET, url=endpoint.url)
        first = HttpResult(request=request, status=200, body=body)
        return BaselineHandle(record=record, first=first, second=first)

    def fetch(self, request: HttpRequest) -> HttpResult:
        self._probes += 1
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if self.blocked:
            return HttpResult(request=request, status=403, body=b"blocked")
        value = next((item for name, item in request.query if name == "name"), "")
        if self.fail_repeat and self._probes > 1:
            return HttpResult(request=request, status=200, body=b"plain file page")
        if self.vulnerable and (".." in value or "...." in value or "%2e%2e" in value):
            return HttpResult(request=request, status=200, body=f"<pre>secret {TOKEN}</pre>".encode())
        return HttpResult(request=request, status=200, body=b"plain file page")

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


def _context(oracle: _FakeOracle, token: str | None = TOKEN) -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    config = ScanConfig(target=Origin(scheme="http", host="127.0.0.1", port=80))
    return DetectorContext(
        scan_id="scan-test",
        config=config,
        profile=TargetProfile(name="test", traversal_canary_token=token, traversal_canary_relpath=RELPATH),
        oracle=oracle,
        sessions=_Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _endpoint() -> Endpoint:
    param = Parameter(name="name", location=ParamLocation.QUERY, default_value="readme.txt")
    return Endpoint(role="anonymous", method=HttpMethod.GET, path="/files", url="http://127.0.0.1:80/files", parameters=(param,))


def test_vulnerable_positive_reads_canary_file() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    findings = PathTraversalDetector().run(_context(_FakeOracle(True)), endpoint, param)
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.CONFIRMED_BEHAVIOR
    assert findings[0].sink == "file_read"
    assert findings[0].evidence.canary == TOKEN
    assert TOKEN in findings[0].evidence.redacted_excerpt


def test_benign_control_body_differs_from_probe_body() -> None:
    oracle = _FakeOracle(True)
    baseline = oracle.baseline(_endpoint())
    endpoint = _endpoint()
    findings = PathTraversalDetector().run(_context(oracle), endpoint, endpoint.parameters[0])
    assert TOKEN not in baseline.first.text
    assert TOKEN in findings[0].evidence.redacted_excerpt


def test_hardened_negative_and_missing_profile_token() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    hardened = _FakeOracle(False)
    no_token = _FakeOracle(True)
    assert PathTraversalDetector().run(_context(hardened), endpoint, param) == ()
    assert PathTraversalDetector().run(_context(no_token, token=None), endpoint, param) == ()


def test_unstable_baseline_is_negative() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    unstable = _FakeOracle(True, stable=False)
    assert PathTraversalDetector().run(_context(unstable), endpoint, param) == ()


def test_baseline_containing_token_is_a_decoy() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    decoy = _FakeOracle(True, baseline_has_token=True)
    assert PathTraversalDetector().run(_context(decoy), endpoint, param) == ()


def test_blocked_and_transport_error_are_negative() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    blocked = _FakeOracle(True, blocked=True)
    failed = _FakeOracle(True, error=True)
    assert PathTraversalDetector().run(_context(blocked), endpoint, param) == ()
    assert PathTraversalDetector().run(_context(failed), endpoint, param) == ()


def test_repeat_failure_never_confirms() -> None:
    endpoint = _endpoint()
    param = _endpoint().parameters[0]
    flaky = _FakeOracle(True, fail_repeat=True)
    assert PathTraversalDetector().run(_context(flaky), endpoint, param) == ()


def test_applies_to_uses_hints_and_dot_slash_defaults() -> None:
    detector = PathTraversalDetector()
    endpoint = _endpoint()
    hint = Parameter(name="file", location=ParamLocation.QUERY, default_value="readme.txt")
    dot_default = Parameter(name="doc", location=ParamLocation.QUERY, default_value="readme.txt")
    slash_default = Parameter(name="q", location=ParamLocation.QUERY, default_value="/about")
    plain = Parameter(name="q", location=ParamLocation.QUERY, default_value="lamp")
    assert detector.applies_to(endpoint, hint)
    assert detector.applies_to(endpoint, dot_default)
    assert detector.applies_to(endpoint, slash_default)
    assert not detector.applies_to(endpoint, plain)