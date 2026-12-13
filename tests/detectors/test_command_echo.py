from __future__ import annotations

from flaskproof.contracts.enums import Confidence, HttpMethod, TransportErrorKind
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import CommandEndpoint, TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import CrawlStats, SurfaceMap
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.command_echo import CommandEchoDetector
from flaskproof.detectors.payloads import COMMAND_SEPARATORS, format_command


class _FakeOracle:
    def __init__(
        self,
        vulnerable: bool,
        *,
        blocked: bool = False,
        error: bool = False,
        random_page: bool = False,
        fail_repeat: bool = False,
    ) -> None:
        self.vulnerable = vulnerable
        self.blocked = blocked
        self.error = error
        self.random_page = random_page
        self.fail_repeat = fail_repeat
        self._probes = 0

    def baseline(self, endpoint: object) -> None:
        return None

    def fetch(self, request: HttpRequest) -> HttpResult:
        self._probes += 1
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if self.blocked:
            return HttpResult(request=request, status=403, body=b"blocked")
        if self.random_page:
            return HttpResult(request=request, status=200, body=b"random 771204")
        value = next((item for name, item in request.query if name == "msg"), "")
        if not self.vulnerable:
            return HttpResult(request=request, status=200, body=f"reflected: {value}".encode())
        if self.fail_repeat and self._probes > 1:
            return HttpResult(request=request, status=200, body=b"no command output")
        for separator in COMMAND_SEPARATORS:
            prefix = f"{separator}echo "
            if value.startswith(prefix):
                return HttpResult(request=request, status=200, body=f"out {value[len(prefix):]}\n".encode())
        return HttpResult(request=request, status=200, body=b"no command")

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


def _context(oracle: _FakeOracle, endpoints: tuple[CommandEndpoint, ...] | None = None) -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    config = ScanConfig(target=Origin(scheme="http", host="127.0.0.1", port=80))
    command = endpoints if endpoints is not None else (CommandEndpoint(path="/diag/echo", param="msg", method=HttpMethod.GET),)
    return DetectorContext(
        scan_id="scan-test",
        config=config,
        profile=TargetProfile(name="test", command_endpoints=command),
        oracle=oracle,
        sessions=_Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _surface() -> SurfaceMap:
    return SurfaceMap(origin=Origin(scheme="http", host="127.0.0.1", port=80), stats=CrawlStats())


def test_vulnerable_positive_echo_executes() -> None:
    findings = CommandEchoDetector().run(_context(_FakeOracle(True)), _surface())
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.CONFIRMED_BEHAVIOR
    assert findings[0].sink == "echo"
    assert findings[0].method == "GET"
    assert findings[0].path == "/diag/echo"
    assert findings[0].param == "msg"
    assert findings[0].evidence.canary is not None


def test_hardened_reflection_is_negative() -> None:
    hardened = _FakeOracle(False)
    assert CommandEchoDetector().run(_context(hardened), _surface()) == ()


def test_no_command_endpoints_is_negative() -> None:
    oracle = _FakeOracle(True)
    context = _context(oracle, endpoints=())
    assert CommandEchoDetector().run(context, _surface()) == ()


def test_blocked_and_transport_error_are_negative() -> None:
    blocked = _FakeOracle(True, blocked=True)
    failed = _FakeOracle(True, error=True)
    assert CommandEchoDetector().run(_context(blocked), _surface()) == ()
    assert CommandEchoDetector().run(_context(failed), _surface()) == ()


def test_unstable_random_page_is_negative() -> None:
    unstable = _FakeOracle(True, random_page=True)
    assert CommandEchoDetector().run(_context(unstable), _surface()) == ()


def test_repeat_failure_never_confirms() -> None:
    flaky = _FakeOracle(True, fail_repeat=True)
    assert CommandEchoDetector().run(_context(flaky), _surface()) == ()


def test_every_separator_payload_uses_only_echo() -> None:
    canary = "qx700000001"
    for separator in COMMAND_SEPARATORS:
        payload = format_command(separator, canary)
        assert payload.endswith(f"echo {canary}")
        assert payload == f"{separator}echo {canary}"