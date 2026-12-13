from __future__ import annotations

from flaskproof.contracts.enums import Confidence, FindingClass, TransportErrorKind
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import CrawlStats, SurfaceMap
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.debug_exposure import DebugExposureDetector


class _FakeOracle:
    def __init__(self, *, vulnerable: bool, dirty_control: bool = False, error: bool = False) -> None:
        self.vulnerable = vulnerable
        self.dirty_control = dirty_control
        self.error = error

    def baseline(self, endpoint: object) -> None:
        return None

    def fetch(self, request: HttpRequest) -> HttpResult:
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if request.url.endswith("/console"):
            if self.vulnerable:
                return HttpResult(request=request, status=200, body=b"<title>Werkzeug Debugger</title>")
            return HttpResult(request=request, status=404, body=b"not found")
        if self.dirty_control:
            return HttpResult(request=request, status=200, body=b"Werkzeug Debugger")
        return HttpResult(request=request, status=200 if request.url.endswith("/") else 404, body=b"ok")

    def similarity(self, left: HttpResult, right: HttpResult) -> float:
        return 1.0

    def summarize(self, result: HttpResult) -> ResponseSummary:
        return ResponseSummary(
            status=result.status,
            content_type="text/html",
            length=len(result.body),
            body_hash="x",
            normalized_hash="x",
        )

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
    origin = Origin(scheme="http", host="127.0.0.1", port=80)
    return DetectorContext(
        scan_id="scan-test",
        config=ScanConfig(target=origin),
        profile=TargetProfile(name="test"),
        oracle=oracle,
        sessions=_Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _surface() -> SurfaceMap:
    return SurfaceMap(origin=Origin(scheme="http", host="127.0.0.1", port=80), stats=CrawlStats())


def test_debug_exposure_vulnerable_positive() -> None:
    findings = DebugExposureDetector().run(_context(_FakeOracle(vulnerable=True)), _surface())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_class is FindingClass.DEBUG_EXPOSED
    assert finding.confidence is Confidence.CONFIRMED_BEHAVIOR
    assert finding.path == "/console"
    assert finding.param == ""
    assert finding.sink == "werkzeug_console"


def test_debug_exposure_hardened_and_dirty_control_negative() -> None:
    assert DebugExposureDetector().run(_context(_FakeOracle(vulnerable=False)), _surface()) == ()
    assert DebugExposureDetector().run(_context(_FakeOracle(vulnerable=True, dirty_control=True)), _surface()) == ()


def test_debug_exposure_transport_error_negative() -> None:
    assert DebugExposureDetector().run(_context(_FakeOracle(vulnerable=True, error=True)), _surface()) == ()
