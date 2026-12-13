from __future__ import annotations

from flaskproof.contracts.enums import (
    Confidence,
    FindingClass,
    HttpMethod,
    ParamLocation,
    RequestPurpose,
    TransportErrorKind,
)
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import CrawlStats, Endpoint, Parameter, SurfaceMap
from flaskproof.contracts.taxonomy import SITE_WIDE_PATH
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.error_leak import ErrorLeakDetector


class _FakeOracle:
    def __init__(
        self,
        *,
        vulnerable: bool,
        decoy_only: bool = False,
        error: bool = False,
    ) -> None:
        self.vulnerable = vulnerable
        self.decoy_only = decoy_only
        self.error = error
        self._obs: list[Observation] = []
        if decoy_only:
            self._obs.append(
                Observation(
                    endpoint_key="anonymous|GET|/help/errors|",
                    method=HttpMethod.GET,
                    path="/help/errors",
                    role="anonymous",
                    status=200,
                    headers=(),
                    purpose=RequestPurpose.CRAWL,
                    body_head="Traceback (most recent call last)",
                )
            )
            self._obs.append(
                Observation(
                    endpoint_key="anonymous|GET|/help/errors|",
                    method=HttpMethod.GET,
                    path="/help/errors",
                    role="anonymous",
                    status=200,
                    headers=(),
                    purpose=RequestPurpose.PROBE,
                    body_head="Traceback (most recent call last)",
                )
            )

    def baseline(self, endpoint: object) -> None:
        return None

    def fetch(self, request: HttpRequest) -> HttpResult:
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if self.vulnerable and not self.decoy_only and dict(request.query).get("n") == "abc":
            body = 'Traceback (most recent call last):\n  File "lab/routes_config.py", line 58'
            self._obs.append(
                Observation(
                    endpoint_key="anonymous|GET|/report|n",
                    method=HttpMethod.GET,
                    path="/report",
                    role="anonymous",
                    status=500,
                    headers=(),
                    purpose=request.purpose,
                    body_head=body,
                )
            )
            return HttpResult(request=request, status=500, body=body.encode("utf-8"))
        self._obs.append(
            Observation(
                endpoint_key="anonymous|GET|/report|n",
                method=HttpMethod.GET,
                path="/report",
                role="anonymous",
                status=500,
                headers=(),
                purpose=request.purpose,
                body_head="Something went wrong.",
            )
        )
        return HttpResult(request=request, status=500, body=b"Something went wrong.")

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
        return tuple(self._obs)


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
    origin = Origin(scheme="http", host="127.0.0.1", port=80)
    ep = Endpoint(
        role="anonymous",
        method=HttpMethod.GET,
        path="/report",
        url=f"{origin.base_url}/report",
        parameters=(Parameter(name="n", location=ParamLocation.QUERY, default_value="0"),),
    )
    return SurfaceMap(origin=origin, endpoints=(ep,), stats=CrawlStats())


def test_error_leak_vulnerable_positive() -> None:
    findings = ErrorLeakDetector().run(_context(_FakeOracle(vulnerable=True)), _surface())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_class is FindingClass.ERROR_LEAK
    assert finding.confidence is Confidence.POLICY_OBSERVATION
    assert finding.path == SITE_WIDE_PATH
    assert finding.param == ""
    assert finding.sink == "traceback"
    assert "has_500=true" in finding.evidence.notes


def test_error_leak_hardened_and_decoy_negative() -> None:
    assert ErrorLeakDetector().run(_context(_FakeOracle(vulnerable=False)), _surface()) == ()
    assert ErrorLeakDetector().run(_context(_FakeOracle(vulnerable=True, decoy_only=True)), _surface()) == ()


def test_error_leak_transport_error_negative() -> None:
    assert ErrorLeakDetector().run(_context(_FakeOracle(vulnerable=True, error=True)), _surface()) == ()
