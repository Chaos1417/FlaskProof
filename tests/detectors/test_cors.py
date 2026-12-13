from __future__ import annotations

from flaskproof.contracts.enums import Confidence, FindingClass, HttpMethod, TransportErrorKind
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import BaselineHandle, BaselineRecord, Observation, ResponseSummary
from flaskproof.contracts.profile import AccountRef, TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, SENTINEL_CORS_ORIGIN, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import CrawlStats, Endpoint, SurfaceMap
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.cors import CorsDetector


class _FakeOracle:
    def __init__(self, *, vulnerable: bool, error: bool = False) -> None:
        self.vulnerable = vulnerable
        self.error = error

    def baseline(self, endpoint: Endpoint) -> BaselineHandle:
        summary = ResponseSummary(
            status=200,
            content_type="application/json",
            length=10,
            body_hash="b",
            normalized_hash="b",
        )
        record = BaselineRecord(
            endpoint_key=endpoint.key,
            first=summary,
            second=summary,
            similarity=1.0,
            stable=True,
        )
        req = HttpRequest(method=HttpMethod.GET, url=endpoint.url)
        res = HttpResult(request=req, status=200, body=b"{}")
        return BaselineHandle(record=record, first=res, second=res)

    def fetch(self, request: HttpRequest) -> HttpResult:
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if request.url.endswith("/api/public"):
            return HttpResult(
                request=request,
                status=200,
                headers=(("Access-Control-Allow-Origin", "*"),),
                body=b'{"status":"public"}',
            )
        origin = dict(request.headers).get("Origin", "")
        if self.vulnerable and origin == SENTINEL_CORS_ORIGIN:
            return HttpResult(
                request=request,
                status=200,
                headers=(
                    ("Access-Control-Allow-Origin", origin),
                    ("Access-Control-Allow-Credentials", "true"),
                ),
                body=b'{"username":"user_a"}',
            )
        return HttpResult(request=request, status=200, body=b'{"username":"user_a"}')

    def similarity(self, left: HttpResult, right: HttpResult) -> float:
        return 1.0

    def summarize(self, result: HttpResult) -> ResponseSummary:
        return ResponseSummary(
            status=result.status,
            content_type="application/json",
            length=len(result.body),
            body_hash="x",
            normalized_hash="x",
        )

    def observations(self) -> tuple[Observation, ...]:
        return ()


class _Sessions:
    def __init__(self, *, login_ok: bool = True) -> None:
        self.login_ok = login_ok
        self._roles: list[str] = []

    def roles(self) -> tuple[str, ...]:
        return ("anonymous", *self._roles)

    def cookies(self, role: str) -> tuple[tuple[str, str], ...]:
        return (("lab_sid", f"sid-{role}"),)

    def forget(self, role: str) -> None:
        return None

    def login(self, role: str) -> bool:
        if not self.login_ok:
            return False
        if role not in self._roles:
            self._roles.append(role)
        return True


def _context(oracle: _FakeOracle, *, sessions: _Sessions | None = None) -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    origin = Origin(scheme="http", host="127.0.0.1", port=80)
    profile = TargetProfile(
        name="test",
        accounts=(AccountRef(role="user_a", username="user_a", secret_key="user_a"),),
    )
    return DetectorContext(
        scan_id="scan-test",
        config=ScanConfig(target=origin),
        profile=profile,
        oracle=oracle,
        sessions=sessions or _Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _surface() -> SurfaceMap:
    origin = Origin(scheme="http", host="127.0.0.1", port=80)
    return SurfaceMap(
        origin=origin,
        endpoints=(
            Endpoint(role="user_a", method=HttpMethod.GET, path="/api/profile", url=f"{origin.base_url}/api/profile"),
            Endpoint(role="anonymous", method=HttpMethod.GET, path="/api/public", url=f"{origin.base_url}/api/public"),
        ),
        stats=CrawlStats(),
    )


def test_cors_vulnerable_positive_excludes_wildcard_decoy() -> None:
    findings = CorsDetector().run(_context(_FakeOracle(vulnerable=True)), _surface())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_class is FindingClass.CORS_MISCONFIG
    assert finding.confidence is Confidence.CONFIRMED_BEHAVIOR
    assert finding.path == "/api/profile"
    assert finding.param == "origin"
    assert finding.sink == "reflected_with_credentials"


def test_cors_hardened_and_error_negative() -> None:
    assert CorsDetector().run(_context(_FakeOracle(vulnerable=False)), _surface()) == ()
    assert CorsDetector().run(_context(_FakeOracle(vulnerable=True, error=True)), _surface()) == ()
