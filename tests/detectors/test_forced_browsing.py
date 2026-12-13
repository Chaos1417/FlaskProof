from __future__ import annotations

from flaskproof.contracts.enums import Confidence, FindingClass, TransportErrorKind
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import ProtectedRoute, TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import CrawlStats, SurfaceMap
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.forced_browsing import ForcedBrowsingDetector

ADMIN_ROUTE = ProtectedRoute(
    path="/admin/users",
    allowed_roles=("admin",),
    probe_role="user_a",
    marker="ADMIN-USERS-MARKER",
)
PUBLIC_DECOY = ProtectedRoute(
    path="/admin/public-status",
    allowed_roles=("admin",),
    probe_role="user_a",
    marker="admin area status: ok",
)


class _FakeOracle:
    def __init__(self, *, vulnerable: bool, public: bool = False, error: bool = False) -> None:
        self.vulnerable = vulnerable
        self.public = public
        self.error = error

    def baseline(self, endpoint: object) -> None:
        return None

    def fetch(self, request: HttpRequest) -> HttpResult:
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if request.role == "anonymous":
            if self.public:
                return HttpResult(request=request, status=200, body=b"admin area status: ok")
            return HttpResult(request=request, status=302, body=b"redirect")
        if self.vulnerable:
            return HttpResult(request=request, status=200, body=b"ADMIN-USERS-MARKER")
        return HttpResult(request=request, status=403, body=b"Forbidden")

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


def _context(
    oracle: _FakeOracle,
    *,
    routes: tuple[ProtectedRoute, ...] = (ADMIN_ROUTE,),
    sessions: _Sessions | None = None,
) -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    origin = Origin(scheme="http", host="127.0.0.1", port=80)
    return DetectorContext(
        scan_id="scan-test",
        config=ScanConfig(target=origin),
        profile=TargetProfile(name="test", protected_routes=routes),
        oracle=oracle,
        sessions=sessions or _Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _surface() -> SurfaceMap:
    return SurfaceMap(origin=Origin(scheme="http", host="127.0.0.1", port=80), stats=CrawlStats())


def test_forced_browsing_vulnerable_positive() -> None:
    findings = ForcedBrowsingDetector().run(_context(_FakeOracle(vulnerable=True)), _surface())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_class is FindingClass.FORCED_BROWSING
    assert finding.confidence is Confidence.CONFIRMED_BEHAVIOR
    assert finding.path == "/admin/users"
    assert finding.param == ""
    assert finding.sink == "route"


def test_forced_browsing_hardened_and_public_decoy_negative() -> None:
    assert ForcedBrowsingDetector().run(_context(_FakeOracle(vulnerable=False)), _surface()) == ()
    assert (
        ForcedBrowsingDetector().run(
            _context(_FakeOracle(vulnerable=True, public=True), routes=(PUBLIC_DECOY,)),
            _surface(),
        )
        == ()
    )


def test_forced_browsing_failed_login_and_error() -> None:
    assert (
        ForcedBrowsingDetector().run(
            _context(_FakeOracle(vulnerable=True), sessions=_Sessions(login_ok=False)),
            _surface(),
        )
        == ()
    )
    assert ForcedBrowsingDetector().run(_context(_FakeOracle(vulnerable=True, error=True)), _surface()) == ()
