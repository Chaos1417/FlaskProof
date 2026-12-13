from __future__ import annotations

from flaskproof.contracts.enums import Confidence, FindingClass, ParamLocation, TransportErrorKind
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import ObjectOwnership, TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import CrawlStats, SurfaceMap
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.idor import IdorDetector

OWNERSHIP_PATH = ObjectOwnership(
    path_template="/orders/{id}",
    param="id",
    location=ParamLocation.PATH_SEGMENT,
    object_id="2",
    owner_role="user_b",
    attacker_role="user_a",
    marker="ORDER-B-2-MARKER",
)
OWNERSHIP_QUERY = ObjectOwnership(
    path_template="/documents/view",
    param="doc_id",
    location=ParamLocation.QUERY,
    object_id="7",
    owner_role="user_b",
    attacker_role="user_a",
    marker="DOC-B-7-MARKER",
)


class _FakeOracle:
    def __init__(
        self,
        *,
        vulnerable: bool,
        public: bool = False,
        missing_owner: bool = False,
        error: bool = False,
    ) -> None:
        self.vulnerable = vulnerable
        self.public = public
        self.missing_owner = missing_owner
        self.error = error

    def baseline(self, endpoint: object) -> None:
        return None

    def fetch(self, request: HttpRequest) -> HttpResult:
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if request.role == "anonymous":
            if self.public:
                return HttpResult(request=request, status=200, body=b"ORDER-B-2-MARKER")
            return HttpResult(request=request, status=302, body=b"redirect")
        if request.role == "user_b":
            if self.missing_owner:
                return HttpResult(request=request, status=404, body=b"not found")
            marker = b"ORDER-B-2-MARKER" if "/orders/2" in request.url else b"DOC-B-7-MARKER"
            return HttpResult(request=request, status=200, body=marker)
        if self.vulnerable:
            marker = b"ORDER-B-2-MARKER" if "/orders/2" in request.url else b"DOC-B-7-MARKER"
            return HttpResult(request=request, status=200, body=marker)
        return HttpResult(request=request, status=404, body=b"not found")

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
    ownerships: tuple[ObjectOwnership, ...] = (OWNERSHIP_PATH, OWNERSHIP_QUERY),
    sessions: _Sessions | None = None,
) -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    origin = Origin(scheme="http", host="127.0.0.1", port=80)
    return DetectorContext(
        scan_id="scan-test",
        config=ScanConfig(target=origin),
        profile=TargetProfile(name="test", ownerships=ownerships),
        oracle=oracle,
        sessions=sessions or _Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _surface() -> SurfaceMap:
    return SurfaceMap(origin=Origin(scheme="http", host="127.0.0.1", port=80), stats=CrawlStats())


def test_idor_vulnerable_positive() -> None:
    findings = IdorDetector().run(_context(_FakeOracle(vulnerable=True)), _surface())
    assert len(findings) == 2
    assert {f.path for f in findings} == {"/orders/{id}", "/documents/view"}
    assert {f.sink for f in findings} == {"path_segment", "query"}
    assert all(f.finding_class is FindingClass.IDOR for f in findings)
    assert all(f.confidence is Confidence.CONFIRMED_BEHAVIOR for f in findings)


def test_idor_hardened_and_public_decoy_negative() -> None:
    assert IdorDetector().run(_context(_FakeOracle(vulnerable=False)), _surface()) == ()
    assert (
        IdorDetector().run(
            _context(_FakeOracle(vulnerable=True, public=True), ownerships=(OWNERSHIP_PATH,)),
            _surface(),
        )
        == ()
    )


def test_idor_failed_control_login_and_error() -> None:
    assert IdorDetector().run(_context(_FakeOracle(vulnerable=True, missing_owner=True)), _surface()) == ()
    assert IdorDetector().run(_context(_FakeOracle(vulnerable=True), sessions=_Sessions(login_ok=False)), _surface()) == ()
    assert IdorDetector().run(_context(_FakeOracle(vulnerable=True, error=True)), _surface()) == ()
