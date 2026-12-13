from __future__ import annotations

from flaskproof.contracts.enums import Confidence, FindingClass, TransportErrorKind
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import LoginFlow, TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import CrawlStats, SurfaceMap
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.session_fixation import SessionFixationDetector

FLOW = LoginFlow(
    role="user_a",
    login_path="/login",
    username_field="username",
    password_field="password",
    session_cookie="lab_sid",
    post_login_marker="Logged in as user_a",
    verify_path="/profile",
)


class _FakeSessions:
    def __init__(self, *, rotate: bool, login_ok: bool = True) -> None:
        self.rotate = rotate
        self.login_ok = login_ok
        self._jars: dict[str, dict[str, str]] = {}
        self._authed: set[str] = set()
        self._counter = 0

    def roles(self) -> tuple[str, ...]:
        return ("anonymous",)

    def cookies(self, role: str) -> tuple[tuple[str, str], ...]:
        return tuple(sorted(self._jars.get(role, {}).items()))

    def forget(self, role: str) -> None:
        self._jars.pop(role, None)

    def seed_pre(self, role: str, value: str) -> None:
        self._jars.setdefault(role, {})["lab_sid"] = value

    def login(self, role: str) -> bool:
        if not self.login_ok:
            return False
        pre = self._jars.get(role, {}).get("lab_sid", "")
        if self.rotate or not pre:
            self._counter += 1
            sid = f"rotated-sid-{self._counter}"
        else:
            sid = pre
        self._jars.setdefault(role, {})["lab_sid"] = sid
        self._authed.add(sid)
        return True


class _FakeOracle:
    def __init__(self, sessions: _FakeSessions, *, issue_pre: bool = True, error: bool = False) -> None:
        self.sessions = sessions
        self.issue_pre = issue_pre
        self.error = error
        self._counter = 0

    def baseline(self, endpoint: object) -> None:
        return None

    def fetch(self, request: HttpRequest) -> HttpResult:
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if request.url.endswith("/login"):
            if not self.issue_pre:
                return HttpResult(request=request, status=200, body=b"login")
            self._counter += 1
            sid = f"pre-sid-secret-{self._counter}"
            self.sessions.seed_pre(request.role, sid)
            return HttpResult(
                request=request,
                status=200,
                headers=(("Set-Cookie", f"lab_sid={sid}; Path=/"),),
                body=b"login",
            )
        cookie_val = dict(request.cookies or ()).get("lab_sid", "")
        if cookie_val in self.sessions._authed:
            return HttpResult(request=request, status=200, body=b"Logged in as user_a")
        return HttpResult(request=request, status=302, body=b"redirect")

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


def _context(oracle: _FakeOracle, sessions: _FakeSessions) -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    origin = Origin(scheme="http", host="127.0.0.1", port=80)
    return DetectorContext(
        scan_id="scan-test",
        config=ScanConfig(target=origin),
        profile=TargetProfile(name="test", logins=(FLOW,)),
        oracle=oracle,
        sessions=sessions,
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _surface() -> SurfaceMap:
    return SurfaceMap(origin=Origin(scheme="http", host="127.0.0.1", port=80), stats=CrawlStats())


def test_session_fixation_vulnerable_positive() -> None:
    sessions = _FakeSessions(rotate=False)
    oracle = _FakeOracle(sessions)
    findings = SessionFixationDetector().run(_context(oracle, sessions), _surface())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_class is FindingClass.SESSION_FIXATION
    assert finding.confidence is Confidence.CONFIRMED_BEHAVIOR
    assert finding.method == "POST"
    assert finding.path == "/login"
    assert finding.param == "lab_sid"
    assert finding.sink == "session_cookie"
    assert "pre-sid-secret" not in str(finding)


def test_session_fixation_hardened_negative() -> None:
    sessions = _FakeSessions(rotate=True)
    oracle = _FakeOracle(sessions)
    assert SessionFixationDetector().run(_context(oracle, sessions), _surface()) == ()


def test_session_fixation_no_pre_cookie_failed_login_and_error() -> None:
    s1 = _FakeSessions(rotate=False)
    assert SessionFixationDetector().run(_context(_FakeOracle(s1, issue_pre=False), s1), _surface()) == ()
    s2 = _FakeSessions(rotate=False, login_ok=False)
    assert SessionFixationDetector().run(_context(_FakeOracle(s2), s2), _surface()) == ()
    s3 = _FakeSessions(rotate=False)
    assert SessionFixationDetector().run(_context(_FakeOracle(s3, error=True), s3), _surface()) == ()
