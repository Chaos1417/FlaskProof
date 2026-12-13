from __future__ import annotations

from flaskproof.contracts.enums import Confidence, HttpMethod
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.taxonomy import SITE_WIDE_PATH
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.cookie_flags import CookieFlagsDetector


class _NoopOracle:
    def baseline(self, endpoint: object) -> None:
        return None

    def fetch(self, request: object) -> object:
        raise AssertionError("passive detector must not send requests")

    def similarity(self, left: object, right: object) -> float:
        return 1.0

    def summarize(self, result: object) -> ResponseSummary:
        raise AssertionError("not used")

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


def _context(*, scheme: str = "http") -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    origin = Origin(scheme=scheme, host="127.0.0.1", port=80 if scheme == "http" else 443)
    return DetectorContext(
        scan_id="scan-test",
        config=ScanConfig(target=origin),
        profile=TargetProfile(name="test", session_cookie_names=("lab_sid",)),
        oracle=_NoopOracle(),  # type: ignore[arg-type]
        sessions=_Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _obs(set_cookie: str) -> Observation:
    return Observation(
        endpoint_key="anonymous|GET|/|",
        method=HttpMethod.GET,
        path="/",
        role="anonymous",
        status=200,
        headers=(("Set-Cookie", set_cookie),),
    )


def test_cookie_flags_vulnerable_positive() -> None:
    findings = CookieFlagsDetector().inspect(_context(), (_obs("lab_sid=[REDACTED]; Path=/"),))
    assert len(findings) == 2
    by_sink = {f.sink: f for f in findings}
    assert set(by_sink) == {"httponly", "samesite"}
    assert by_sink["httponly"].cwe == "CWE-1004"
    assert by_sink["samesite"].cwe == "CWE-1275"
    assert all(f.path == SITE_WIDE_PATH and f.param == "lab_sid" for f in findings)
    assert all(f.confidence is Confidence.POLICY_OBSERVATION for f in findings)


def test_cookie_flags_hardened_and_non_session_negative() -> None:
    hardened = (_obs("lab_sid=[REDACTED]; HttpOnly; SameSite=Lax; Path=/"),)
    assert CookieFlagsDetector().inspect(_context(), hardened) == ()
    non_session = (_obs("prefs=dark; Path=/"),)
    assert CookieFlagsDetector().inspect(_context(), non_session) == ()


def test_cookie_flags_https_checks_secure() -> None:
    findings = CookieFlagsDetector().inspect(
        _context(scheme="https"),
        (_obs("lab_sid=[REDACTED]; HttpOnly; SameSite=Lax; Path=/"),),
    )
    assert len(findings) == 1
    assert findings[0].sink == "secure"
    assert findings[0].cwe == "CWE-614"
