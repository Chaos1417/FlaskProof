from __future__ import annotations

from flaskproof.contracts.enums import Confidence, FindingClass, HttpMethod
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.taxonomy import SITE_WIDE_PATH
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.security_headers import SecurityHeadersDetector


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


def _context() -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    origin = Origin(scheme="http", host="127.0.0.1", port=80)
    return DetectorContext(
        scan_id="scan-test",
        config=ScanConfig(target=origin),
        profile=TargetProfile(name="test"),
        oracle=_NoopOracle(),  # type: ignore[arg-type]
        sessions=_Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _obs(path: str, headers: tuple[tuple[str, str], ...], *, status: int = 200) -> Observation:
    return Observation(
        endpoint_key=f"anonymous|GET|{path}|",
        method=HttpMethod.GET,
        path=path,
        role="anonymous",
        status=status,
        headers=(("Content-Type", "text/html; charset=utf-8"), *headers),
    )


def test_security_headers_vulnerable_positive() -> None:
    base_headers = (("X-Frame-Options", "DENY"), ("Referrer-Policy", "no-referrer"))
    observations = (
        _obs("/", base_headers),
        _obs("/about", base_headers),
        _obs("/status", base_headers),
    )
    findings = SecurityHeadersDetector().inspect(_context(), observations)
    assert len(findings) == 2
    assert {f.param for f in findings} == {"content-security-policy", "x-content-type-options"}
    assert all(f.finding_class is FindingClass.SECURITY_HEADER for f in findings)
    assert all(f.confidence is Confidence.POLICY_OBSERVATION for f in findings)
    assert all(f.path == SITE_WIDE_PATH and f.sink == "missing" for f in findings)


def test_security_headers_hardened_negative() -> None:
    full_headers = (
        ("Content-Security-Policy", "default-src 'self'"),
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "DENY"),
        ("Referrer-Policy", "no-referrer"),
    )
    observations = (_obs("/", full_headers), _obs("/about", full_headers), _obs("/status", full_headers))
    assert SecurityHeadersDetector().inspect(_context(), observations) == ()


def test_security_headers_insufficient_paths_negative() -> None:
    observations = (_obs("/", ()), _obs("/about", ()), _obs("/err", (), status=500))
    assert SecurityHeadersDetector().inspect(_context(), observations) == ()
