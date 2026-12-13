from __future__ import annotations

from flaskproof.contracts.enums import (
    Confidence,
    FindingClass,
    HttpMethod,
    RequestPurpose,
    TransportErrorKind,
)
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import CsrfTarget, ResetEndpoint, TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import CrawlStats, SurfaceMap
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.csrf import CsrfDetector

TARGET_EMAIL = CsrfTarget(
    role="user_a",
    form_path="/settings",
    action_path="/settings/email",
    field_name="email",
    verify_path="/settings",
    verify_marker_prefix="mail-",
)
SECURE_TARGET = CsrfTarget(
    role="user_a",
    form_path="/profile/secure-form",
    action_path="/profile/secure-form",
    field_name="note",
    verify_path="/profile/secure-form",
    verify_marker_prefix="note-",
)
RESET = ResetEndpoint(method=HttpMethod.POST, path="/__lab__/reset")


class _FakeOracle:
    def __init__(
        self,
        *,
        enforce_csrf: bool,
        control_fails: bool = False,
        error: bool = False,
        token_value: str | None = None,
    ) -> None:
        self.enforce_csrf = enforce_csrf
        self.control_fails = control_fails
        self.error = error
        self.token_value = token_value or "test-csrf-tok"
        self.email = "initial"
        self.reset_calls = 0

    def baseline(self, endpoint: object) -> None:
        return None

    def fetch(self, request: HttpRequest) -> HttpResult:
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if request.purpose is RequestPurpose.RESET:
            self.email = "initial"
            self.reset_calls += 1
            return HttpResult(request=request, status=200, body=b'{"status":"ok"}')
        if request.method is HttpMethod.GET:
            token_html = (
                f'<input type="hidden" name="csrf_token" value="{self.token_value}">'
                if self.enforce_csrf
                else ""
            )
            body = (
                f'<html><body><form method="post" action="/settings/email">{token_html}'
                f'<input name="email" value="{self.email}"></form>'
                f'<form method="post" action="/profile/secure-form">'
                f'<input type="hidden" name="csrf_token" value="{self.token_value}">'
                f'<input name="note" value="{self.email}"></form></body></html>'
            )
            return HttpResult(request=request, status=200, body=body.encode("utf-8"))
        form = dict(request.form)
        if self.enforce_csrf and form.get("csrf_token") != self.token_value:
            return HttpResult(request=request, status=403, body=b"Forbidden")
        if not self.control_fails:
            self.email = form.get("email") or form.get("note") or self.email
        return HttpResult(request=request, status=302, headers=(("Location", "/settings"),))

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
    def __init__(self, *, login_ok: bool = True, logged_in: tuple[str, ...] = ()) -> None:
        self.login_ok = login_ok
        self._roles = list(logged_in)

    def roles(self) -> tuple[str, ...]:
        return ("anonymous", *self._roles)

    def cookies(self, role: str) -> tuple[tuple[str, str], ...]:
        return (("lab_sid", f"sid-{role}"),)

    def forget(self, role: str) -> None:
        if role in self._roles:
            self._roles.remove(role)

    def login(self, role: str) -> bool:
        if not self.login_ok:
            return False
        if role not in self._roles:
            self._roles.append(role)
        return True


def _context(
    oracle: _FakeOracle,
    *,
    targets: tuple[CsrfTarget, ...] = (TARGET_EMAIL,),
    sessions: _Sessions | None = None,
) -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    origin = Origin(scheme="http", host="127.0.0.1", port=80)
    return DetectorContext(
        scan_id="scan-test",
        config=ScanConfig(target=origin),
        profile=TargetProfile(name="test", csrf_targets=targets, reset=RESET),
        oracle=oracle,
        sessions=sessions or _Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _surface() -> SurfaceMap:
    return SurfaceMap(origin=Origin(scheme="http", host="127.0.0.1", port=80), stats=CrawlStats())


def test_csrf_vulnerable_positive() -> None:
    oracle = _FakeOracle(enforce_csrf=False)
    findings = CsrfDetector().run(_context(oracle), _surface())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.finding_class is FindingClass.CSRF
    assert finding.confidence is Confidence.CONFIRMED_BEHAVIOR
    assert finding.path == "/settings/email"
    assert finding.param == "email"
    assert finding.sink == "state_change"
    assert "token_field_present=false" in finding.evidence.notes
    assert oracle.reset_calls == 3


def test_csrf_hardened_and_decoy_negative() -> None:
    oracle = _FakeOracle(enforce_csrf=True)
    assert CsrfDetector().run(_context(oracle, targets=(TARGET_EMAIL, SECURE_TARGET)), _surface()) == ()


def test_csrf_failed_control_login_and_error() -> None:
    assert CsrfDetector().run(_context(_FakeOracle(enforce_csrf=False, control_fails=True)), _surface()) == ()
    assert (
        CsrfDetector().run(
            _context(_FakeOracle(enforce_csrf=False), sessions=_Sessions(login_ok=False)),
            _surface(),
        )
        == ()
    )
    assert CsrfDetector().run(_context(_FakeOracle(enforce_csrf=False, error=True)), _surface()) == ()
