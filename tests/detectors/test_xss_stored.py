from __future__ import annotations

import html as html_lib

from flaskproof.contracts.enums import (
    BudgetPhase,
    Confidence,
    HttpMethod,
    RequestPurpose,
    TransportErrorKind,
)
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import Observation, ResponseSummary
from flaskproof.contracts.profile import ResetEndpoint, StoredXssTarget, TargetProfile
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin, ScanConfig
from flaskproof.contracts.surface import CrawlStats, SurfaceMap
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.redact import SecretRedactor
from flaskproof.detectors.xss_stored import XssStoredDetector

TARGET = StoredXssTarget(
    post_path="/guestbook",
    field_name="message",
    display_path="/guestbook",
    poster_role="user_a",
    viewer_role="user_b",
)
RESET = ResetEndpoint(method=HttpMethod.POST, path="/__lab__/reset")


class _FakeOracle:
    def __init__(
        self,
        vulnerable: bool,
        *,
        blocked: bool = False,
        error: bool = False,
        fail_repeat: bool = False,
    ) -> None:
        self.vulnerable = vulnerable
        self.blocked = blocked
        self.error = error
        self.fail_repeat = fail_repeat
        self._messages: list[str] = []
        self.reset_calls = 0
        self._rendered_vulnerable = 0

    def baseline(self, endpoint: object) -> None:
        return None

    def fetch(self, request: HttpRequest) -> HttpResult:
        if self.error:
            return HttpResult(request=request, error=TransportError(kind=TransportErrorKind.TIMEOUT))
        if self.blocked:
            return HttpResult(request=request, status=403, body=b"blocked")
        if request.purpose is RequestPurpose.RESET:
            self._messages = []
            self.reset_calls += 1
            return HttpResult(request=request, status=200, body=b'{"status":"ok"}')
        if request.method is HttpMethod.POST:
            message = next((value for name, value in request.form if name == "message"), "")
            self._messages.append(message)
            return HttpResult(request=request, status=302, headers=(("Location", "/guestbook"),))
        if self.vulnerable and not (self.fail_repeat and self._rendered_vulnerable > 0):
            self._rendered_vulnerable += 1
            body = "".join(self._messages)
        else:
            body = "".join(html_lib.escape(message) for message in self._messages)
        return HttpResult(request=request, status=200, body=f"<html><body>{body}</body></html>".encode())

    def similarity(self, left: HttpResult, right: HttpResult) -> float:
        return 1.0

    def summarize(self, result: HttpResult) -> ResponseSummary:
        return ResponseSummary(status=result.status, content_type="text/html", length=len(result.body), body_hash="x", normalized_hash="x")

    def observations(self) -> tuple[Observation, ...]:
        return ()


class _Sessions:
    def __init__(self, login_ok: bool = True) -> None:
        self.login_ok = login_ok
        self.login_calls: list[str] = []

    def roles(self) -> tuple[str, ...]:
        return ("user_a", "user_b")

    def cookies(self, role: str) -> tuple[tuple[str, str], ...]:
        return (("lab_sid", f"sid-{role}"),)

    def forget(self, role: str) -> None:
        return None

    def login(self, role: str) -> bool:
        self.login_calls.append(role)
        return self.login_ok


def _context(oracle: _FakeOracle, sessions: _Sessions | None = None, with_reset: bool = True) -> DetectorContext:
    clock = FixedClock("2026-12-13T00:00:00Z")
    config = ScanConfig(target=Origin(scheme="http", host="127.0.0.1", port=80))
    profile = TargetProfile(name="test", stored_xss_targets=(TARGET,), reset=RESET if with_reset else None)
    return DetectorContext(
        scan_id="scan-test",
        config=config,
        profile=profile,
        oracle=oracle,
        sessions=sessions or _Sessions(),
        budget=BudgetTracker(HARD_LIMITS, BudgetPlan(), clock),
        clock=clock,
        canaries=SequenceCanaryFactory(),
        redactor=SecretRedactor(),
    )


def _surface() -> SurfaceMap:
    return SurfaceMap(origin=Origin(scheme="http", host="127.0.0.1", port=80), stats=CrawlStats())


def test_vulnerable_positive_stored_canary_renders_as_element() -> None:
    sessions = _Sessions()
    oracle = _FakeOracle(True)
    findings = XssStoredDetector().run(_context(oracle, sessions), _surface())
    assert len(findings) == 1
    assert findings[0].confidence is Confidence.CONFIRMED_UNSAFE_CONTEXT
    assert findings[0].method == "POST"
    assert findings[0].path == "/guestbook"
    assert findings[0].param == "message"
    assert findings[0].sink == "html_text"
    assert findings[0].evidence.context == "html_text"
    assert oracle.reset_calls == 2
    assert sessions.login_calls == ["user_a", "user_b", "user_a", "user_b"]


def test_hardened_negative_escaped_storage() -> None:
    hardened = _FakeOracle(False)
    assert XssStoredDetector().run(_context(hardened), _surface()) == ()


def test_blocked_and_transport_error_are_negative() -> None:
    blocked = _FakeOracle(True, blocked=True)
    failed = _FakeOracle(True, error=True)
    assert XssStoredDetector().run(_context(blocked), _surface()) == ()
    assert XssStoredDetector().run(_context(failed), _surface()) == ()


def test_login_failure_is_negative() -> None:
    broken_sessions = _Sessions(login_ok=False)
    oracle = _FakeOracle(True)
    assert XssStoredDetector().run(_context(oracle, broken_sessions), _surface()) == ()


def test_repeat_failure_never_confirms() -> None:
    flaky = _FakeOracle(True, fail_repeat=True)
    assert XssStoredDetector().run(_context(flaky), _surface()) == ()


def test_missing_reset_endpoint_disables_mutation() -> None:
    oracle = _FakeOracle(True)
    assert XssStoredDetector().run(_context(oracle, with_reset=False), _surface()) == ()


def test_reset_requests_use_reserve_phase_and_reset_purpose() -> None:
    oracle = _FakeOracle(True)
    sent: list[HttpRequest] = []
    original_fetch = oracle.fetch

    def recording_fetch(request: HttpRequest) -> HttpResult:
        sent.append(request)
        return original_fetch(request)

    oracle.fetch = recording_fetch  # type: ignore[method-assign]
    XssStoredDetector().run(_context(oracle), _surface())
    resets = [request for request in sent if request.purpose is RequestPurpose.RESET]
    assert len(resets) == 2
    assert all(request.phase is BudgetPhase.RESERVE for request in resets)
    assert all(request.url.endswith("/__lab__/reset") for request in resets)