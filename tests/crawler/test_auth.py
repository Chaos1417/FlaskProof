from __future__ import annotations

from urllib.parse import parse_qs

from flaskproof.contracts.profile import Credentials, LoginFlow, TargetProfile
from flaskproof.contracts.scope import HARD_LIMITS, BudgetPlan, Origin
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.clock import FixedClock
from flaskproof.core.cookies import CookieJar
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import SecretRedactor
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.transport import GuardedTransport
from flaskproof.crawler.auth import SessionManager
from tests.support.stub_server import RecordedRequest, StubResponse, StubServer


def _make_transport(origin: Origin, profile: TargetProfile) -> tuple[GuardedTransport, SecretRedactor]:
    clock = FixedClock("2026-12-13T00:00:00Z", tick=0.001)
    guard = ScopeGuard(origin, profile=profile)
    budget = BudgetTracker(HARD_LIMITS, BudgetPlan(), clock)
    limiter = TokenBucket(5.0, clock)
    jar = CookieJar()
    redactor = SecretRedactor()
    transport = GuardedTransport(origin, guard, budget, limiter, jar, redactor, clock)
    return transport, redactor


def test_session_manager_login_and_forget() -> None:
    profile = TargetProfile(
        name="stub",
        logins=(
            LoginFlow(
                role="alice",
                login_path="/login",
                username_field="username",
                password_field="password",
                session_cookie="lab_sid",
                verify_path="/me",
                post_login_marker="Logged in as alice",
            ),
        ),
    )
    creds = (Credentials(role="alice", username="alice", password="test-password-not-real"),)

    with StubServer() as srv:
        def handle_login(req: RecordedRequest) -> StubResponse:
            if req.method == "GET":
                return StubResponse(
                    headers=(("Content-Type", "text/html"),),
                    body=(
                        b'<form method="post" action="/login">'
                        b'<input type="hidden" name="csrf_token" value="tok42">'
                        b'<input name="username"><input type="password" name="password">'
                        b"</form>"
                    ),
                )
            form = parse_qs(req.body.decode("utf-8"))
            if (
                form.get("username") == ["alice"]
                and form.get("password") == ["test-password-not-real"]
                and form.get("csrf_token") == ["tok42"]
            ):
                return StubResponse(
                    status=302,
                    headers=(
                        ("Location", "/me"),
                        ("Set-Cookie", "lab_sid=sid-alice-1; HttpOnly; Path=/"),
                    ),
                    body=b"",
                )
            return StubResponse(status=401, body=b"invalid")

        def handle_me(req: RecordedRequest) -> StubResponse:
            cookie_hdr = dict(req.headers).get("Cookie", "")
            if "lab_sid=sid-alice-1" in cookie_hdr:
                return StubResponse(body=b"Logged in as alice")
            return StubResponse(status=403, body=b"forbidden")

        srv.add_route("/login", handle_login)
        srv.add_route("/me", handle_me)

        transport, redactor = _make_transport(srv.origin, profile)
        mgr = SessionManager(transport, profile, creds, redactor)
        assert mgr.roles() == ("anonymous",)
        assert mgr.login("alice") is True
        assert mgr.roles() == ("anonymous", "alice")
        assert mgr.cookies("alice") == (("lab_sid", "sid-alice-1"),)
        assert redactor.redact_text("pw=test-password-not-real") == "pw=[REDACTED]"

        mgr.forget("alice")
        assert mgr.roles() == ("anonymous",)
        assert mgr.cookies("alice") == ()
        assert mgr.login("unknown_role") is False
