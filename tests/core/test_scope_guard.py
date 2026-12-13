from __future__ import annotations

import pytest

from flaskproof.contracts.enums import HttpMethod, ScopeCode
from flaskproof.contracts.profile import LoginFlow, MutationRule, ResetEndpoint, TargetProfile
from flaskproof.contracts.scope import Origin
from flaskproof.core.scope_guard import ScopeGuard


def _make_profile() -> TargetProfile:
    return TargetProfile(
        name="lab",
        logins=(
            LoginFlow(
                role="user",
                login_path="/login",
                username_field="username",
                password_field="password",
                session_cookie="lab_sid",
            ),
        ),
        mutations=(MutationRule(method=HttpMethod.POST, path="/guestbook", idempotent=False),),
        reset=ResetEndpoint(method=HttpMethod.POST, path="/__lab__/reset"),
    )


@pytest.mark.parametrize(
    ("url", "method"),
    [
        ("http://127.0.0.1:5000/", HttpMethod.GET),
        ("http://127.0.0.1:5000/app/items?id=1", HttpMethod.GET),
        ("http://127.0.0.1:5000/app/guestbook", HttpMethod.POST),
        ("http://127.0.0.1:5000/app/login", HttpMethod.POST),
        ("http://127.0.0.1:5000/app/__lab__/reset", HttpMethod.POST),
    ],
)
def test_scope_guard_accepts_valid_requests(url: str, method: HttpMethod) -> None:
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    profile = TargetProfile(
        name="lab",
        logins=(
            LoginFlow(
                role="user",
                login_path="/app/login",
                username_field="username",
                password_field="password",
                session_cookie="lab_sid",
            ),
        ),
        mutations=(MutationRule(method=HttpMethod.POST, path="/app/guestbook", idempotent=False),),
        reset=ResetEndpoint(method=HttpMethod.POST, path="/app/__lab__/reset"),
    )
    prefix = "/app" if "/app" in url else "/"
    guard = ScopeGuard(origin, path_prefix=prefix, profile=profile)
    decision = guard.check(url, method)
    assert decision.allowed
    assert decision.code is ScopeCode.ALLOWED


@pytest.mark.parametrize(
    ("url", "method", "expected"),
    [
        ("http://127.0.0.1:5000/a\nb", HttpMethod.GET, ScopeCode.CONTROL_CHARS),
        ("http://127.0.0.1:5000/a\\b", HttpMethod.GET, ScopeCode.CONTROL_CHARS),
        ("http://127.0.0.1:5000/" + "a" * 2048, HttpMethod.GET, ScopeCode.MALFORMED_URL),
        ("ftp://127.0.0.1:5000/", HttpMethod.GET, ScopeCode.SCHEME_NOT_ALLOWED),
        ("http://user@127.0.0.1:5000/", HttpMethod.GET, ScopeCode.USERINFO_PRESENT),
        ("http://127.0.0.1:5000/#frag", HttpMethod.GET, ScopeCode.FRAGMENT_PRESENT),
        ("http://localhost:5000/", HttpMethod.GET, ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
        ("http://127.1:5000/", HttpMethod.GET, ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
        ("http://[::ffff:127.0.0.1]:5000/", HttpMethod.GET, ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
        ("http://127.0.0.1:5001/", HttpMethod.GET, ScopeCode.PORT_NOT_ALLOWED),
        ("http://[::1]:5000/", HttpMethod.GET, ScopeCode.OFF_ORIGIN),
        ("https://127.0.0.1:5000/", HttpMethod.GET, ScopeCode.OFF_ORIGIN),
        ("http://127.0.0.1:5000/app/../admin", HttpMethod.GET, ScopeCode.PATH_OUTSIDE_PREFIX),
        ("http://127.0.0.1:5000/app/other", HttpMethod.POST, ScopeCode.MUTATION_NOT_ALLOWLISTED),
        ("http://127.0.0.1:5000/app/logout", HttpMethod.GET, ScopeCode.DESTRUCTIVE_PATH),
        ("http://127.0.0.1:5000/app/delete/1", HttpMethod.GET, ScopeCode.DESTRUCTIVE_PATH),
    ],
)
def test_scope_guard_rejects_in_order(url: str, method: HttpMethod, expected: ScopeCode) -> None:
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    prefix = "/app" if expected in (ScopeCode.PATH_OUTSIDE_PREFIX, ScopeCode.MUTATION_NOT_ALLOWLISTED, ScopeCode.DESTRUCTIVE_PATH) else "/"
    guard = ScopeGuard(origin, path_prefix=prefix, profile=_make_profile())
    decision = guard.check(url, method)
    assert not decision.allowed
    assert decision.code is expected
