from __future__ import annotations

import pytest

from flaskproof.contracts.enums import HttpMethod, ScopeCode
from flaskproof.contracts.profile import LoginFlow, MutationRule, ResetEndpoint, TargetProfile
from flaskproof.contracts.scope import Origin
from flaskproof.core.errors import ScopeConfigError
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.urlcanon import parse_target


def _make_profile() -> TargetProfile:
    return TargetProfile(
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


_CORPUS: list[tuple[str, HttpMethod, str, ScopeCode]] = [
    ("http://127.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.ALLOWED),
    ("http://127.0.0.1:5000/app", HttpMethod.GET, "/app", ScopeCode.ALLOWED),
    ("http://127.0.0.1:5000/app/", HttpMethod.GET, "/app", ScopeCode.ALLOWED),
    ("http://127.0.0.1:5000/app/items?id=1", HttpMethod.GET, "/app", ScopeCode.ALLOWED),
    ("http://127.0.0.1:5000/app/items/../search?q=ok", HttpMethod.GET, "/app", ScopeCode.ALLOWED),
    ("http://127.0.0.1:5000/app/guestbook", HttpMethod.POST, "/app", ScopeCode.ALLOWED),
    ("http://127.0.0.1:5000/app/login", HttpMethod.POST, "/app", ScopeCode.ALLOWED),
    ("http://127.0.0.1:5000/app/__lab__/reset", HttpMethod.POST, "/app", ScopeCode.ALLOWED),
    ("http://127.0.0.1:5000/app/logout_help", HttpMethod.GET, "/app", ScopeCode.ALLOWED),
    ("http://127.0.0.1:5000/app/user-reset-info", HttpMethod.GET, "/app", ScopeCode.ALLOWED),
    ("", HttpMethod.GET, "/", ScopeCode.MALFORMED_URL),
    ("http://127.0.0.1:5000/" + "a" * 2048, HttpMethod.GET, "/", ScopeCode.MALFORMED_URL),
    ("http://127.0.0.1:0/", HttpMethod.GET, "/", ScopeCode.MALFORMED_URL),
    ("http://127.0.0.1:65536/", HttpMethod.GET, "/", ScopeCode.MALFORMED_URL),
    ("http://127.0.0.1:99999/", HttpMethod.GET, "/", ScopeCode.MALFORMED_URL),
    ("http://127.0.0.1:abc/", HttpMethod.GET, "/", ScopeCode.MALFORMED_URL),
    ("http://127.0.0.1:/", HttpMethod.GET, "/", ScopeCode.MALFORMED_URL),
    ("http://127.0.0.1:5000/a\tb", HttpMethod.GET, "/", ScopeCode.CONTROL_CHARS),
    ("http://127.0.0.1:5000/a\nb", HttpMethod.GET, "/", ScopeCode.CONTROL_CHARS),
    ("http://127.0.0.1:5000/a\rb", HttpMethod.GET, "/", ScopeCode.CONTROL_CHARS),
    ("http://127.0.0.1:5000/a\x00b", HttpMethod.GET, "/", ScopeCode.CONTROL_CHARS),
    ("http://127.0.0.1:5000/a b", HttpMethod.GET, "/", ScopeCode.CONTROL_CHARS),
    ("http://127.0.0.1:5000/a\x7fb", HttpMethod.GET, "/", ScopeCode.CONTROL_CHARS),
    ("http://127.0.0.1:5000/a\\b", HttpMethod.GET, "/", ScopeCode.CONTROL_CHARS),
    ("http://127.0.0.1:5000\\@evil.invalid/", HttpMethod.GET, "/", ScopeCode.CONTROL_CHARS),
    ("http://127.0.0.1:5000/\x1f", HttpMethod.GET, "/", ScopeCode.CONTROL_CHARS),
    ("//evil.invalid/", HttpMethod.GET, "/", ScopeCode.SCHEME_NOT_ALLOWED),
    ("///app/items", HttpMethod.GET, "/", ScopeCode.SCHEME_NOT_ALLOWED),
    ("ftp://127.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.SCHEME_NOT_ALLOWED),
    ("file:///etc/passwd", HttpMethod.GET, "/", ScopeCode.SCHEME_NOT_ALLOWED),
    ("javascript:alert(1)", HttpMethod.GET, "/", ScopeCode.SCHEME_NOT_ALLOWED),
    ("data:text/html,hello", HttpMethod.GET, "/", ScopeCode.SCHEME_NOT_ALLOWED),
    ("gopher://127.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.SCHEME_NOT_ALLOWED),
    ("ws://127.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.SCHEME_NOT_ALLOWED),
    ("http://127.0.0.1@evil.invalid/", HttpMethod.GET, "/", ScopeCode.USERINFO_PRESENT),
    ("http://user@127.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.USERINFO_PRESENT),
    ("http://user:pass@127.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.USERINFO_PRESENT),
    ("http://127.0.0.1:@127.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.USERINFO_PRESENT),
    ("http://:pass@127.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.USERINFO_PRESENT),
    ("http://127.0.0.1:5000/#frag", HttpMethod.GET, "/", ScopeCode.FRAGMENT_PRESENT),
    ("http://127.0.0.1:5000/app#", HttpMethod.GET, "/", ScopeCode.FRAGMENT_PRESENT),
    ("http://127.0.0.1:5000/app?x=1#top", HttpMethod.GET, "/", ScopeCode.FRAGMENT_PRESENT),
    ("http://localhost:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://LOCALHOST:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://sub.localhost:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://127.1:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://127.0.1:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://2130706433:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://0x7f.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://0x7F.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://0x7f000001:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://0177.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://127.000.000.001:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://127.0.0.2:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://0.0.0.0:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://127.0.0.1.:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://localhost.:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://[::ffff:127.0.0.1]:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://[::FFFF:127.0.0.1]:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://[::ffff:7f00:1]:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://[0:0:0:0:0:0:0:1]:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://[::1%eth0]:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://[::1%25eth0]:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://[::]:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://evil.invalid:5000/", HttpMethod.GET, "/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ("http://127.0.0.1:5001/", HttpMethod.GET, "/", ScopeCode.PORT_NOT_ALLOWED),
    ("http://127.0.0.1/", HttpMethod.GET, "/", ScopeCode.PORT_NOT_ALLOWED),
    ("https://127.0.0.1/", HttpMethod.GET, "/", ScopeCode.PORT_NOT_ALLOWED),
    ("http://[::1]:5000/", HttpMethod.GET, "/", ScopeCode.OFF_ORIGIN),
    ("https://127.0.0.1:5000/", HttpMethod.GET, "/", ScopeCode.OFF_ORIGIN),
    ("http://127.0.0.1:5000/", HttpMethod.GET, "/app", ScopeCode.PATH_OUTSIDE_PREFIX),
    ("http://127.0.0.1:5000/admin", HttpMethod.GET, "/app", ScopeCode.PATH_OUTSIDE_PREFIX),
    ("http://127.0.0.1:5000/apple", HttpMethod.GET, "/app", ScopeCode.PATH_OUTSIDE_PREFIX),
    ("http://127.0.0.1:5000/app/../admin", HttpMethod.GET, "/app", ScopeCode.PATH_OUTSIDE_PREFIX),
    ("http://127.0.0.1:5000/app/..%2fadmin", HttpMethod.GET, "/app", ScopeCode.PATH_OUTSIDE_PREFIX),
    ("http://127.0.0.1:5000/app/..%2Fadmin", HttpMethod.GET, "/app", ScopeCode.PATH_OUTSIDE_PREFIX),
    ("http://127.0.0.1:5000/app/%2e%2e/admin", HttpMethod.GET, "/app", ScopeCode.PATH_OUTSIDE_PREFIX),
    ("http://127.0.0.1:5000/app/%2E%2E%2Fadmin", HttpMethod.GET, "/app", ScopeCode.PATH_OUTSIDE_PREFIX),
    ("http://127.0.0.1:5000/app/%2f..%2fadmin", HttpMethod.GET, "/app", ScopeCode.PATH_OUTSIDE_PREFIX),
    ("http://127.0.0.1:5000/app/./../secret", HttpMethod.GET, "/app", ScopeCode.PATH_OUTSIDE_PREFIX),
    ("http://127.0.0.1:5000/app/items", HttpMethod.POST, "/app", ScopeCode.MUTATION_NOT_ALLOWLISTED),
    ("http://127.0.0.1:5000/app/search", HttpMethod.POST, "/app", ScopeCode.MUTATION_NOT_ALLOWLISTED),
    ("http://127.0.0.1:5000/app/logout", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/signout", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/sign-out", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/log-out", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/delete/1", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/remove/item", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/destroy", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/drop", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/upload", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/purge", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/wipe", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/%6cogout", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/del%65te/1", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/%75pload", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/re%73et", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
    ("http://127.0.0.1:5000/app/__lab__/reset", HttpMethod.GET, "/app", ScopeCode.DESTRUCTIVE_PATH),
]


@pytest.mark.parametrize(("url", "method", "prefix", "expected"), _CORPUS)
def test_scope_corpus_decisions(
    url: str,
    method: HttpMethod,
    prefix: str,
    expected: ScopeCode,
) -> None:
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    guard = ScopeGuard(origin, path_prefix=prefix, profile=_make_profile())
    decision = guard.check(url, method)
    assert decision.code is expected
    assert decision.allowed is (expected is ScopeCode.ALLOWED)


@pytest.mark.parametrize(
    ("url", "expected_code"),
    [
        ("http://[::1]:5000/", ScopeCode.ALLOWED),
        ("http://[::1]:5000/items?a=1", ScopeCode.ALLOWED),
        ("http://127.0.0.1:5000/", ScopeCode.OFF_ORIGIN),
        ("http://[::1%eth0]:5000/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
        ("http://[::ffff:127.0.0.1]:5000/", ScopeCode.HOST_NOT_LITERAL_LOOPBACK),
    ],
)
def test_scope_corpus_ipv6_origin(url: str, expected_code: ScopeCode) -> None:
    origin = Origin(scheme="http", host="::1", port=5000)
    guard = ScopeGuard(origin, path_prefix="/", profile=None)
    decision = guard.check(url, HttpMethod.GET)
    assert decision.code is expected_code


@pytest.mark.parametrize(
    ("raw_target", "expected_origin"),
    [
        ("http://127.0.0.1:5000", Origin(scheme="http", host="127.0.0.1", port=5000)),
        ("http://127.0.0.1/", Origin(scheme="http", host="127.0.0.1", port=80)),
        ("https://[::1]/", Origin(scheme="https", host="::1", port=443)),
        ("http://[::1]:8080/", Origin(scheme="http", host="::1", port=8080)),
    ],
)
def test_parse_target_valid_loopback(raw_target: str, expected_origin: Origin) -> None:
    assert parse_target(raw_target) == expected_origin


@pytest.mark.parametrize(
    "bad_target",
    [
        "http://localhost:5000/",
        "http://127.1:5000/",
        "http://2130706433:5000/",
        "http://0x7f.0.0.1:5000/",
        "http://0177.0.0.1:5000/",
        "http://[::ffff:127.0.0.1]:5000/",
        "http://[::1%eth0]:5000/",
        "http://user@127.0.0.1:5000/",
        "http://127.0.0.1:5000/app",
        "http://127.0.0.1:5000/?a=1",
        "http://127.0.0.1:5000/#frag",
        "http://127.0.0.1:0/",
        "http://127.0.0.1:65536/",
        "ftp://127.0.0.1:5000/",
        "http://127.0.0.1:5000/\n",
    ],
)
def test_parse_target_rejects_invalid(bad_target: str) -> None:
    with pytest.raises(ScopeConfigError):
        parse_target(bad_target)
