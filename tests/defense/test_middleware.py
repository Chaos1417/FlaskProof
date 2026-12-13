from __future__ import annotations

import io
from collections.abc import Callable, Iterable

from flaskproof.contracts.defense import VirtualPatchRule, VirtualPatchRuleSet
from flaskproof.contracts.enums import FindingClass, HttpMethod, RuleKind
from flaskproof.defense.middleware import VirtualPatchMiddleware, bounded_decode


def make_rule(
    kind: RuleKind,
    *,
    method: HttpMethod | None = HttpMethod.GET,
    path: str = "/test",
    param: str | None = "q",
    patterns: tuple[str, ...] = (),
) -> VirtualPatchRule:
    return VirtualPatchRule(
        rule_id="r1",
        finding_fingerprint="fp",
        finding_class=FindingClass.SQLI_ERROR,
        kind=kind,
        method=method,
        path=path,
        param=param,
        patterns=patterns,
    )


def tiny_app(body: bytes = b"ok") -> Callable[..., Iterable[bytes]]:
    def app(environ: dict[str, object], start_response: Callable[..., object]) -> Iterable[bytes]:
        start_response("200 OK", [("Content-Type", "text/plain")])
        return (body,)

    return app


def request(
    middleware: VirtualPatchMiddleware,
    query: str = "",
    method: str = "GET",
    body: bytes = b"",
    content_type: str = "",
) -> tuple[int, dict[str, str], bytes]:
    captured: dict[str, str] = {}

    def start(status: str, headers: list[tuple[str, str]], exc_info: object = None) -> Callable[[bytes], object]:
        captured["status"] = status
        captured.update({name.lower(): value for name, value in headers})
        return lambda data: data

    environ: dict[str, object] = {
        "REQUEST_METHOD": method,
        "PATH_INFO": "/test",
        "QUERY_STRING": query,
        "CONTENT_TYPE": content_type,
        "CONTENT_LENGTH": str(len(body)) if body else "",
        "wsgi.input": io.BytesIO(body),
        "HTTP_HOST": "127.0.0.1:5000",
    }
    returned = b"".join(middleware(environ, start))
    status = int(captured["status"].split(" ", 1)[0])
    return status, captured, returned


def test_allow_and_block_patterns() -> None:
    allow = VirtualPatchMiddleware(
        tiny_app(),
        VirtualPatchRuleSet(rules=(make_rule(RuleKind.ALLOW_PATTERN, patterns=(r"^[0-9]+$",)),)),
    )
    assert request(allow, "q=42")[0] == 200
    assert request(allow, "q=abc")[0] == 403
    block = VirtualPatchMiddleware(
        tiny_app(),
        VirtualPatchRuleSet(rules=(make_rule(RuleKind.BLOCK_PATTERN, patterns=(r"(?i)union",)),)),
    )
    assert request(block, "q=safe")[0] == 200
    assert request(block, "q=UNION")[0] == 403


def test_double_and_triple_encoding() -> None:
    rule = make_rule(RuleKind.BLOCK_PATTERN, patterns=(r"<",))
    middleware = VirtualPatchMiddleware(tiny_app(), VirtualPatchRuleSet(rules=(rule,)))
    assert bounded_decode("%253C", 2) == ("<", True)
    assert request(middleware, "q=%253C")[0] == 403
    assert request(middleware, "q=%25253C")[0] == 403
    _, _, body = request(middleware, "q=%25253C")
    assert b"<" not in body


def test_post_body_restream_and_fixed_block() -> None:
    rule = make_rule(RuleKind.BLOCK_PATTERN, method=HttpMethod.POST, patterns=(r"<",))
    captured: dict[str, bytes] = {}

    def app(environ: dict[str, object], start_response: Callable[..., object]) -> Iterable[bytes]:
        stream = environ["wsgi.input"]
        assert hasattr(stream, "read")
        captured["body"] = stream.read()  # type: ignore[union-attr]
        start_response("200 OK", [("Content-Type", "text/plain")])
        return (b"ok",)

    middleware = VirtualPatchMiddleware(app, VirtualPatchRuleSet(rules=(rule,)))
    status, headers, body = request(
        middleware,
        method="POST",
        body=b"q=hello",
        content_type="application/x-www-form-urlencoded",
    )
    assert status == 200
    assert captured["body"] == b"q=hello"
    status, headers, body = request(
        middleware,
        method="POST",
        body=b"q=%3C",
        content_type="application/x-www-form-urlencoded",
    )
    assert status == 403
    assert headers["cache-control"] == "no-store"
    assert body == b"Blocked by FlaskProof virtual patch."


def test_exception_and_response_rules() -> None:
    def broken(environ: dict[str, object], start_response: Callable[..., object]) -> Iterable[bytes]:
        raise RuntimeError("synthetic")

    middleware = VirtualPatchMiddleware(broken, VirtualPatchRuleSet(rules=(make_rule(RuleKind.ALLOW_PATTERN),)))
    status, _, body = request(middleware, "q=1")
    assert status == 403
    assert body == b"Blocked by FlaskProof virtual patch."


def test_headers_cors_cookie_and_generic_error() -> None:
    header_rule = VirtualPatchRule(
        rule_id="h1",
        finding_fingerprint="fp",
        finding_class=FindingClass.SECURITY_HEADER,
        kind=RuleKind.ADD_RESPONSE_HEADERS,
        method=None,
        path="*",
        headers=(("CSP", "default-src 'self'"),),
    )
    cors_rule = VirtualPatchRule(
        rule_id="c1",
        finding_fingerprint="fp",
        finding_class=FindingClass.CORS_MISCONFIG,
        kind=RuleKind.OVERRIDE_CORS,
        method=HttpMethod.GET,
        path="/test",
    )
    cookie_rule = VirtualPatchRule(
        rule_id="k1",
        finding_fingerprint="fp",
        finding_class=FindingClass.COOKIE_FLAG,
        kind=RuleKind.REWRITE_COOKIE_FLAGS,
        method=None,
        path="*",
        cookie_flags=("HttpOnly", "SameSite=Lax"),
    )

    def app(environ: dict[str, object], start_response: Callable[..., object]) -> Iterable[bytes]:
        start_response(
            "200 OK",
            [
                ("Set-Cookie", "lab_sid=test-token-not-real; Path=/"),
                ("Access-Control-Allow-Origin", "https://example.invalid"),
                ("Access-Control-Allow-Credentials", "true"),
            ],
        )
        return (b"ok",)

    middleware = VirtualPatchMiddleware(app, VirtualPatchRuleSet(rules=(header_rule, cors_rule, cookie_rule)))
    _, headers, _ = request(middleware)
    assert headers["csp"] == "default-src 'self'"
    assert "access-control-allow-origin" not in headers
    assert "set-cookie" in headers
    assert "httponly" in headers["set-cookie"].lower()

    generic = VirtualPatchRule(
        rule_id="e1",
        finding_fingerprint="fp",
        finding_class=FindingClass.ERROR_LEAK,
        kind=RuleKind.GENERIC_ERROR_BODY,
        method=None,
        path="*",
    )

    def failed(environ: dict[str, object], start_response: Callable[..., object]) -> Iterable[bytes]:
        start_response("500 Internal Server Error", [("Content-Type", "text/plain")])
        return (b"traceback",)

    status, _, body = request(VirtualPatchMiddleware(failed, VirtualPatchRuleSet(rules=(generic,))))
    assert status == 500
    assert body == b"Internal Server Error"
