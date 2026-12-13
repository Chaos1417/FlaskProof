from __future__ import annotations

import html
import io
import re
from collections.abc import Callable, Iterable
from urllib.parse import parse_qsl, unquote_plus

from flaskproof.contracts.defense import VirtualPatchRuleSet
from flaskproof.contracts.enums import RuleKind

BLOCK_BODY = b"Blocked by FlaskProof virtual patch."
GENERIC_BODY = b"Internal Server Error"


def bounded_decode(value: str, rounds: int) -> tuple[str, bool]:
    decoded = value
    for _ in range(max(0, rounds)):
        previous = decoded
        decoded = html.unescape(unquote_plus(previous))
        if decoded == previous:
            return decoded, True
    extra = html.unescape(unquote_plus(decoded))
    return decoded, extra == decoded


class VirtualPatchMiddleware:
    def __init__(
        self,
        app: Callable[..., object],
        ruleset: VirtualPatchRuleSet,
    ) -> None:
        self.app = app
        self.rules = tuple(sorted(ruleset.rules, key=lambda rule: rule.rule_id))
        self._compiled: dict[str, re.Pattern[str]] = {}
        for rule in self.rules:
            for pattern in rule.patterns:
                if pattern not in self._compiled:
                    self._compiled[pattern] = re.compile(pattern)

    def __call__(
        self,
        environ: dict[str, object],
        start_response: Callable[..., object],
    ) -> Iterable[bytes]:
        try:
            if self._is_blocked(environ):
                return self._block(start_response)
            return self._execute(environ, start_response)
        except Exception:
            return self._block(start_response)

    def _execute(
        self,
        environ: dict[str, object],
        start_response: Callable[..., object],
    ) -> Iterable[bytes]:
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        path = str(environ.get("PATH_INFO", "/"))
        replacement: list[bytes] = []

        def wrapped(status: str, headers: list[tuple[str, str]], exc_info: object = None) -> object:
            response_headers = self._response_headers(method, path, status, headers)
            status_value, body = self._response_body(status, response_headers)
            if body is not None:
                replacement.append(body)
                response_headers = [
                    item for item in response_headers if item[0].lower() not in {"content-length", "transfer-encoding"}
                ]
                response_headers.append(("Content-Length", str(len(body))))
                return start_response(status_value, response_headers, exc_info)
            return start_response(status_value, response_headers, exc_info)

        app_result = self._call_app(environ, wrapped)
        if replacement:
            return tuple(replacement)
        return app_result

    def _call_app(
        self,
        environ: dict[str, object],
        start_response: Callable[..., object],
    ) -> Iterable[bytes]:
        app_result = self.app(environ, start_response)
        if isinstance(app_result, Iterable):
            return app_result
        return ()

    def _is_blocked(self, environ: dict[str, object]) -> bool:
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        path = str(environ.get("PATH_INFO", "/"))
        request_rules = tuple(rule for rule in self.rules if self._matches(rule, method, path))
        if not request_rules:
            return False
        for rule in request_rules:
            if rule.kind is RuleKind.DENY_PATH:
                return True
            if rule.kind is RuleKind.REQUIRE_SAME_ORIGIN and not self._same_origin(environ):
                return True
        content_type = str(environ.get("CONTENT_TYPE", "")).split(";", 1)[0].lower()
        if method == "POST" and "wsgi.input" in environ:
            if content_type != "application/x-www-form-urlencoded":
                return any(rule.kind in (RuleKind.BLOCK_PATTERN, RuleKind.ALLOW_PATTERN) for rule in request_rules)
            length = int(str(environ.get("CONTENT_LENGTH", "0") or "0"))
            if length > 65536:
                return True
            stream = environ["wsgi.input"]
            raw = stream.read(length or 65536) if hasattr(stream, "read") else b""
            if len(raw) > 65536:
                return True
            environ["wsgi.input"] = io.BytesIO(raw)
            text = raw.decode("utf-8", errors="replace")
            values = tuple(parse_qsl(text, keep_blank_values=True))
            if self._values_blocked(request_rules, values, method, path):
                return True
        query = str(environ.get("QUERY_STRING", ""))
        values = tuple(parse_qsl(query, keep_blank_values=True))
        return self._values_blocked(request_rules, values, method, path)

    def _matches(self, rule: object, method: str, path: str) -> bool:
        rule_method = getattr(rule, "method", None)
        if rule_method is not None and str(rule_method) != method:
            return False
        rule_path = str(getattr(rule, "path", ""))
        return rule_path == "*" or rule_path == path

    def _values_blocked(
        self,
        rules: Iterable[object],
        values: Iterable[tuple[str, str]],
        method: str,
        path: str,
    ) -> bool:
        pairs = tuple(values)
        for rule in rules:
            kind = getattr(rule, "kind", None)
            if kind not in (RuleKind.BLOCK_PATTERN, RuleKind.ALLOW_PATTERN):
                continue
            param = getattr(rule, "param", None)
            matching = [value for name, value in pairs if param is None or name == param]
            if param is not None and not matching:
                continue
            rounds = int(getattr(rule, "max_decode_rounds", 2))
            for raw in matching:
                stages = self._stages(raw, rounds)
                if not stages[-1][1]:
                    return True
                for stage, stable in stages:
                    if not stable:
                        return True
                    if kind is RuleKind.BLOCK_PATTERN and any(
                        self._compiled[pattern].search(stage) for pattern in getattr(rule, "patterns", ())
                    ):
                        return True
                    if kind is RuleKind.ALLOW_PATTERN and stage and any(
                        not self._compiled[pattern].fullmatch(stage)
                        for pattern in getattr(rule, "patterns", ())
                    ):
                        return True
        return False

    def _stages(self, raw: str, rounds: int) -> tuple[tuple[str, bool], ...]:
        stages: list[tuple[str, bool]] = [(raw, True)]
        decoded = raw
        for _ in range(max(0, rounds)):
            previous = decoded
            decoded = html.unescape(unquote_plus(previous))
            stages.append((decoded, True))
            if decoded == previous:
                break
        final, stable = bounded_decode(raw, rounds)
        if stages[-1][0] != final:
            stages.append((final, stable))
        elif not stable:
            stages[-1] = (stages[-1][0], False)
        return tuple(stages)

    def _same_origin(self, environ: dict[str, object]) -> bool:
        host = str(environ.get("HTTP_HOST", environ.get("SERVER_NAME", "")))
        origin = str(environ.get("HTTP_ORIGIN", "") or environ.get("HTTP_REFERER", ""))
        if not host or not origin:
            return False
        if "://" not in origin:
            return origin.startswith("/")
        origin_host = origin.split("://", 1)[1].split("/", 1)[0]
        return origin_host.lower() == host.lower()

    def _response_headers(
        self,
        method: str,
        path: str,
        status: str,
        headers: list[tuple[str, str]],
    ) -> list[tuple[str, str]]:
        matching = tuple(rule for rule in self.rules if self._matches(rule, method, path))
        result = [(name, value) for name, value in headers]
        for rule in matching:
            kind = getattr(rule, "kind", None)
            if kind is RuleKind.ADD_RESPONSE_HEADERS:
                existing = {name.lower() for name, _ in result}
                for name, value in getattr(rule, "headers", ()):
                    if name.lower() not in existing:
                        result.append((name, value))
            if kind is RuleKind.OVERRIDE_CORS:
                result = [(name, value) for name, value in result if name.lower() not in {
                    "access-control-allow-origin", "access-control-allow-credentials"
                }]
            if kind is RuleKind.REWRITE_COOKIE_FLAGS:
                result = self._rewrite_cookies(result, getattr(rule, "cookie_flags", ()))
        return result

    def _rewrite_cookies(
        self,
        headers: list[tuple[str, str]],
        flags: tuple[str, ...],
    ) -> list[tuple[str, str]]:
        rewritten: list[tuple[str, str]] = []
        for name, value in headers:
            if name.lower() != "set-cookie":
                rewritten.append((name, value))
                continue
            additions = []
            lower = value.lower()
            for flag in flags:
                if flag.lower() not in lower:
                    additions.append(flag)
            rewritten.append((name, value + "; " + "; ".join(additions) if additions else value))
        return rewritten

    def _response_body(
        self,
        status: str,
        headers: list[tuple[str, str]],
    ) -> tuple[str, bytes | None]:
        code = int(status.split(" ", 1)[0])
        if code >= 500 and any(
            getattr(rule, "kind", None) is RuleKind.GENERIC_ERROR_BODY for rule in self.rules
        ):
            return status, GENERIC_BODY
        return status, None

    def _block(self, start_response: Callable[..., object]) -> Iterable[bytes]:
        headers = [
            ("Content-Type", "text/plain; charset=utf-8"),
            ("Cache-Control", "no-store"),
            ("Content-Length", str(len(BLOCK_BODY))),
        ]
        start_response("403 Forbidden", headers)
        return (BLOCK_BODY,)