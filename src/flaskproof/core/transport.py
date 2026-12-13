from __future__ import annotations

import http.client
import ssl
from urllib.parse import urlsplit

from flaskproof.contracts.enums import HttpMethod, ScanStatus, TransportErrorKind
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.protocols import Clock, Redactor
from flaskproof.contracts.report import ScopeDenial
from flaskproof.contracts.scope import HARD_LIMITS, USER_AGENT, Origin, SafetyLimits
from flaskproof.core.budget import BudgetTracker
from flaskproof.core.cookies import CookieJar
from flaskproof.core.errors import PhaseBudgetExhausted, ScanAborted, ScopeConfigError
from flaskproof.core.ratelimit import TokenBucket
from flaskproof.core.redact import redact_url
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.urlcanon import encode_pairs

_RESERVED_HEADERS = frozenset({"user-agent", "host"})


def _build_full_url(request: HttpRequest) -> str:
    if not request.query:
        return request.url
    encoded = encode_pairs(request.query)
    sep = "&" if "?" in request.url else "?"
    return f"{request.url}{sep}{encoded}"


def _parse_retry_after(raw: str | None) -> float:
    if raw is None:
        return 1.0
    try:
        val = float(raw.strip())
    except ValueError:
        return 1.0
    if val <= 0.0:
        return 0.0
    return min(val, 5.0)


class GuardedTransport:
    def __init__(
        self,
        origin: Origin,
        guard: ScopeGuard,
        budget: BudgetTracker,
        limiter: TokenBucket,
        jar: CookieJar,
        redactor: Redactor,
        clock: Clock,
        limits: SafetyLimits = HARD_LIMITS,
        ca_file: str | None = None,
    ) -> None:
        self._origin = origin
        self._guard = guard
        self._budget = budget
        self._limiter = limiter
        self._jar = jar
        self._redactor = redactor
        self._clock = clock
        self._limits = limits.clamp_to(HARD_LIMITS)
        self._denials: list[ScopeDenial] = []
        self._consecutive_errors = 0
        self._ssl_context: ssl.SSLContext | None = None
        if origin.scheme == "https":
            if not ca_file:
                raise ScopeConfigError("https target requires ca_file")
            self._ssl_context = ssl.create_default_context(cafile=ca_file)

    @property
    def denials(self) -> tuple[ScopeDenial, ...]:
        return tuple(self._denials)

    def _build_headers(self, request: HttpRequest) -> dict[str, str]:
        headers: dict[str, str] = {
            "User-Agent": USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        for key, value in request.headers:
            if key.lower() not in _RESERVED_HEADERS:
                headers[key] = value
        cookie_pairs = request.cookies if request.cookies is not None else self._jar.pairs(request.role)
        if cookie_pairs:
            headers["Cookie"] = "; ".join(f"{name}={val}" for name, val in cookie_pairs)
        if request.method is HttpMethod.POST:
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        return headers

    def _open_connection(self) -> http.client.HTTPConnection:
        if self._origin.scheme == "https":
            return http.client.HTTPSConnection(
                self._origin.host,
                self._origin.port,
                timeout=self._limits.timeout_seconds,
                context=self._ssl_context,
            )
        return http.client.HTTPConnection(
            self._origin.host,
            self._origin.port,
            timeout=self._limits.timeout_seconds,
        )

    def _register_cookies(self, role: str, set_cookies: tuple[str, ...]) -> None:
        if not set_cookies:
            return
        self._jar.update(role, set_cookies)
        for raw in set_cookies:
            head = raw.split(";", 1)[0]
            _, eq, val = head.partition("=")
            if eq and val.strip():
                self._redactor.register_secret(val.strip())

    def _record_transport_error(
        self,
        request: HttpRequest,
        kind: TransportErrorKind,
        exc: Exception,
        elapsed_ms: float,
    ) -> HttpResult:
        detail = self._redactor.redact_text(str(exc))
        self._consecutive_errors += 1
        if self._consecutive_errors >= self._limits.consecutive_error_abort:
            raise ScanAborted(ScanStatus.ABORTED_TRANSPORT_FAILURE, detail)
        return HttpResult(
            request=request,
            elapsed_ms=elapsed_ms,
            error=TransportError(kind=kind, detail=detail),
        )

    def send(self, request: HttpRequest) -> HttpResult:
        full_url = _build_full_url(request)
        decision = self._guard.check(full_url, request.method)
        if not decision.allowed:
            self._denials.append(
                ScopeDenial(
                    timestamp=self._clock.now_iso(),
                    method=request.method,
                    url=redact_url(full_url, self._redactor),
                    code=decision.code,
                    detail=self._redactor.redact_text(decision.detail),
                )
            )
            return HttpResult(
                request=request,
                error=TransportError(kind=TransportErrorKind.SCOPE_DENIED, detail=decision.code.value),
            )
        self._budget.check_wall_clock()
        if not self._budget.try_charge(request.phase):
            raise PhaseBudgetExhausted(request.phase)
        self._limiter.acquire()
        parsed = urlsplit(full_url)
        target_path = parsed.path or "/"
        if parsed.query:
            target_path = f"{target_path}?{parsed.query}"
        req_headers = self._build_headers(request)
        body_bytes = encode_pairs(request.form).encode("ascii") if request.method is HttpMethod.POST else None
        start_t = self._clock.monotonic()
        conn = self._open_connection()
        try:
            conn.request(request.method.value, target_path, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read(self._limits.max_response_bytes + 1)
            elapsed_ms = max(0.0, (self._clock.monotonic() - start_t) * 1000.0)
            truncated = len(raw) > self._limits.max_response_bytes
            body = raw[: self._limits.max_response_bytes] if truncated else raw
            resp_headers = tuple((k, v) for k, v in resp.getheaders())
            self._consecutive_errors = 0
            set_cookies = tuple(v for k, v in resp_headers if k.lower() == "set-cookie")
            self._register_cookies(request.role, set_cookies)
            encoding = next((v for k, v in resp_headers if k.lower() == "content-encoding"), "")
            if encoding.strip().lower() not in ("", "identity"):
                return HttpResult(
                    request=request,
                    status=resp.status,
                    headers=resp_headers,
                    body=b"",
                    elapsed_ms=elapsed_ms,
                    error=TransportError(
                        kind=TransportErrorKind.UNSUPPORTED_ENCODING,
                        detail=encoding.strip().lower(),
                    ),
                )
            if resp.status in (429, 503):
                retry_after = next((v for k, v in resp_headers if k.lower() == "retry-after"), None)
                self._limiter.pause(_parse_retry_after(retry_after))
            return HttpResult(
                request=request,
                status=resp.status,
                headers=resp_headers,
                body=body,
                elapsed_ms=elapsed_ms,
                truncated=truncated,
            )
        except TimeoutError as exc:
            elapsed_ms = max(0.0, (self._clock.monotonic() - start_t) * 1000.0)
            return self._record_transport_error(request, TransportErrorKind.TIMEOUT, exc, elapsed_ms)
        except (ConnectionError, OSError) as exc:
            elapsed_ms = max(0.0, (self._clock.monotonic() - start_t) * 1000.0)
            return self._record_transport_error(request, TransportErrorKind.CONNECTION, exc, elapsed_ms)
        except http.client.HTTPException as exc:
            elapsed_ms = max(0.0, (self._clock.monotonic() - start_t) * 1000.0)
            return self._record_transport_error(request, TransportErrorKind.PROTOCOL, exc, elapsed_ms)
        finally:
            conn.close()
