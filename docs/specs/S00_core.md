# S00 - core/

Package `src/flaskproof/core/`. Imports: `contracts` only (plus stdlib). Read `SECURITY_POLICY.md` sections 1-3 and 6 first.

## Files and public API
| File | API |
|---|---|
| `errors.py` | `ScanAborted(status: ScanStatus, detail: str)`, `ScopeConfigError(detail)`, `PhaseBudgetExhausted(phase: BudgetPhase)`, `WallClockExceeded()`; all subclass `Exception`; `detail` must already be redacted |
| `clock.py` | `SystemClock` (UTC `now_iso()` as `YYYY-MM-DDTHH:MM:SSZ`, `monotonic()`, `sleep()`); `FixedClock(start_iso: str, tick: float = 0.0)` whose `sleep(s)` advances `monotonic()` by `s` without waiting and whose `now_iso()` is `start_iso` |
| `canary.py` | `RandomCanaryFactory` (`"qx7" + secrets.token_hex(4)`), `SequenceCanaryFactory()` (`"qx7%08x" % counter`, counter starts at 1) |
| `envfile.py` | `parse_env(text) -> dict[str, str]` (`KEY=VALUE`, blank and `#` lines ignored, optional matching quotes stripped), `load_env(path) -> dict`, `write_env(path, values)` (0600 best effort), `ensure_secret(path, key, nbytes=32) -> str` (generate with `secrets.token_urlsafe` only if missing or empty) |
| `urlcanon.py` | `parse_target(url) -> Origin` (strict, raises `ScopeConfigError`), `split_url(url) -> UrlParts(origin, path, query: tuple[pair])`, `build_url(origin, path, query) -> str`, `encode_pairs(pairs) -> str` (`quote` with `safe=""` for keys and values), `resolve_location(base_url, location) -> str` (`urljoin`), `decode_path_once(path) -> str`, `resolve_dot_segments(path) -> str` |
| `scope_guard.py` | `ScopeDecision(code: ScopeCode, detail: str)` with `.allowed`; `ScopeGuard(origin, path_prefix, profile).check(url: str, method: HttpMethod) -> ScopeDecision` |
| `budget.py` | `BudgetTracker(limits, plan, clock)` implements `Budget`; `try_charge(phase) -> bool`, `remaining(phase)`, `exhausted(phase)`, `sent` (total), `by_phase() -> tuple[tuple[str,int],...]`, `elapsed() -> float`, `check_wall_clock()` (raises `WallClockExceeded`), `note_url()` / `urls` |
| `ratelimit.py` | `TokenBucket(rate_per_second, clock)`; `acquire()` sleeps via `clock.sleep` when empty; `pause(seconds)` |
| `redact.py` | `SecretRedactor` implements `Redactor`; also `redact_url(url) -> str` (query values of sensitive names replaced) |
| `cookies.py` | `CookieJar`: `update(role, set_cookie_values: Sequence[str])`, `pairs(role)`, `get(role, name)`, `forget(role)`, `names(role)` |
| `credentials.py` | `AuthFileCredentialSource.load(profile, auth_file) -> tuple[Credentials, ...]`; auth file shape `{"users": {"<secret_key>": {"username": "...", "password": "..."}}}`; missing file/key raises `ScopeConfigError` without echoing values |
| `profile_io.py` | `load_profile(path) -> TargetProfile`, `save_profile(profile, path)` via `contracts.serde` |
| `logs.py` | `get_logger(name, redactor)` (a `logging.Logger` whose handler applies `redact_text`), `emit(text)` for CLI output |
| `thresholds.py` | `Final` constants exactly as listed in S02 (`BASELINE_STABLE_MIN`, `BOOLEAN_TRUE_VS_BASE_MIN`, `BOOLEAN_FALSE_VS_BASE_MAX`, `BOOLEAN_TRUE_VS_FALSE_MAX`, `BOOLEAN_REQUIRED_PAIRS`, `ERROR_REQUIRED_REPEATS`, `XSS_REQUIRED_REPEATS`) plus `MAX_BODY_HEAD_BYTES = 65536`, `MAX_OBSERVATIONS = 500`, `MAX_TOKENS = 4000`, `EXCERPT_CHARS = 300` |
| `follow.py` | `follow_redirects(transport, request, max_hops) -> tuple[HttpResult, ...]` (each hop is a fresh `HttpRequest`; relative `Location` resolved with `resolve_location`; stops at non-3xx, at `max_hops`, or when `send` returns an error; never fetches an off-origin hop because `send` denies it) |
| `transport.py` | `GuardedTransport` implements `Transport` (below) |

## urlcanon.parse_target (strict)
Accept only `http://127.0.0.1:PORT`, `http://[::1]:PORT`, same with `https`. Reject: missing port is allowed (default 80/443) but record it explicitly in `Origin.port`; reject userinfo, path other than empty or `/`, query, fragment, uppercase scheme tricks are normalized by `urlsplit` (lowercase), any char outside printable ASCII. Host validation uses `ipaddress.ip_address(host)`; require `str(addr) == host` and `host in ALLOWED_LOOPBACK_HOSTS`.

## ScopeGuard.check order
Exactly the nine steps in SECURITY_POLICY section 1; return the first failing code. `MutationRule`/`LoginFlow` handling: POST allowed if `(POST, path)` equals a `MutationRule` or equals a `LoginFlow.login_path` or equals `ResetEndpoint` (when method POST). `DESTRUCTIVE_PATH_PATTERN` is skipped for those exact paths. Wrap the whole body in `try/except Exception` returning `GUARD_ERROR`.

## GuardedTransport.send(request) -> HttpResult
1. `url = build_url(...)` with `request.query`; call `guard.check`. If denied: append a `ScopeDenial` to `self.denials` (redacted URL), return `HttpResult(error=TransportError(SCOPE_DENIED, code))`. No budget is charged.
2. `budget.check_wall_clock()`; `budget.try_charge(request.phase)` else raise `PhaseBudgetExhausted`.
3. `limiter.acquire()`.
4. Headers: `User-Agent: USER_AGENT`, `Accept: */*`, `Accept-Encoding: identity`, `Connection: close`, plus request headers (caller headers cannot override User-Agent or Host). Cookies: `request.cookies` if not None else `jar.pairs(request.role)`; send as one `Cookie` header.
5. Body: POST form encoded with `encode_pairs`, `Content-Type: application/x-www-form-urlencoded`. GET never has a body.
6. `http.client.HTTPConnection(host, port, timeout=limits.timeout_seconds)` (or `HTTPSConnection` with `ssl.create_default_context(cafile=config.ca_file)`; https without `ca_file` => `ScopeConfigError` at construction). IPv6 literal passed without brackets.
7. Read at most `max_response_bytes + 1` bytes; if more, truncate and set `truncated=True`.
8. If `Content-Encoding` present and not `identity`: return result with `error=UNSUPPORTED_ENCODING`, empty body.
9. Headers are returned as the full ordered list including repeated `Set-Cookie`. Update the jar from every `Set-Cookie`; call `redactor.register_secret(value)` for each cookie value.
10. Map `socket.timeout`/`TimeoutError` -> `TIMEOUT`; `ConnectionError`/`OSError` -> `CONNECTION`; `http.client.HTTPException` -> `PROTOCOL`. Details pass through `redactor.redact_text`.
11. Track consecutive transport errors; at 3 raise `ScanAborted(ABORTED_TRANSPORT_FAILURE, ...)`. A successful response resets the counter. Status 429/503 calls `limiter.pause(min(retry_after, 5))`.
12. Never follow redirects. Always close the connection. `elapsed_ms` from `clock.monotonic()`.

## SecretRedactor rules
- `register_secret(value)`: ignore values shorter than 4 chars; store the raw value, its `quote`/`quote_plus` forms and its base64 form.
- `redact_text(text)`: replace every stored form with `[REDACTED]`, longest first; then redact `Set-Cookie:`/`Cookie:`/`Authorization:` header-looking substrings (`(?i)(cookie|authorization)\s*[:=]\s*[^\r\n]+`) and `name=value` pairs where name matches the sensitive-name rules.
- `redact_headers`: sensitive header names -> `[REDACTED]` value; `Set-Cookie` keeps attributes: `lab_sid=[REDACTED]; Path=/; HttpOnly`.
- `redact_pairs`: sensitive names -> `[REDACTED]`.

## Tests required
`tests/core/`: `test_urlcanon.py`, `test_scope_guard.py`, `test_budget.py`, `test_ratelimit.py` (FixedClock), `test_redact.py`, `test_envfile.py`, `test_cookies.py`, `test_credentials.py`, `test_follow.py`, `test_transport.py`; support: `tests/support/stub_server.py` (threaded `http.server` on port 0 with configurable handlers: slow, oversize, gzip, redirect loop, set-cookie, 429).
Additionally: `test_scope_corpus.py` (>= 80 parametrized URLs: userinfo, IPv4 variants `127.1`, `2130706433`, `0x7f.0.0.1`, `0177.0.0.1`, `localhost`, `[::ffff:127.0.0.1]`, `[::1]` with zone id, trailing dot, uppercase hex, tabs/newlines/NUL, backslashes, `//evil/`, encoded slashes, `..%2f` prefix escapes, scheme `file:`/`ftp:`/`javascript:`/`data:`, wrong port, fragment, path outside prefix, redirect to external, relative redirect, port 0/65536), `test_transport_hostile.py` (slow-loris style delay > timeout, 3 errors abort, oversize body truncation, gzip rejected, malformed status line, endless redirect loop bounded by hops, duplicate Set-Cookie, 429 pause), `test_redact_corpus.py`.
