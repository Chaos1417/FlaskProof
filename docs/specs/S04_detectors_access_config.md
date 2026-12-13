# S04 - detectors: access, session and configuration

Package `src/flaskproof/detectors/`. Same framework as S03 (`base.build_finding`, `DetectorContext`). Every active detector below is a `ProfileDetector` (needs `TargetProfile`); passive ones are `PassiveDetector` and cost zero requests. All requests are issued through `ctx.oracle.fetch`.

Common rules: roles come from `ctx.sessions`; call `ctx.sessions.login(role)` once per role per detector if `role not in ctx.sessions.roles()`; if login fails, skip the target with a note (no finding). A positive control that fails means the test is invalid => no finding. Reset state via `profile.reset` after any state-changing trial (use `HttpRequest(purpose=RESET, phase=ACCESS_CONFIG)`). Never record cookie or token values in evidence.

## csrf.py (ProfileDetector, class CSRF)
Per `CsrfTarget`:
1. Login `role`. GET `form_path`; parse the form whose `action_path` equals `action_path` using the crawler's extractor logic is forbidden (layer rules); parse locally with `bs4`+`html5lib`: find hidden inputs whose lowercase name contains `csrf`, `xsrf`, or equals `token`/`authenticity_token`/`_token`. Record `token_field` (or None) and its value (in memory only; register with redactor).
2. Control A (positive): POST `{field_name: prefix+c1, token_field: token}` (token omitted if none). Then GET `verify_path`; the body must contain `prefix+c1`. If not => inconclusive, stop. Reset.
3. Trial 1: POST with the token field omitted, value `prefix+c2`. Verify via GET. Reset.
4. Trial 2: POST with token field set to `"0" * len(token)` (or `"0"*16` if none), value `prefix+c3`. Verify. Reset.
5. If trial 1 or trial 2 changed state: confirm `CONFIRMED_BEHAVIOR`; method POST, path `action_path`, param `field_name`, sink `state_change`; `notes` include `token_field_present=true|false`. Otherwise no finding.
Each canary comes from `ctx.canaries`. Requests: about 12 per target.

## idor.py (ProfileDetector, class IDOR)
Per `ObjectOwnership(path_template, param, location, object_id, owner_role, attacker_role, marker)`:
1. Build the request URL: for `PATH_SEGMENT` replace `{param}` in `path_template` with `object_id`; for `QUERY` call the path with `param=object_id`.
2. Owner GET (positive control): body must contain `marker`, else inconclusive.
3. Anonymous GET (negative control): must not contain `marker`, else inconclusive (public object).
4. Attacker GET: contains `marker` => candidate; repeat once; confirm `CONFIRMED_BEHAVIOR`. Finding path = `path_template` verbatim (e.g. `/orders/{id}`), param = `param`, sink = `path_segment` or `query`, method GET.

## forced_browsing.py (ProfileDetector, class FORCED_BROWSING)
Per `ProtectedRoute`: anonymous GET must not contain `marker` (control); `probe_role` GET must contain `marker` and `probe_role` must not be in `allowed_roles` => repeat once => confirm. Path = route path, param `""`, sink `route`. If `probe_role` login fails: skip with a note.

## session_fixation.py (ProfileDetector, class SESSION_FIXATION)
Per `LoginFlow` that has `verify_path` and `post_login_marker`:
1. `ctx.sessions.forget(role)`; anonymous GET of `login_path`; read the cookie named `session_cookie` (`ctx.sessions.cookies("anonymous")` after the GET, or the Set-Cookie header). If no cookie is issued before login: stop (no fixation possible to test).
2. `pre = cookie value` (register with redactor). Login through `ctx.sessions.login(role)` while the pre-login cookie is held by that role's jar; `post = cookie value`.
3. Confirm candidate only if `post == pre`. Then replay: GET `verify_path` with `HttpRequest.cookies=((session_cookie, pre),)` and role anonymous; the body must contain `post_login_marker`.
4. Repeat the whole sequence once. Confirm `CONFIRMED_BEHAVIOR`; method POST, path `login_path`, param = `session_cookie`, sink `session_cookie`. Evidence stores `sha256(pre)[:12]` hashes only.

## cors.py (ProfileDetector, class CORS_MISCONFIG)
Candidates: up to 12 distinct GET endpoints (sorted by key) whose baseline content type contains `json` or whose path starts with `/api`. Request each as the first authenticated role if one exists, else anonymous, with header `Origin: SENTINEL_CORS_ORIGIN`. Confirm when `Access-Control-Allow-Origin` equals the sentinel exactly **and** `Access-Control-Allow-Credentials` is `true` (case-insensitive); repeat once. A wildcard `*` or a missing credentials header is not a finding. Path = endpoint path, param `origin`, sink `reflected_with_credentials`. The oracle needs the surface map; the runner gives `ProfileDetector.run(ctx, surface)` the full `SurfaceMap`.

## debug_exposure.py (ProfileDetector, class DEBUG_EXPOSED)
Probe paths in order: `/console`. Control: GET a random missing path `/<canary>` and GET `/`; none may contain a debugger marker. Probe response must be 200 with `find_debugger_marker` hit. Repeat once. Confirm `CONFIRMED_BEHAVIOR`; path `/console`, param `""`, sink `werkzeug_console`. Never send a PIN, a `cmd=` or any `__debugger__` request.

## security_headers.py (PassiveDetector, class SECURITY_HEADER)
Input: observations with status 200 and content type `text/html`, role anonymous preferred (else any), at least 3 distinct paths required (else no finding, note). A check is "missing" if **no** such observation carries it:
| Check | Satisfied by | `param` |
|---|---|---|
| CSP | any non-empty `Content-Security-Policy` | `content-security-policy` |
| nosniff | `X-Content-Type-Options` containing `nosniff` | `x-content-type-options` |
| clickjacking | `X-Frame-Options` present or CSP containing `frame-ancestors` | `x-frame-options` |
| referrer | any `Referrer-Policy` | `referrer-policy` |
One finding per missing check: `POLICY_OBSERVATION`, path `*`, method GET, sink `missing`. Presence-only; header value quality is Guided and stated in the report.

## cookie_flags.py (PassiveDetector, class COOKIE_FLAG)
Input: every `Set-Cookie` in observations. Session-like if name is in `profile.session_cookie_names` or matches `(?i)(sess|sid|auth|token)`. For each session-like cookie (dedupe by name): missing `HttpOnly` => sink `httponly`; missing `SameSite` => sink `samesite`; missing `Secure` only if `config.target.scheme == "https"` => sink `secure`. `POLICY_OBSERVATION`, path `*`, param = cookie name, CWE from `COOKIE_CWE_BY_FLAG`. Missing `HttpOnly` on a session-like cookie gets `policy_rating=MEDIUM` (set by scoring from the sink), everything else LOW. Evidence lists flag names only.

## error_leak.py (ProfileDetector + passive logic, class ERROR_LEAK)
1. Active probes: for up to 15 GET endpoints (sorted) that have a query parameter whose default is digits, send that parameter as `abc` (purpose PROBE, phase ACCESS_CONFIG), one request each.
2. Inspect every observation with purpose PROBE (including those from SQLi/XSS) where `find_traceback` or `find_debugger_marker` matches and **no** observation with purpose BASELINE/CRAWL for the same `endpoint_key` matches (decoy rule).
3. Emit one site-wide finding: `POLICY_OBSERVATION`, path `*`, param `""`, sink `traceback`, evidence notes list up to 3 example paths and the signature names. Status >= 500 is not required but is noted.

## Required tests
Per detector: positive (vulnerable lab), negative (hardened lab), failed positive control => no finding, failed login => skipped with note, transport error => no finding, decoy (public page for forced browsing/IDOR, wildcard CORS, `/help/errors` for error_leak, valid-token form for CSRF) => no finding. Passive detectors also tested with hand-built `Observation` tuples (no network).
