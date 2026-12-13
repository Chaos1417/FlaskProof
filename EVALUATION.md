# EVALUATION.md - Lab design, ground truth, metrics

Targets from the proposal (encoded in `contracts/evaluation.py`): precision >= 0.95, recall >= 0.85, 0 confirmed false positives on the hardened twin, runtime <= 300 s, 10/10 identical confirmed-fingerprint sets. Numbers are proposed until measured; report what is measured.

## 1. Ground-truth manifest (28 rows, `lab/manifest/ground_truth_v1.json`)
Rows are frozen data, validated by `tests/contracts/test_manifest.py`. Matching key is `taxonomy.match_key`. "S" marks stretch rows.

| ID | Class | Method Path | Param | Sink | Seeded flaw (vulnerable twin) | Hardened fix |
|---|---|---|---|---|---|---|
| GT-01 | sqli_error | GET /item | id | query:numeric | `WHERE id = <id>`, sqlite error text shown | parameterized query |
| GT-02 | sqli_boolean | GET /products | category | query:single_quote | `category = '<v>'`, errors swallowed | parameterized |
| GT-03 | sqli_error | GET /search | q | query:single_quote | `LIKE '%<q>%'`, error text shown | parameterized |
| GT-04 | sqli_boolean | POST /users/lookup | username | form:single_quote | string-built lookup | parameterized |
| GT-05 | sqli_boolean | GET /articles | author | query:double_quote | `author = "<v>"` | parameterized |
| GT-06 | sqli_error | GET /profile/view | uid | query:paren_numeric | `WHERE (id = <uid>)` | parameterized + int cast |
| GT-07 | xss_reflected | GET /greet | name | html_text | `{{ name\|safe }}` in body text | autoescape |
| GT-08 | xss_reflected | GET /feedback | topic | quoted_attr | `value="{{ topic\|safe }}"` | autoescape |
| GT-09 | xss_reflected | GET /promo | code | unquoted_attr | `data-code={{ code\|safe }}` | autoescape + quotes |
| GT-10 S | xss_stored | POST /guestbook | message | html_text | stored, rendered unescaped | autoescape |
| GT-11 | path_traversal | GET /files | name | file_read | `join(DOCS, name)` | `safe_join` + resolve check |
| GT-12 | path_traversal | GET /download | file | file_read | single-pass `../` strip (bypass `....//`, `%252e`) | resolve + prefix check |
| GT-13 | open_redirect | GET /goto | url | location_header | redirect to any URL | relative paths only |
| GT-14 | open_redirect | GET /leave | target | location_header | redirect to any URL | same-origin allowlist |
| GT-15 S | command_echo | GET /diag/echo | msg | echo | simulated shell honors `;` `&&` `\|` newline | validated token, no shell |
| GT-16 | csrf | POST /settings/email | email | state_change | no token check | session-bound token |
| GT-17 | csrf | POST /profile/bio | bio | state_change | no token check | session-bound token |
| GT-18 | idor | GET /orders/{id} | id | path_segment | no owner check | owner check |
| GT-19 | idor | GET /documents/view | doc_id | query | no owner check | owner check |
| GT-20 | forced_browsing | GET /admin/users | - | route | no role check | role check |
| GT-21 | security_header | GET * | content-security-policy | missing | header absent | header set |
| GT-22 | security_header | GET * | x-content-type-options | missing | header absent | `nosniff` |
| GT-23 | cookie_flag | GET * | lab_sid | httponly | no HttpOnly | HttpOnly |
| GT-24 | cookie_flag | GET * | lab_sid | samesite | no SameSite | `SameSite=Lax` |
| GT-25 | cors_misconfig | GET /api/profile | origin | reflected_with_credentials | reflects Origin + credentials true | fixed allowlist |
| GT-26 | debug_exposed | GET /console | - | werkzeug_console | debugger enabled | debug off |
| GT-27 | session_fixation | POST /login | lab_sid | session_cookie | sid unchanged at login | new sid at login |
| GT-28 | error_leak | GET * | - | traceback | `/report?n=` unhandled ValueError traceback | generic 500 handler |

Counts: 6 SQLi, 4 XSS, 2 traversal, 2 redirect, 1 command, 2 CSRF, 2 IDOR, 1 forced, 2 header, 2 cookie, 1 CORS, 1 debug, 1 session, 1 error leak = 28. Time-based SQLi and session expiry are Guided and have no row (D-04).

The vulnerable twin must contain **no real flaw outside this table** (else it would be scored as a false positive). The vulnerable twin sends `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer` so those two header checks stay quiet; it lacks CSP and nosniff only. It sets exactly one cookie, `lab_sid`.

## 2. Lab design (`lab/`)
- `controls.py`: frozen `Controls` with booleans `sqli_parameterized, xss_escape, redirect_allowlist, traversal_safe, command_safe, csrf_tokens, owner_checks, admin_role_check, session_rotate, cookie_httponly, cookie_samesite, security_headers, cors_allowlist, debug_off, error_handler`. `Controls.vulnerable()` all false, `Controls.hardened()` all true.
- Identical routes, templates and seed data in both twins; a test compares `app.url_map` rules of both.
- SQLite in-memory, seeded deterministically (`db.py`); `POST /__lab__/reset` re-seeds and clears sessions and guestbook. The reset route is in the profile and excluded from crawling by `DESTRUCTIVE_PATH_PATTERN`.
- Accounts: `user_a`, `user_b`, `admin` with per-run random passwords written to `auth.json`. Object ownership: order 2 and document 7 belong to `user_b`; user_a owns order 1 and document 3. Markers are fixed strings (`ORDER-B-2-MARKER`, `DOC-B-7-MARKER`, `ADMIN-USERS-MARKER`).
- Traversal canary: `lab/data/outside/canary.txt` created at startup with token `FPCANARY_<hex>` and referenced from the profile as `traversal_canary_token`; docs served from `lab/data/docs/`.
- `launcher.py` starts either twin on port 0 in a thread via `werkzeug.serving.make_server`, optionally wrapped in `VirtualPatchMiddleware`, and writes `profile.json` and `auth.json` to a temp dir. The vulnerable twin needs the Werkzeug debugger (`DebuggedApplication` with evalex) only for GT-26; the debugger is never given a PIN by any tool.
- Debug/traceback pages exist only on the vulnerable twin. SQLi pages catch `sqlite3.Error` and print only its message, so they do not produce tracebacks (otherwise GT-28 would fire on every SQLi endpoint).

### Decoys (the reason precision is meaningful)
Present in both twins unless noted. None is a vulnerability, and none may produce a confirmed finding.
| Decoy | Purpose |
|---|---|
| `/help/errors` static page containing the text "sqlite3.OperationalError" and "Traceback (most recent call last)" | DB-error and traceback text already in baseline must not confirm |
| `/ticker` page with random content and timestamp | unstable baseline => inconclusive |
| `/slow` page with random 100-900 ms latency | timing noise must not matter |
| `/about`, `/status` public pages, `/admin/public-status` intentionally public | forced browsing and IDOR must not flag public content |
| `/echo-safe?msg=` reflects HTML-escaped input | escaped reflection must not confirm XSS |
| `/leave?target=/home` same-origin allowed even in vulnerable twin for relative paths | only the external sentinel counts |
| `/profile/secure-form` with valid CSRF token, enforced in both twins | protected form must not flag CSRF |
| `/api/public` returns `Access-Control-Allow-Origin: *` without credentials | wildcard without credentials is not GT-25 |
| `/blocked?q=` returns 403 with identical body for any `'` or `<` | WAF-style block must not count as vulnerability |

## 3. Matching and metrics
Inputs: `ScanResult`, `GroundTruthManifest`, `include_stretch: bool`.
1. Included rows = manifest rows with `coverage == DETECTED` and (`tier == CORE` or `include_stretch`). Everything else becomes `ExcludedRow(reason)`; this is disclosed in the report.
2. Findings considered = confidence in `CONFIRMED_TIERS` (confirmed metrics) and `POLICY_OBSERVATION` (policy metrics). `PROBABLE`/`INCONCLUSIVE` are listed, never scored.
3. Each finding's key = `match_key(...)`. A finding matching an included row is a TP (duplicates of the same key count once). A finding matching an excluded row is a `bonus_match`. Anything else is an FP (`false_positive_fingerprints`).
4. FN = included rows with no matching finding.
5. `precision = tp/(tp+fp)` (None if denominator 0), `recall = tp/(tp+fn)`; policy rows (header/cookie/error_leak) use the same formulas in `policy_*`; per-family numbers go in `per_family`.
6. Hardened twin: every confirmed or policy finding is an FP; recall is not defined. Criterion = zero.
7. Metrics are computed from the saved `scan_result.json`, never by re-running the scanner inside the metrics module.

## 4. Reproducibility
`evaluation/repro.py` runs `REPRODUCIBILITY_RUNS` (10) scans, each against a freshly started and reset vulnerable twin, with the default config. It compares the sorted tuple of confirmed + policy fingerprints. Pass = one distinct set. Timings are recorded and may differ. A mismatch lists the differing fingerprints; the usual causes are unseeded randomness, set ordering, budget starvation, or state left by a mutating trial (fix the cause, do not loosen the check).

## 5. ZAP baseline (offline)
An operator runs ZAP baseline (passive, `zap-baseline.py -J zap.json`) against the vulnerable twin and saves JSON under `reports/private/`. `evaluation/zap_compare.py` parses `site[].alerts[].instances[]`, maps each instance to a manifest row by CWE id (`cweid`) + path + param where possible, and produces `ZapComparison` (matched, only_flaskproof, only_zap, notes). ZAP is context only: never used for pass/fail, never executed by FlaskProof.

## 6. Acceptance criteria (EvaluationReport.criteria)
| Name | Threshold |
|---|---|
| precision_vulnerable | >= 0.95 (confirmed findings) |
| recall_detected_classes | >= 0.85 (included rows) |
| hardened_confirmed_fp | == 0 |
| hardened_policy_fp | == 0 (v1 has no intentionally remaining rows) |
| runtime_seconds | <= 300 for vulnerable-twin scan, requests <= 1000 |
| reproducibility | 10/10 identical fingerprint sets |
| cvss_golden | 2,592/2,592 match (pytest) |
| scope_escape_corpus | 0 escapes (pytest) |
| secret_scan | clean (`detect-secrets`) |
Record laptop model, CPU, RAM, OS, Python version in `hardware_note`.

## 7. Failure triage order (when criteria fail)
1. Wrong key/matching (check D-03). 2. Lab flaw outside the manifest or decoy that is really exploitable. 3. Budget starvation (`COMPLETED_WITH_LIMITS`). 4. Oracle threshold (change only with a failing run attached and a DECISIONS entry). 5. Detector logic. Never edit the manifest to fit the scanner after freeze.
