# S07 - defense/

Package `src/flaskproof/defense/`. Imports: `contracts`, `core`. `middleware.py` imports only the standard library and `contracts` (never `core`). The WSGI middleware is pure standard library; the lab can import it (`lab` may import only `contracts` and `defense.middleware`). Read DECISIONS D-05 and D-22.

## Files and API
| File | API |
|---|---|
| `rulegen.py` | `generate_ruleset(findings: Sequence[Finding], surface: SurfaceMap, clock: Clock) -> VirtualPatchRuleSet`; `rule_for(finding, param_default) -> tuple[VirtualPatchRule, ...]` |
| `middleware.py` | `VirtualPatchMiddleware(app, ruleset: VirtualPatchRuleSet)` (WSGI callable); `bounded_decode(value: str, rounds: int) -> tuple[str, bool]` |
| `variants.py` | `attack_cases(finding, original_payloads) -> tuple[RetestCase, ...]` |
| `benign.py` | `benign_cases(finding, endpoint, profile) -> tuple[RetestCase, ...]` |
| `retest.py` | `classify(attack_outcomes, benign_outcomes, tricky_outcomes) -> MitigationStatus`; `retest_finding(finding, rule_ids, patched: Transport, unpatched: Transport, cases, oracle_similarity) -> RetestResult` |
| `diff.py` | `diff_scans(before: ScanResult, after: ScanResult) -> RegressionDiff` |

## Which findings get rules
Findings with `confidence in CONFIRMED_TIERS` or `POLICY_OBSERVATION` whose class has `patchable=True`. `IDOR`, `FORCED_BROWSING`, `SESSION_FIXATION`, `SQLI_TIME`, and any `PROBABLE`/`INCONCLUSIVE` finding get no rule; their retest result is `NOT_APPLICABLE` with a note pointing at the code remediation. `virtual_patch_id = compute_patch_id(fingerprint)`; `rule_id = f"{virtual_patch_id}-{n}"`.

## Rule generation per class (`param_default` decides numeric vs text)
| Class / sink | Rule(s) |
|---|---|
| SQLi, numeric default | `ALLOW_PATTERN` `^[0-9]{1,18}$` on (method, path, param) |
| SQLi, text default | `BLOCK_PATTERN`: `(?i)(['"])\s*(or\|and)\b`, `(?i)\bunion\b\s+\bselect\b`, `--`, `/\*`, `;\s*\w`, `(?i)\b(and\|or)\b\s+['"(\d]+\s*=` |
| XSS | `BLOCK_PATTERN`: `[<>]`, `(?i)javascript:`, `(?i)\bon\w+\s*=`; plus `["']` for `quoted_attr`, plus `\s\w+=` for `unquoted_attr` |
| Open redirect | `ALLOW_PATTERN` `^/(?!/)[^\\\s]*$` |
| Path traversal | `BLOCK_PATTERN`: `\.\.`, `(?i)%2e`, `(?i)%2f`, `(?i)%5c`, `\\`, `^/` |
| Command echo | `ALLOW_PATTERN` `^[\w .,:-]{0,80}$` |
| CSRF | `REQUIRE_SAME_ORIGIN` on (POST, action path) |
| CORS | `OVERRIDE_CORS` on the path: remove `Access-Control-Allow-Origin/Credentials` unless the origin is in an empty allowlist |
| Security header | `ADD_RESPONSE_HEADERS` path `*`: CSP `default-src 'self'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` (only the missing ones) |
| Cookie flag | `REWRITE_COOKIE_FLAGS` path `*`: `HttpOnly`, `SameSite=Lax` |
| Debug exposed | `DENY_PATH` `/console` and `BLOCK_PATTERN` `__debugger__` on every query |
| Error leak | `GENERIC_ERROR_BODY` path `*` |
All rules: `max_decode_rounds=2`, `fail_closed=True`. Rules are sorted by `rule_id`; the ruleset JSON is deterministic.

## Middleware semantics
- Match rules by method (or any if None) and path (exact; `*` matches all). Evaluate request-phase rules before the app; response-phase rules (headers, cookies, CORS, error body) by wrapping `start_response`.
- Parameter values: query via `parse_qsl(keep_blank_values=True)`; POST bodies (`application/x-www-form-urlencoded`) read up to 65,536 bytes from `wsgi.input` and re-supplied to the app through `io.BytesIO`; larger or non-form bodies on a rule's path are blocked when `fail_closed`.
- `bounded_decode(value, rounds)`: repeatedly `unquote_plus` then `html.unescape`, at most `rounds` times; returns `(decoded, stable)`. If still changing after `rounds`, `stable=False` and the request is blocked (fail closed). Patterns are tested against the raw value **and** every decoded stage.
- `ALLOW_PATTERN`: the decoded value must `fullmatch`; empty value passes. A missing parameter is allowed.
- `REQUIRE_SAME_ORIGIN`: `Origin` (else `Referer`) host:port must equal the request `Host`; if both are absent, block.
- Block response: status 403, `Content-Type: text/plain; charset=utf-8`, body exactly `Blocked by FlaskProof virtual patch.`, `Cache-Control: no-store`. Never echoes input. Exceptions inside the middleware fail closed (403), never crash the app.
- `GENERIC_ERROR_BODY`: any response with status >= 500 is replaced by `Internal Server Error` (status kept, `Content-Length` fixed).
- Compiled regexes are cached at construction; every pattern is validated to compile (invalid pattern => `ValueError` at start-up).

## Retest procedure (commands/retest.py drives it)
1. Start an **unpatched** vulnerable lab and a **patched** one (same twin, `rules=ruleset`) through `TargetLauncher`.
2. For each patchable finding: attack cases = the original confirming payload(s) (`ATTACK_ORIGINAL`) + variants (`ATTACK_VARIANT`): `url_double_encoded`, `case_swapped` (SQL keywords), `comment_split` (`/**/` for spaces, SQLi only), `tab_whitespace`, `html_entity` (XSS), `fullwidth_quote` is NOT used. 4-6 variants per class from a table in `variants.py`.
   Benign cases: the endpoint's crawled default request, `profile.benign_inputs` for the param, two generic values by inferred type (digits `1`, `42`; word `alice`, `report2024`), and, for text params only, `BENIGN_TRICKY` values `O'Brien`, `select a table`, `1 or 2 apples`, `a<b`.
3. An attack counts as **blocked** when the patched twin returns a block (403 with the block body) **or** the finding's oracle no longer confirms (e.g. canary no longer reflected as a node, DB error absent, Location not external, header present). Re-running the oracle is delegated to a callable passed by the command.
4. A benign case **passes** when the patched response status equals the unpatched response status and `similarity >= 0.95` against the unpatched response.
5. `classify` follows D-05 exactly. Result carries counts, per-case `CaseOutcome`, notes (e.g. which tricky input failed) and `RETEST_LIMITATION`.
6. After retest, run a full re-scan of the patched twin and `diff_scans(before, after)`; the report shows resolved / remaining / introduced fingerprints. `introduced` must be empty (a new finding after patching is a regression to investigate).

## Tests
`tests/defense/`: `test_rulegen.py` (every patchable class yields rules, non-patchable none, numeric vs text choice, deterministic JSON), `test_middleware.py` (WSGI-level with a tiny app: block, allow, double-encoded, triple-encoded fail-closed, POST body re-supplied, header add, cookie rewrite, CORS strip, generic 500, rule exception fails closed, oversized body), `test_variants.py`, `test_benign.py`, `test_retest.py` (classification truth table covering all five statuses), `test_diff.py`. Integration (after lab exists): patched lab blocks the original GT-01/07/11/13 payloads and keeps benign pages identical.
