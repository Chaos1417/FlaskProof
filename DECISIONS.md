# DECISIONS.md - Locked design decisions

Each entry resolves something the proposal implies but does not spell out. These are binding design decisions. To change one, edit this file first, state why, then update every file that cites it. Entry ids (D-nn) are cited in code review and in tests.

## Integration and schema decisions

**D-01 Two separate input files: TargetProfile vs GroundTruthManifest.**
The proposal says IDOR needs an "ownership manifest" and the evaluator needs a "ground-truth manifest". They are different things. `TargetProfile` (contracts/profile.py) is operator knowledge handed to the scanner: accounts, mutation allowlist, ownership map, protected routes, canary token. `GroundTruthManifest` (contracts/evaluation.py, `lab/manifest/ground_truth_v1.json`) holds the answers and is read only by `evaluation/` and `commands/`. If the scanner could read the answers, recall would be circular. Enforced by `tests/architecture/test_rules.py::test_scanner_never_reads_ground_truth_manifest`.

**D-02 Every finding has a per-scan `id` and a stable `fingerprint`.**
The proposal defines `id = sha256(scan_id|class|method|path|param|sink)`. That changes every scan, so it cannot prove "identical findings across 10 runs". The fingerprint is the same hash without `scan_id`. Reproducibility, matching, regression diff and virtual-patch ids all use `fingerprint`. Canaries, timestamps and origins (ephemeral ports) never enter either hash. Implemented in `contracts/ids.py`.

**D-03 One matching rule, shared by scanner, evaluator and report.**
`contracts.taxonomy.match_key()` returns `(match_family, METHOD, path, param)`, plus `sink` for site-wide classes (security_header, cookie_flag, error_leak). Without the sink, the two lab_sid cookie rows collide (found by `test_manifest.py`). SQLi error/boolean share family `sqli` so one seeded flaw found by both detectors is one TP. Site-wide findings use path `*`. Error-leak sink is always `traceback`, whether the leak is a trace or a file path.

**D-04 The 28-row manifest, stretch rows and guided classes.**
All 28 rows exist from day one. GT-10 (stored XSS) and GT-15 (command echo) have `tier=stretch`. The evaluator excludes a row from the recall denominator when its detector is not enabled and lists it in `RunMetrics.excluded_rows` with the reason. Time-based SQLi (SQLite has no safe delay primitive) and session expiry have no seeded rows: they are Guided in the coverage matrix and `SQLI_TIME` has no detector. Cutting a detector can therefore never silently raise recall.

**D-05 Mitigation statuses.**
The proposal names MITIGATED_FOR_TESTED_CASES, PARTIAL, REGRESSION. Two additions close gaps: `NOT_MITIGATED` (no attack blocked, benign traffic fine) and `NOT_APPLICABLE` (class has no virtual patch: IDOR, forced browsing, session fixation). Rule, evaluated in order: any failed non-tricky benign case => REGRESSION; all attacks blocked and every tricky benign case passes => MITIGATED_FOR_TESTED_CASES; at least one attack blocked (or tricky benign failures) => PARTIAL; no attack blocked => NOT_MITIGATED.

**D-06 Exact loopback only.**
Allowed hosts are the literal strings `127.0.0.1` and `::1` after strict parsing. Rejected: `localhost`, `127.0.0.2`, `127.1`, decimal/hex/octal IPs, `::ffff:127.0.0.1`, userinfo (`http://127.0.0.1@evil`), backslashes, whitespace, control characters, fragments. No DNS resolution is ever performed. Redirect `Location` values are resolved with `urljoin` and re-validated by the guard. Guard exceptions deny (fail closed). A bad *configured target* aborts the scan (`ScopeConfigError`, exit 3). A bad *discovered URL* is skipped and logged (`ScopeDenial`).

**D-07 HTTPS.**
`https` is syntactically allowed, but verification is never disabled. The transport requires `ScanConfig.ca_file` for an HTTPS target. The default lab is plain HTTP, so Secure/HSTS are Guided.

**D-08 Limits can only be lowered.**
`SafetyLimits.clamp_to(HARD_LIMITS)` is applied to every CLI/config value. Tests that need speed inject a fake `Clock` (no sleeping) rather than raising limits. Budget exhaustion in one phase stops that phase and sets `ScanStatus.COMPLETED_WITH_LIMITS`; it does not abort the scan. Only scope failure, 3 consecutive transport failures, or operator interrupt abort.

**D-09 Request economy (1000 requests must be enough).**
`BudgetPlan` splits 1000 requests: crawl 250, sqli 400, xss 100, injection_other 80, access_config 120, reserve 50. Rules: baselines are cached and shared; SQLi error-based runs first and boolean is skipped for a parameter already confirmed; XSS stops after the canary request if nothing reflects; each detector exits at first confirmation; endpoint keys collapse `/orders/1` and `/orders/2` (`path_shape`) and `?id=1`/`?id=2`. Passive detectors reuse stored `Observation` objects and cost zero requests.

**D-10 Primary OWASP and CWE mapping.**
Each finding stores one primary OWASP id (taxonomy table is the only source). Path traversal and CORS map to A01:2025; all cookie flags (including SameSite) map to A02:2025; session fixation A07; error leak A10. Security-header CWE is CWE-693, which is an addition not in the proposal's CWE list. Cookie CWE follows the flag via `COOKIE_CWE_BY_FLAG`.

**D-11 CVSS policy.**
Only confirmed findings get CVSS, and only from the vector table in `taxonomy.py`. Policy observations get `PolicyRating` and no score. Forced browsing reuses the IDOR vector. Tests compare against `tests/data/cvss31_golden.json` (2,592 vectors generated from the `cvss` PyPI package and cross-checked against the proposal's formula with 0 mismatches). The scanner must implement CVSS itself and must not import `cvss`.

**D-12 Confidence tiers and what counts as a "finding".**
Precision and recall count `confirmed_behavior` and `confirmed_unsafe_context` only. `policy_observation` is measured separately (policy_tp/fp/fn). `probable` and `inconclusive` are kept in the JSON for audit, never scored, never patched, never counted in precision. On the hardened twin, a confirmed finding is a false positive; any policy observation is also a false positive because v1 fixes all 28 rows.

## Safety and engineering decisions

**D-13 Transport never raises for network or scope problems.**
`Transport.send()` returns an `HttpResult` with `error` set. It raises only `ScanAborted`. Detectors treat `not result.ok` as inconclusive. Bodies are read with a hard cap (`max_response_bytes`); `Accept-Encoding: identity` is sent; any other `Content-Encoding` yields `UNSUPPORTED_ENCODING` (no decompression, so no zip bombs).

**D-14 Memory and CPU bounds.**
`Observation.body_head` is at most 64 KiB and the ring holds at most 500 observations. `difflib.SequenceMatcher` is quadratic, so similarity compares token lists truncated to 4,000 tokens with `autojunk=False` and a `real_quick_ratio` prefilter.

**D-15 Inert probes only.**
XSS probes are unique custom tags/attributes (`qx7...`), never `<script>` or event handlers. External redirect and CORS sentinels use `https://flaskproof-sentinel.invalid`, never a real domain. Command echo uses only `echo` tokens against a declared endpoint. The Werkzeug console is detected by markers and the PIN is never entered. No probe ever contains `rm`, `sleep`, `ping`, `wget`, `curl`, `nc`, or a URL that could be fetched.

**D-16 The lab never runs a real shell.**
The vulnerable "command" endpoint uses a tiny simulated interpreter in `lab/sinks.py` that understands `echo` and the separators `;`, `&&`, `||`, `|`, newline. The repo-wide rule "no `shell=True`, no `os.system`" therefore has zero exceptions.

**D-17 Lab design: one codebase, two control sets.**
`lab/controls.py` defines a frozen `Controls` dataclass (`vulnerable()` and `hardened()` constructors). Every route reads `controls.<flag>`; both twins share routes, templates and seed data. Sessions are server-side (`lab_sid` cookie) so session fixation is realistic. `POST /__lab__/reset` restores seed data and is listed in the profile as the reset endpoint. Guestbook POST uses post/redirect/get so the reflected-XSS detector never sees stored content.

**D-18 Mutation policy.**
Crawler is GET-only. POST is sent only to `TargetProfile.mutations` entries, and only if the entry is `idempotent` or `TargetProfile.reset` exists (the reset is called after each trial). Paths matching `DESTRUCTIVE_PATH_PATTERN` are never requested unless a profile rule names them exactly.

**D-19 Report safety.**
Target-controlled strings can poison reports. ReportLab `Paragraph` parses mini-HTML, so every target-derived string is passed through `report/sanitize.py` (strip control chars, truncate, XML-escape) or rendered in `Preformatted`. Evidence excerpts are at most 300 chars. PDF is built with `invariant=1` so identical input gives identical bytes. JSON uses `dumps_pretty` (sorted keys). Clocks are injected.

**D-20 Secrets.**
Fields holding secrets use `secret_field()` (not in repr, not serialized). `SecretRedactor.register_secret()` is called for every password, cookie value and CSRF token as soon as it is loaded or seen. `auth.json` is written `0600` best-effort (no-op on Windows; the permission test is skipped there). `.env` and `auth.json` are git-ignored; `detect-secrets` baseline is committed.

**D-21 Dependencies.**
Runtime: Python 3.11+, standard library, `html5lib`, `beautifulsoup4`, `reportlab`. Lab: `flask`. Dev: `pytest`, `ruff`, `mypy`, `detect-secrets`. Accessory (subprocess only, never imported): `semgrep`, `bandit`, `pip-audit`. Not allowed anywhere: `requests`, `httpx`, `aiohttp`, `lxml`, `selenium`, `playwright`, `python-dotenv`, `cvss`, `sqlmap`. `.env` parsing and CVSS are written in-house.

**D-22 Virtual-patch design.**
Numeric parameters (baseline value is digits) get an `ALLOW_PATTERN` rule (`^[0-9]{1,18}$`). Text parameters get `BLOCK_PATTERN` rules for quote-boolean, comment, union-select, markup and traversal sequences, so a lone `'` on a text parameter is expected to yield PARTIAL. That is an honest limitation, shown in the report, not a bug. Values are decoded at most `max_decode_rounds` (2) times; if still changing, the rule blocks (`fail_closed`). Blocked requests return a fixed 403 body that never echoes input. Class coverage: injection family, traversal, redirect, command, CSRF (same-origin check), CORS, headers, cookies, debug path, generic 500 body.

**D-23 Determinism.**
All randomness and time come through `Clock` and `CanaryFactory`. Iteration order is sorted (endpoints by key, parameters by name, templates by fixed list order). Dictionaries are never iterated unordered when producing findings.

**D-24 Block-marker narrowed.**
The lab's `base.html` nav renders a link whose visible text is "Blocked". That text matched the bare
`blocked` substring in the WAF-body marker used by the SQLi, reflected-XSS and oracle signatures, so every
probe response looked blocked and nothing confirmed. The marker is now an anchored phrase
(`blocked by|request blocked|...`) that cannot match normal page text. Effect, measured: recall
0.29 -> 0.9524; no threshold was changed.

**D-25 Content-only similarity.**
`normalize_text` strips `<nav>`, `<script>` and `<style>` before similarity is computed so site chrome no
longer inflates differential comparisons. With the nav present, the boolean-SQLi `sim(false, base)` measured
0.942, above the 0.80 ceiling; after stripping it measured 0.740. Boolean detection could not fire before
this and fires correctly afterwards.

**D-26 The lab reset preserves sessions.**
`POST /__lab__/reset` used to clear the server session store. That invalidated the scanner's login between
CSRF trials and cascaded into IDOR, forced-browsing and CORS failures. It now re-seeds data only and keeps
sessions. Recall 0.29 -> 0.9524; the access/config families stopped failing.

**D-27 CORS degrades instead of raising on budget.**
`cors._select_candidates` raised `PhaseBudgetExhausted` when it met an unwarmed baseline, hiding the
remaining access/config detectors. The exception is now caught and the detector degrades to a note for that
candidate. Together with D-24..D-26 this raised recall from 0.29 to 0.9524 (20 of 21 confirmed rows; GT-04
remains as the payload gap noted in README).

## Working assumptions

**A-02 Windows.** Target machines are likely Windows. Rules: `pathlib`, `encoding="utf-8"`, `newline="\n"` when writing, no `fcntl`/`signal.SIGALRM`, all helper scripts are `python -m ...` not bash, permission checks skipped on `os.name == "nt"`.

**A-05 ZAP.** A ZAP baseline is run by hand (Docker or desktop) against the lab and exported as JSON. The repo only parses that JSON offline.

**A-06 Manifest freeze.** The manifest is frozen at `version: "1"` (`python -m scripts.freeze_manifest`). Any later edit fails `test_manifest.py` until the change is consciously re-frozen and recorded here.
