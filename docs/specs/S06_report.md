# S06 - report/

Package `src/flaskproof/report/`. Imports: `contracts`, `core`. Third-party allowed: `reportlab` (only here). Read `SECURITY_POLICY.md` sections 6, 7, 11.

## Files and API
| File | API |
|---|---|
| `sanitize.py` | `clean_text(text: str, limit: int) -> str` (drop control chars except `\n`, replace non-Latin-1 with `?`, collapse runs of blank lines, truncate with `...`), `escape_markup(text) -> str` (`xml.sax.saxutils.escape` including quotes) |
| `remediation.py` | `RemediationLibrary`: `get(remediation_id) -> RemediationSnippet`, `for_findings(findings) -> tuple[RemediationSnippet, ...]` (unique, sorted by id) |
| `remediation_data_injection.py` | `SNIPPETS: tuple[RemediationSnippet, ...]` for the injection ids |
| `remediation_data_access.py` | `SNIPPETS` for access/config ids |
| `builder.py` | `build_report(scan: ScanResult, *, retests: Sequence[RetestResult] = (), accessory: AccessorySection \| None = None, coverage: Sequence[CoverageRow] = COVERAGE_MATRIX, tool: ToolInfo = ToolInfo()) -> ScanReport` |
| `json_export.py` | `write_report_json(report, path)`, `read_report_json(path) -> ScanReport` |
| `pdf_sections.py` | section builders returning ReportLab flowables from a `ScanReport` |
| `pdf_export.py` | `write_report_pdf(report, path)` |

## Remediation library
Exactly the 14 ids in `contracts.taxonomy.REMEDIATION_IDS`; `RemediationLibrary` raises `KeyError` on an unknown id, and a test asserts the library covers every id referenced by `CLASS_TAXONOMY`. Each snippet: title, 2-3 sentence explanation, `vulnerable_snippet` and `fixed_snippet` in Flask/Jinja/sqlite3 style (each <= 12 lines), and `references` (OWASP cheat-sheet and CWE page titles as plain strings, no live link is fetched). Content per id:
- `flask_sqli_parameterize`: `cursor.execute("... WHERE id = ?", (item_id,))` plus integer conversion with `request.args.get("id", type=int)`.
- `flask_xss_autoescape`: remove `|safe`, quote attributes, keep autoescape on, optional `markupsafe.escape`.
- `flask_redirect_allowlist`: accept only relative paths or a same-host allowlist via `urllib.parse.urlsplit`.
- `flask_traversal_safe_join`: `werkzeug.utils.safe_join`, resolve and compare to base directory.
- `flask_command_no_shell`: `subprocess.run([...], shell=False)` with strict validation, or avoid commands.
- `flask_csrf_protect`: session-bound random token with `secrets.token_urlsafe` and `hmac.compare_digest` (Flask-WTF `CSRFProtect` shown as the common alternative).
- `flask_idor_ownership_check`: query by `(id, owner_id)` and return 404 on mismatch.
- `flask_forced_browse_role_check`: role decorator returning 403.
- `flask_session_rotate`: issue a new session id at login, drop the old one.
- `flask_security_headers`: `after_request` setting CSP, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy`.
- `flask_cookie_flags`: `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE`, `SESSION_COOKIE_SECURE` and `set_cookie(... httponly=True, samesite="Lax")`.
- `flask_cors_allowlist`: fixed origin allowlist, never reflect `Origin` with credentials.
- `flask_debug_disable`: `app.run(debug=False)`, environment-driven config, never expose the debugger.
- `flask_error_handler`: `@app.errorhandler(Exception)` returning a generic body and logging server-side.
Snippets contain no real secrets, no hard-coded passwords, and must themselves pass the repo's ruff `S` rules when pasted.

## build_report
1. Findings: keep all tiers in JSON; sort by (severity rank desc where CVSS present, policy findings next, probable, inconclusive), then class value, path, param. Do not drop `PROBABLE`/`INCONCLUSIVE`.
2. `remediations = RemediationLibrary().for_findings(confirmed + policy)`.
3. `coverage` is passed in by the caller (`commands/report.py` computes it with `scoring.mapping.build_coverage`); `report` never imports `scoring` (layer rule). Default is the unmodified `COVERAGE_MATRIX`.
4. `scope_denials` capped at 200 entries (first 200 in time order); the count stays in `stats`.
5. Disclaimers: `DISCLAIMERS` constant, unchanged.

## JSON
`dumps_pretty(report)` only. Reading validates through `loads_into(ScanReport, text)`; unknown fields rejected. Output is byte-identical for identical input.

## PDF (offline, ReportLab built-ins only)
- `SimpleDocTemplate(path, pagesize=A4, invariant=1, title="FlaskProof security report", author="FlaskProof")`; fonts Helvetica and Courier; no images fetched, no network, no external fonts.
- Sections in order: cover (target origin, scan id, times, status, limits, tool version) -> ethics statement -> executive summary (counts by confidence tier and by severity; status note if `COMPLETED_WITH_LIMITS`) -> OWASP 2025 coverage matrix (10 rows, Detected/Guided/Out and reason) -> confirmed findings (one block each: title, class, CWE, OWASP, `METHOD path param`, confidence, CVSS vector/base/severity + assumptions, redacted evidence excerpt in `Preformatted`, remediation before/after in `Preformatted`, mitigation status if retested) -> policy observations (policy rating, no CVSS) -> probable/inconclusive counts only -> virtual-patch retest table with the limitation sentence in bold on every row group -> scope log summary (counts by `ScopeCode`, first 10 denials) -> accessory section (own heading, label text, never merged into counts) -> disclaimers.
- Every target-derived string goes through `clean_text` then either `escape_markup` for `Paragraph` or `Preformatted` (which does not parse markup). A test feeds `<b>`, `</para>`, `&amp;`, `<img src=x>`, NUL and 10,000-character values and asserts the PDF builds and the text appears literally.
- Long lines in `Preformatted` are wrapped at 90 chars by the builder before rendering.

## Tests
`tests/report/`: `test_sanitize.py`, `test_remediation.py` (14 ids, size limits, no secrets), `test_builder.py` (ordering, tiers preserved, caps), `test_json_export.py` (round-trip, deterministic bytes, `class` key, no secret strings), `test_pdf_export.py` (builds, byte-identical twice with a fixed report, page text via `pypdf`-free check: assert expected ASCII strings exist in the content streams is not reliable, so check file size > 5 KB, starts with `%PDF-`, and that building with hostile strings does not raise), `test_report_redaction.py` (registered secret values never appear in the JSON text or in the PDF bytes; PDF is built uncompressed in tests by setting `rl_config.pageCompression = 0` so ASCII search works).
