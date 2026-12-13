# S02 - oracle/

Package `src/flaskproof/oracle/`. Imports: `contracts`, `core`. Third-party allowed: `bs4`, `html5lib`. This is the module that makes findings trustworthy.

## Files and API
| File | API |
|---|---|
| `normalize.py` | `normalize_text(text: str) -> str` |
| `similarity.py` | `tokenize(text) -> list[str]`, `similarity(left: str, right: str) -> float` |
| `signatures.py` | `find_db_error(text) -> str \| None`, `find_traceback(text) -> str \| None`, `find_debugger_marker(text) -> str \| None`, `looks_blocked(status: int, text: str) -> bool` |
| `observations.py` | `ObservationRing(max_items=500, head_bytes=65536)`: `record(request, result, endpoint_key) -> Observation`, `items() -> tuple[Observation, ...]` |
| `baseline.py` | `BaselineCache(fetch, similarity_fn, summarize_fn)`: `get(endpoint) -> BaselineHandle \| None` |
| `oracle.py` | `ScanOracle(transport, redactor)` implements `contracts.protocols.Oracle` |

## normalize_text
1. Remove HTML comments.
2. Replace values of hidden inputs whose name looks like a token (`csrf|xsrf|token|nonce`) with `{tok}`.
3. Replace, in this order: UUIDs, ISO-8601 timestamps, `HH:MM:SS` clocks, epoch numbers of 10-13 digits, hex strings of 16+ chars, canaries matching `qx7[0-9a-f]{8}` with `{dyn}` / `{canary}`.
4. Collapse whitespace to single spaces; strip.
Normalization never lowercases (case differences are meaningful for XSS/SQL evidence).

## similarity
`tokenize`: `re.findall(r"<[^>]+>|[^\s<]+", text)` truncated to 4,000 tokens. `similarity(l, r)`: if both normalized strings equal return 1.0; `sm = SequenceMatcher(None, tl, tr, autojunk=False)`; if `sm.real_quick_ratio() < 0.5` return that value; else `sm.ratio()`. Two empty bodies = 1.0; one empty = 0.0.

## ScanOracle
- `fetch(request)`: `transport.send`, then `observations.record(...)` (observation keeps `purpose`), return result.
- `summarize(result)`: `ResponseSummary(status, content-type main type, len(body), digest_text(text), digest_text(normalize_text(text)), truncated)`.
- `similarity(a, b)`: `similarity(normalize_text(a.text), normalize_text(b.text))`.
- `baseline(endpoint)`: cached by `endpoint.key`. GET: two requests (purpose BASELINE, phase from caller's current phase, default CRAWL budget) separated by no delay; `stable = status equal and similarity >= 0.98`. POST: only if a `MutationRule` marks it idempotent; otherwise return `None`. Any transport error => `None`. Cap 150 cached baselines.
- Observations come from every fetch, including crawler requests when the crawler is given the oracle's `fetch`; the runner wires the crawler through `ScanOracle.fetch` so passive detectors see crawl traffic.

## signatures (exact patterns, case-insensitive)
- DB errors (name -> regex): `sqlite` `sqlite3\.(Operational|Programming|Integrity)Error|unrecognized token:|near "[^"]*": syntax error|unterminated quoted string|SQL logic error|no such (column|table):`; `mysql` `You have an error in your SQL syntax|mysql_fetch|MySqlException`; `postgres` `syntax error at or near|psycopg2\.errors|PG::SyntaxError`; `generic` `SQLSTATE\[|ORA-\d{5}|ODBC .* Driver|quoted string not properly terminated`.
- Traceback/path: `Traceback \(most recent call last\)`, `File "[^"\n]+\.py", line \d+`, `[A-Za-z]:\\[^\s<"']+\.py`, `/(?:[\w.-]+/){2,}[\w.-]+\.py`.
- Debugger: `Werkzeug Debugger`, `Interactive Console`, `__debugger__`, `Console Locked`.
- Blocked: status in `{403, 406, 429, 501}` or body contains `(?i)blocked|access denied|forbidden|web application firewall|mod_security|request rejected`.

## Thresholds (all in one place; do not duplicate in detectors)
```
BASELINE_STABLE_MIN = 0.98
BOOLEAN_TRUE_VS_BASE_MIN = 0.95
BOOLEAN_FALSE_VS_BASE_MAX = 0.80
BOOLEAN_TRUE_VS_FALSE_MAX = 0.85
BOOLEAN_REQUIRED_PAIRS = 3
ERROR_REQUIRED_REPEATS = 2
XSS_REQUIRED_REPEATS = 3
```
These constants live in `core/thresholds.py` (a plain module of `Final` constants, specified in S00). Both `oracle/` and `detectors/` import them from there, because the layer rules forbid `detectors -> oracle`. Nothing else may define a threshold.

## Tests
`tests/oracle/`: `test_normalize.py` (dynamic values stripped, meaningful text kept), `test_similarity.py` (identical, near, different, empty, huge 2 MiB input finishes under 2 s), `test_signatures.py` (each signature positive and a decoy negative), `test_observations.py` (ring cap, head cap, purpose kept), `test_baseline.py` (stable, unstable random page, error, POST non-idempotent returns None), `test_oracle.py` (uses stub server).
