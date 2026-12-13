# S05 - scoring/

Package `src/flaskproof/scoring/`. Imports: `contracts` only. It needs nothing but contracts.

## Files and API
| File | API |
|---|---|
| `cvss31.py` | `CvssMetrics` (private-style frozen dataclass allowed here), `parse_vector(vector: str) -> CvssMetrics`, `format_vector(m) -> str`, `roundup(x: float) -> float`, `base_score(m) -> float`, `severity(score: float) -> Severity` |
| `assign.py` | `assign_scores(findings: Sequence[Finding]) -> tuple[Finding, ...]` |
| `mapping.py` | `cwe_for(finding_class, sink) -> str`, `build_coverage(enabled_detectors, findings) -> tuple[CoverageRow, ...]` |

## CVSS v3.1 base score (write from scratch; do not import `cvss`)
Weights: AV N 0.85 / A 0.62 / L 0.55 / P 0.2; AC L 0.77 / H 0.44; PR (scope U) N 0.85 / L 0.62 / H 0.27, (scope C) N 0.85 / L 0.68 / H 0.5; UI N 0.85 / R 0.62; C, I, A: H 0.56 / L 0.22 / N 0.
```
iss = 1 - (1-C)*(1-I)*(1-A)
impact = 6.42*iss                                  if S == U
impact = 7.52*(iss-0.029) - 3.25*(iss-0.02)**15    if S == C
exploitability = 8.22 * AV * AC * PR * UI
if impact <= 0: base = 0.0
elif S == U: base = roundup(min(impact + exploitability, 10))
else:        base = roundup(min(1.08*(impact + exploitability), 10))
roundup(x): i = round(x * 100000); return i/100000.0 if i % 10000 == 0 else (floor(i/10000)+1)/10.0
```
Severity: 0.0 None; 0.1-3.9 Low; 4.0-6.9 Medium; 7.0-8.9 High; 9.0-10.0 Critical.
`parse_vector` is strict: prefix `CVSS:3.1/`, then exactly `AV, AC, PR, UI, S, C, I, A` in that order, each once, values within the allowed letter sets, no temporal/environmental metrics, no lowercase, no trailing slash; raise `ValueError` otherwise.
`format_vector(parse_vector(v)) == v` for every valid vector.

## assign_scores
For each finding, using `CLASS_TAXONOMY[finding.finding_class]`:
- `confidence in CONFIRMED_TIERS` and `cvss_vector` not None: `cvss = CvssResult(vector="CVSS:3.1/" + info.cvss_vector, base=base_score(...), severity=..., assumptions=info.cvss_assumptions)`; `policy_rating = None`.
- `POLICY_OBSERVATION`: `cvss = None`, `policy_rating = info.policy_rating`, raised to `MEDIUM` when class is `COOKIE_FLAG` and sink is `httponly`.
- `PROBABLE` / `INCONCLUSIVE`: no score, no rating.
Use `dataclasses.replace`. Preserve input order.

## mapping
`cwe_for`: `COOKIE_CWE_BY_FLAG[sink]` for cookie flags, else taxonomy `cwe`.
`build_coverage(enabled_detectors, findings)`: start from `COVERAGE_MATRIX`; for each row, any "detected" item whose detector did not run in this scan (not in `enabled_detectors`) is moved to `guided` with the suffix ` (not run in this scan)`; if a row loses all detected items its level becomes GUIDED. Rows are never removed and keep OWASP order. Use the detector-to-matrix mapping table inside `mapping.py` (private constant: detector id -> matrix item string).

## Tests
`tests/scoring/test_cvss31.py`: load `tests/data/cvss31_golden.json` and assert `base_score(parse_vector(v)) == golden` for all 2,592 vectors; invalid vectors (wrong order, missing metric, lowercase, extra metric, wrong prefix) raise; `roundup` edge cases (`4.000001 -> 4.1`, `4.0 -> 4.0`, floating-point `3.0000000000000004`); severity boundaries (0.0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0). `test_assign.py`: every taxonomy class gets the documented score (7.5, 6.1, 5.3, 4.3, 4.3, 9.8, 9.8, 6.5, 6.5, 4.3, 8.1) or rating; probable/inconclusive untouched; cookie httponly => MEDIUM. `test_mapping.py`: coverage rows shift when a detector is disabled; 10 rows always.
