# FlaskProof

Local-only, evidence-based web vulnerability scanner for authorized Flask labs, with a virtual-patch verifier. It maps findings to OWASP Top 10:2025, scores them with an in-house CVSS v3.1 base engine, and produces an offline PDF and a redacted JSON report.

**Safety statement.** FlaskProof only talks to literal `127.0.0.1` or `::1`. It never resolves DNS, never crawls with anything but GET, sends only inert probes, never enters a debugger PIN and never exploits a finding. Request limits are ceilings that configuration can lower but never raise. Use it only on the bundled lab or systems you own. A virtual patch is a mitigation for the tested cases, not a fix.

## Setup
```
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -e ".[lab,dev]"
cp .env.example .env               # leave values empty; the lab generates per-run secrets
python -m scripts.check
```
Runtime dependencies are only `html5lib`, `beautifulsoup4` and `reportlab`; Flask is needed for the lab. Optional accessory tools (`semgrep`, `bandit`, `pip-audit`) come from `requirements-accessory.txt` and are only ever run as subprocesses, never imported.

## 1. Run the lab
```
python -m lab.run --profile vulnerable              # terminal A
python -m lab.run --profile hardened                # terminal B, the fixed twin
python -m lab.run --profile vulnerable --port 5000  # fixed port instead of an ephemeral one
```
The launcher prints the three values a scan needs: the target URL, the `profile.json` path (operator knowledge: accounts, mutation allowlist, ownership map) and the `auth.json` path (per-run synthetic credentials). Never print, commit or screenshot `auth.json`; it is git-ignored and written `0600` where the platform supports it. Stop a twin with Ctrl-C.

## 2. Run a scan
```
python -m flaskproof scan \
  --target http://127.0.0.1:PORT \
  --profile PROFILE_JSON \
  --auth-file AUTH_JSON \
  --authenticated \
  --out reports/out/demo
```
| Flag | Effect |
|---|---|
| `--authenticated` | log in with the profile accounts (needs `--auth-file`) |
| `--include-stretch` | also run the stretch detectors (`command_echo`, `xss_stored`) |
| `--detectors a,b` | run only the named detectors |
| `--max-depth/--max-urls/--max-requests/--rps/--timeout` | lower a limit (never raises it above `HARD_LIMITS`) |
| `--accessory --source-dir DIR` | also run bandit/semgrep/pip-audit over `DIR` and write `accessory_results.json` |
| `--ca-file FILE` | required for an `https` target; verification is never disabled |
| `--raw-evidence` | write unredacted excerpts to git-ignored `raw_evidence/` |

A non-loopback `--target` is rejected before any request is sent (exit code 3). Exit codes are `ExitCode` in `src/flaskproof/contracts/enums.py`. Output: `reports/out/demo/scan_result.json`.

## 3. Build the report
```
python -m flaskproof.commands.report --scan-result reports/out/demo/scan_result.json --out reports/out/demo
```
Output: `report.json` (redacted, sorted keys) and `report.pdf` (offline, byte-identical for identical input). Add `--accessory reports/out/demo/accessory_results.json` to include the accessory section.

## 4. Retest against a virtual patch
```
python -m flaskproof.commands.retest --scan-result reports/out/demo/scan_result.json --twin vulnerable --out reports/out/demo
python -m flaskproof.commands.report --scan-result reports/out/demo/scan_result.json --retest reports/out/demo/retest_results.json --out reports/out/demo
```
`retest` starts two lab copies (unpatched and patched), replays the original attack plus variants and benign traffic, writes `ruleset.json` and `retest_results.json`, and prints the resolved/remaining/introduced diff. The best status it can report is `MITIGATED_FOR_TESTED_CASES`.

## 5. Evaluate against the frozen manifest
```
python -m flaskproof evaluate --out reports/private/eval --runs 10
python -m flaskproof evaluate --out reports/private/eval --runs 10 --zap-json zap_baseline.json
```
Writes `evaluation_report.json` with precision, recall, hardened-twin false positives, runtime, request counts and the reproducibility check over `--runs` identical scans. Ten runs take roughly 30 minutes (12 scans of about 140-150 s each).

## Command map
| Purpose | Command | Registered subcommand |
|---|---|---|
| Scan | `python -m flaskproof scan ...` | yes |
| Report | `python -m flaskproof.commands.report ...` | no, module entry point |
| Retest | `python -m flaskproof.commands.retest ...` | no, module entry point |
| Evaluate | `python -m flaskproof evaluate ...` | yes |
| Lab twin | `python -m lab.run --profile ...` | n/a |
| Check | `python -m scripts.check` | n/a |

## Accessory tools (optional, excluded from all metrics)
```
pip install -r requirements-accessory.txt
python -m flaskproof scan --target http://127.0.0.1:PORT --profile PROFILE_JSON --auth-file AUTH_JSON \
  --authenticated --accessory --source-dir lab --out reports/out/demo
```
`--source-dir` must be a directory inside the repository; anything else is refused with a note. Each tool runs as an argument list with `shell=False`, a 120 s timeout and a 1 MB output cap. Semgrep uses only the local rule file `src/flaskproof/accessory/rules/flask_basic.yml` (six Flask rules, never `--config auto`). A missing tool, a timeout or unusable output produces a note in `AccessorySection.tools_run`; the scan still succeeds. Accessory results are `AccessoryFinding` values in their own labelled report section and can never enter precision, recall, CVSS or the hardened-twin check.

## Repository map
| Path | Purpose |
|---|---|
| `src/flaskproof/contracts/` | frozen shared dataclasses and enums |
| `src/flaskproof/core/` | URL canonicalisation, scope guard, budget, transport, redaction |
| `src/flaskproof/crawler/`, `oracle/` | surface discovery, baselines and similarity |
| `src/flaskproof/detectors/` | one file per vulnerability class |
| `src/flaskproof/scoring/` | CVSS v3.1 and class metadata assignment |
| `src/flaskproof/pipeline/`, `commands/`, `cli.py` | scan runner and CLI |
| `src/flaskproof/report/`, `defense/` | PDF and JSON reports, virtual patches and re-test |
| `src/flaskproof/accessory/` | subprocess wrappers and JSON parsers for bandit/semgrep/pip-audit |
| `src/flaskproof/evaluation/` | ground-truth matching, metrics, reproducibility |
| `lab/` | vulnerable Flask lab, hardened twin, frozen ground-truth manifest |
| `scripts/` | check runner, manifest freeze, CVSS golden generator |
| `docs/specs/` | per-module design specs |
| `tests/` | mirrors `src/`; `tests/data/` holds fixtures |

## Quality checks
`python -m scripts.check` runs `ruff check .`, `mypy src lab` and the full `pytest` suite, including the architecture rules (file size, banned imports, import layers, no placeholders). The same commands run in CI.

## Documents
`DECISIONS.md`, `ARCHITECTURE.md`, `SECURITY_POLICY.md`, `SECURITY.md`, `EVALUATION.md`, `CONVENTIONS.md`, `docs/DEMO.md`.

## Results

Measured against the frozen 28-row ground-truth manifest (`lab/manifest/ground_truth_v1.json`), vulnerable
twin vs hardened twin, with the vulnerable-twin scan repeated 10 times for reliability:

| Metric | Target | Measured |
|---|---|---|
| Precision (confirmed findings) | >= 0.95 | 1.0000 (20 TP, 0 FP) |
| Recall (included manifest rows) | >= 0.85 | 0.9524 (20 TP, 1 FN) |
| Confirmed false positives on the hardened twin | 0 | 0 |
| Policy false positives on the hardened twin | 0 | 0 |
| Full-scan runtime | <= 300 s | 146.14 s |
| Requests per full scan | <= 1000 | 735 |
| Reproducibility (identical confirmed fingerprint sets) | 10/10 | 10/10, 1 distinct set |
| Manifest SHA-256 | frozen | `a526c737dc41f19ea2343c55799cce014484aa9c2d85842c9d3d1fd2e82710f2` |

The one missed row is **GT-04** (boolean SQLi on `POST /users/lookup`): the form's `username` field has
an empty default, so the `AND`-based true/false payloads cannot produce a measurable difference on an
empty text field. Closing it needs an `OR`-tautology payload or a non-empty default. Stretch rows GT-10
(stored XSS) and GT-15 (command echo) are excluded from the recall denominator unless `--include-stretch`
is used.

## Known limits
Findings are labelled by confidence tier; policy-tier results (headers, cookie flags, error leaks) carry a rating, not a CVSS score. Precision and recall are measured only against the frozen lab manifest and are not claims about other applications. Time-based SQLi and session expiry are guided checks. `report` and `retest` are module entry points, not registered `flaskproof` subcommands. Scanners cannot prove the absence of vulnerabilities.
