# DEMO.md - 10-minute live demo and fallback

Never improvise live coding. Rehearse the full run twice on the demo machine; keep the lab frozen and the run pre-warmed.

## Preparation (30 minutes before)
1. `git status` clean; `python -m scripts.check` passes.
2. Start the vulnerable lab in terminal A: `python -m lab.run --profile vulnerable`. Note the URL, `profile.json` and `auth.json` paths.
3. Pre-run the whole flow once into `reports/out/demo/` (scan, report, retest, report with retest) and keep `report.pdf`, `report.json` and `retest_results.json` open in a viewer.
4. Record a screen video of the complete flow and keep it with the cached JSON and PDF on a USB stick, outside the repository.
5. Confirm the tree is clean and no generated or secret file is tracked: `git status` shows nothing staged or untracked, and `git ls-files` contains no `.env`, `auth.json`, `raw_evidence/`, `reports/private/`, database, log or cache entry.
6. Close anything that shows `.env`, `auth.json` or cookies. Never show those files on screen.

## Commands to paste, never type
```
python -m flaskproof scan --target http://127.0.0.1:PORT --profile PROFILE_JSON --auth-file AUTH_JSON \
  --authenticated --accessory --source-dir lab --out reports/out/demo
python -m flaskproof.commands.report --scan-result reports/out/demo/scan_result.json \
  --accessory reports/out/demo/accessory_results.json --out reports/out/demo
python -m flaskproof.commands.retest --scan-result reports/out/demo/scan_result.json \
  --twin vulnerable --out reports/out/demo
python -m flaskproof.commands.report --scan-result reports/out/demo/scan_result.json \
  --retest reports/out/demo/retest_results.json --out reports/out/demo
python -m flaskproof scan --target http://example.invalid --profile PROFILE_JSON --out reports/out/negative
```
A full scan takes about 2.5 minutes and roughly 750 requests. `python -m flaskproof evaluate --out reports/private/eval --runs 10` takes about 30 minutes, so never run it live: show the `evaluation_report.json` produced during rehearsal.

## Script
| Time | Step | Commands and what to say |
|---|---|---|
| 0:00-1:00 | Problem and architecture | one slide: local-only DAST plus verifier; data flow crawl, probe, score, report, defend, evaluate |
| 1:00-3:00 | Scan the vulnerable lab | the prepared `python -m flaskproof scan --target http://127.0.0.1:PORT --profile PROFILE_JSON --auth-file AUTH_JSON --authenticated --accessory --source-dir lab --out reports/out/demo`; point at the scope log, the request budget (751 of 1000) and the denial counters |
| 3:00-5:00 | Evidence and confidence tiers | open `reports/out/demo/scan_result.json`: show the confirmed open redirect on `/goto?url` and the confirmed path traversal on `/files?name` with baseline, control and canary evidence; show one `policy_observation` (missing `content-security-policy`, no CVSS, policy rating only); explain the tiers; note the one remaining gap (GT-04) as documented in README Results |
| 5:00-6:30 | PDF report | `python -m flaskproof.commands.report --scan-result reports/out/demo/scan_result.json --accessory reports/out/demo/accessory_results.json --out reports/out/demo`; open `report.pdf`: CVSS vectors, Flask remediation snippets, coverage matrix, the labelled accessory section |
| 6:30-8:00 | Fix and virtual patch | `python -m flaskproof.commands.retest --scan-result reports/out/demo/scan_result.json --twin vulnerable --out reports/out/demo`; show `ruleset.json`, the variant attacks, the benign checks and the resolved/remaining/introduced diff; state the retest limitation (`MITIGATED_FOR_TESTED_CASES` is the ceiling) |
| 8:00-9:00 | Hardened twin | `python -m lab.run --profile hardened`, scan it, show zero confirmed findings and zero policy false positives; quote only the measured numbers from README Results |
| 9:00-10:00 | Scope-escape negative test and limits | `python -m flaskproof scan --target http://example.invalid --profile PROFILE_JSON --out reports/out/negative` exits 3 before any request is sent and writes nothing; show `tests/integration/test_negative_scope.py` for the hostile-redirect case; end with the hard limits and the ethics statement |

## Fallback
If anything fails: stop, say what failed, play the pre-recorded video and open the cached `report.pdf` and `report.json` from the last successful frozen run. Do not debug live.

## Questions to be ready for
Every number quoted must come from the Results section of `README.md`.
