# S10 - pipeline/, commands/, evaluation/

Imports follow the layer table in ARCHITECTURE section 3.

## pipeline/ (`src/flaskproof/pipeline/`)
| File | API |
|---|---|
| `selection.py` | `DetectorPlan(param, profile, passive)`; `build_plan(config) -> DetectorPlan` using `detectors.registry.select_detectors` |
| `runner.py` | `ScanRunner(config, profile, credentials, *, clock, canaries, transport=None)`; `run() -> ScanResult` |
| `persistence.py` | `write_scan_result(result, directory) -> Path`, `read_scan_result(path) -> ScanResult` (file name `SCAN_RESULT_FILE`) |

`ScanRunner.run()` implements ARCHITECTURE section 4:
1. `scan_id = f"scan-{clock.now_iso()}-{canaries.new_canary()}"` with `:` replaced by `-`.
2. Build redactor (register all passwords), `ScopeGuard`, `BudgetTracker`, `TokenBucket`, `CookieJar`, `GuardedTransport`, `ScanOracle`, `SessionManager`, `DetectorContext`.
3. Crawl anonymous; if `config.authenticated` and credentials exist, log in each profile role and crawl again; merge into one `SurfaceMap` (role is part of `Endpoint.key`).
4. Param detectors: for each endpoint (sorted by key) and parameter (sorted by name) run every `ParamDetector` whose `applies_to` is true. Skip `sqli_boolean` for an (endpoint key, param) already confirmed by `sqli_error`. Skip an endpoint whose baseline is `None` or unstable for differential detectors (the detector returns nothing; the runner adds one note per endpoint).
5. Profile detectors in registry order, then stored XSS last; then passive detectors over `oracle.observations()`.
6. Catch `PhaseBudgetExhausted` per detector (mark `limits_hit`), `WallClockExceeded` (stop all, `limits_hit`), `ScanAborted` (stop, set status, still return partial results). Catch any other `Exception` per detector, append `"detector <id> failed: <ExceptionType>"` to notes.
7. Deduplicate by fingerprint keeping the highest-ranked confidence (`CONFIRMED_* > POLICY_OBSERVATION > PROBABLE > INCONCLUSIVE`); sort by `(finding_class.value, path, param, sink)`; `scoring.assign.assign_scores`.
8. Build `ScanStats` (`requests_by_phase` from the budget, `scope_denials` count), status per ARCHITECTURE section 4, return `ScanResult` including `scope_denials` from the transport.

## commands/ (`src/flaskproof/commands/`), `cli.py`, `__main__.py`
`cli.main(argv: Sequence[str] | None = None) -> int` uses `argparse` with subcommands, returns `ExitCode` values and never calls `sys.exit` inside commands. Only `commands/` and `cli.py` print (via `core.logs.emit`).
| Command | Flags | Behavior |
|---|---|---|
| `scan` | `--target URL` (required), `--profile FILE`, `--auth-file FILE`, `--out DIR`, `--authenticated`, `--include-stretch`, `--detectors a,b`, `--max-depth N`, `--max-urls N`, `--max-requests N`, `--rps X`, `--timeout S`, `--accessory`, `--source-dir DIR`, `--ca-file FILE`, `--raw-evidence` | clamp limits to `HARD_LIMITS`, run scan, write `scan_result.json`; with `--accessory` also `accessory_results.json`; print summary line; exit 0, 3 on scope failure, 4 on transport abort |
| `report` | `--scan-result FILE`, `--retest FILE`, `--accessory FILE`, `--out DIR` | build `ScanReport`, write `report.json` and `report.pdf` |
| `retest` | `--scan-result FILE`, `--twin vulnerable`, `--out DIR` | generate `ruleset.json`, start unpatched and patched labs via `lab.launcher`, run cases, re-scan patched twin, write `retest_results.json`, print the regression diff |
| `evaluate` | `--out DIR`, `--runs N` (default 10), `--include-stretch`, `--zap-json FILE`, `--skip-repro` | run vulnerable and hardened scans via the launcher, metrics, repro, ZAP compare, write `evaluation_report.json`, exit 5 if any criterion fails |
| `lab` | `--twin vulnerable\|hardened`, `--port N` | start the lab for manual use and demos, print URL and file paths, run until Ctrl+C |
`commands/` may import `lab` lazily inside functions (`importlib.import_module("lab.launcher")`). CLI flags may only lower limits.

## evaluation/ (`src/flaskproof/evaluation/`)
| File | API |
|---|---|
| `manifest_io.py` | `load_manifest(path) -> GroundTruthManifest`, `manifest_sha256(path) -> str` |
| `matcher.py` | `MatchResult(tp_pairs, fp, fn, bonus, excluded)`; `match(result: ScanResult, manifest, *, include_stretch: bool) -> MatchResult` (policy and confirmed handled separately, algorithm in EVALUATION section 3) |
| `metrics.py` | `compute_run_metrics(result, match, *, run_index, target_name) -> RunMetrics` |
| `repro.py` | `check_reproducibility(launcher, scan_fn, runs, config_factory) -> ReproducibilityResult` |
| `zap_compare.py` | `compare_zap(zap_json: Path, result: ScanResult, manifest) -> ZapComparison` |
| `criteria.py` | `evaluate_criteria(vuln, hard, repro, hardware_note) -> tuple[CriterionResult, ...]` using the constants in `contracts.evaluation` |
| `harness.py` | `run_evaluation(launcher, scan_fn, manifest_path, *, include_stretch, runs, zap_json, hardware_note) -> EvaluationReport` |
Everything injectable: the harness never imports `lab` or the pipeline; `commands/evaluate.py` passes `LabLauncher`, `ScanRunner`-based `scan_fn`, and a config factory. The hardened-twin result is evaluated with "everything is a false positive" (EVALUATION section 3.6).

## Tests
`tests/pipeline/test_runner.py` (fake detectors + stub server: ordering, dedupe, skip boolean after error, budget exhaustion status, detector exception noted, abort returns partial), `tests/commands/test_cli.py` (argument parsing, limit clamping, exit codes, scope failure exit 3), `tests/evaluation/` (`test_matcher.py` truth tables for TP/FP/FN/bonus/excluded/stretch handling and the cookie-sink collision, `test_metrics.py`, `test_repro.py` with a deterministic and a flaky fake scan_fn, `test_zap_compare.py` with a fixture JSON in `tests/data/zap_sample.json`, `test_criteria.py`, `test_harness.py` with fakes). Integration (needs lab): `tests/integration/test_full_scan.py`.
