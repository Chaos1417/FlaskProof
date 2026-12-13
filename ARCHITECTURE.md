# ARCHITECTURE.md

## 1. One-paragraph model
FlaskProof is a deterministic pipeline. A scoped, rate-limited transport feeds a crawler and a differential oracle; detectors turn oracle verdicts into `Finding`s; scoring adds CVSS or a policy rating; the report layer renders JSON/PDF; the defense layer turns confirmed findings into virtual-patch rules, applies them to a lab copy, and re-tests attacks and benign traffic; the evaluation layer scores everything against a frozen ground-truth manifest. Every arrow below is a contract type from `src/flaskproof/contracts/`.

## 2. Data flow
```
ScanConfig + TargetProfile (+ auth.json) ──► ScopeGuard ─┐
                                                          ▼
 Transport.send(HttpRequest) ─► HttpResult ─► ScanOracle ─► BaselineHandle / Observation
        ▲                                         │
        │                                         ▼
  Crawler ──► SurfaceMap(Endpoint, Parameter, Form)
                      │
                      ▼
   Detectors (ParamDetector / ProfileDetector / PassiveDetector)
        each returns tuple[Finding, ...]  (confidence tier, evidence, fingerprint)
                      │
                      ▼
   scoring.assign  ─► Finding.cvss | Finding.policy_rating
                      │
                      ▼
   ScanResult ──► scan_result.json ──► report.builder ─► ScanReport ─► report.json / report.pdf
                      │                         ▲
                      ▼                         │ RetestResult[]
   defense.rulegen ─► VirtualPatchRuleSet ─► middleware on lab copy ─► defense.retest
                      │
                      ▼
   evaluation: ScanResult + GroundTruthManifest ─► RunMetrics ─► EvaluationReport
```

## 3. Import layers (enforced)
```
contracts  ◄── core ◄── crawler, oracle, detectors(core+contracts only)
contracts  ◄── scoring
contracts, core ◄── report, defense, accessory, evaluation
pipeline  = contracts, core, crawler, oracle, detectors, scoring
commands  = everything, and the only place that may import lab/
lab       = contracts + flaskproof.defense.middleware only
```
Consequences: detectors are testable with a fake `Oracle`; the lab never depends on the scanner internals; the scanner never depends on the lab or the answers.

## 4. Scan pipeline (pipeline/runner.py)
1. Load config, clamp limits, load profile and credentials, register secrets with the redactor.
2. Guard the target; abort (exit 3) on failure.
3. Build `GuardedTransport` (rate limit, budget, cookies per role) and `ScanOracle`.
4. Establish sessions for profile accounts (`crawler/auth.py`) when `authenticated`.
5. Crawl anonymous, then each authenticated role (budget phase `crawl`). Produce `SurfaceMap`; store baselines for stable GET endpoints.
6. Run detectors in this fixed order, each inside its budget phase:
   `sqli_error → sqli_boolean → xss_reflected → open_redirect → path_traversal → command_echo* → csrf → idor → forced_browsing → session_fixation → cors → debug_exposure → xss_stored*` then passive: `security_headers, cookie_flags, error_leak` (`*` stretch, only with `include_stretch`).
   Stored XSS runs last and resets lab state after, because it pollutes pages that earlier baselines depend on.
7. Deduplicate by `fingerprint`; keep the strongest confidence; sort by (class, path, param).
8. Score (`scoring.assign`), attach `virtual_patch_id` later (defense stage), build `ScanResult`, write `scan_result.json`.
Status rules: `COMPLETED` if no phase hit a limit; `COMPLETED_WITH_LIMITS` if any phase budget, URL cap or wall clock stopped work; abort statuses per DECISIONS D-08.

## 5. Budget economy
| Budget phase | Requests | Used by |
|---|---|---|
| crawl | 250 | crawler, baselines (2 per stable GET endpoint, shared) |
| sqli | 400 | sqli_error (~6/param), sqli_boolean (<= 24/param worst case) |
| xss | 100 | canary request (1/param) then probe + 2 repeats on reflecting params only |
| injection_other | 80 | redirect, traversal, command echo, stored XSS |
| access_config | 120 | csrf, idor, forced browsing, session, cors, debug, error probes |
| reserve | 50 | retries after a 429, reset calls |
Expected lab usage is about 700-850 of 1000. If a lab design cannot fit, shrink the lab (fewer injectable parameters) or tighten probe economy; never raise limits (D-08).

## 6. Failure semantics
| Situation | Behavior |
|---|---|
| Timeout/connection error on a probe | `HttpResult.error` set; detector returns no finding for that parameter, notes `inconclusive` in `ScanResult.notes` |
| 3 consecutive transport failures | `ScanAborted(ABORTED_TRANSPORT_FAILURE)`; partial results written |
| Phase budget exhausted | phase stops, remaining params skipped, status `COMPLETED_WITH_LIMITS` |
| Unstable baseline (similarity < 0.98) | endpoint skipped by differential detectors; `INCONCLUSIVE` note; passive checks still run |
| Block/WAF marker or status flip on probe | no finding (never counted as vulnerable) |
| Undecodable/oversize body | truncated or `UNSUPPORTED_ENCODING`; oracle returns inconclusive |
| Malformed HTML | parse error caught; endpoint kept without links; never crashes |
| Detector raises unexpected exception | runner catches, records a redacted note, continues with the next detector (the exception is also a test failure) |

## 7. Hostile-target threat model
The lab response is untrusted. Defenses: bounded reads; no decompression; no redirects followed by the library; HTML parsed by `html5lib` with a depth/size cap and caught failures; regexes are anchored and linear (no nested quantifiers); all target text sanitized before reports; evidence excerpts capped; no target-derived file names; canaries unique per run so stale content cannot forge confirmations; probes use controls and repeats so one lucky response cannot confirm.

## 8. File map by module
Authoritative per-file specs: `docs/specs/S00`-`S10`.
