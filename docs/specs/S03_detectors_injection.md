# S03 - detectors: framework + injection family

Package `src/flaskproof/detectors/`. Imports: `contracts`, `core`, third-party `bs4`/`html5lib` (XSS confirmation only). Detectors receive everything through `DetectorContext` (`contracts.protocols`). Read `SECURITY_POLICY.md` section 4 (payload table) first.

## Framework files
| File | API |
|---|---|
| `base.py` | `build_finding(ctx, *, finding_class, endpoint_or_target, param, sink, confidence, evidence) -> Finding`; `with_param(endpoint, param, value, *, purpose, phase) -> HttpRequest`; `make_excerpt(ctx, text, anchor, width=EXCERPT_CHARS) -> str` (window around the first occurrence of `anchor`, then `ctx.redactor.redact_text`); `is_candidate_param(param) -> bool` |
| `payloads.py` | the only place payload strings are defined (below) |
| `context.py` | `locate_contexts(html: str, canary: str) -> tuple[str, ...]` |
| `registry.py` | `CORE_DETECTORS`, `STRETCH_DETECTORS` (tuples of detector instances in the fixed order of ARCHITECTURE section 4), `select_detectors(config) -> tuple[...]` honoring `enabled_detectors` and `include_stretch` |

`build_finding`: `fingerprint = compute_fingerprint(...)`, `id = compute_finding_id(scan_id=ctx.scan_id, ...)`, `title/cwe/owasp/remediation_id` from `CLASS_TAXONOMY` (cookie CWE via `COOKIE_CWE_BY_FLAG`), `path` = endpoint path (path template for path-segment params, `*` for site-wide classes), `url` = redacted full URL (no query values for sensitive names), `timestamp = ctx.clock.now_iso()`, `scan_id = ctx.scan_id`, `cvss=None`, `policy_rating=None` (scoring fills them), `virtual_patch_id=None`, `accessory=False`.
`is_candidate_param`: false for `input_type` in `submit, button, file, password, image, reset`, and for hidden params whose lowercase name contains `csrf`, `xsrf`, `token`, `nonce`, `authenticity`.
All detectors: loop in sorted order; check `ctx.budget.exhausted(self.budget_phase)` before every probe sequence and stop (never raise `PhaseBudgetExhausted` upward unless the transport does); treat `not result.ok` as inconclusive; if `looks_blocked`-style status flips between baseline and probe, no finding.

## payloads.py (fixed order, never reorder)
```
SQLI_QUOTES = ("'", '"')
SQLI_BOOLEAN_TEMPLATES = (                     (name, true_template, false_template)
  ("numeric",            "{v} AND 1=1",        "{v} AND 1=2"),
  ("single_quote",       "{v}' AND '1'='1",    "{v}' AND '1'='2"),
  ("double_quote",       '{v}" AND "1"="1',    '{v}" AND "1"="2'),
  ("paren_numeric",      "{v}) AND (1=1",      "{v}) AND (1=2"),
  ("paren_single_quote", "{v}') AND ('1'='1",  "{v}') AND ('1'='2"),
)
```
`{v}` = parameter default value, or `"1"` when empty. SQLi sink string = `"<location>:<name>"` where `<location>` is `query` or `form`. Boolean sink name is the template name. Error-based sink name is `numeric` if the default value is all digits, else `single_quote` if the winning quote was `'`, else `double_quote`. Matching ignores the sink for non-site-wide classes (D-03), so GT-06's manifest sink `paren_numeric` does not need to be inferred.
XSS: tag/attribute name is the canary itself. Breakouts: `html_text` `<{c} data-fp="1">`; `quoted_attr_dq` `{c}" {c}="1`; `quoted_attr_sq` `{c}' {c}='1`; `unquoted_attr` `{c} {c}=1`.
Traversal: depths 1..4; variants in order `plain` (`../`), `nested` (`....//`), `encoded` (`%2e%2e%2f`), `double_encoded` (`%252e%252e%252f`); payload = prefix * depth + `traversal_canary_relpath`.
Command: separators in order `;`, `&&`, `|`, `\n` (as `%0a`), payload `<sep>echo <canary>`.
Redirect: `SENTINEL_REDIRECT_URL`; name hints `url, next, redirect, redirect_to, return, return_to, returnto, target, dest, destination, goto, continue, link, out, redir, to`.
Traversal name hints: `file, filename, name, path, page, doc, document, template, dir, folder, download, f`.

## Detector specs
Common attributes: `detector_id`, `finding_classes`, `budget_phase`. Param detectors implement `applies_to` and `run(ctx, endpoint, param)`.

### sqli_error (SQLI phase, ParamDetector)
`applies_to`: candidate param, endpoint role matches, GET endpoint, or POST endpoint allowed by a `MutationRule`.
1. `h = ctx.oracle.baseline(endpoint)`; stop if `None` or not `h.record.stable`. If `find_db_error` already matches the baseline text, stop (decoy).
2. For quote in `SQLI_QUOTES`: probe value = default + quote (purpose PROBE). Need `find_db_error(probe) is not None`, same signature name absent in baseline, status not blocked. If none hit, try next quote.
3. Repeat the winning probe `ERROR_REQUIRED_REPEATS - 1` more times; all must hit.
4. Confirm `Confidence.CONFIRMED_BEHAVIOR`, sink per rule above. Evidence: `baseline_hash`, probe hashes, excerpt around the signature match, `notes=("signature:<name>",)`.
Max requests per param: baseline (shared, 2) + 2 + 1 repeat.

### sqli_boolean (SQLI phase, ParamDetector)
The runner (S10) never calls this detector for an (endpoint key, param) already confirmed by `sqli_error`. The detector itself needs no knowledge of other findings.
For each template in order: send TRUE and FALSE (purpose PROBE). Pass if all hold: statuses equal baseline status; neither `looks_blocked`; `sim(true, base) >= 0.95`; `sim(false, base) <= 0.80`; `sim(true, false) <= 0.85`; no DB error in either. If pass, require `BOOLEAN_REQUIRED_PAIRS` total passing pairs (initial + 2 repeats). Confirm `CONFIRMED_BEHAVIOR`, sink `<location>:<template>`, `similarity=sim(true, base)`, `metrics=(("sim_true_base", x), ("sim_false_base", y), ("sim_true_false", z))`, stop at the first confirming template. If the pairs pass once but fail a repeat, return `Confidence.PROBABLE` (kept for audit, never scored). Unstable baseline => no finding.

### xss_reflected (XSS phase, ParamDetector)
1. `c = ctx.canaries.new_canary()`; send param value = `c` (purpose PROBE). If `c` not in text: stop (1 request).
2. `contexts = locate_contexts(text, c)`; keep only supported contexts: `html_text, quoted_attr_dq, quoted_attr_sq, unquoted_attr` (script/style/comment/url contexts are Guided: add a note, no finding).
3. For each supported context, `XSS_REQUIRED_REPEATS` rounds, each with a **fresh canary**: send the breakout payload; parse with `BeautifulSoup(text, "html5lib")`; `html_text` passes if `soup.find(c.lower())` exists; attribute contexts pass if any tag has an attribute named `c.lower()`; all rounds must pass.
4. Confirm `CONFIRMED_UNSAFE_CONTEXT`, `Evidence.context = <context name>`, `canary`, sink = context family (`html_text`, `quoted_attr`, `unquoted_attr`). Never evaluate JavaScript.
`locate_contexts`: single left-to-right state machine over the raw HTML (states: data, tag-open, tag-name, before-attr-name, attr-name, attr-value-dq, attr-value-sq, attr-value-unquoted, comment, raw-text for `script`/`style`) that returns one context label per canary occurrence, in order, de-duplicated. Linear time; never raises (return `()` on any error).

### open_redirect (INJECTION_OTHER, ParamDetector)
`applies_to`: GET endpoint and (name in hints or default starts with `/` or `http`). Send sentinel (purpose PROBE, no redirect following, use `ctx.oracle.fetch` once). Confirm if status in `{301,302,303,307,308}` and `urlsplit(Location)` host (absolute or `//host`) equals the sentinel host; repeat once; `CONFIRMED_BEHAVIOR`, sink `location_header`. The sentinel is never requested.

### path_traversal (INJECTION_OTHER, ParamDetector)
Requires `profile.traversal_canary_token` and `traversal_canary_relpath`, else no-op with a note. `applies_to`: name in hints or default contains `.` or `/`. Baseline must not contain the token. Iterate depth 1..4 x variants; first probe whose body contains the token wins; repeat once; `CONFIRMED_BEHAVIOR`, sink `file_read`. Budget: stop after 16 probes per param.

### command_echo (INJECTION_OTHER, ProfileDetector, stretch)
For each `profile.command_endpoints`: canary `c`; for each separator send `<sep>echo c`. Confirm if `text.count(c) > text.count("echo " + c)` (output present beyond reflection), repeat with a new canary; sink `echo`; `CONFIRMED_BEHAVIOR`. Only `echo` is ever sent.

### xss_stored (INJECTION_OTHER, ProfileDetector, stretch)
For each `profile.stored_xss_targets`: login poster and viewer roles; POST (allowlisted) the `html_text` breakout with a fresh canary as `poster_role`; GET `display_path` as `viewer_role`; confirm if `soup.find(c.lower())` exists; repeat once; call `reset` after each trial; `CONFIRMED_UNSAFE_CONTEXT`, finding class `XSS_STORED`, method POST, path = `post_path`, param = `field_name`. Runs last in the pipeline.

## Required tests (every detector)
`tests/detectors/test_<detector>.py` with a fake `Oracle` for logic and the lab twins for integration (integration tests marked by directory `tests/integration/`, run in the phase that has the lab): positive on vulnerable, negative on hardened, unstable baseline (random page) => no finding, transport error/blocked => no finding, decoy => no finding, repeat-failure => no `CONFIRMED_*`.
