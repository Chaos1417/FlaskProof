# SECURITY_POLICY.md - Scope, safety, secrets, ethics

Read this before writing any code that sends a request, handles a credential, or renders target-controlled text.

## 1. Authorization and scope
- FlaskProof is for an operator's own local lab. The intended use is scanning `lab/` on `http://127.0.0.1:<port>` or `http://[::1]:<port>`.
- Allowed hosts: exactly `127.0.0.1` and `::1` (`contracts.scope.ALLOWED_LOOPBACK_HOSTS`). Allowed schemes: `http`, `https` (https needs `ca_file`).
- `ScopeGuard.check(url, method)` is called by `GuardedTransport.send()` for every request and for every redirect hop. It returns `ScopeCode.ALLOWED` or a denial code. The checks, in order:
  1. no control characters, no whitespace, no backslash; length <= 2048;
  2. parse with `urllib.parse.urlsplit`; reject on `ValueError`;
  3. scheme in allowed set; netloc has no userinfo (`@`); no fragment;
  4. hostname (brackets stripped) is exactly one of the allowed literals, validated through `ipaddress.ip_address` (reject IPv4-mapped IPv6, reject any string that is not the canonical literal);
  5. port equals the configured target port (default port filled in per scheme);
  6. origin equals the configured origin;
  7. path, after percent-decoding once and resolving `.`/`..`, starts with `path_prefix`;
  8. method is GET, or POST allowed by a `MutationRule`;
  9. path does not match `DESTRUCTIVE_PATH_PATTERN` unless named exactly by a profile rule.
- Any exception inside the guard returns `GUARD_ERROR` (deny).
- The scan aborts with exit code 3 before the first request if the configured target fails the guard.
- Redirects are never followed by the HTTP library. The crawler/oracle follows at most `max_redirect_hops` (3), re-validating each hop. A redirect to another origin is recorded as evidence (open-redirect oracle reads the `Location` header only) and never requested.
- Forbidden by design, regardless of flags: port scanning, subdomain/host discovery, DNS lookups, credential guessing, brute force, fuzzing wordlists, DoS-style load, exploitation, persistence, data exfiltration, scanning anything not loopback, SSRF probing (URL parameters pointing at internal hosts).

## 2. Request limits (ceilings)
`max_depth 5, max_urls 100, max_requests 1000, requests_per_second 5, timeout 5 s, max_response_bytes 2 MiB, wall clock 600 s, redirect hops 3, 3 consecutive transport failures abort`. A 429 or 503 response pauses the bucket for the `Retry-After` value capped at 5 s and counts as an error for the consecutive-failure rule only if repeated.

## 3. Mutation policy
- Crawler: GET only. It reads forms but never submits them.
- A POST is allowed only if a `MutationRule` names the exact method and path. The rule must be `idempotent`, or the profile must provide a `ResetEndpoint`, which the detector calls after each trial.
- Stored-XSS, CSRF and session tests use profile targets only. Never mutate data you cannot reset.
- Never submit forms containing a file input or a password field except through `LoginFlow`.

## 4. Payload catalog (single source: `detectors/payloads.py`)
Allowed families only:
| Class | Allowed probe | Never |
|---|---|---|
| SQLi error | lone `'` or `"` appended to the original value; paired control request without it | `UNION`, stacked queries, `DROP`, `;--` destructive, data extraction |
| SQLi boolean | arithmetic/string-equality true/false pairs (`AND 1=1` / `AND 1=2` style) per fixed context templates | `OR 1=1` on write endpoints, `sleep`, heavy computation |
| XSS | unique custom tag `<qx7abcd1234 data-fp=1>` or attribute breakout `qx7abcd1234=1` | `<script>`, `onerror=`, `javascript:`, external URLs |
| Redirect | `https://flaskproof-sentinel.invalid/qx7` | real domains |
| Traversal | `../` sequences, nested (`....//`) and percent-encoded forms, to read the operator canary token | reading real system files (`/etc/passwd`, `win.ini`), writing |
| Command echo | `;echo qx7token`, `&&echo qx7token`, `\|echo qx7token`, newline form, on declared lab endpoints only | any command except `echo` |
| CORS | `Origin: https://flaskproof-sentinel.invalid` | other origins |
| CSRF | the allowlisted form POST with token omitted, then with a wrong token | replaying real victim sessions |
| Error leak | type-mismatch value (`abc`), empty value, 2000-char value, lone quote | crash-inducing payloads, oversized bodies |
Adding a payload requires a `DECISIONS.md` entry and an update to this table.

## 5. Evidence and confidence
A finding is "confirmed" only when its oracle (see detector specs) passes with a control and a repeat. Anything weaker is `probable` or `inconclusive`. Passive header/cookie/error findings are `policy_observation`. Reports say "confirmed in the configured lab", never "exploitable". XSS is "confirmed unsafe HTML context", never "executes".

## 6. Secret hygiene
- Never commit `.env`, `auth.json`, `raw_evidence/`, `reports/private/`, databases, or real tokens. `.gitignore` covers them; `detect-secrets` baseline `.secrets.baseline` must be clean before every commit (`detect-secrets-hook` or `python -m detect_secrets scan --baseline .secrets.baseline`).
- Test accounts and passwords are generated per lab run with `secrets.token_urlsafe(16)` and written to `auth.json` (mode 0600 where supported). The scanner reads `--auth-file` only. Tests use obviously synthetic literals such as `test-password-not-real` and assert they never appear in output.
- Redaction (`core/redact.py`):
  - header names in `REDACT_HEADER_NAMES`, and any parameter/field/cookie name matching `REDACT_NAME_SUBSTRINGS` or `REDACT_NAME_EXACT`, have values replaced with `[REDACTED]`;
  - every value registered with `register_secret` is replaced wherever it appears in text, including URL-encoded and base64 forms;
  - Set-Cookie values are redacted but attribute names/flags are kept (flags are the evidence);
  - applied before anything is logged, serialized, hashed for display, or put in an exception message;
  - raw bodies are never persisted. `--raw-evidence` writes unredacted excerpts to `raw_evidence/` (git-ignored) only when explicitly passed.
- Exceptions raised from the transport carry a redacted `detail`.
- The canary token and probe canaries are synthetic and may appear in evidence.

## 7. Report and output safety
Target responses are hostile input. Before any target-derived string reaches JSON or PDF: strip control characters (except `\n`), cap length (excerpt 300 chars, title 120, url 300), and XML-escape for ReportLab, or render with `Preformatted`. Never `eval`, `exec`, template-render, or `Paragraph`-parse raw target text. Never embed target images/links as active content. File names written by the tool are fixed constants (`contracts.scope.*_FILE`), never derived from target input.

## 8. Virtual patching safety
Rules are generated only from confirmed findings of patchable classes, applied only by the lab launcher to the lab copy, and stored with `fail_closed=True`. Blocked responses use a fixed body and never echo input. The report states every time: "Mitigated for tested cases only; not a substitute for fixing the code."

## 9. Optional AI summary
Off by default. If enabled: input is the redacted `ScanReport` JSON only, with no raw bodies; output is labelled "AI-generated summary", stored separately, and must never alter findings, scores or statuses. The API key lives in `.env` and is never logged. The scan and report must work completely without it.

## 10. Accessory tools
`semgrep`, `bandit`, `pip-audit` run on the operator's own source tree via `accessory/runner.py` (argument list, `shell=False`, timeout, output size cap). Their output is parsed into `AccessoryFinding`, labelled accessory in the report, and excluded from all core metrics. Missing tools produce a skipped note, never a failure.

## 11. Ethics statement shown in every report
"Authorized local lab use only. Synthetic data. No third-party systems were contacted."
