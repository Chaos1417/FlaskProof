# Security

FlaskProof is a local-only, evidence-based web vulnerability scanner and virtual-patch verifier for
authorized Flask labs. It is a security *tool*, not an application that is expected to receive
attacks, but this file states the boundaries that make the tool safe to run and to extend.

## Authorized use

- FlaskProof only talks to the literal loopback hosts `127.0.0.1` and `::1`. It never resolves DNS,
  never crawls with anything but GET, and sends only inert, read-only probes. It never enters a
  debugger PIN, never guesses credentials, and never exploits a finding.
- Use it only on the bundled lab or on systems you own and are authorized to test. A virtual patch is
  a mitigation for the tested cases, not a fix. Scanners cannot prove the absence of vulnerabilities.
- Request limits are ceilings (depth 5, 100 URLs, 1000 requests, 5 req/s, 5 s timeout, 2 MiB body,
  10 minute wall clock, 3 redirect hops); configuration can lower them but never raise them.

This statement is taken from `README.md` and `SECURITY_POLICY.md`; `SECURITY_POLICY.md` is the
detailed policy for the scanner's scope, payload catalog, and secret handling.

## Reporting a problem with the tool

If you find a defect in FlaskProof itself (for example, a way the scope guard could be bypassed, or a
case where a real credential could leak into logs, reports or commits), please open an issue rather
than publishing working exploit detail. Do not include real credentials, tokens or `.env` values in a
report; describe the file, line and value type instead.