from __future__ import annotations

from dataclasses import dataclass

from flaskproof.contracts.enums import CoverageLevel, OwaspId


@dataclass(frozen=True, slots=True, kw_only=True)
class CoverageRow:
    owasp: OwaspId
    name: str
    level: CoverageLevel
    detected: tuple[str, ...] = ()
    guided: tuple[str, ...] = ()
    out: tuple[str, ...] = ()
    reason: str = ""


COVERAGE_MATRIX: tuple[CoverageRow, ...] = (
    CoverageRow(
        owasp=OwaspId.A01,
        name="Broken Access Control",
        level=CoverageLevel.DETECTED,
        detected=("IDOR", "forced browsing", "CSRF", "open redirect", "path traversal", "CORS"),
        guided=("SSRF advice",),
        out=("SSRF probing",),
        reason="Needs two roles and an ownership profile plus a mutation allowlist; SSRF probing is out to avoid internal-network requests.",
    ),
    CoverageRow(
        owasp=OwaspId.A02,
        name="Security Misconfiguration",
        level=CoverageLevel.DETECTED,
        detected=("security headers", "cookie flags", "CORS", "debug exposure"),
        guided=("Secure and HSTS on an HTTP lab",),
        reason="Passive policy checks; debug detection is marker-only and never executes console code.",
    ),
    CoverageRow(
        owasp=OwaspId.A03,
        name="Software Supply Chain Failures",
        level=CoverageLevel.GUIDED,
        guided=("dependency audit via optional accessory",),
        reason="Dependency or build compromise cannot be confirmed by black-box crawling.",
    ),
    CoverageRow(
        owasp=OwaspId.A04,
        name="Cryptographic Failures",
        level=CoverageLevel.GUIDED,
        guided=("TLS and key-management advice",),
        reason="An HTTP lab cannot prove TLS or key-management quality; no custom crypto and no secret extraction.",
    ),
    CoverageRow(
        owasp=OwaspId.A05,
        name="Injection",
        level=CoverageLevel.DETECTED,
        detected=("SQLi error and boolean", "XSS HTML contexts", "lab command echo"),
        guided=("time-based SQLi", "script-context XSS"),
        reason="Traversal maps to A01:2025 in the 2025 list; each finding stores one primary OWASP id.",
    ),
    CoverageRow(
        owasp=OwaspId.A06,
        name="Insecure Design",
        level=CoverageLevel.GUIDED,
        guided=("design review advice",),
        reason="Business-logic and design flaws need requirements context, not deterministic HTTP probes.",
    ),
    CoverageRow(
        owasp=OwaspId.A07,
        name="Authentication Failures",
        level=CoverageLevel.DETECTED,
        detected=("session fixation",),
        guided=("session expiry", "password policy", "brute-force resistance"),
        reason="Needs a login flow and two test accounts; brute force is never attempted.",
    ),
    CoverageRow(
        owasp=OwaspId.A08,
        name="Software or Data Integrity Failures",
        level=CoverageLevel.GUIDED,
        guided=("deserialization and update-integrity advice",),
        reason="Needs source or artifact context; no exploit payloads are sent.",
    ),
    CoverageRow(
        owasp=OwaspId.A09,
        name="Security Logging & Alerting Failures",
        level=CoverageLevel.GUIDED,
        guided=("logging and alerting advice",),
        reason="Server-side logging and alerting cannot be verified from external HTTP alone.",
    ),
    CoverageRow(
        owasp=OwaspId.A10,
        name="Mishandling of Exceptional Conditions",
        level=CoverageLevel.DETECTED,
        detected=("error and stack-trace disclosure on malformed input",),
        guided=("fail-open logic",),
        reason="New 2025 category; only observable error leakage is claimed.",
    ),
)
