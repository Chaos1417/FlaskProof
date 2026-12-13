from __future__ import annotations

from dataclasses import dataclass

from flaskproof.contracts.enums import (
    Confidence,
    CoverageLevel,
    FindingClass,
    OwaspId,
    PolicyRating,
    Tier,
)


@dataclass(frozen=True, slots=True, kw_only=True)
class ClassInfo:
    finding_class: FindingClass
    title: str
    cwe: str
    owasp: OwaspId
    confirmed_tier: Confidence
    tier: Tier
    coverage: CoverageLevel
    cvss_vector: str | None
    cvss_assumptions: str
    policy_rating: PolicyRating | None
    remediation_id: str
    patchable: bool
    match_family: str


REMEDIATION_IDS = (
    "flask_sqli_parameterize",
    "flask_xss_autoescape",
    "flask_redirect_allowlist",
    "flask_traversal_safe_join",
    "flask_command_no_shell",
    "flask_csrf_protect",
    "flask_idor_ownership_check",
    "flask_forced_browse_role_check",
    "flask_session_rotate",
    "flask_security_headers",
    "flask_cookie_flags",
    "flask_cors_allowlist",
    "flask_debug_disable",
    "flask_error_handler",
)

COOKIE_CWE_BY_FLAG = {"httponly": "CWE-1004", "secure": "CWE-614", "samesite": "CWE-1275"}

_SQLI_V = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
_XSS_V = "AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
_LOWINT_V = "AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"
_RCE_V = "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
_IDOR_V = "AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"

_SQLI_A = "Read-only proof of injection; assumes the injectable query can disclose confidential records (C:H). No integrity or availability impact was demonstrated."
_XSS_A = "Unsafe HTML reflection context confirmed without browser execution; scope changes because the payload would run in the victim's browser origin; user interaction required."
_IDOR_A = "A low-privilege account read an object owned by another user (PR:L); confidentiality impact is high for the tested object."


def _c(
    fc: FindingClass,
    title: str,
    cwe: str,
    owasp: OwaspId,
    tier: Confidence,
    vector: str | None,
    assumptions: str,
    remediation: str,
    patchable: bool,
    *,
    family: str | None = None,
    stretch: bool = False,
    guided: bool = False,
    rating: PolicyRating | None = None,
) -> ClassInfo:
    return ClassInfo(
        finding_class=fc,
        title=title,
        cwe=cwe,
        owasp=owasp,
        confirmed_tier=tier,
        tier=Tier.STRETCH if stretch else Tier.CORE,
        coverage=CoverageLevel.GUIDED if guided else CoverageLevel.DETECTED,
        cvss_vector=vector,
        cvss_assumptions=assumptions,
        policy_rating=rating,
        remediation_id=remediation,
        patchable=patchable,
        match_family=family or fc.value,
    )


_B = Confidence.CONFIRMED_BEHAVIOR
_U = Confidence.CONFIRMED_UNSAFE_CONTEXT
_P = Confidence.POLICY_OBSERVATION
_F = FindingClass

CLASS_TAXONOMY: dict[FindingClass, ClassInfo] = {
    info.finding_class: info
    for info in (
        _c(_F.SQLI_ERROR, "SQL injection (error-based)", "CWE-89", OwaspId.A05, _B, _SQLI_V, _SQLI_A, "flask_sqli_parameterize", True, family="sqli"),
        _c(_F.SQLI_BOOLEAN, "SQL injection (boolean-based)", "CWE-89", OwaspId.A05, _B, _SQLI_V, _SQLI_A, "flask_sqli_parameterize", True, family="sqli"),
        _c(_F.SQLI_TIME, "SQL injection (time-based)", "CWE-89", OwaspId.A05, _B, _SQLI_V, _SQLI_A, "flask_sqli_parameterize", False, family="sqli", stretch=True, guided=True),
        _c(_F.XSS_REFLECTED, "Reflected cross-site scripting (HTML context)", "CWE-79", OwaspId.A05, _U, _XSS_V, _XSS_A, "flask_xss_autoescape", True),
        _c(_F.XSS_STORED, "Stored cross-site scripting (HTML context)", "CWE-79", OwaspId.A05, _U, _XSS_V, _XSS_A, "flask_xss_autoescape", True, stretch=True),
        _c(_F.OPEN_REDIRECT, "Open redirect", "CWE-601", OwaspId.A01, _B, _LOWINT_V, "Server-side redirect to an attacker-chosen origin; user interaction required; low integrity impact as a phishing aid.", "flask_redirect_allowlist", True),
        _c(_F.PATH_TRAVERSAL, "Path traversal (canary read)", "CWE-22", OwaspId.A01, _B, "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "Only operator-planted canary content outside the web root was read, so confidentiality is rated low (C:L).", "flask_traversal_safe_join", True),
        _c(_F.COMMAND_ECHO, "OS command injection (echo proof)", "CWE-78", OwaspId.A05, _B, _RCE_V, "Echo-only proof on a declared lab endpoint; assumes full confidentiality, integrity and availability impact as the worst case.", "flask_command_no_shell", True, stretch=True),
        _c(_F.CSRF, "Cross-site request forgery", "CWE-352", OwaspId.A01, _B, _LOWINT_V, "State change accepted without a valid anti-CSRF token; user interaction required; low integrity impact for the tested form.", "flask_csrf_protect", True),
        _c(_F.IDOR, "Insecure direct object reference", "CWE-639", OwaspId.A01, _B, _IDOR_V, _IDOR_A, "flask_idor_ownership_check", False),
        _c(_F.FORCED_BROWSING, "Forced browsing to privileged route", "CWE-425", OwaspId.A01, _B, _IDOR_V, "A low-privilege account reached a privileged route marker (PR:L); scored with the IDOR read template.", "flask_forced_browse_role_check", False),
        _c(_F.SESSION_FIXATION, "Session fixation", "CWE-384", OwaspId.A07, _B, "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N", "A pre-authentication session identifier survived login; an attacker-fixed session yields account takeover with user interaction.", "flask_session_rotate", False),
        _c(_F.SECURITY_HEADER, "Missing or weak security header", "CWE-693", OwaspId.A02, _P, None, "Passive policy observation; no CVSS score is assigned without demonstrated impact.", "flask_security_headers", True, rating=PolicyRating.LOW),
        _c(_F.COOKIE_FLAG, "Cookie missing security attribute", "CWE-1004", OwaspId.A02, _P, None, "Passive policy observation; no CVSS score is assigned without demonstrated impact.", "flask_cookie_flags", True, rating=PolicyRating.LOW),
        _c(_F.CORS_MISCONFIG, "Permissive CORS with credentials", "CWE-942", OwaspId.A01, _B, "AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N", "Arbitrary Origin reflected with credentials allowed; user interaction required; low confidentiality assumed.", "flask_cors_allowlist", True),
        _c(_F.DEBUG_EXPOSED, "Interactive debugger exposed", "CWE-489", OwaspId.A02, _B, _RCE_V, "Debugger console reachable; assumes the lab privilege model where console access implies code execution. The PIN is never entered.", "flask_debug_disable", True),
        _c(_F.ERROR_LEAK, "Sensitive error or stack-trace disclosure", "CWE-209", OwaspId.A10, _P, None, "Passive observation of error leakage on malformed input; no CVSS score is assigned.", "flask_error_handler", True, rating=PolicyRating.LOW),
    )
}

SITE_WIDE_PATH = "*"
SITE_WIDE_CLASSES = frozenset({FindingClass.SECURITY_HEADER, FindingClass.COOKIE_FLAG, FindingClass.ERROR_LEAK})


def info(finding_class: FindingClass) -> ClassInfo:
    return CLASS_TAXONOMY[finding_class]


def match_key(
    *, finding_class: FindingClass, method: str, path: str, param: str, sink: str
) -> tuple[str, ...]:
    base = (CLASS_TAXONOMY[finding_class].match_family, method.upper(), path, param)
    return base + (sink,) if finding_class in SITE_WIDE_CLASSES else base
