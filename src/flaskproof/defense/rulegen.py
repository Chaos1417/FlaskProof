from __future__ import annotations

from collections.abc import Sequence

from flaskproof.contracts.defense import VirtualPatchRule, VirtualPatchRuleSet
from flaskproof.contracts.enums import CONFIRMED_TIERS, Confidence, FindingClass, HttpMethod, RuleKind
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.ids import compute_patch_id
from flaskproof.contracts.protocols import Clock
from flaskproof.contracts.surface import SurfaceMap
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY

_SQLI_TEXT_PATTERNS = (
    r"(?i)(['\"])\s*(or|and)\b",
    r"(?i)\bunion\b\s+\bselect\b",
    r"--",
    r"/\*",
    r";\s*\w",
    r"(?i)\b(and|or)\b\s+['\"(\d]+\s*=",
)
_XSS_BASE_PATTERNS = (
    r"[<>]",
    r"(?i)javascript:",
    r"(?i)\bon\w+\s*=",
)
_TRAVERSAL_PATTERNS = (
    r"\.\.",
    r"(?i)%2e",
    r"(?i)%2f",
    r"(?i)%5c",
    r"\\",
    r"^/",
)
_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Content-Security-Policy", "default-src 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
)


def _is_patchable(finding: Finding) -> bool:
    if finding.confidence not in CONFIRMED_TIERS and finding.confidence != Confidence.POLICY_OBSERVATION:
        return False
    return CLASS_TAXONOMY[finding.finding_class].patchable


def _parse_method(method: str) -> HttpMethod | None:
    try:
        return HttpMethod(method.upper())
    except ValueError:
        return None


def _param_default(surface: SurfaceMap, finding: Finding) -> str:
    for endpoint in surface.endpoints:
        if endpoint.method.value != finding.method or endpoint.path != finding.path:
            continue
        for param in endpoint.parameters:
            if param.name == finding.param:
                return param.default_value
        for form in endpoint.forms:
            for param in form.parameters:
                if param.name == finding.param:
                    return param.default_value
    return ""


def _security_headers_for_sink(sink: str) -> tuple[tuple[str, str], ...]:
    lowered = sink.strip().lower()
    matched = tuple((name, value) for name, value in _SECURITY_HEADERS if name.lower() == lowered)
    return matched if matched else _SECURITY_HEADERS


def _make_rule(
    finding: Finding,
    index: int,
    kind: RuleKind,
    *,
    method: HttpMethod | None = None,
    path: str | None = None,
    param: str | None = None,
    patterns: tuple[str, ...] = (),
    headers: tuple[tuple[str, str], ...] = (),
    cookie_flags: tuple[str, ...] = (),
    description: str = "",
) -> VirtualPatchRule:
    patch_id = compute_patch_id(finding.fingerprint)
    return VirtualPatchRule(
        rule_id=f"{patch_id}-{index}",
        finding_fingerprint=finding.fingerprint,
        finding_class=finding.finding_class,
        kind=kind,
        method=method,
        path=finding.path if path is None else path,
        param=param,
        patterns=patterns,
        headers=headers,
        cookie_flags=cookie_flags,
        max_decode_rounds=2,
        fail_closed=True,
        description=description,
    )


def rule_for(finding: Finding, param_default: str) -> tuple[VirtualPatchRule, ...]:
    if not _is_patchable(finding):
        return ()
    method = _parse_method(finding.method)
    param = finding.param or None
    fclass = finding.finding_class

    if fclass in (FindingClass.SQLI_ERROR, FindingClass.SQLI_BOOLEAN):
        if param_default.isdigit():
            return (
                _make_rule(
                    finding, 1, RuleKind.ALLOW_PATTERN, method=method, param=param,
                    patterns=(r"^[0-9]{1,18}$",), description="Allow numeric parameter only",
                ),
            )
        return (
            _make_rule(
                finding, 1, RuleKind.BLOCK_PATTERN, method=method, param=param,
                patterns=_SQLI_TEXT_PATTERNS, description="Block SQLi patterns on text parameter",
            ),
        )

    if fclass in (FindingClass.XSS_REFLECTED, FindingClass.XSS_STORED):
        patterns = list(_XSS_BASE_PATTERNS)
        if finding.evidence.context == "quoted_attr":
            patterns.append(r"[\"']")
        elif finding.evidence.context == "unquoted_attr":
            patterns.append(r"\s\w+=")
        return (
            _make_rule(
                finding, 1, RuleKind.BLOCK_PATTERN, method=method, param=param,
                patterns=tuple(patterns), description="Block XSS markup and event handlers",
            ),
        )

    if fclass == FindingClass.OPEN_REDIRECT:
        return (
            _make_rule(
                finding, 1, RuleKind.ALLOW_PATTERN, method=method, param=param,
                patterns=(r"^/(?!/)[^\\\s]*$",), description="Allow relative path redirects only",
            ),
        )

    if fclass == FindingClass.PATH_TRAVERSAL:
        return (
            _make_rule(
                finding, 1, RuleKind.BLOCK_PATTERN, method=method, param=param,
                patterns=_TRAVERSAL_PATTERNS, description="Block path traversal sequences",
            ),
        )

    if fclass == FindingClass.COMMAND_ECHO:
        return (
            _make_rule(
                finding, 1, RuleKind.ALLOW_PATTERN, method=method, param=param,
                patterns=(r"^[\w .,:-]{0,80}$",), description="Allow safe text characters only",
            ),
        )

    if fclass == FindingClass.CSRF:
        return (
            _make_rule(
                finding, 1, RuleKind.REQUIRE_SAME_ORIGIN, method=HttpMethod.POST,
                description="Require same-origin header on POST",
            ),
        )

    if fclass == FindingClass.CORS_MISCONFIG:
        return (
            _make_rule(
                finding, 1, RuleKind.OVERRIDE_CORS, method=method,
                description="Strip permissive CORS headers",
            ),
        )

    if fclass == FindingClass.SECURITY_HEADER:
        return (
            _make_rule(
                finding, 1, RuleKind.ADD_RESPONSE_HEADERS, path="*",
                headers=_security_headers_for_sink(finding.sink),
                description="Add missing security response headers",
            ),
        )

    if fclass == FindingClass.COOKIE_FLAG:
        return (
            _make_rule(
                finding, 1, RuleKind.REWRITE_COOKIE_FLAGS, path="*",
                cookie_flags=("HttpOnly", "SameSite=Lax"),
                description="Enforce HttpOnly and SameSite=Lax on cookies",
            ),
        )

    if fclass == FindingClass.DEBUG_EXPOSED:
        return (
            _make_rule(
                finding, 1, RuleKind.DENY_PATH, path="/console",
                description="Deny access to Werkzeug debug console",
            ),
            _make_rule(
                finding, 2, RuleKind.BLOCK_PATTERN, path="*", param=None,
                patterns=(r"__debugger__",), description="Block debugger query parameters",
            ),
        )

    if fclass == FindingClass.ERROR_LEAK:
        return (
            _make_rule(
                finding, 1, RuleKind.GENERIC_ERROR_BODY, path="*",
                description="Replace 5xx error bodies with generic message",
            ),
        )

    return ()


def generate_ruleset(
    findings: Sequence[Finding],
    surface: SurfaceMap,
    clock: Clock,
) -> VirtualPatchRuleSet:
    rules_by_id: dict[str, VirtualPatchRule] = {}
    for finding in sorted(findings, key=lambda item: item.fingerprint):
        default_val = _param_default(surface, finding)
        for rule in rule_for(finding, default_val):
            rules_by_id[rule.rule_id] = rule
    ordered = tuple(rules_by_id[rid] for rid in sorted(rules_by_id))
    return VirtualPatchRuleSet(
        schema_version="1.0",
        generated_at=clock.now_iso(),
        rules=ordered,
    )
