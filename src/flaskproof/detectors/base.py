from __future__ import annotations

from urllib.parse import urlsplit

from flaskproof.contracts.enums import BudgetPhase, Confidence, FindingClass, HttpMethod, RequestPurpose
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.http import HttpRequest
from flaskproof.contracts.ids import compute_finding_id, compute_fingerprint, path_shape
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY

EXCERPT_CHARS = 300


def _endpoint_path(endpoint_or_target: Endpoint | str) -> str:
    if isinstance(endpoint_or_target, Endpoint):
        return path_shape(endpoint_or_target.path)
    if not endpoint_or_target:
        return "*"
    try:
        return path_shape(urlsplit(endpoint_or_target).path or "*")
    except ValueError:
        return "*"


def _endpoint_url(ctx: DetectorContext, endpoint_or_target: Endpoint | str) -> str:
    raw = endpoint_or_target.url if isinstance(endpoint_or_target, Endpoint) else endpoint_or_target
    return ctx.redactor.redact_text(raw)


def build_finding(
    ctx: DetectorContext,
    *,
    finding_class: FindingClass,
    endpoint_or_target: Endpoint | str,
    param: str,
    sink: str,
    confidence: Confidence,
    evidence: Evidence,
) -> Finding:
    info = CLASS_TAXONOMY[finding_class]
    endpoint = endpoint_or_target if isinstance(endpoint_or_target, Endpoint) else None
    method = endpoint.method.value if endpoint is not None else HttpMethod.GET.value
    path = _endpoint_path(endpoint_or_target)
    role = endpoint.role if endpoint is not None else "anonymous"
    url = _endpoint_url(ctx, endpoint_or_target)
    fingerprint = compute_fingerprint(
        finding_class=finding_class,
        method=method,
        path=path,
        param=param,
        sink=sink,
    )
    finding_id = compute_finding_id(
        scan_id=ctx.scan_id,
        finding_class=finding_class,
        method=method,
        path=path,
        param=param,
        sink=sink,
    )
    return Finding(
        id=finding_id,
        fingerprint=fingerprint,
        finding_class=finding_class,
        title=info.title,
        cwe=info.cwe,
        owasp=info.owasp.value,
        url=url,
        method=method,
        path=path,
        param=param,
        sink=sink,
        role=role,
        confidence=confidence,
        evidence=evidence,
        cvss=None,
        policy_rating=None,
        remediation_id=info.remediation_id,
        virtual_patch_id=None,
        accessory=False,
        scan_id=ctx.scan_id,
        timestamp=ctx.clock.now_iso(),
    )


def with_param(
    endpoint: Endpoint,
    param: Parameter,
    value: str,
    *,
    purpose: RequestPurpose,
    phase: BudgetPhase,
) -> HttpRequest:
    if param.location.value == "query":
        pairs = tuple((p.name, p.default_value) for p in endpoint.parameters if p.location.value == "query")
        replaced = tuple((name, value if name == param.name else default) for name, default in pairs)
        return HttpRequest(
            method=HttpMethod.GET,
            url=endpoint.url.split("?", 1)[0],
            query=replaced,
            role=endpoint.role,
            purpose=purpose,
            phase=phase,
        )
    if param.location.value == "form":
        return HttpRequest(
            method=endpoint.method,
            url=endpoint.url,
            form=((param.name, value),),
            role=endpoint.role,
            purpose=purpose,
            phase=phase,
        )
    if param.location.value == "path_segment":
        parts = endpoint.url.rsplit("/", 1)
        base = parts[0] if len(parts) == 2 else endpoint.url
        url = f"{base}/{value}" if not base.endswith("/") else f"{base}{value}"
        return HttpRequest(
            method=endpoint.method,
            url=url,
            role=endpoint.role,
            purpose=purpose,
            phase=phase,
        )
    if param.location.value == "header":
        return HttpRequest(
            method=endpoint.method,
            url=endpoint.url,
            headers=((param.name, value),),
            role=endpoint.role,
            purpose=purpose,
            phase=phase,
        )
    if param.location.value == "cookie":
        return HttpRequest(
            method=endpoint.method,
            url=endpoint.url,
            cookies=((param.name, value),),
            role=endpoint.role,
            purpose=purpose,
            phase=phase,
        )
    return HttpRequest(
        method=endpoint.method,
        url=endpoint.url,
        role=endpoint.role,
        purpose=purpose,
        phase=phase,
    )


def make_excerpt(ctx: DetectorContext, text: str, anchor: str, width: int = EXCERPT_CHARS) -> str:
    if not anchor:
        excerpt = text[:width]
    else:
        index = text.lower().find(anchor.lower())
        if index < 0:
            excerpt = text[:width]
        else:
            start = max(0, index - width // 2)
            excerpt = text[start : start + width]
    if len(excerpt) > width:
        excerpt = excerpt[:width]
    return ctx.redactor.redact_text(excerpt)


def is_candidate_param(param: Parameter) -> bool:
    if param.input_type.lower() in {"submit", "button", "file", "password", "image", "reset"}:
        return False
    lowered = param.name.lower()
    return not param.hidden or not any(word in lowered for word in ("csrf", "xsrf", "token", "nonce", "authenticity"))
