from __future__ import annotations

import re

from flaskproof.contracts.enums import (
    BudgetPhase,
    Confidence,
    FindingClass,
    HttpMethod,
    ParamLocation,
    RequestPurpose,
)
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.oracle import Observation
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.surface import Endpoint, Parameter, SurfaceMap
from flaskproof.contracts.taxonomy import SITE_WIDE_PATH
from flaskproof.detectors.base import build_finding, make_excerpt, with_param

_MAX_ACTIVE_PROBES = 15

_TRACEBACK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
    re.compile(r'File "[^"\n]+\.py", line \d+', re.IGNORECASE),
    re.compile(r"""[A-Za-z]:\\[^\s<"']+\.py""", re.IGNORECASE),
    re.compile(r"/(?:[\w.-]+/){2,}[\w.-]+\.py", re.IGNORECASE),
)
_DEBUGGER_RE = re.compile(
    r"Werkzeug Debugger|Interactive Console|__debugger__|Console Locked",
    re.IGNORECASE,
)


def _find_leak_signature(text: str) -> str | None:
    for pattern in _TRACEBACK_PATTERNS:
        match = pattern.search(text)
        if match is not None:
            return match.group(0)
    match = _DEBUGGER_RE.search(text)
    return match.group(0) if match is not None else None


def _digit_query_param(endpoint: Endpoint) -> Parameter | None:
    if endpoint.method is not HttpMethod.GET:
        return None
    for param in sorted(endpoint.parameters, key=lambda item: item.name):
        if param.location is ParamLocation.QUERY and param.default_value.isdigit():
            return param
    return None


class ErrorLeakDetector:
    detector_id = "error_leak"
    finding_classes = (FindingClass.ERROR_LEAK,)
    budget_phase = BudgetPhase.ACCESS_CONFIG

    def run(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Finding, ...]:
        probed = 0
        for endpoint in sorted(surface.endpoints, key=lambda item: item.key):
            if probed >= _MAX_ACTIVE_PROBES or ctx.budget.exhausted(self.budget_phase):
                break
            param = _digit_query_param(endpoint)
            if param is None:
                continue
            request = with_param(
                endpoint,
                param,
                "abc",
                purpose=RequestPurpose.PROBE,
                phase=self.budget_phase,
            )
            ctx.oracle.fetch(request)
            probed += 1

        observations = ctx.oracle.observations()
        baseline_leaks = {
            obs.endpoint_key
            for obs in observations
            if obs.purpose in {RequestPurpose.BASELINE, RequestPurpose.CRAWL}
            and _find_leak_signature(obs.body_head) is not None
        }
        hits: list[tuple[Observation, str]] = []
        for obs in observations:
            if obs.purpose is not RequestPurpose.PROBE:
                continue
            if obs.endpoint_key in baseline_leaks:
                continue
            signature = _find_leak_signature(obs.body_head)
            if signature is not None:
                hits.append((obs, signature))
        if not hits:
            return ()
        example_paths = sorted({obs.path for obs, _ in hits})[:3]
        signatures = sorted({sig for _, sig in hits})[:3]
        has_500 = any(obs.status >= 500 for obs, _ in hits)
        first_obs, first_sig = hits[0]
        evidence = Evidence(
            redacted_excerpt=make_excerpt(ctx, first_obs.body_head, first_sig),
            notes=(
                f"paths={','.join(example_paths)}",
                f"signatures={','.join(signatures)}",
                f"has_500={'true' if has_500 else 'false'}",
            ),
        )
        return (
            build_finding(
                ctx,
                finding_class=FindingClass.ERROR_LEAK,
                endpoint_or_target=SITE_WIDE_PATH,
                param="",
                sink="traceback",
                confidence=Confidence.POLICY_OBSERVATION,
                evidence=evidence,
            ),
        )
