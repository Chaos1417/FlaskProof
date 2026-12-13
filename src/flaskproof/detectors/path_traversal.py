from __future__ import annotations

from flaskproof.contracts.enums import BudgetPhase, Confidence, FindingClass, HttpMethod, RequestPurpose
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.ids import path_shape
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.detectors.base import build_finding, is_candidate_param, make_excerpt, with_param
from flaskproof.detectors.payloads import (
    TRAVERSAL_DEPTHS,
    TRAVERSAL_NAME_HINTS,
    TRAVERSAL_VARIANTS,
    format_traversal,
)

MAX_TRAVERSAL_PROBES = 16
BLOCK_STATUSES = frozenset({403, 406, 429, 501})


class PathTraversalDetector:
    detector_id = "path_traversal"
    finding_classes = (FindingClass.PATH_TRAVERSAL,)
    budget_phase = BudgetPhase.INJECTION_OTHER

    def __init__(self) -> None:
        self._tried: set[tuple[str, str]] = set()

    def applies_to(self, endpoint: Endpoint, param: Parameter) -> bool:
        if endpoint.method is not HttpMethod.GET or not is_candidate_param(param):
            return False
        if param.name.lower() in TRAVERSAL_NAME_HINTS:
            return True
        return "." in param.default_value or "/" in param.default_value

    def _probe(
        self,
        ctx: DetectorContext,
        endpoint: Endpoint,
        param: Parameter,
        payload: str,
        baseline_status: int,
    ) -> str | None:
        request = with_param(
            endpoint,
            param,
            payload,
            purpose=RequestPurpose.PROBE,
            phase=self.budget_phase,
        )
        result = ctx.oracle.fetch(request)
        if not result.ok or result.status != baseline_status or result.status in BLOCK_STATUSES:
            return None
        return result.text

    def run(self, ctx: DetectorContext, endpoint: Endpoint, param: Parameter) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase) or not self.applies_to(endpoint, param):
            return ()
        sink_key = (path_shape(endpoint.path), param.name)
        if sink_key in self._tried:
            return ()
        self._tried.add(sink_key)
        token = ctx.profile.traversal_canary_token
        relpath = ctx.profile.traversal_canary_relpath
        if not token or not relpath:
            return ()
        baseline = ctx.oracle.baseline(endpoint)
        if baseline is None or not baseline.record.stable:
            return ()
        if token in baseline.first.text:
            return ()
        baseline_status = baseline.record.first.status
        probes = 0
        for depth in TRAVERSAL_DEPTHS:
            for variant, _prefix in TRAVERSAL_VARIANTS:
                if probes >= MAX_TRAVERSAL_PROBES or ctx.budget.exhausted(self.budget_phase):
                    return ()
                payload = format_traversal(depth, variant, relpath)
                first_text = self._probe(ctx, endpoint, param, payload, baseline_status)
                probes += 1
                if first_text is None or token not in first_text:
                    continue
                repeat_text = self._probe(ctx, endpoint, param, payload, baseline_status)
                probes += 1
                if repeat_text is None or token not in repeat_text:
                    return ()
                evidence = Evidence(
                    canary=token,
                    redacted_excerpt=make_excerpt(ctx, repeat_text, token),
                    notes=(f"variant:{variant},depth:{depth}",),
                )
                return (
                    build_finding(
                        ctx,
                        finding_class=FindingClass.PATH_TRAVERSAL,
                        endpoint_or_target=endpoint,
                        param=param.name,
                        sink="file_read",
                        confidence=Confidence.CONFIRMED_BEHAVIOR,
                        evidence=evidence,
                    ),
                )
        return ()