from __future__ import annotations

import re

from bs4 import BeautifulSoup

from flaskproof.contracts.enums import (
    BudgetPhase,
    Confidence,
    FindingClass,
    HttpMethod,
    ParamLocation,
    RequestPurpose,
)
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.core.thresholds import XSS_REQUIRED_REPEATS
from flaskproof.detectors.base import build_finding, is_candidate_param, make_excerpt, with_param
from flaskproof.detectors.context import locate_contexts
from flaskproof.detectors.payloads import XSS_BREAKOUTS, format_xss

_BLOCKED = re.compile(r"blocked by|request blocked|access denied|forbidden|web application firewall|mod_security|request rejected", re.IGNORECASE)


def _looks_blocked(status: int, text: str) -> bool:
    return status in {403, 406, 429, 501} or _BLOCKED.search(text) is not None


class XssReflectedDetector:
    detector_id = "xss_reflected"
    finding_classes = (FindingClass.XSS_REFLECTED,)
    budget_phase = BudgetPhase.XSS

    def applies_to(self, endpoint: Endpoint, param: Parameter) -> bool:
        if not is_candidate_param(param):
            return False
        if param.location not in (ParamLocation.QUERY, ParamLocation.FORM):
            return False
        if endpoint.method is HttpMethod.GET:
            return True
        return param.location is ParamLocation.FORM and any(form.mutating for form in endpoint.forms)

    def _parse_confirmed(
        self,
        ctx: DetectorContext,
        endpoint: Endpoint,
        param: Parameter,
        context_name: str,
        payload_template: str,
    ) -> str | None:
        confirmed_canary = ""
        for _ in range(XSS_REQUIRED_REPEATS):
            if ctx.budget.exhausted(self.budget_phase):
                return None
            canary = ctx.canaries.new_canary()
            confirmed_canary = canary
            payload = format_xss(payload_template, canary)
            request = with_param(endpoint, param, payload, purpose=RequestPurpose.PROBE, phase=self.budget_phase)
            result = ctx.oracle.fetch(request)
            if not result.ok or _looks_blocked(result.status, result.text):
                return None
            try:
                soup = BeautifulSoup(result.text, "html5lib")
            except Exception:
                return None
            if context_name == "html_text" and soup.find(canary.lower()) is None:
                return None
            if context_name in ("quoted_attr_dq", "quoted_attr_sq", "unquoted_attr") and not any(
                tag.has_attr(canary.lower()) for tag in soup.find_all(True)
            ):
                return None
        return confirmed_canary

    def run(self, ctx: DetectorContext, endpoint: Endpoint, param: Parameter) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase) or not self.applies_to(endpoint, param):
            return ()
        canary = ctx.canaries.new_canary()
        request = with_param(
            endpoint,
            param,
            canary,
            purpose=RequestPurpose.PROBE,
            phase=self.budget_phase,
        )
        result = ctx.oracle.fetch(request)
        if not result.ok or canary not in result.text:
            return ()
        contexts = locate_contexts(result.text, canary)
        supported = frozenset({"html_text", "quoted_attr_dq", "quoted_attr_sq", "unquoted_attr"})
        payload_by_context = dict(XSS_BREAKOUTS)
        for context_name in contexts:
            if context_name not in supported:
                continue
            if ctx.budget.exhausted(self.budget_phase):
                break
            confirmed_canary = self._parse_confirmed(
                ctx,
                endpoint,
                param,
                context_name,
                payload_by_context[context_name],
            )
            if not confirmed_canary:
                continue
            sink = (
                "html_text"
                if context_name == "html_text"
                else "quoted_attr"
                if context_name in ("quoted_attr_dq", "quoted_attr_sq")
                else "unquoted_attr"
            )
            evidence = Evidence(
                canary=confirmed_canary,
                context=context_name,
                redacted_excerpt=make_excerpt(ctx, result.text, confirmed_canary),
            )
            return (
                build_finding(
                    ctx,
                    finding_class=FindingClass.XSS_REFLECTED,
                    endpoint_or_target=endpoint,
                    param=param.name,
                    sink=sink,
                    confidence=Confidence.CONFIRMED_UNSAFE_CONTEXT,
                    evidence=evidence,
                ),
            )
        return ()

    looks_blocked = _looks_blocked
