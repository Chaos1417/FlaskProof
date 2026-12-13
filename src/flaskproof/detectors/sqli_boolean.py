from __future__ import annotations

import re

from flaskproof.contracts.enums import BudgetPhase, Confidence, FindingClass, ParamLocation, RequestPurpose
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.http import HttpResult
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.core.thresholds import (
    BOOLEAN_FALSE_VS_BASE_MAX,
    BOOLEAN_REQUIRED_PAIRS,
    BOOLEAN_TRUE_VS_BASE_MIN,
    BOOLEAN_TRUE_VS_FALSE_MAX,
)
from flaskproof.detectors.base import build_finding, is_candidate_param, with_param
from flaskproof.detectors.payloads import SQLI_BOOLEAN_TEMPLATES, format_boolean

_DB_ERROR = re.compile(
    r"sqlite3\.(?:Operational|Programming|Integrity)Error"
    r"|unrecognized token:"
    r"|near \"[^\"]*\": syntax error"
    r"|unterminated quoted string"
    r"|SQL logic error"
    r"|no such (?:column|table):",
    re.IGNORECASE,
)
_BLOCKED = re.compile(r"blocked by|request blocked|access denied|forbidden|web application firewall|mod_security|request rejected", re.IGNORECASE)


def _find_db_error(text: str) -> str | None:
    return "sqlite" if _DB_ERROR.search(text) else None


def _looks_blocked(status: int, text: str) -> bool:
    return status in {403, 406, 429, 501} or _BLOCKED.search(text) is not None


class SqliBooleanDetector:
    detector_id = "sqli_boolean"
    finding_classes = (FindingClass.SQLI_BOOLEAN,)
    budget_phase = BudgetPhase.SQLI

    def applies_to(self, endpoint: Endpoint, param: Parameter) -> bool:
        if not is_candidate_param(param):
            return False
        if endpoint.method.value == "GET":
            return True
        if param.location is ParamLocation.FORM:
            return any(form.mutating for form in endpoint.forms)
        return False

    def _pair(
        self,
        ctx: DetectorContext,
        endpoint: Endpoint,
        param: Parameter,
        true_value: str,
        false_value: str,
        baseline_status: int,
        baseline_result: HttpResult,
    ) -> tuple[float, float, float] | None:
        true_request = with_param(
            endpoint, param, true_value, purpose=RequestPurpose.PROBE, phase=self.budget_phase
        )
        false_request = with_param(
            endpoint, param, false_value, purpose=RequestPurpose.PROBE, phase=self.budget_phase
        )
        true_result = ctx.oracle.fetch(true_request)
        false_result = ctx.oracle.fetch(false_request)
        if not true_result.ok or not false_result.ok:
            return None
        if true_result.status != baseline_status or false_result.status != baseline_status:
            return None
        if _looks_blocked(true_result.status, true_result.text) or _looks_blocked(false_result.status, false_result.text):
            return None
        if _find_db_error(true_result.text) is not None or _find_db_error(false_result.text) is not None:
            return None
        sim_true_base = ctx.oracle.similarity(true_result, baseline_result)
        sim_false_base = ctx.oracle.similarity(false_result, baseline_result)
        sim_true_false = ctx.oracle.similarity(true_result, false_result)
        if (
            sim_true_base < BOOLEAN_TRUE_VS_BASE_MIN
            or sim_false_base > BOOLEAN_FALSE_VS_BASE_MAX
            or sim_true_false > BOOLEAN_TRUE_VS_FALSE_MAX
        ):
            return None
        return sim_true_base, sim_false_base, sim_true_false

    def run(self, ctx: DetectorContext, endpoint: Endpoint, param: Parameter) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase) or not self.applies_to(endpoint, param):
            return ()
        baseline = ctx.oracle.baseline(endpoint)
        if baseline is None or not baseline.record.stable:
            return ()
        passed: tuple[float, float, float] | None = None
        sink_name = ""
        passing_pairs = 0
        for name, true_template, false_template in SQLI_BOOLEAN_TEMPLATES:
            if ctx.budget.exhausted(self.budget_phase):
                break
            true_value = format_boolean(true_template, param.default_value)
            false_value = format_boolean(false_template, param.default_value)
            metrics = self._pair(
                ctx,
                endpoint,
                param,
                true_value,
                false_value,
                baseline.record.first.status,
                baseline.first,
            )
            if metrics is None:
                continue
            passing_pairs = 1
            passed = metrics
            sink_name = name
            for _ in range(BOOLEAN_REQUIRED_PAIRS - 1):
                if ctx.budget.exhausted(self.budget_phase):
                    return ()
                repeat = self._pair(
                    ctx,
                    endpoint,
                    param,
                    true_value,
                    false_value,
                    baseline.record.first.status,
                    baseline.first,
                )
                if repeat is None:
                    evidence = Evidence(
                        baseline_hash=baseline.record.first.body_hash,
                        similarity=passed[0],
                        metrics=(
                            ("sim_true_base", passed[0]),
                            ("sim_false_base", passed[1]),
                            ("sim_true_false", passed[2]),
                        ),
                        notes=("repeat-failure",),
                    )
                    probable = build_finding(
                        ctx,
                        finding_class=FindingClass.SQLI_BOOLEAN,
                        endpoint_or_target=endpoint,
                        param=param.name,
                        sink=f"{param.location.value}:{name}",
                        confidence=Confidence.PROBABLE,
                        evidence=evidence,
                    )
                    return (probable,)
                passing_pairs += 1
                passed = repeat
            if passing_pairs >= BOOLEAN_REQUIRED_PAIRS:
                break
        if passed is None or not sink_name:
            return ()
        evidence = Evidence(
            baseline_hash=baseline.record.first.body_hash,
            similarity=passed[0],
            metrics=(
                ("sim_true_base", passed[0]),
                ("sim_false_base", passed[1]),
                ("sim_true_false", passed[2]),
            ),
        )
        return (
            build_finding(
                ctx,
                finding_class=FindingClass.SQLI_BOOLEAN,
                endpoint_or_target=endpoint,
                param=param.name,
                sink=f"{param.location.value}:{sink_name}",
                confidence=Confidence.CONFIRMED_BEHAVIOR,
                evidence=evidence,
            ),
        )

    find_db_error = _find_db_error
    looks_blocked = _looks_blocked
