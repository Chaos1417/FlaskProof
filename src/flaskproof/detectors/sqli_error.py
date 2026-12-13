from __future__ import annotations

import re

from flaskproof.contracts.enums import BudgetPhase, Confidence, FindingClass, ParamLocation, RequestPurpose
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.ids import digest_text
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.detectors.base import build_finding, is_candidate_param, make_excerpt, with_param
from flaskproof.detectors.payloads import SQLI_QUOTES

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


class SqliErrorDetector:
    detector_id = "sqli_error"
    finding_classes = (FindingClass.SQLI_ERROR,)
    budget_phase = BudgetPhase.SQLI

    def applies_to(self, endpoint: Endpoint, param: Parameter) -> bool:
        if not is_candidate_param(param):
            return False
        if endpoint.method.value == "GET":
            return True
        if param.location is ParamLocation.FORM:
            return any(form.mutating for form in endpoint.forms)
        return False

    def run(self, ctx: DetectorContext, endpoint: Endpoint, param: Parameter) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase):
            return ()
        if not self.applies_to(endpoint, param):
            return ()
        baseline = ctx.oracle.baseline(endpoint)
        if baseline is None or not baseline.record.stable:
            return ()
        baseline_text = baseline.first.text
        if _find_db_error(baseline_text) is not None:
            return ()
        winning_quote = ""
        winning_signature = ""
        probe_results = []
        probe_hashes: list[str] = []
        for quote in SQLI_QUOTES:
            if ctx.budget.exhausted(self.budget_phase):
                break
            request = with_param(
                endpoint,
                param,
                param.default_value + quote,
                purpose=RequestPurpose.PROBE,
                phase=self.budget_phase,
            )
            result = ctx.oracle.fetch(request)
            if not result.ok:
                continue
            signature = _find_db_error(result.text)
            if signature is not None and not _looks_blocked(result.status, result.text):
                winning_quote = quote
                winning_signature = signature
                probe_results.append(result)
                probe_hashes.append(digest_text(result.text))
                break
        if not winning_signature:
            return ()
        repeat_count = 1
        while repeat_count < 2:
            if ctx.budget.exhausted(self.budget_phase):
                return ()
            request = with_param(
                endpoint,
                param,
                param.default_value + winning_quote,
                purpose=RequestPurpose.PROBE,
                phase=self.budget_phase,
            )
            result = ctx.oracle.fetch(request)
            if not result.ok:
                return ()
            signature = _find_db_error(result.text)
            if signature is None or signature != winning_signature or _looks_blocked(result.status, result.text):
                return ()
            probe_results.append(result)
            probe_hashes.append(digest_text(result.text))
            repeat_count += 1
        if param.default_value.isdigit():
            sink_name = "numeric"
        elif winning_quote == "'":
            sink_name = "single_quote"
        else:
            sink_name = "double_quote"
        sink = f"{param.location.value}:{sink_name}"
        excerpt = make_excerpt(ctx, probe_results[-1].text, winning_signature)
        evidence = Evidence(
            baseline_hash=baseline.record.first.body_hash,
            probe_hashes=tuple(probe_hashes),
            redacted_excerpt=excerpt,
            notes=(f"signature:{winning_signature}",),
        )
        return (
            build_finding(
                ctx,
                finding_class=FindingClass.SQLI_ERROR,
                endpoint_or_target=endpoint,
                param=param.name,
                sink=sink,
                confidence=Confidence.CONFIRMED_BEHAVIOR,
                evidence=evidence,
            ),
        )

    find_db_error = _find_db_error
    looks_blocked = _looks_blocked
