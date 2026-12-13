from __future__ import annotations

from collections.abc import Callable, Sequence
from urllib.parse import urlsplit

from flaskproof.contracts.defense import RETEST_LIMITATION, CaseOutcome, RetestCase, RetestResult
from flaskproof.contracts.enums import CaseKind, MitigationStatus
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.ids import compute_patch_id
from flaskproof.contracts.protocols import Transport
from flaskproof.contracts.scope import Origin
from flaskproof.defense.middleware import BLOCK_BODY


def classify(
    attack_outcomes: Sequence[CaseOutcome],
    benign_outcomes: Sequence[CaseOutcome],
    tricky_outcomes: Sequence[CaseOutcome],
) -> MitigationStatus:
    if any(not outcome.passed for outcome in benign_outcomes):
        return MitigationStatus.REGRESSION
    blocked_count = sum(1 for outcome in attack_outcomes if outcome.blocked)
    tricky_failed = any(not outcome.passed for outcome in tricky_outcomes)
    if attack_outcomes and blocked_count == len(attack_outcomes) and not tricky_failed:
        return MitigationStatus.MITIGATED_FOR_TESTED_CASES
    if blocked_count > 0 or tricky_failed:
        return MitigationStatus.PARTIAL
    return MitigationStatus.NOT_MITIGATED


def _build_url(origin: Origin | None, fallback_url: str, path: str) -> str:
    if origin is not None:
        return f"{origin.scheme}://{origin.host}:{origin.port}{path}"
    parsed = urlsplit(fallback_url)
    return f"{parsed.scheme}://{parsed.netloc}{path}"


def _build_request(case: RetestCase, url: str) -> HttpRequest:
    return HttpRequest(
        method=case.method,
        url=url,
        query=case.query,
        form=case.form,
        role=case.role,
    )


def _is_block_response(result: HttpResult) -> bool:
    return result.ok and result.status == 403 and BLOCK_BODY in result.body


def retest_finding(
    finding: Finding,
    rule_ids: tuple[str, ...],
    patched: Transport,
    unpatched: Transport,
    cases: Sequence[RetestCase],
    oracle_similarity: Callable[[HttpResult, HttpResult], float],
    *,
    patched_origin: Origin | None = None,
    unpatched_origin: Origin | None = None,
    oracle_blocked: Callable[[Finding, HttpResult], bool] | None = None,
) -> RetestResult:
    if not rule_ids:
        return RetestResult(
            finding_fingerprint=finding.fingerprint,
            virtual_patch_id=None,
            status=MitigationStatus.NOT_APPLICABLE,
            notes=("No virtual patch applicable; apply guided code remediation.",),
            limitation=RETEST_LIMITATION,
        )

    attack_outcomes: list[CaseOutcome] = []
    benign_outcomes: list[CaseOutcome] = []
    tricky_outcomes: list[CaseOutcome] = []
    notes: list[str] = []

    for case in cases:
        patched_url = _build_url(patched_origin, finding.url, case.path)
        patched_res = patched.send(_build_request(case, patched_url))

        if case.kind in (CaseKind.ATTACK_ORIGINAL, CaseKind.ATTACK_VARIANT):
            blocked = _is_block_response(patched_res) or (
                oracle_blocked is not None and oracle_blocked(finding, patched_res)
            )
            outcome = CaseOutcome(
                case_id=case.case_id,
                kind=case.kind,
                status=patched_res.status,
                blocked=blocked,
                passed=blocked,
                detail=case.label,
            )
            attack_outcomes.append(outcome)
            continue

        unpatched_url = _build_url(unpatched_origin, finding.url, case.path)
        unpatched_res = unpatched.send(_build_request(case, unpatched_url))
        sim = oracle_similarity(patched_res, unpatched_res)
        passed = (
            patched_res.ok
            and unpatched_res.ok
            and patched_res.status == unpatched_res.status
            and sim >= 0.95
        )
        outcome = CaseOutcome(
            case_id=case.case_id,
            kind=case.kind,
            status=patched_res.status,
            blocked=_is_block_response(patched_res),
            passed=passed,
            similarity_to_baseline=sim,
            detail=case.label,
        )
        if case.kind == CaseKind.BENIGN_TRICKY:
            tricky_outcomes.append(outcome)
            if not passed:
                notes.append(f"Tricky benign input failed: {case.label}")
        else:
            benign_outcomes.append(outcome)
            if not passed:
                notes.append(f"Benign input regressed: {case.label}")

    status = classify(attack_outcomes, benign_outcomes, tricky_outcomes)
    all_outcomes = tuple(attack_outcomes + benign_outcomes + tricky_outcomes)
    all_benign = benign_outcomes + tricky_outcomes
    return RetestResult(
        finding_fingerprint=finding.fingerprint,
        virtual_patch_id=compute_patch_id(finding.fingerprint),
        status=status,
        attack_total=len(attack_outcomes),
        attack_blocked=sum(1 for item in attack_outcomes if item.blocked),
        benign_total=len(all_benign),
        benign_passed=sum(1 for item in all_benign if item.passed),
        outcomes=all_outcomes,
        notes=tuple(notes),
        limitation=RETEST_LIMITATION,
    )
