from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace

from flaskproof.contracts.coverage import COVERAGE_MATRIX, CoverageRow
from flaskproof.contracts.defense import RetestResult
from flaskproof.contracts.enums import Confidence, Severity
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.report import (
    DISCLAIMERS,
    AccessorySection,
    ScanReport,
    ScanResult,
    ScopeDenial,
    ToolInfo,
)
from flaskproof.report.remediation import RemediationLibrary
from flaskproof.report.sanitize import clean_text

_SCOPE_DENIAL_CAP = 200
_DEFAULT_TOOL = ToolInfo()

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.NONE: 0,
}

_CONFIRMED_TIERS = frozenset(
    {Confidence.CONFIRMED_BEHAVIOR, Confidence.CONFIRMED_UNSAFE_CONTEXT}
)


def _finding_sort_key(finding: Finding) -> tuple[int, int, str, str, str]:
    if finding.confidence in _CONFIRMED_TIERS and finding.cvss is not None:
        tier_rank = 0
        sev_rank = -_SEVERITY_RANK.get(finding.cvss.severity, 0)
    elif finding.confidence in _CONFIRMED_TIERS:
        tier_rank = 0
        sev_rank = 0
    elif finding.confidence == Confidence.POLICY_OBSERVATION:
        tier_rank = 1
        sev_rank = 0
    elif finding.confidence == Confidence.PROBABLE:
        tier_rank = 2
        sev_rank = 0
    else:
        tier_rank = 3
        sev_rank = 0
    return (
        tier_rank,
        sev_rank,
        finding.finding_class.value,
        finding.path,
        finding.param,
    )


def _sanitize_finding(finding: Finding) -> Finding:
    evidence = replace(
        finding.evidence,
        redacted_excerpt=clean_text(finding.evidence.redacted_excerpt, 300),
    )
    return replace(
        finding,
        title=clean_text(finding.title, 120),
        url=clean_text(finding.url, 300),
        evidence=evidence,
    )


def _sanitize_denial(denial: ScopeDenial) -> ScopeDenial:
    return replace(
        denial,
        url=clean_text(denial.url, 300),
        detail=clean_text(denial.detail, 200),
    )


def build_report(
    scan: ScanResult,
    *,
    retests: Sequence[RetestResult] = (),
    accessory: AccessorySection | None = None,
    coverage: Sequence[CoverageRow] = COVERAGE_MATRIX,
    tool: ToolInfo = _DEFAULT_TOOL,
) -> ScanReport:
    ordered_findings = tuple(
        _sanitize_finding(f) for f in sorted(scan.findings, key=_finding_sort_key)
    )
    remediation_targets = [
        f
        for f in ordered_findings
        if f.confidence in _CONFIRMED_TIERS or f.confidence == Confidence.POLICY_OBSERVATION
    ]
    remediations = RemediationLibrary().for_findings(remediation_targets)
    capped_denials = tuple(_sanitize_denial(d) for d in scan.scope_denials[:_SCOPE_DENIAL_CAP])
    return ScanReport(
        tool=tool,
        scan_id=scan.scan_id,
        status=scan.status,
        target=scan.target,
        started_at=scan.started_at,
        finished_at=scan.finished_at,
        limits=scan.limits,
        stats=scan.stats,
        enabled_detectors=scan.enabled_detectors,
        findings=ordered_findings,
        remediations=remediations,
        retests=tuple(retests),
        coverage=tuple(coverage),
        scope_denials=capped_denials,
        disclaimers=DISCLAIMERS,
        accessory=accessory,
    )
