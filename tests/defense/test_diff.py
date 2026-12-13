from __future__ import annotations

from flaskproof.contracts.enums import Confidence, FindingClass, ScanStatus
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.ids import compute_finding_id, compute_fingerprint
from flaskproof.contracts.report import ScanResult, ScanStats
from flaskproof.contracts.scope import Origin, SafetyLimits
from flaskproof.contracts.surface import CrawlStats
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY
from flaskproof.defense.diff import diff_scans


def _finding(path: str) -> Finding:
    fp = compute_fingerprint(
        finding_class=FindingClass.SQLI_ERROR,
        method="GET",
        path=path,
        param="id",
        sink="",
    )
    meta = CLASS_TAXONOMY[FindingClass.SQLI_ERROR]
    return Finding(
        id=compute_finding_id(
            scan_id="scan-1",
            finding_class=FindingClass.SQLI_ERROR,
            method="GET",
            path=path,
            param="id",
            sink="",
        ),
        fingerprint=fp,
        finding_class=FindingClass.SQLI_ERROR,
        title=meta.title,
        cwe=meta.cwe,
        owasp=meta.owasp,
        url=f"http://127.0.0.1:5000{path}",
        method="GET",
        path=path,
        param="id",
        sink="",
        role="anonymous",
        confidence=Confidence.CONFIRMED_BEHAVIOR,
        evidence=Evidence(),
        remediation_id=meta.remediation_id,
        scan_id="scan-1",
        timestamp="2026-01-01T00:00:00Z",
    )


def _scan(findings: tuple[Finding, ...]) -> ScanResult:
    origin = Origin(scheme="http", host="127.0.0.1", port=5000)
    return ScanResult(
        scan_id="scan-1",
        status=ScanStatus.COMPLETED,
        target=origin,
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:01:00Z",
        limits=SafetyLimits(),
        enabled_detectors=(),
        findings=findings,
        stats=ScanStats(),
        crawl=CrawlStats(),
    )


def test_diff_scans_partitions_resolved_remaining_introduced() -> None:
    f_resolved = _finding("/resolved")
    f_remaining = _finding("/remaining")
    f_introduced = _finding("/introduced")

    diff = diff_scans(_scan((f_resolved, f_remaining)), _scan((f_remaining, f_introduced)))
    assert diff.resolved == (f_resolved.fingerprint,)
    assert diff.remaining == (f_remaining.fingerprint,)
    assert diff.introduced == (f_introduced.fingerprint,)
