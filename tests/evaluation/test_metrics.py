from __future__ import annotations

from flaskproof.contracts.enums import (
    Confidence,
    CoverageLevel,
    FindingClass,
    HardenedStatus,
    HttpMethod,
    PolicyRating,
    ScanStatus,
    Tier,
)
from flaskproof.contracts.evaluation import GroundTruthEntry, GroundTruthManifest
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.ids import compute_fingerprint
from flaskproof.contracts.report import ScanResult, ScanStats
from flaskproof.contracts.scope import Origin, SafetyLimits
from flaskproof.contracts.surface import CrawlStats
from flaskproof.evaluation.matcher import match
from flaskproof.evaluation.metrics import compute_run_metrics

ORIGIN = Origin(scheme="http", host="127.0.0.1", port=5000)


def _entry(
    entry_id: str,
    finding_class: FindingClass,
    *,
    method: HttpMethod = HttpMethod.GET,
    path: str = "/item",
    param: str = "id",
    sink: str = "query:numeric",
    match_family: str = "sqli",
    coverage: CoverageLevel = CoverageLevel.DETECTED,
    tier: Tier = Tier.CORE,
) -> GroundTruthEntry:
    return GroundTruthEntry(
        entry_id=entry_id,
        finding_class=finding_class,
        match_family=match_family,
        method=method,
        path=path,
        param=param,
        sink=sink,
        owasp="A05:2025",
        cwe="CWE-89",
        coverage=coverage,
        tier=tier,
        hardened_status=HardenedStatus.FIXED,
        evidence_hint="synthetic hint",
    )


def _finding(
    finding_class: FindingClass,
    *,
    confidence: Confidence = Confidence.CONFIRMED_BEHAVIOR,
    method: str = "GET",
    path: str = "/item",
    param: str = "id",
    sink: str = "query:numeric",
) -> Finding:
    fingerprint = compute_fingerprint(
        finding_class=finding_class,
        method=method,
        path=path,
        param=param,
        sink=sink,
    )
    return Finding(
        id=f"finding-{fingerprint[:12]}",
        fingerprint=fingerprint,
        finding_class=finding_class,
        title="synthetic finding",
        cwe="CWE-89",
        owasp="A05:2025",
        url=f"http://127.0.0.1:5000{path}",
        method=method,
        path=path,
        param=param,
        sink=sink,
        role="anonymous",
        confidence=confidence,
        evidence=Evidence(),
        cvss=None,
        policy_rating=PolicyRating.LOW if confidence is Confidence.POLICY_OBSERVATION else None,
        remediation_id="flask_sqli_parameterize",
        virtual_patch_id=None,
        accessory=False,
        scan_id="scan-1",
        timestamp="2026-01-01T00:00:00Z",
    )


def _result(
    *findings: Finding,
    requests: int = 40,
    elapsed: float = 1.5,
    status: ScanStatus = ScanStatus.COMPLETED,
) -> ScanResult:
    return ScanResult(
        scan_id="scan-1",
        status=status,
        target=ORIGIN,
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:05Z",
        limits=SafetyLimits(),
        enabled_detectors=("sqli_error",),
        findings=findings,
        stats=ScanStats(requests_sent=requests, elapsed_seconds=elapsed),
        crawl=CrawlStats(),
    )


def test_one_false_positive_in_twenty_findings_gives_exact_precision_095() -> None:
    entries = tuple(
        _entry(f"GT-{index:02d}", FindingClass.SQLI_ERROR, path=f"/p{index}")
        for index in range(1, 21)
    )
    manifest = GroundTruthManifest(version="1", lab_name="lab", entries=entries)
    findings = tuple(
        _finding(FindingClass.SQLI_ERROR, path=f"/p{index}") for index in range(1, 20)
    ) + (_finding(FindingClass.SQLI_ERROR, path="/unmatched"),)
    result = _result(*findings)
    matched = match(result, manifest, include_stretch=False)
    metrics = compute_run_metrics(result, matched, run_index=0, target_name="vulnerable")
    assert (metrics.tp, metrics.fp, metrics.fn) == (19, 1, 1)
    assert metrics.precision == 0.95
    assert metrics.recall == 0.95
    assert metrics.false_positive_fingerprints == (result.findings[-1].fingerprint,)


def test_empty_manifest_and_result_have_undefined_ratios() -> None:
    manifest = GroundTruthManifest(version="1", lab_name="lab", entries=())
    result = _result()
    metrics = compute_run_metrics(
        result,
        match(result, manifest, include_stretch=False),
        run_index=2,
        target_name="hardened",
    )
    assert metrics.precision is None
    assert metrics.recall is None
    assert metrics.per_family == ()
    assert (metrics.tp, metrics.fp, metrics.fn) == (0, 0, 0)


def test_per_family_tallies_confirmed_and_policy_rows() -> None:
    manifest = GroundTruthManifest(
        version="1",
        lab_name="lab",
        entries=(
            _entry("GT-01", FindingClass.SQLI_ERROR),
            _entry(
                "GT-21",
                FindingClass.SECURITY_HEADER,
                path="*",
                param="content-security-policy",
                sink="missing",
                match_family="security_header",
            ),
        ),
    )
    result = _result(
        _finding(FindingClass.SQLI_ERROR),
        _finding(
            FindingClass.SECURITY_HEADER,
            confidence=Confidence.POLICY_OBSERVATION,
            path="*",
            param="content-security-policy",
            sink="missing",
        ),
    )
    metrics = compute_run_metrics(
        result,
        match(result, manifest, include_stretch=False),
        run_index=0,
        target_name="vulnerable",
    )
    by_family = {row.match_family: row for row in metrics.per_family}
    assert by_family["sqli"].tp == 1
    assert by_family["sqli"].precision == 1.0
    assert by_family["security_header"].tp == 1
    assert by_family["security_header"].recall == 1.0
    assert metrics.policy_tp == 1


def test_excluded_rows_and_bonus_matches_are_reported() -> None:
    manifest = GroundTruthManifest(
        version="1",
        lab_name="lab",
        entries=(
            _entry(
                "GT-10",
                FindingClass.XSS_STORED,
                method=HttpMethod.POST,
                path="/guestbook",
                param="message",
                sink="html_text",
                match_family="xss_stored",
                tier=Tier.STRETCH,
            ),
        ),
    )
    result = _result(
        _finding(
            FindingClass.XSS_STORED,
            method="POST",
            path="/guestbook",
            param="message",
            sink="html_text",
        )
    )
    metrics = compute_run_metrics(
        result,
        match(result, manifest, include_stretch=False),
        run_index=0,
        target_name="vulnerable",
    )
    assert metrics.bonus_matches == ("GT-10",)
    assert [(row.entry_id, row.reason) for row in metrics.excluded_rows] == [
        ("GT-10", "tier:stretch")
    ]
    assert metrics.tp == 0
    assert metrics.fp == 0
    assert metrics.confirmed_fingerprints == (result.findings[0].fingerprint,)


def test_result_stats_and_status_are_carried_into_the_metrics() -> None:
    manifest = GroundTruthManifest(version="1", lab_name="lab", entries=())
    result = _result(requests=123, elapsed=4.25, status=ScanStatus.COMPLETED_WITH_LIMITS)
    metrics = compute_run_metrics(
        result,
        match(result, manifest, include_stretch=False),
        run_index=7,
        target_name="vulnerable",
    )
    assert metrics.run_index == 7
    assert metrics.target_name == "vulnerable"
    assert metrics.status is ScanStatus.COMPLETED_WITH_LIMITS
    assert metrics.requests_sent == 123
    assert metrics.elapsed_seconds == 4.25