from __future__ import annotations

from flaskproof.contracts.enums import (
    Confidence,
    CoverageLevel,
    FindingClass,
    HardenedStatus,
    HttpMethod,
    PolicyRating,
    Tier,
)
from flaskproof.contracts.evaluation import GroundTruthEntry, GroundTruthManifest
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.ids import compute_fingerprint
from flaskproof.contracts.report import ScanResult, ScanStats
from flaskproof.contracts.scope import Origin, SafetyLimits
from flaskproof.contracts.surface import CrawlStats
from flaskproof.evaluation.matcher import match, match_all_as_false_positives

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


def _manifest(*entries: GroundTruthEntry) -> GroundTruthManifest:
    return GroundTruthManifest(version="1", lab_name="lab", entries=entries)


def _result(*findings: Finding) -> ScanResult:
    return ScanResult(
        scan_id="scan-1",
        status="completed",
        target=ORIGIN,
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:05Z",
        limits=SafetyLimits(),
        enabled_detectors=("sqli_error",),
        findings=findings,
        stats=ScanStats(),
        crawl=CrawlStats(),
    )


def test_exact_match_is_one_true_positive() -> None:
    manifest = _manifest(_entry("GT-01", FindingClass.SQLI_ERROR))
    result = _result(_finding(FindingClass.SQLI_ERROR))
    matched = match(result, manifest, include_stretch=False)
    assert [row.entry_id for row in matched.tp_pairs] == ["GT-01"]
    assert matched.fn == ()
    assert matched.fp == ()


def test_unmatched_finding_is_false_positive_and_row_is_fn() -> None:
    manifest = _manifest(_entry("GT-01", FindingClass.SQLI_ERROR))
    result = _result(_finding(FindingClass.SQLI_ERROR, path="/unknown"))
    matched = match(result, manifest, include_stretch=False)
    assert matched.tp_pairs == ()
    assert [row.fingerprint for row in matched.fp] == [result.findings[0].fingerprint]
    assert [row.entry_id for row in matched.fn] == ["GT-01"]


def test_error_and_boolean_on_the_same_parameter_share_one_true_positive() -> None:
    manifest = _manifest(
        _entry(
            "GT-02",
            FindingClass.SQLI_BOOLEAN,
            path="/products",
            param="category",
            sink="query:single_quote",
        )
    )
    result = _result(
        _finding(
            FindingClass.SQLI_ERROR,
            path="/products",
            param="category",
            sink="query:single_quote",
        ),
        _finding(
            FindingClass.SQLI_BOOLEAN,
            path="/products",
            param="category",
            sink="query:single_quote",
        ),
    )
    matched = match(result, manifest, include_stretch=False)
    assert len(matched.tp_pairs) == 1
    assert matched.fp == ()
    assert matched.fn == ()


def test_stretch_row_is_excluded_and_matching_it_is_a_bonus() -> None:
    manifest = _manifest(
        _entry(
            "GT-10",
            FindingClass.XSS_STORED,
            method=HttpMethod.POST,
            path="/guestbook",
            param="message",
            sink="html_text",
            match_family="xss_stored",
            tier=Tier.STRETCH,
        )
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
    matched = match(result, manifest, include_stretch=False)
    assert matched.tp_pairs == ()
    assert matched.fp == ()
    assert [row.entry_id for row in matched.bonus] == ["GT-10"]
    assert [(row.entry_id, row.reason) for row in matched.excluded] == [("GT-10", "tier:stretch")]
    included = match(result, manifest, include_stretch=True)
    assert [row.entry_id for row in included.tp_pairs] == ["GT-10"]
    assert included.bonus == ()
    assert included.excluded == ()


def test_guided_row_is_excluded_from_recall() -> None:
    manifest = _manifest(_entry("GT-00", FindingClass.SQLI_TIME, coverage=CoverageLevel.GUIDED))
    result = _result(_finding(FindingClass.SQLI_TIME))
    matched = match(result, manifest, include_stretch=True)
    assert matched.tp_pairs == ()
    assert matched.fn == ()
    assert [row.entry_id for row in matched.bonus] == ["GT-00"]
    assert [row.reason for row in matched.excluded] == ["coverage:guided"]


def test_cookie_flags_on_the_same_cookie_do_not_collide() -> None:
    manifest = _manifest(
        _entry(
            "GT-23",
            FindingClass.COOKIE_FLAG,
            path="*",
            param="lab_sid",
            sink="httponly",
            match_family="cookie_flag",
        ),
        _entry(
            "GT-24",
            FindingClass.COOKIE_FLAG,
            path="*",
            param="lab_sid",
            sink="samesite",
            match_family="cookie_flag",
        ),
    )
    result = _result(
        _finding(
            FindingClass.COOKIE_FLAG,
            confidence=Confidence.POLICY_OBSERVATION,
            path="*",
            param="lab_sid",
            sink="httponly",
        )
    )
    matched = match(result, manifest, include_stretch=False)
    assert [row.entry_id for row in matched.policy_tp_pairs] == ["GT-23"]
    assert [row.entry_id for row in matched.policy_fn] == ["GT-24"]


def test_hardened_twin_treats_every_scored_finding_as_false_positive() -> None:
    result = _result(
        _finding(FindingClass.SQLI_ERROR),
        _finding(
            FindingClass.SECURITY_HEADER,
            confidence=Confidence.POLICY_OBSERVATION,
            path="*",
            param="content-security-policy",
            sink="missing",
        ),
        _finding(FindingClass.SQLI_ERROR, confidence=Confidence.PROBABLE, path="/probable"),
    )
    matched = match_all_as_false_positives(result)
    assert len(matched.fp) == 1
    assert len(matched.policy_fp) == 1
    assert matched.tp_pairs == matched.fn == ()