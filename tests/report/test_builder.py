from __future__ import annotations

from flaskproof.contracts.enums import (
    Confidence,
    FindingClass,
    HttpMethod,
    ScanStatus,
    ScopeCode,
    Severity,
)
from flaskproof.contracts.findings import CvssResult, Evidence, Finding
from flaskproof.contracts.report import DISCLAIMERS, ScanResult, ScanStats, ScopeDenial
from flaskproof.contracts.scope import Origin, SafetyLimits
from flaskproof.contracts.surface import CrawlStats
from flaskproof.report.builder import build_report


def _make_finding(
    fid: str,
    fc: FindingClass,
    confidence: Confidence,
    severity: Severity | None,
    remediation_id: str,
    path: str = "/a",
    param: str = "q",
) -> Finding:
    cvss = (
        CvssResult(vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", base=7.5, severity=severity, assumptions="a")
        if severity is not None
        else None
    )
    return Finding(
        id=fid,
        fingerprint=f"fp-{fid}",
        finding_class=fc,
        title="Title\x00" + "x" * 150,
        cwe="CWE-89",
        owasp="A05:2025",
        url="http://127.0.0.1:5000" + path,
        method="GET",
        path=path,
        param=param,
        sink="",
        role="anonymous",
        confidence=confidence,
        evidence=Evidence(redacted_excerpt="e" * 400),
        cvss=cvss,
        remediation_id=remediation_id,
        scan_id="scan-1",
        timestamp="2026-01-01T00:00:00Z",
    )


def _make_scan(findings: tuple[Finding, ...], denials: tuple[ScopeDenial, ...] = ()) -> ScanResult:
    return ScanResult(
        scan_id="scan-1",
        status=ScanStatus.COMPLETED,
        target=Origin(scheme="http", host="127.0.0.1", port=5000),
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:01:00Z",
        limits=SafetyLimits(),
        enabled_detectors=("sqli_error",),
        findings=findings,
        stats=ScanStats(scope_denials=len(denials)),
        crawl=CrawlStats(),
        scope_denials=denials,
    )


def test_build_report_orders_tiers_and_preserves_all() -> None:
    f_inc = _make_finding("inc", FindingClass.SQLI_ERROR, Confidence.INCONCLUSIVE, None, "flask_sqli_parameterize")
    f_prob = _make_finding("prob", FindingClass.SQLI_ERROR, Confidence.PROBABLE, None, "flask_sqli_parameterize")
    f_pol = _make_finding("pol", FindingClass.SECURITY_HEADER, Confidence.POLICY_OBSERVATION, None, "flask_security_headers")
    f_med = _make_finding("med", FindingClass.XSS_REFLECTED, Confidence.CONFIRMED_UNSAFE_CONTEXT, Severity.MEDIUM, "flask_xss_autoescape")
    f_high = _make_finding("high", FindingClass.SQLI_ERROR, Confidence.CONFIRMED_BEHAVIOR, Severity.HIGH, "flask_sqli_parameterize")

    report = build_report(_make_scan((f_inc, f_pol, f_med, f_prob, f_high)))
    assert [f.id for f in report.findings] == ["high", "med", "pol", "prob", "inc"]
    assert [r.remediation_id for r in report.remediations] == [
        "flask_security_headers",
        "flask_sqli_parameterize",
        "flask_xss_autoescape",
    ]
    assert report.disclaimers == DISCLAIMERS
    assert len(report.findings[0].title) == 120
    assert len(report.findings[0].evidence.redacted_excerpt) == 300


def test_build_report_caps_scope_denials_at_200() -> None:
    denials = tuple(
        ScopeDenial(
            timestamp="2026-01-01T00:00:00Z",
            method=HttpMethod.GET,
            url=f"http://127.0.0.1:5000/{i}",
            code=ScopeCode.HOST_NOT_LITERAL_LOOPBACK,
        )
        for i in range(250)
    )
    report = build_report(_make_scan((), denials=denials))
    assert len(report.scope_denials) == 200
    assert report.stats.scope_denials == 250
