from __future__ import annotations

from pathlib import Path

from reportlab import rl_config

from flaskproof.contracts.enums import Confidence, FindingClass, ScanStatus, Severity
from flaskproof.contracts.findings import CvssResult, Evidence, Finding
from flaskproof.contracts.report import ScanReport, ScanResult, ScanStats
from flaskproof.contracts.scope import Origin, SafetyLimits
from flaskproof.contracts.surface import CrawlStats
from flaskproof.report.builder import build_report
from flaskproof.report.pdf_export import write_report_pdf


def _report_with_findings(hostile: bool = False) -> ScanReport:
    title = "<b>XSS</b></para>&amp;<img src=x>\x00" + ("A" * 1000) if hostile else "Reflected XSS"
    excerpt = "<para>hello</para>\x00" + ("B" * 1000) if hostile else "q=qx7abc"
    finding = Finding(
        id="id-1",
        fingerprint="fp-1",
        finding_class=FindingClass.XSS_REFLECTED,
        title=title,
        cwe="CWE-79",
        owasp="A05:2025",
        url="http://127.0.0.1:5000/search?q=1",
        method="GET",
        path="/search",
        param="q",
        sink="",
        role="anonymous",
        confidence=Confidence.CONFIRMED_UNSAFE_CONTEXT,
        evidence=Evidence(redacted_excerpt=excerpt),
        cvss=CvssResult(
            vector="AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
            base=6.1,
            severity=Severity.MEDIUM,
            assumptions="Unsafe HTML context",
        ),
        remediation_id="flask_xss_autoescape",
        scan_id="scan-1",
        timestamp="2026-01-01T00:00:00Z",
    )
    scan = ScanResult(
        scan_id="scan-1",
        status=ScanStatus.COMPLETED,
        target=Origin(scheme="http", host="127.0.0.1", port=5000),
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:01:00Z",
        limits=SafetyLimits(),
        enabled_detectors=("xss_reflected",),
        findings=(finding,),
        stats=ScanStats(requests_sent=5, urls_crawled=2),
        crawl=CrawlStats(),
    )
    return build_report(scan)


def test_pdf_export_deterministic_and_valid(tmp_path: Path) -> None:
    report = _report_with_findings(hostile=False)
    p1 = tmp_path / "r1.pdf"
    p2 = tmp_path / "r2.pdf"
    write_report_pdf(report, p1)
    write_report_pdf(report, p2)
    b1 = p1.read_bytes()
    b2 = p2.read_bytes()
    assert b1.startswith(b"%PDF-")
    assert len(b1) > 5000
    assert b1 == b2


def test_pdf_export_handles_hostile_text_and_empty_findings(tmp_path: Path) -> None:
    prev = rl_config.pageCompression
    rl_config.pageCompression = 0
    try:
        hostile_pdf = tmp_path / "hostile.pdf"
        write_report_pdf(_report_with_findings(hostile=True), hostile_pdf)
        data = hostile_pdf.read_bytes()
        assert data.startswith(b"%PDF-")
        assert b"FlaskProof Security Report" in data

        empty_scan = ScanResult(
            scan_id="scan-empty",
            status=ScanStatus.COMPLETED,
            target=Origin(scheme="http", host="127.0.0.1", port=5000),
            started_at="2026-01-01T00:00:00Z",
            finished_at="2026-01-01T00:00:10Z",
            limits=SafetyLimits(),
            enabled_detectors=(),
            findings=(),
            stats=ScanStats(),
            crawl=CrawlStats(),
        )
        empty_pdf = tmp_path / "empty.pdf"
        write_report_pdf(build_report(empty_scan), empty_pdf)
        assert empty_pdf.read_bytes().startswith(b"%PDF-")
    finally:
        rl_config.pageCompression = prev
