from __future__ import annotations

import json
from pathlib import Path

import pytest

from flaskproof.contracts.enums import Confidence, FindingClass, ScanStatus, Severity
from flaskproof.contracts.findings import CvssResult, Evidence, Finding
from flaskproof.contracts.report import ScanResult, ScanStats
from flaskproof.contracts.scope import Origin, SafetyLimits
from flaskproof.contracts.surface import CrawlStats
from flaskproof.report.builder import build_report
from flaskproof.report.json_export import read_report_json, write_report_json


def _sample_report() -> object:
    finding = Finding(
        id="id-1",
        fingerprint="fp-1",
        finding_class=FindingClass.SQLI_ERROR,
        title="SQL Injection (Error)",
        cwe="CWE-89",
        owasp="A05:2025",
        url="http://127.0.0.1:5000/item?id=1",
        method="GET",
        path="/item",
        param="id",
        sink="",
        role="anonymous",
        confidence=Confidence.CONFIRMED_BEHAVIOR,
        evidence=Evidence(redacted_excerpt="sqlite3.OperationalError"),
        cvss=CvssResult(
            vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            base=7.5,
            severity=Severity.HIGH,
            assumptions="Read-only proof",
        ),
        remediation_id="flask_sqli_parameterize",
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
        enabled_detectors=("sqli_error",),
        findings=(finding,),
        stats=ScanStats(requests_sent=10, urls_crawled=3),
        crawl=CrawlStats(),
    )
    return build_report(scan)


def test_json_export_round_trip_and_determinism(tmp_path: Path) -> None:
    report = _sample_report()
    p1 = tmp_path / "r1.json"
    p2 = tmp_path / "r2.json"
    write_report_json(report, p1)  # type: ignore[arg-type]
    write_report_json(report, p2)  # type: ignore[arg-type]
    assert p1.read_bytes() == p2.read_bytes()

    raw = json.loads(p1.read_text(encoding="utf-8"))
    assert raw["findings"][0]["class"] == "sqli_error"
    assert "finding_class" not in raw["findings"][0]

    loaded = read_report_json(p1)
    assert loaded == report


def test_json_export_rejects_unknown_fields(tmp_path: Path) -> None:
    p = tmp_path / "bad.json"
    p.write_text('{"unknown": 1}', encoding="utf-8")
    with pytest.raises(ValueError, match="unknown fields"):
        read_report_json(p)
