from __future__ import annotations

from pathlib import Path

from flaskproof.contracts.enums import Confidence, FindingClass, PolicyRating, ScanStatus
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.ids import compute_fingerprint
from flaskproof.contracts.report import ScanResult, ScanStats
from flaskproof.contracts.scope import Origin, SafetyLimits
from flaskproof.contracts.surface import CrawlStats
from flaskproof.evaluation.manifest_io import load_manifest
from flaskproof.evaluation.zap_compare import ZAP_CONTEXT_NOTE, compare_zap

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = PROJECT_ROOT / "lab" / "manifest" / "ground_truth_v1.json"
ZAP_SAMPLE = Path(__file__).resolve().parents[1] / "data" / "zap_sample.json"
ORIGIN = Origin(scheme="http", host="127.0.0.1", port=5000)


def _finding(
    finding_class: FindingClass,
    *,
    path: str,
    param: str,
    sink: str,
    confidence: Confidence = Confidence.CONFIRMED_BEHAVIOR,
    method: str = "GET",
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
        remediation_id="synthetic_remediation",
        virtual_patch_id=None,
        accessory=False,
        scan_id="scan-1",
        timestamp="2026-01-01T00:00:00Z",
    )


def _result(*findings: Finding) -> ScanResult:
    return ScanResult(
        scan_id="scan-1",
        status=ScanStatus.COMPLETED,
        target=ORIGIN,
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:05Z",
        limits=SafetyLimits(),
        enabled_detectors=("sqli_boolean", "xss_reflected"),
        findings=findings,
        stats=ScanStats(),
        crawl=CrawlStats(),
    )


def test_zap_instances_are_mapped_to_manifest_rows() -> None:
    manifest = load_manifest(MANIFEST_PATH)
    result = _result(
        _finding(
            FindingClass.SQLI_BOOLEAN,
            path="/products",
            param="category",
            sink="query:single_quote",
        ),
        _finding(FindingClass.XSS_REFLECTED, path="/greet", param="name", sink="html_text"),
    )
    comparison = compare_zap(ZAP_SAMPLE, result, manifest)
    assert comparison.zap_alert_count == 6
    assert {item.matched_entry_id for item in comparison.matched} == {
        "GT-01",
        "GT-07",
        "GT-18",
        "GT-21",
        "GT-23",
    }
    assert len(comparison.only_zap) == 1
    assert comparison.only_zap[0].cwe == "CWE-1021"
    assert comparison.only_flaskproof == ("GT-02",)
    assert ZAP_CONTEXT_NOTE in comparison.notes


def test_path_templates_match_concrete_zap_urls() -> None:
    manifest = load_manifest(MANIFEST_PATH)
    comparison = compare_zap(ZAP_SAMPLE, _result(), manifest)
    order_match = next(item for item in comparison.matched if item.matched_entry_id == "GT-18")
    assert order_match.param == "id"
    assert order_match.url.endswith("/orders/2")


def test_alert_names_disambiguate_shared_cwe_rows() -> None:
    manifest = load_manifest(MANIFEST_PATH)
    comparison = compare_zap(ZAP_SAMPLE, _result(), manifest)
    header = next(item for item in comparison.matched if item.cwe == "CWE-693")
    assert header.matched_entry_id == "GT-21"


def test_unreadable_zap_json_returns_notes_instead_of_raising(tmp_path: Path) -> None:
    manifest = load_manifest(MANIFEST_PATH)
    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    comparison = compare_zap(broken, _result(), manifest)
    assert comparison.zap_alert_count == 0
    assert comparison.matched == ()
    assert comparison.only_zap == ()
    assert comparison.only_flaskproof == ()
    assert comparison.notes == ("zap json could not be read",)


def test_missing_zap_file_returns_notes_instead_of_raising(tmp_path: Path) -> None:
    manifest = load_manifest(MANIFEST_PATH)
    comparison = compare_zap(tmp_path / "absent.json", _result(), manifest)
    assert comparison.zap_alert_count == 0
    assert comparison.notes == ("zap json could not be read",)