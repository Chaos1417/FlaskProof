from __future__ import annotations

from pathlib import Path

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
from flaskproof.contracts.scope import Origin, SafetyLimits, ScanConfig
from flaskproof.contracts.serde import dumps_pretty
from flaskproof.contracts.surface import CrawlStats
from flaskproof.evaluation.harness import run_evaluation
from flaskproof.evaluation.manifest_io import manifest_sha256


class _Target:
    def __init__(self, profile_name: str, index: int) -> None:
        self.profile_name = profile_name
        self.origin = Origin(scheme="http", host="127.0.0.1", port=5000 + index)
        self.profile_path = f"{profile_name}-profile.json"
        self.auth_file = f"{profile_name}-auth.json"
        self.reset_calls = 0
        self.stopped = False

    def reset(self) -> None:
        self.reset_calls += 1

    def stop(self) -> None:
        self.stopped = True


class _Launcher:
    def __init__(self) -> None:
        self.targets: list[_Target] = []

    def start(self, *, profile_name: str, rules: object, port: int = 0) -> _Target:
        target = _Target(profile_name, len(self.targets))
        self.targets.append(target)
        return target


class _Scanner:
    def __init__(self, hardened_findings: tuple[Finding, ...] = ()) -> None:
        self.hardened_findings = hardened_findings
        self.calls: list[tuple[str, ScanConfig]] = []

    def __call__(self, target: _Target, config: ScanConfig) -> ScanResult:
        self.calls.append((target.profile_name, config))
        if target.profile_name == "hardened":
            return _result(*self.hardened_findings)
        return _result(*_vulnerable_findings())


def _entry(
    entry_id: str,
    finding_class: FindingClass,
    *,
    path: str,
    param: str,
    sink: str,
    match_family: str,
    cwe: str,
) -> GroundTruthEntry:
    return GroundTruthEntry(
        entry_id=entry_id,
        finding_class=finding_class,
        match_family=match_family,
        method=HttpMethod.GET,
        path=path,
        param=param,
        sink=sink,
        owasp="A05:2025",
        cwe=cwe,
        coverage=CoverageLevel.DETECTED,
        tier=Tier.CORE,
        hardened_status=HardenedStatus.FIXED,
        evidence_hint="synthetic hint",
    )


def _manifest() -> GroundTruthManifest:
    return GroundTruthManifest(
        version="1",
        lab_name="synthetic-lab",
        entries=(
            _entry(
                "GT-01",
                FindingClass.SQLI_ERROR,
                path="/item",
                param="id",
                sink="query:numeric",
                match_family="sqli",
                cwe="CWE-89",
            ),
            _entry(
                "GT-07",
                FindingClass.XSS_REFLECTED,
                path="/greet",
                param="name",
                sink="html_text",
                match_family="xss_reflected",
                cwe="CWE-79",
            ),
        ),
    )


def _finding(
    finding_class: FindingClass,
    *,
    path: str,
    param: str,
    sink: str,
    confidence: Confidence = Confidence.CONFIRMED_BEHAVIOR,
) -> Finding:
    fingerprint = compute_fingerprint(
        finding_class=finding_class, method="GET", path=path, param=param, sink=sink
    )
    return Finding(
        id=f"finding-{fingerprint[:12]}",
        fingerprint=fingerprint,
        finding_class=finding_class,
        title="synthetic finding",
        cwe="CWE-89",
        owasp="A05:2025",
        url=f"http://127.0.0.1:5000{path}",
        method="GET",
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


def _vulnerable_findings() -> tuple[Finding, ...]:
    return (
        _finding(FindingClass.SQLI_ERROR, path="/item", param="id", sink="query:numeric"),
        _finding(FindingClass.XSS_REFLECTED, path="/greet", param="name", sink="html_text"),
    )


def _result(*findings: Finding) -> ScanResult:
    return ScanResult(
        scan_id="scan-1",
        status=ScanStatus.COMPLETED,
        target=Origin(scheme="http", host="127.0.0.1", port=5000),
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:05Z",
        limits=SafetyLimits(),
        enabled_detectors=("sqli_error", "xss_reflected"),
        findings=findings,
        stats=ScanStats(requests_sent=42, elapsed_seconds=1.0),
        crawl=CrawlStats(),
    )


def _manifest_path(tmp_path: Path) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(dumps_pretty(_manifest()), encoding="utf-8", newline="\n")
    return path


def test_full_evaluation_runs_both_twins_and_reproducibility(tmp_path: Path) -> None:
    path = _manifest_path(tmp_path)
    launcher = _Launcher()
    scanner = _Scanner()
    report = run_evaluation(
        launcher,
        scanner,
        path,
        include_stretch=False,
        runs=2,
        zap_json=None,
        hardware_note="synthetic hardware",
    )
    assert report.manifest_version == "1"
    assert report.manifest_sha256 == manifest_sha256(path)
    assert report.hardware_note == "synthetic hardware"
    assert (report.vulnerable.tp, report.vulnerable.fp, report.vulnerable.fn) == (2, 0, 0)
    assert report.vulnerable.precision == 1.0
    assert report.vulnerable.recall == 1.0
    assert report.vulnerable.requests_sent == 42
    assert (report.hardened.tp, report.hardened.fp) == (0, 0)
    assert report.reproducibility is not None
    assert report.reproducibility.identical
    assert report.reproducibility.runs == 2
    assert report.zap is None
    assert report.all_passed
    assert [target.profile_name for target in launcher.targets] == [
        "vulnerable",
        "hardened",
        "vulnerable",
        "vulnerable",
    ]
    assert [target.reset_calls for target in launcher.targets] == [1, 1, 1, 1]
    assert all(target.stopped for target in launcher.targets)
    assert all(config.authenticated for _, config in scanner.calls)
    assert all(not config.include_stretch for _, config in scanner.calls)


def test_hardened_twin_finding_fails_the_evaluation(tmp_path: Path) -> None:
    path = _manifest_path(tmp_path)
    hardened = (_finding(FindingClass.SQLI_ERROR, path="/item", param="id", sink="query:numeric"),)
    report = run_evaluation(
        _Launcher(),
        _Scanner(hardened_findings=hardened),
        path,
        include_stretch=False,
        runs=0,
        zap_json=None,
        hardware_note="",
    )
    assert report.hardened.fp == 1
    criterion = next(item for item in report.criteria if item.name == "hardened_confirmed_fp")
    assert not criterion.passed
    assert not report.all_passed
    assert report.reproducibility is None