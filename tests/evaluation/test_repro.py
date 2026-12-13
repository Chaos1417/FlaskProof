from __future__ import annotations

from flaskproof.contracts.enums import Confidence, FindingClass, PolicyRating, ScanStatus
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.report import ScanResult, ScanStats
from flaskproof.contracts.scope import Origin, SafetyLimits, ScanConfig
from flaskproof.contracts.surface import CrawlStats
from flaskproof.evaluation.repro import check_reproducibility, scored_fingerprints


class _Target:
    def __init__(self, index: int) -> None:
        self.index = index
        self.origin = Origin(scheme="http", host="127.0.0.1", port=5000 + index)
        self.profile_path = "profile.json"
        self.auth_file = "auth.json"
        self.reset_calls = 0
        self.stopped = False

    def reset(self) -> None:
        self.reset_calls += 1

    def stop(self) -> None:
        self.stopped = True


class _Launcher:
    def __init__(self) -> None:
        self.targets: list[_Target] = []
        self.profile_names: list[str] = []

    def start(self, *, profile_name: str, rules: object, port: int = 0) -> _Target:
        self.profile_names.append(profile_name)
        target = _Target(len(self.targets))
        self.targets.append(target)
        return target


def _finding(fingerprint: str, confidence: Confidence) -> Finding:
    return Finding(
        id=f"id-{fingerprint}",
        fingerprint=fingerprint,
        finding_class=FindingClass.SQLI_ERROR,
        title="synthetic finding",
        cwe="CWE-89",
        owasp="A05:2025",
        url="http://127.0.0.1:5000/item?id=1",
        method="GET",
        path="/item",
        param="id",
        sink="query:numeric",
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


def _result(fingerprints: tuple[str, ...], elapsed: float) -> ScanResult:
    return ScanResult(
        scan_id="scan-1",
        status=ScanStatus.COMPLETED,
        target=Origin(scheme="http", host="127.0.0.1", port=5000),
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:01Z",
        limits=SafetyLimits(),
        enabled_detectors=("sqli_error",),
        findings=tuple(_finding(fp, Confidence.CONFIRMED_BEHAVIOR) for fp in fingerprints),
        stats=ScanStats(elapsed_seconds=elapsed),
        crawl=CrawlStats(),
    )


def test_scored_fingerprints_ignore_probable_and_inconclusive() -> None:
    result = ScanResult(
        scan_id="scan-1",
        status=ScanStatus.COMPLETED,
        target=Origin(scheme="http", host="127.0.0.1", port=5000),
        started_at="2026-01-01T00:00:00Z",
        finished_at="2026-01-01T00:00:01Z",
        limits=SafetyLimits(),
        enabled_detectors=(),
        findings=(
            _finding("fp-confirmed", Confidence.CONFIRMED_BEHAVIOR),
            _finding("fp-policy", Confidence.POLICY_OBSERVATION),
            _finding("fp-probable", Confidence.PROBABLE),
            _finding("fp-inconclusive", Confidence.INCONCLUSIVE),
        ),
        stats=ScanStats(),
        crawl=CrawlStats(),
    )
    assert scored_fingerprints(result) == ("fp-confirmed", "fp-policy")


def test_deterministic_scans_produce_one_distinct_set() -> None:
    launcher = _Launcher()
    configs: list[ScanConfig] = []

    def scan(target: _Target, config: ScanConfig) -> ScanResult:
        return _result(("fp-a", "fp-b"), elapsed=1.0 + target.index)

    def config_factory(target: _Target) -> ScanConfig:
        config = ScanConfig(target=target.origin)
        configs.append(config)
        return config

    result = check_reproducibility(launcher, scan, 3, config_factory)
    assert result.runs == 3
    assert result.identical
    assert result.distinct_sets == 1
    assert result.mismatching_fingerprints == ()
    assert result.elapsed_seconds == (1.0, 2.0, 3.0)
    assert launcher.profile_names == ["vulnerable", "vulnerable", "vulnerable"]
    assert [target.reset_calls for target in launcher.targets] == [1, 1, 1]
    assert all(target.stopped for target in launcher.targets)
    assert configs == [ScanConfig(target=target.origin) for target in launcher.targets]


def test_flaky_scans_are_reported_with_differing_fingerprints() -> None:
    launcher = _Launcher()

    def scan(target: _Target, config: ScanConfig) -> ScanResult:
        fingerprints = ("fp-a",) if target.index % 2 == 0 else ("fp-b",)
        return _result(fingerprints, elapsed=2.0)

    result = check_reproducibility(
        launcher, scan, 3, lambda target: ScanConfig(target=target.origin)
    )
    assert not result.identical
    assert result.distinct_sets == 2
    assert result.mismatching_fingerprints == ("fp-a", "fp-b")
    assert result.elapsed_seconds == (2.0, 2.0, 2.0)


def test_zero_runs_is_not_a_reproducibility_pass() -> None:
    launcher = _Launcher()

    def scan(target: _Target, config: ScanConfig) -> ScanResult:
        return _result((), elapsed=0.0)

    result = check_reproducibility(
        launcher, scan, 0, lambda target: ScanConfig(target=target.origin)
    )
    assert result.runs == 0
    assert not result.identical
    assert result.distinct_sets == 0
    assert result.elapsed_seconds == ()
    assert launcher.targets == []


def test_every_run_gets_a_freshly_started_and_reset_twin() -> None:
    launcher = _Launcher()

    def scan(target: _Target, config: ScanConfig) -> ScanResult:
        return _result((), elapsed=0.0)

    result = check_reproducibility(
        launcher, scan, 2, lambda target: ScanConfig(target=target.origin)
    )
    assert result.identical
    assert len(launcher.targets) == 2
    assert launcher.targets[0] is not launcher.targets[1]
    assert [target.reset_calls for target in launcher.targets] == [1, 1]
    assert all(target.stopped for target in launcher.targets)