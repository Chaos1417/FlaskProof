from __future__ import annotations

from pathlib import Path

from lab.launcher import LabLauncher

from flaskproof.contracts.enums import Confidence, HardenedStatus
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.scope import HARD_LIMITS, ScanConfig
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.credentials import AuthFileCredentialSource
from flaskproof.core.profile_io import load_profile
from flaskproof.evaluation.manifest_io import load_manifest
from flaskproof.pipeline.persistence import read_scan_result, write_scan_result
from flaskproof.pipeline.runner import ScanRunner

MANIFEST_PATH = Path(__file__).resolve().parents[2] / "lab" / "manifest" / "ground_truth_v1.json"


def _confirmed_findings(findings: tuple[Finding, ...]) -> tuple[Finding, ...]:
    return tuple(
        finding
        for finding in findings
        if finding.confidence.value.startswith("confirmed")
    )


def _policy_findings(findings: tuple[Finding, ...]) -> tuple[Finding, ...]:
    return tuple(
        finding
        for finding in findings
        if finding.confidence is Confidence.POLICY_OBSERVATION
    )


def test_hardened_twin_zero_confirmed_findings(tmp_path: Path) -> None:
    target = LabLauncher().start(profile_name="hardened", rules=None)
    try:
        profile = load_profile(target.profile_path)
        credentials = AuthFileCredentialSource().load(profile, target.auth_file)
        config = ScanConfig(
            target=target.origin,
            limits=HARD_LIMITS,
            profile_path=target.profile_path,
            auth_file=target.auth_file,
            authenticated=True,
        )
        runner = ScanRunner(
            config,
            profile,
            credentials,
            clock=FixedClock("2026-12-13T00:00:00Z", tick=0.001),
            canaries=SequenceCanaryFactory(),
        )
        result = runner.run()
        confirmed = _confirmed_findings(result.findings)
        assert len(confirmed) == 0, (
            f"unexpected confirmed findings on hardened twin: "
            f"{[(f.finding_class, f.path, f.param) for f in confirmed]}"
        )
    finally:
        target.stop()


def test_hardened_twin_policy_matches_remaining_rows_only() -> None:
    manifest = load_manifest(MANIFEST_PATH)
    remaining_ids = frozenset(
        entry.entry_id
        for entry in manifest.entries
        if entry.hardened_status is HardenedStatus.REMAINING
    )
    assert len(remaining_ids) == 0, (
        f"v1 manifest has {len(remaining_ids)} intentionally remaining rows: "
        f"{sorted(remaining_ids)}"
    )


def test_hardened_twin_policy_false_positives_zero(tmp_path: Path) -> None:
    target = LabLauncher().start(profile_name="hardened", rules=None)
    try:
        profile = load_profile(target.profile_path)
        credentials = AuthFileCredentialSource().load(profile, target.auth_file)
        config = ScanConfig(
            target=target.origin,
            limits=HARD_LIMITS,
            profile_path=target.profile_path,
            auth_file=target.auth_file,
            authenticated=True,
        )
        runner = ScanRunner(
            config,
            profile,
            credentials,
            clock=FixedClock("2026-12-13T00:00:00Z", tick=0.001),
            canaries=SequenceCanaryFactory(),
        )
        result = runner.run()
        policy = _policy_findings(result.findings)
        assert len(policy) == 0, (
            f"unexpected policy findings on hardened twin: "
            f"{[(f.finding_class, f.path) for f in policy]}"
        )
    finally:
        target.stop()


def test_hardened_twin_scan_result_serializable(tmp_path: Path) -> None:
    target = LabLauncher().start(profile_name="hardened", rules=None)
    try:
        profile = load_profile(target.profile_path)
        credentials = AuthFileCredentialSource().load(profile, target.auth_file)
        config = ScanConfig(
            target=target.origin,
            limits=HARD_LIMITS,
            profile_path=target.profile_path,
            auth_file=target.auth_file,
            authenticated=True,
        )
        runner = ScanRunner(
            config,
            profile,
            credentials,
            clock=FixedClock("2026-12-13T00:00:00Z", tick=0.001),
            canaries=SequenceCanaryFactory(),
        )
        result = runner.run()
        path = write_scan_result(result, tmp_path)
        restored = read_scan_result(path)
        assert restored.scan_id == result.scan_id
        assert len(restored.findings) == len(result.findings)
    finally:
        target.stop()