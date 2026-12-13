from __future__ import annotations

from pathlib import Path

from lab.launcher import LabLauncher

from flaskproof.contracts.enums import ScanStatus
from flaskproof.contracts.scope import HARD_LIMITS, ScanConfig
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.credentials import AuthFileCredentialSource
from flaskproof.core.profile_io import load_profile
from flaskproof.pipeline.runner import ScanRunner


def test_full_scan_stays_within_request_budget(tmp_path: Path) -> None:
    target = LabLauncher().start(profile_name="vulnerable", rules=None)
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
        assert result.stats.requests_sent <= 1000
        assert result.status in (ScanStatus.COMPLETED, ScanStatus.COMPLETED_WITH_LIMITS)
    finally:
        target.stop()


def test_scan_finishes_within_time_budget(tmp_path: Path) -> None:
    target = LabLauncher().start(profile_name="vulnerable", rules=None)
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
        assert result.stats.elapsed_seconds <= 300.0
    finally:
        target.stop()


def test_per_phase_budgets_are_respected(tmp_path: Path) -> None:
    target = LabLauncher().start(profile_name="vulnerable", rules=None)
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
        by_phase = dict(result.stats.requests_by_phase)
        assert by_phase.get("crawl", 0) <= 250
        assert by_phase.get("sqli", 0) <= 400
        assert by_phase.get("xss", 0) <= 100
        assert by_phase.get("injection_other", 0) <= 80
        assert by_phase.get("access_config", 0) <= 120
        assert result.stats.requests_sent <= 1000
    finally:
        target.stop()


def test_hardened_twin_scan_stays_within_budget(tmp_path: Path) -> None:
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
        assert result.stats.requests_sent <= 1000
        assert result.stats.elapsed_seconds <= 300.0
    finally:
        target.stop()