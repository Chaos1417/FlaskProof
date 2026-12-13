from __future__ import annotations

from pathlib import Path

import pytest
from lab.launcher import LabLauncher

from flaskproof.contracts.scope import HARD_LIMITS, ScanConfig
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.credentials import AuthFileCredentialSource
from flaskproof.core.profile_io import load_profile
from flaskproof.pipeline.persistence import read_scan_result, write_scan_result
from flaskproof.pipeline.runner import ScanRunner


@pytest.mark.parametrize("profile_name", ("vulnerable", "hardened"))
def test_full_lab_scan(tmp_path: Path, profile_name: str) -> None:
    launcher = LabLauncher()
    target = launcher.start(profile_name=profile_name, rules=None)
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
        assert restored.stats.requests_sent <= 1000
        if profile_name == "vulnerable":
            assert result.status.value in ("completed", "completed_with_limits")
        else:
            assert not any(finding.confidence.value.startswith("confirmed") for finding in result.findings)
    finally:
        target.stop()
