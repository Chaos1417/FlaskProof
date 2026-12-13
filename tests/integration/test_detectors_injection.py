from __future__ import annotations

from pathlib import Path

import pytest
from lab.launcher import LabLauncher

from flaskproof.contracts.enums import FindingClass
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.scope import HARD_LIMITS, ScanConfig
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.core.credentials import AuthFileCredentialSource
from flaskproof.core.profile_io import load_profile
from flaskproof.pipeline.runner import ScanRunner

P8_INJECTION_CLASSES = frozenset(
    {
        FindingClass.OPEN_REDIRECT,
        FindingClass.PATH_TRAVERSAL,
        FindingClass.COMMAND_ECHO,
        FindingClass.XSS_STORED,
    }
)


def _confirmed_classes(findings: tuple[Finding, ...]) -> frozenset[FindingClass]:
    return frozenset(
        finding.finding_class for finding in findings if finding.confidence.value.startswith("confirmed")
    )


@pytest.mark.parametrize("profile_name", ("vulnerable", "hardened"))
def test_p8_detectors_on_lab_twins(tmp_path: Path, profile_name: str) -> None:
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
            include_stretch=True,
            enabled_detectors=("open_redirect", "path_traversal", "command_echo", "xss_stored"),
        )
        runner = ScanRunner(
            config,
            profile,
            credentials,
            clock=FixedClock("2026-12-13T00:00:00Z", tick=0.001),
            canaries=SequenceCanaryFactory(),
        )
        result = runner.run()
        found = _confirmed_classes(result.findings)
        if profile_name == "vulnerable":
            assert P8_INJECTION_CLASSES.issubset(found), f"missing on vulnerable twin; notes={result.notes}"
        else:
            assert not (found & P8_INJECTION_CLASSES), f"found on hardened twin; notes={result.notes}"
        assert result.stats.requests_sent <= 1000
    finally:
        target.stop()