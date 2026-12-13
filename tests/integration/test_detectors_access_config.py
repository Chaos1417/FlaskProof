from __future__ import annotations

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

P7_PARAM_CLASSES = frozenset(
    {
        FindingClass.SQLI_ERROR,
        FindingClass.SQLI_BOOLEAN,
        FindingClass.XSS_REFLECTED,
    }
)
P9_ACCESS_CLASSES = frozenset(
    {
        FindingClass.CSRF,
        FindingClass.IDOR,
        FindingClass.FORCED_BROWSING,
        FindingClass.CORS_MISCONFIG,
    }
)


def _confirmed_classes(findings: tuple[Finding, ...]) -> frozenset[FindingClass]:
    return frozenset(
        finding.finding_class for finding in findings if finding.confidence.value.startswith("confirmed")
    )


def _run(profile_name: str, detectors: tuple[str, ...]) -> tuple[frozenset[FindingClass], tuple[str, ...]]:
    launcher = LabLauncher()
    target = launcher.start(profile_name=profile_name, rules=None)
    try:
        target.reset()
        profile = load_profile(target.profile_path)
        credentials = AuthFileCredentialSource().load(profile, target.auth_file)
        config = ScanConfig(
            target=target.origin,
            limits=HARD_LIMITS,
            profile_path=target.profile_path,
            auth_file=target.auth_file,
            authenticated=True,
            enabled_detectors=detectors,
        )
        runner = ScanRunner(
            config,
            profile,
            credentials,
            clock=FixedClock("2026-12-13T00:00:00Z", tick=0.001),
            canaries=SequenceCanaryFactory(),
        )
        result = runner.run()
        return _confirmed_classes(result.findings), result.notes
    finally:
        target.stop()


@pytest.mark.parametrize("profile_name", ("vulnerable", "hardened"))
def test_sqli_and_xss_detectors_on_lab_twins(profile_name: str) -> None:
    found, notes = _run(profile_name, ("sqli_error", "sqli_boolean", "xss_reflected"))
    if profile_name == "vulnerable":
        assert P7_PARAM_CLASSES.issubset(found), f"missing on vulnerable twin; notes={notes}"
    else:
        assert not (found & P7_PARAM_CLASSES), f"found on hardened twin; notes={notes}"


@pytest.mark.parametrize("profile_name", ("vulnerable", "hardened"))
def test_access_config_detectors_on_lab_twins(profile_name: str) -> None:
    found, notes = _run(profile_name, ("csrf", "idor", "forced_browsing", "cors"))
    if profile_name == "vulnerable":
        assert P9_ACCESS_CLASSES.issubset(found), f"missing on vulnerable twin; notes={notes}"
    else:
        assert not (found & P9_ACCESS_CLASSES), f"found on hardened twin; notes={notes}"