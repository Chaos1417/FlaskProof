from __future__ import annotations

from collections.abc import Sequence

from flaskproof.contracts.enums import BudgetPhase, Confidence, FindingClass
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.oracle import Observation
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import ROLE_ANONYMOUS
from flaskproof.contracts.taxonomy import SITE_WIDE_PATH
from flaskproof.detectors.base import build_finding

_CHECKS = (
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
)


def _header_values(obs: Observation, name: str) -> tuple[str, ...]:
    wanted = name.lower()
    return tuple(value.strip() for key, value in obs.headers if key.lower() == wanted and value.strip())


def _is_html_200(obs: Observation) -> bool:
    if obs.status != 200:
        return False
    for value in _header_values(obs, "content-type"):
        main_type = value.split(";", 1)[0].strip().lower()
        if main_type == "text/html":
            return True
    return False


def _has_check(observations: Sequence[Observation], check: str) -> bool:
    if check == "content-security-policy":
        return any(_header_values(obs, "content-security-policy") for obs in observations)
    if check == "x-content-type-options":
        return any(
            "nosniff" in val.lower()
            for obs in observations
            for val in _header_values(obs, "x-content-type-options")
        )
    if check == "x-frame-options":
        has_xfo = any(_header_values(obs, "x-frame-options") for obs in observations)
        has_fa = any(
            "frame-ancestors" in val.lower()
            for obs in observations
            for val in _header_values(obs, "content-security-policy")
        )
        return has_xfo or has_fa
    if check == "referrer-policy":
        return any(_header_values(obs, "referrer-policy") for obs in observations)
    return True


class SecurityHeadersDetector:
    detector_id = "security_headers"
    finding_classes = (FindingClass.SECURITY_HEADER,)
    budget_phase = BudgetPhase.ACCESS_CONFIG

    def inspect(
        self,
        ctx: DetectorContext,
        observations: Sequence[Observation],
    ) -> tuple[Finding, ...]:
        html_obs = [obs for obs in observations if _is_html_200(obs)]
        anon_obs = [obs for obs in html_obs if obs.role == ROLE_ANONYMOUS]
        selected = anon_obs if len({obs.path for obs in anon_obs}) >= 3 else html_obs
        distinct_paths = sorted({obs.path for obs in selected})
        if len(distinct_paths) < 3:
            return ()
        findings: list[Finding] = []
        sample_paths = ",".join(distinct_paths[:3])
        for check in _CHECKS:
            if _has_check(selected, check):
                continue
            evidence = Evidence(
                notes=(
                    f"checked_paths={len(distinct_paths)}",
                    f"sample_paths={sample_paths}",
                    f"missing_header={check}",
                )
            )
            findings.append(
                build_finding(
                    ctx,
                    finding_class=FindingClass.SECURITY_HEADER,
                    endpoint_or_target=SITE_WIDE_PATH,
                    param=check,
                    sink="missing",
                    confidence=Confidence.POLICY_OBSERVATION,
                    evidence=evidence,
                )
            )
        return tuple(findings)
