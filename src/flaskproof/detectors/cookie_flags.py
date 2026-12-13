from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import replace

from flaskproof.contracts.enums import BudgetPhase, Confidence, FindingClass
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.oracle import Observation
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.taxonomy import COOKIE_CWE_BY_FLAG, SITE_WIDE_PATH
from flaskproof.detectors.base import build_finding

_SESSION_COOKIE_RE = re.compile(r"(?i)(sess|sid|auth|token)")


def _parse_set_cookie(raw: str) -> tuple[str, frozenset[str]]:
    parts = [part.strip() for part in raw.split(";") if part.strip()]
    if not parts:
        return "", frozenset()
    name, eq, _ = parts[0].partition("=")
    if not eq or not name.strip():
        return "", frozenset()
    flags: set[str] = set()
    for attr in parts[1:]:
        key, has_eq, val = attr.partition("=")
        lowered = key.strip().lower()
        if lowered in {"httponly", "secure"}:
            flags.add(lowered)
        elif lowered == "samesite" and (not has_eq or val.strip()):
            flags.add("samesite")
    return name.strip(), frozenset(flags)


def _is_session_cookie(name: str, declared: frozenset[str]) -> bool:
    if name in declared:
        return True
    return _SESSION_COOKIE_RE.search(name) is not None


class CookieFlagsDetector:
    detector_id = "cookie_flags"
    finding_classes = (FindingClass.COOKIE_FLAG,)
    budget_phase = BudgetPhase.ACCESS_CONFIG

    def inspect(
        self,
        ctx: DetectorContext,
        observations: Sequence[Observation],
    ) -> tuple[Finding, ...]:
        declared = frozenset(ctx.profile.session_cookie_names)
        observed: dict[str, list[frozenset[str]]] = {}
        for obs in observations:
            for key, value in obs.headers:
                if key.lower() != "set-cookie":
                    continue
                name, flags = _parse_set_cookie(value)
                if not name or not _is_session_cookie(name, declared):
                    continue
                observed.setdefault(name, []).append(flags)

        checks = ["httponly", "samesite"]
        if ctx.config.target.scheme.lower() == "https":
            checks.append("secure")

        findings: list[Finding] = []
        for cookie_name in sorted(observed):
            flag_sets = observed[cookie_name]
            present_all = sorted(set().union(*flag_sets))
            for flag in checks:
                if all(flag in flags for flags in flag_sets):
                    continue
                evidence = Evidence(
                    notes=(
                        f"cookie={cookie_name}",
                        f"missing={flag}",
                        f"observed_flags={','.join(present_all) if present_all else 'none'}",
                    )
                )
                base_finding = build_finding(
                    ctx,
                    finding_class=FindingClass.COOKIE_FLAG,
                    endpoint_or_target=SITE_WIDE_PATH,
                    param=cookie_name,
                    sink=flag,
                    confidence=Confidence.POLICY_OBSERVATION,
                    evidence=evidence,
                )
                findings.append(replace(base_finding, cwe=COOKIE_CWE_BY_FLAG[flag]))
        return tuple(findings)
