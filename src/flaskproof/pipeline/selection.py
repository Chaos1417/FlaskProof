from __future__ import annotations

from dataclasses import dataclass
from typing import cast

from flaskproof.contracts.protocols import ParamDetector, PassiveDetector, ProfileDetector
from flaskproof.contracts.scope import ScanConfig
from flaskproof.detectors.registry import select_detectors


@dataclass(frozen=True, slots=True, kw_only=True)
class DetectorPlan:
    param: tuple[ParamDetector, ...]
    profile: tuple[ProfileDetector, ...]
    passive: tuple[PassiveDetector, ...]


def build_plan(config: ScanConfig) -> DetectorPlan:
    param: list[ParamDetector] = []
    profile_detectors: list[ProfileDetector] = []
    passive: list[PassiveDetector] = []
    for detector in select_detectors(config):
        if hasattr(detector, "applies_to"):
            param.append(cast(ParamDetector, detector))
        elif hasattr(detector, "inspect"):
            passive.append(cast(PassiveDetector, detector))
        elif hasattr(detector, "run"):
            profile_detectors.append(cast(ProfileDetector, detector))
    return DetectorPlan(param=tuple(param), profile=tuple(profile_detectors), passive=tuple(passive))
