from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from flaskproof.contracts.defense import VirtualPatchRuleSet
from flaskproof.contracts.evaluation import ReproducibilityResult
from flaskproof.contracts.protocols import RunningTarget
from flaskproof.contracts.report import ScanResult
from flaskproof.contracts.scope import ScanConfig
from flaskproof.evaluation.matcher import SCORED_CONFIDENCES


class Launcher(Protocol):
    def start(
        self, *, profile_name: str, rules: VirtualPatchRuleSet | None, port: int = 0
    ) -> RunningTarget: ...


class ScanFn(Protocol):
    def __call__(self, target: RunningTarget, config: ScanConfig) -> ScanResult: ...


ConfigFactory = Callable[[RunningTarget], ScanConfig]


def scored_fingerprints(result: ScanResult) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                finding.fingerprint
                for finding in result.findings
                if finding.confidence in SCORED_CONFIDENCES
            }
        )
    )


def _mismatching_fingerprints(sets: tuple[tuple[str, ...], ...]) -> tuple[str, ...]:
    if not sets:
        return ()
    reference = set(sets[0])
    mismatching: set[str] = set()
    for current in sets[1:]:
        mismatching.update(reference.symmetric_difference(current))
    return tuple(sorted(mismatching))


def check_reproducibility(
    launcher: Launcher,
    scan_fn: ScanFn,
    runs: int,
    config_factory: ConfigFactory,
) -> ReproducibilityResult:
    if runs <= 0:
        return ReproducibilityResult(runs=0, identical=False, distinct_sets=0)
    sets: list[tuple[str, ...]] = []
    elapsed: list[float] = []
    for _ in range(runs):
        target = launcher.start(profile_name="vulnerable", rules=None)
        try:
            target.reset()
            result = scan_fn(target, config_factory(target))
            sets.append(scored_fingerprints(result))
            elapsed.append(result.stats.elapsed_seconds)
        finally:
            target.stop()
    observed = tuple(sets)
    distinct_sets = len(set(observed))
    return ReproducibilityResult(
        runs=runs,
        identical=distinct_sets == 1,
        distinct_sets=distinct_sets,
        mismatching_fingerprints=_mismatching_fingerprints(observed),
        elapsed_seconds=tuple(elapsed),
    )