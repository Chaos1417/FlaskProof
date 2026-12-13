from __future__ import annotations

from pathlib import Path

from flaskproof.contracts.evaluation import EvaluationReport
from flaskproof.contracts.protocols import RunningTarget
from flaskproof.contracts.report import ScanResult
from flaskproof.contracts.scope import HARD_LIMITS, ScanConfig
from flaskproof.evaluation.criteria import evaluate_criteria
from flaskproof.evaluation.manifest_io import load_manifest, manifest_sha256
from flaskproof.evaluation.matcher import match, match_all_as_false_positives
from flaskproof.evaluation.metrics import compute_run_metrics
from flaskproof.evaluation.repro import (
    ConfigFactory,
    Launcher,
    ScanFn,
    check_reproducibility,
)
from flaskproof.evaluation.zap_compare import compare_zap

VULNERABLE_TWIN = "vulnerable"
HARDENED_TWIN = "hardened"


def default_config(target: RunningTarget, *, include_stretch: bool) -> ScanConfig:
    return ScanConfig(
        target=target.origin,
        limits=HARD_LIMITS,
        profile_path=target.profile_path,
        auth_file=target.auth_file,
        include_stretch=include_stretch,
        authenticated=True,
    )


def _scan_target(
    launcher: Launcher,
    scan_fn: ScanFn,
    profile_name: str,
    config_factory: ConfigFactory,
) -> ScanResult:
    target = launcher.start(profile_name=profile_name, rules=None)
    try:
        target.reset()
        return scan_fn(target, config_factory(target))
    finally:
        target.stop()


def run_evaluation(
    launcher: Launcher,
    scan_fn: ScanFn,
    manifest_path: Path | str,
    *,
    include_stretch: bool,
    runs: int,
    zap_json: Path | None,
    hardware_note: str,
) -> EvaluationReport:
    manifest = load_manifest(manifest_path)
    digest = manifest_sha256(manifest_path)

    def config_factory(target: RunningTarget) -> ScanConfig:
        return default_config(target, include_stretch=include_stretch)

    vulnerable_result = _scan_target(launcher, scan_fn, VULNERABLE_TWIN, config_factory)
    vulnerable_match = match(vulnerable_result, manifest, include_stretch=include_stretch)
    vulnerable_metrics = compute_run_metrics(
        vulnerable_result,
        vulnerable_match,
        run_index=0,
        target_name=VULNERABLE_TWIN,
    )

    hardened_result = _scan_target(launcher, scan_fn, HARDENED_TWIN, config_factory)
    hardened_metrics = compute_run_metrics(
        hardened_result,
        match_all_as_false_positives(hardened_result),
        run_index=1,
        target_name=HARDENED_TWIN,
    )

    reproducibility = (
        check_reproducibility(launcher, scan_fn, runs, config_factory) if runs > 0 else None
    )
    zap = compare_zap(zap_json, vulnerable_result, manifest) if zap_json is not None else None
    criteria = evaluate_criteria(vulnerable_metrics, hardened_metrics, reproducibility, hardware_note)
    return EvaluationReport(
        manifest_version=manifest.version,
        manifest_sha256=digest,
        hardware_note=hardware_note,
        vulnerable=vulnerable_metrics,
        hardened=hardened_metrics,
        reproducibility=reproducibility,
        zap=zap,
        criteria=criteria,
        all_passed=all(criterion.passed for criterion in criteria),
    )