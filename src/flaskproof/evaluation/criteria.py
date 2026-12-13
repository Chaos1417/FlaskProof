from __future__ import annotations

from flaskproof.contracts.evaluation import (
    MAX_RUNTIME_SECONDS,
    PRECISION_TARGET,
    RECALL_TARGET,
    REPRODUCIBILITY_RUNS,
    CriterionResult,
    ReproducibilityResult,
    RunMetrics,
)
from flaskproof.contracts.scope import HARD_LIMITS


def _observed_ratio(value: float | None) -> str:
    return "not measured" if value is None else f"{value:.4f}"


def _criterion(name: str, threshold: str, observed: str, passed: bool) -> CriterionResult:
    return CriterionResult(name=name, threshold=threshold, observed=observed, passed=passed)


def _precision_criterion(vuln: RunMetrics) -> CriterionResult:
    precision = vuln.precision
    return _criterion(
        "precision_vulnerable",
        f">= {PRECISION_TARGET:.2f}",
        _observed_ratio(precision),
        precision is not None and precision >= PRECISION_TARGET,
    )


def _recall_criterion(vuln: RunMetrics) -> CriterionResult:
    recall = vuln.recall
    return _criterion(
        "recall_detected_classes",
        f">= {RECALL_TARGET:.2f}",
        _observed_ratio(recall),
        recall is not None and recall >= RECALL_TARGET,
    )


def _runtime_criterion(vuln: RunMetrics, hardware_note: str) -> CriterionResult:
    observed = f"{vuln.elapsed_seconds:.2f} s"
    note = hardware_note.strip()
    if note:
        observed = f"{observed} on {note}"
    return _criterion(
        "runtime_seconds",
        f"<= {MAX_RUNTIME_SECONDS} s",
        observed,
        vuln.elapsed_seconds <= MAX_RUNTIME_SECONDS,
    )


def _reproducibility_criterion(repro: ReproducibilityResult) -> CriterionResult:
    passed = repro.identical and repro.distinct_sets == 1 and repro.runs > 0
    return _criterion(
        "reproducibility",
        f"{REPRODUCIBILITY_RUNS}/{REPRODUCIBILITY_RUNS} identical fingerprint sets",
        f"{repro.runs}/{repro.runs} runs, {repro.distinct_sets} distinct set(s)",
        passed,
    )


def evaluate_criteria(
    vuln: RunMetrics,
    hard: RunMetrics,
    repro: ReproducibilityResult | None,
    hardware_note: str,
) -> tuple[CriterionResult, ...]:
    criteria = [
        _precision_criterion(vuln),
        _recall_criterion(vuln),
        _criterion(
            "hardened_confirmed_fp",
            "== 0",
            str(hard.fp),
            hard.fp == 0,
        ),
        _criterion(
            "hardened_policy_fp",
            "== 0",
            str(hard.policy_fp),
            hard.policy_fp == 0,
        ),
        _runtime_criterion(vuln, hardware_note),
        _criterion(
            "requests_sent",
            f"<= {HARD_LIMITS.max_requests}",
            str(vuln.requests_sent),
            vuln.requests_sent <= HARD_LIMITS.max_requests,
        ),
    ]
    if repro is not None:
        criteria.append(_reproducibility_criterion(repro))
    return tuple(criteria)