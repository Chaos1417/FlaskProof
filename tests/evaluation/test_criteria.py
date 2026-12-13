from __future__ import annotations

from flaskproof.contracts.enums import ScanStatus
from flaskproof.contracts.evaluation import (
    MAX_RUNTIME_SECONDS,
    PRECISION_TARGET,
    RECALL_TARGET,
    CriterionResult,
    ReproducibilityResult,
    RunMetrics,
)
from flaskproof.contracts.scope import HARD_LIMITS
from flaskproof.evaluation.criteria import evaluate_criteria

HARDWARE_NOTE = "synthetic laptop; 8 cores; 16 GiB; Python 3.11"


def _metrics(
    *,
    tp: int = 10,
    fp: int = 0,
    fn: int = 0,
    precision: float | None = 1.0,
    recall: float | None = 1.0,
    policy_tp: int = 2,
    policy_fp: int = 0,
    policy_fn: int = 0,
    elapsed: float = 120.0,
    requests: int = 700,
    run_index: int = 0,
    target_name: str = "vulnerable",
) -> RunMetrics:
    return RunMetrics(
        run_index=run_index,
        target_name=target_name,
        status=ScanStatus.COMPLETED,
        tp=tp,
        fp=fp,
        fn=fn,
        precision=precision,
        recall=recall,
        policy_tp=policy_tp,
        policy_fp=policy_fp,
        policy_fn=policy_fn,
        elapsed_seconds=elapsed,
        requests_sent=requests,
    )


def _repro(
    *,
    runs: int = 3,
    identical: bool = True,
    distinct_sets: int = 1,
) -> ReproducibilityResult:
    return ReproducibilityResult(runs=runs, identical=identical, distinct_sets=distinct_sets)


def _by_name(criteria: tuple[CriterionResult, ...]) -> dict[str, CriterionResult]:
    return {criterion.name: criterion for criterion in criteria}


def test_all_criteria_pass_with_a_clean_run() -> None:
    criteria = evaluate_criteria(_metrics(), _metrics(target_name="hardened"), _repro(), HARDWARE_NOTE)
    assert len(criteria) == 7
    assert all(criterion.passed for criterion in criteria)
    names = [criterion.name for criterion in criteria]
    assert names == [
        "precision_vulnerable",
        "recall_detected_classes",
        "hardened_confirmed_fp",
        "hardened_policy_fp",
        "runtime_seconds",
        "requests_sent",
        "reproducibility",
    ]


def test_precision_boundary_of_one_false_positive_in_twenty_passes() -> None:
    metrics = _metrics(tp=19, fp=1, fn=1, precision=0.95, recall=0.95)
    criteria = _by_name(evaluate_criteria(metrics, _metrics(target_name="hardened"), _repro(), ""))
    precision = criteria["precision_vulnerable"]
    assert precision.passed
    assert precision.observed == "0.9500"
    assert PRECISION_TARGET == 0.95


def test_precision_below_target_fails() -> None:
    metrics = _metrics(precision=0.9499)
    criteria = _by_name(evaluate_criteria(metrics, _metrics(target_name="hardened"), _repro(), ""))
    assert not criteria["precision_vulnerable"].passed


def test_undefined_precision_fails() -> None:
    metrics = _metrics(precision=None)
    criteria = _by_name(evaluate_criteria(metrics, _metrics(target_name="hardened"), _repro(), ""))
    assert not criteria["precision_vulnerable"].passed
    assert criteria["precision_vulnerable"].observed == "not measured"


def test_recall_boundary_passes_and_lower_recall_fails() -> None:
    good = _by_name(
        evaluate_criteria(_metrics(recall=0.85), _metrics(target_name="hardened"), _repro(), "")
    )
    bad = _by_name(
        evaluate_criteria(_metrics(recall=0.8499), _metrics(target_name="hardened"), _repro(), "")
    )
    assert good["recall_detected_classes"].passed
    assert not bad["recall_detected_classes"].passed
    assert RECALL_TARGET == 0.85


def test_any_hardened_confirmed_or_policy_finding_fails() -> None:
    confirmed = _by_name(
        evaluate_criteria(_metrics(), _metrics(fp=1, target_name="hardened"), _repro(), "")
    )
    policy = _by_name(
        evaluate_criteria(
            _metrics(), _metrics(policy_fp=1, target_name="hardened"), _repro(), ""
        )
    )
    assert not confirmed["hardened_confirmed_fp"].passed
    assert not policy["hardened_policy_fp"].passed
    assert confirmed["hardened_policy_fp"].passed
    assert policy["hardened_confirmed_fp"].passed


def test_runtime_boundary_is_inclusive() -> None:
    at_limit = _by_name(
        evaluate_criteria(_metrics(elapsed=float(MAX_RUNTIME_SECONDS)), _metrics(), _repro(), "")
    )
    over_limit = _by_name(
        evaluate_criteria(
            _metrics(elapsed=float(MAX_RUNTIME_SECONDS) + 0.01), _metrics(), _repro(), ""
        )
    )
    assert MAX_RUNTIME_SECONDS == 300
    assert at_limit["runtime_seconds"].passed
    assert not over_limit["runtime_seconds"].passed


def test_runtime_observed_text_records_the_hardware_note() -> None:
    criteria = _by_name(evaluate_criteria(_metrics(), _metrics(), _repro(), HARDWARE_NOTE))
    observed = criteria["runtime_seconds"].observed
    assert "120.00 s" in observed
    assert HARDWARE_NOTE in observed


def test_request_boundary_matches_the_hard_limit() -> None:
    at_limit = _by_name(
        evaluate_criteria(
            _metrics(requests=HARD_LIMITS.max_requests), _metrics(), _repro(), ""
        )
    )
    over_limit = _by_name(
        evaluate_criteria(
            _metrics(requests=HARD_LIMITS.max_requests + 1), _metrics(), _repro(), ""
        )
    )
    assert HARD_LIMITS.max_requests == 1000
    assert at_limit["requests_sent"].passed
    assert not over_limit["requests_sent"].passed


def test_flaky_reproducibility_fails_and_identical_passes() -> None:
    identical = _by_name(evaluate_criteria(_metrics(), _metrics(), _repro(), ""))
    flaky = _by_name(
        evaluate_criteria(
            _metrics(),
            _metrics(),
            _repro(identical=False, distinct_sets=2),
            "",
        )
    )
    assert identical["reproducibility"].passed
    assert not flaky["reproducibility"].passed


def test_skipped_reproducibility_omits_the_criterion() -> None:
    criteria = evaluate_criteria(_metrics(), _metrics(), None, "")
    assert len(criteria) == 6
    assert "reproducibility" not in {criterion.name for criterion in criteria}