from __future__ import annotations

from dataclasses import dataclass

from flaskproof.contracts.enums import CONFIRMED_TIERS
from flaskproof.contracts.evaluation import FamilyMetrics, RunMetrics
from flaskproof.contracts.report import ScanResult
from flaskproof.evaluation.matcher import MatchResult


@dataclass(slots=True)
class _Tally:
    tp: int = 0
    fp: int = 0
    fn: int = 0


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return numerator / denominator


def _tally(tallies: dict[str, _Tally], match_family: str) -> _Tally:
    current = tallies.get(match_family)
    if current is None:
        current = _Tally()
        tallies[match_family] = current
    return current


def _per_family(match: MatchResult) -> tuple[FamilyMetrics, ...]:
    tallies: dict[str, _Tally] = {}
    for matched in (*match.tp_pairs, *match.policy_tp_pairs):
        _tally(tallies, matched.match_family).tp += 1
    for false_positive in (*match.fp, *match.policy_fp):
        _tally(tallies, false_positive.match_family).fp += 1
    for missed in (*match.fn, *match.policy_fn):
        _tally(tallies, missed.match_family).fn += 1
    return tuple(
        FamilyMetrics(
            match_family=match_family,
            tp=tally.tp,
            fp=tally.fp,
            fn=tally.fn,
            precision=_ratio(tally.tp, tally.tp + tally.fp),
            recall=_ratio(tally.tp, tally.tp + tally.fn),
        )
        for match_family, tally in sorted(tallies.items())
    )


def compute_run_metrics(
    result: ScanResult,
    match: MatchResult,
    *,
    run_index: int,
    target_name: str,
) -> RunMetrics:
    tp = len(match.tp_pairs)
    fp = len(match.fp)
    fn = len(match.fn)
    policy_tp = len(match.policy_tp_pairs)
    policy_fp = len(match.policy_fp)
    policy_fn = len(match.policy_fn)
    bonus = sorted({row.entry_id for row in (*match.bonus, *match.policy_bonus)})
    confirmed_fingerprints = sorted(
        {finding.fingerprint for finding in result.findings if finding.confidence in CONFIRMED_TIERS}
    )
    return RunMetrics(
        run_index=run_index,
        target_name=target_name,
        status=result.status,
        tp=tp,
        fp=fp,
        fn=fn,
        precision=_ratio(tp, tp + fp),
        recall=_ratio(tp, tp + fn),
        policy_tp=policy_tp,
        policy_fp=policy_fp,
        policy_fn=policy_fn,
        per_family=_per_family(match),
        excluded_rows=match.excluded,
        bonus_matches=tuple(bonus),
        false_positive_fingerprints=tuple(sorted({row.fingerprint for row in match.fp})),
        confirmed_fingerprints=tuple(confirmed_fingerprints),
        elapsed_seconds=result.stats.elapsed_seconds,
        requests_sent=result.stats.requests_sent,
    )