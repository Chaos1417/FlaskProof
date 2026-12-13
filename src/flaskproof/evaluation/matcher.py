from __future__ import annotations

from dataclasses import dataclass

from flaskproof.contracts.enums import CONFIRMED_TIERS, Confidence, CoverageLevel, Tier
from flaskproof.contracts.evaluation import ExcludedRow, GroundTruthEntry, GroundTruthManifest
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.report import ScanResult
from flaskproof.contracts.taxonomy import info, match_key

SCORED_CONFIDENCES = CONFIRMED_TIERS | {Confidence.POLICY_OBSERVATION}
MatchKey = tuple[str, ...]


@dataclass(frozen=True, slots=True, kw_only=True)
class MatchedRow:
    entry_id: str
    fingerprint: str
    match_family: str


@dataclass(frozen=True, slots=True, kw_only=True)
class FalsePositive:
    fingerprint: str
    match_family: str


@dataclass(frozen=True, slots=True, kw_only=True)
class MissedRow:
    entry_id: str
    match_family: str


@dataclass(frozen=True, slots=True, kw_only=True)
class BonusMatch:
    entry_id: str
    fingerprint: str
    reason: str


@dataclass(frozen=True, slots=True, kw_only=True)
class MatchResult:
    tp_pairs: tuple[MatchedRow, ...] = ()
    fp: tuple[FalsePositive, ...] = ()
    fn: tuple[MissedRow, ...] = ()
    bonus: tuple[BonusMatch, ...] = ()
    excluded: tuple[ExcludedRow, ...] = ()
    policy_tp_pairs: tuple[MatchedRow, ...] = ()
    policy_fp: tuple[FalsePositive, ...] = ()
    policy_fn: tuple[MissedRow, ...] = ()
    policy_bonus: tuple[BonusMatch, ...] = ()


def entry_key(entry: GroundTruthEntry) -> MatchKey:
    return match_key(
        finding_class=entry.finding_class,
        method=entry.method.value,
        path=entry.path,
        param=entry.param,
        sink=entry.sink,
    )


def finding_key(finding: Finding) -> MatchKey:
    return match_key(
        finding_class=finding.finding_class,
        method=finding.method,
        path=finding.path,
        param=finding.param,
        sink=finding.sink,
    )


def _finding_order(finding: Finding) -> tuple[str, str, str, str, str, str]:
    return (
        finding.finding_class.value,
        finding.method,
        finding.path,
        finding.param,
        finding.sink,
        finding.fingerprint,
    )


def _exclusion_reason(entry: GroundTruthEntry, include_stretch: bool) -> str | None:
    if entry.coverage is not CoverageLevel.DETECTED:
        return f"coverage:{entry.coverage.value.lower()}"
    if entry.tier is Tier.STRETCH and not include_stretch:
        return "tier:stretch"
    return None


def _split_rows(
    manifest: GroundTruthManifest, include_stretch: bool
) -> tuple[dict[MatchKey, GroundTruthEntry], dict[MatchKey, ExcludedRow]]:
    included: dict[MatchKey, GroundTruthEntry] = {}
    excluded: dict[MatchKey, ExcludedRow] = {}
    for entry in sorted(manifest.entries, key=lambda item: item.entry_id):
        key = entry_key(entry)
        reason = _exclusion_reason(entry, include_stretch)
        if reason is None:
            included[key] = entry
        else:
            excluded[key] = ExcludedRow(entry_id=entry.entry_id, reason=reason)
    return included, excluded


def _match_bucket(
    findings: tuple[Finding, ...],
    included: dict[MatchKey, GroundTruthEntry],
    excluded: dict[MatchKey, ExcludedRow],
) -> tuple[dict[MatchKey, MatchedRow], dict[str, FalsePositive], dict[MatchKey, BonusMatch]]:
    matched: dict[MatchKey, MatchedRow] = {}
    false_positives: dict[str, FalsePositive] = {}
    bonus: dict[MatchKey, BonusMatch] = {}
    for finding in sorted(findings, key=_finding_order):
        key = finding_key(finding)
        entry = included.get(key)
        if entry is not None:
            if key not in matched:
                matched[key] = MatchedRow(
                    entry_id=entry.entry_id,
                    fingerprint=finding.fingerprint,
                    match_family=entry.match_family,
                )
            continue
        excluded_row = excluded.get(key)
        if excluded_row is not None:
            if key not in bonus:
                bonus[key] = BonusMatch(
                    entry_id=excluded_row.entry_id,
                    fingerprint=finding.fingerprint,
                    reason=excluded_row.reason,
                )
            continue
        if finding.fingerprint not in false_positives:
            false_positives[finding.fingerprint] = FalsePositive(
                fingerprint=finding.fingerprint,
                match_family=info(finding.finding_class).match_family,
            )
    return matched, false_positives, bonus


def _missed_rows(
    included: dict[MatchKey, GroundTruthEntry], matched: dict[MatchKey, MatchedRow]
) -> tuple[MissedRow, ...]:
    rows = [
        MissedRow(entry_id=entry.entry_id, match_family=entry.match_family)
        for key, entry in included.items()
        if key not in matched
    ]
    return tuple(sorted(rows, key=lambda row: row.entry_id))


def _ordered_rows(rows: dict[MatchKey, MatchedRow]) -> tuple[MatchedRow, ...]:
    return tuple(sorted(rows.values(), key=lambda row: row.entry_id))


def _ordered_false_positives(rows: dict[str, FalsePositive]) -> tuple[FalsePositive, ...]:
    return tuple(sorted(rows.values(), key=lambda row: row.fingerprint))


def _ordered_bonus(rows: dict[MatchKey, BonusMatch]) -> tuple[BonusMatch, ...]:
    return tuple(sorted(rows.values(), key=lambda row: row.entry_id))


def _bucket_findings(result: ScanResult, confidence: Confidence) -> tuple[Finding, ...]:
    return tuple(finding for finding in result.findings if finding.confidence is confidence)


def _is_policy_entry(entry: GroundTruthEntry) -> bool:
    return info(entry.finding_class).policy_rating is not None


def match(result: ScanResult, manifest: GroundTruthManifest, *, include_stretch: bool) -> MatchResult:
    included, excluded = _split_rows(manifest, include_stretch)
    confirmed_included = {
        key: entry for key, entry in included.items() if not _is_policy_entry(entry)
    }
    policy_included = {key: entry for key, entry in included.items() if _is_policy_entry(entry)}
    confirmed = _bucket_findings(result, Confidence.CONFIRMED_BEHAVIOR) + _bucket_findings(
        result, Confidence.CONFIRMED_UNSAFE_CONTEXT
    )
    policy = _bucket_findings(result, Confidence.POLICY_OBSERVATION)
    confirmed_match, confirmed_fp, confirmed_bonus = _match_bucket(
        confirmed, confirmed_included, excluded
    )
    policy_match, policy_fp, policy_bonus = _match_bucket(policy, policy_included, excluded)
    return MatchResult(
        tp_pairs=_ordered_rows(confirmed_match),
        fp=_ordered_false_positives(confirmed_fp),
        fn=_missed_rows(confirmed_included, confirmed_match),
        bonus=_ordered_bonus(confirmed_bonus),
        excluded=tuple(excluded.values()),
        policy_tp_pairs=_ordered_rows(policy_match),
        policy_fp=_ordered_false_positives(policy_fp),
        policy_fn=_missed_rows(policy_included, policy_match),
        policy_bonus=_ordered_bonus(policy_bonus),
    )


def _unique_by_fingerprint(findings: tuple[Finding, ...]) -> tuple[Finding, ...]:
    seen: set[str] = set()
    unique: list[Finding] = []
    for finding in findings:
        if finding.fingerprint in seen:
            continue
        seen.add(finding.fingerprint)
        unique.append(finding)
    return tuple(unique)


def _all_false_positives(findings: tuple[Finding, ...]) -> tuple[FalsePositive, ...]:
    return tuple(
        FalsePositive(
            fingerprint=finding.fingerprint,
            match_family=info(finding.finding_class).match_family,
        )
        for finding in _unique_by_fingerprint(findings)
    )


def match_all_as_false_positives(result: ScanResult) -> MatchResult:
    confirmed = _bucket_findings(result, Confidence.CONFIRMED_BEHAVIOR) + _bucket_findings(
        result, Confidence.CONFIRMED_UNSAFE_CONTEXT
    )
    policy = _bucket_findings(result, Confidence.POLICY_OBSERVATION)
    return MatchResult(
        fp=_all_false_positives(confirmed),
        policy_fp=_all_false_positives(policy),
    )