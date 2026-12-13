from __future__ import annotations

from flaskproof.contracts.defense import RegressionDiff
from flaskproof.contracts.report import ScanResult


def diff_scans(before: ScanResult, after: ScanResult) -> RegressionDiff:
    before_fps = sorted({finding.fingerprint for finding in before.findings})
    after_fps = sorted({finding.fingerprint for finding in after.findings})
    before_set = set(before_fps)
    after_set = set(after_fps)

    resolved = tuple(fp for fp in before_fps if fp not in after_set)
    remaining = tuple(fp for fp in before_fps if fp in after_set)
    introduced = tuple(fp for fp in after_fps if fp not in before_set)

    return RegressionDiff(
        before_fingerprints=tuple(before_fps),
        after_fingerprints=tuple(after_fps),
        resolved=resolved,
        remaining=remaining,
        introduced=introduced,
    )
