from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import replace

from flaskproof.contracts.coverage import COVERAGE_MATRIX, CoverageRow
from flaskproof.contracts.enums import CoverageLevel, FindingClass
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.taxonomy import CLASS_TAXONOMY, COOKIE_CWE_BY_FLAG

_ITEM_DETECTORS: dict[str, tuple[str, ...]] = {
    "IDOR": ("idor",),
    "forced browsing": ("forced_browsing",),
    "CSRF": ("csrf",),
    "open redirect": ("open_redirect",),
    "path traversal": ("path_traversal",),
    "CORS": ("cors",),
    "security headers": ("security_headers",),
    "cookie flags": ("cookie_flags",),
    "debug exposure": ("debug_exposure",),
    "SQLi error and boolean": ("sqli_error", "sqli_boolean"),
    "XSS HTML contexts": ("xss_reflected", "xss_stored"),
    "lab command echo": ("command_echo",),
    "session fixation": ("session_fixation",),
    "error and stack-trace disclosure on malformed input": ("error_leak",),
}


def cwe_for(finding_class: FindingClass, sink: str = "") -> str:
    if finding_class is FindingClass.COOKIE_FLAG:
        flag = sink.strip().lower()
        if flag in COOKIE_CWE_BY_FLAG:
            return COOKIE_CWE_BY_FLAG[flag]
    return CLASS_TAXONOMY[finding_class].cwe


def build_coverage(
    enabled_detectors: Collection[str],
    findings: Sequence[Finding] = (),
) -> tuple[CoverageRow, ...]:
    _ = findings
    enabled = set(enabled_detectors)
    rows: list[CoverageRow] = []
    for row in COVERAGE_MATRIX:
        if not row.detected:
            rows.append(row)
            continue
        kept_detected: list[str] = []
        moved_guided: list[str] = list(row.guided)
        for item in row.detected:
            detectors = _ITEM_DETECTORS.get(item, ())
            if any(det in enabled for det in detectors):
                kept_detected.append(item)
            else:
                moved_guided.append(f"{item} (not run in this scan)")
        new_level = CoverageLevel.DETECTED if kept_detected else CoverageLevel.GUIDED
        rows.append(
            replace(
                row,
                level=new_level,
                detected=tuple(kept_detected),
                guided=tuple(moved_guided),
            )
        )
    return tuple(rows)
