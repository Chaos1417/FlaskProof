from __future__ import annotations

from collections.abc import Sequence

from flaskproof.contracts.findings import Finding
from flaskproof.contracts.report import RemediationSnippet
from flaskproof.report.remediation_data_access import SNIPPETS as _ACCESS_SNIPPETS
from flaskproof.report.remediation_data_injection import SNIPPETS as _INJECTION_SNIPPETS


class RemediationLibrary:
    def __init__(self) -> None:
        all_snippets = _INJECTION_SNIPPETS + _ACCESS_SNIPPETS
        self._by_id: dict[str, RemediationSnippet] = {
            item.remediation_id: item for item in all_snippets
        }

    def get(self, remediation_id: str) -> RemediationSnippet:
        if remediation_id not in self._by_id:
            raise KeyError(f"unknown remediation id: {remediation_id}")
        return self._by_id[remediation_id]

    def for_findings(self, findings: Sequence[Finding]) -> tuple[RemediationSnippet, ...]:
        seen: set[str] = set()
        for finding in findings:
            if finding.remediation_id in self._by_id:
                seen.add(finding.remediation_id)
        return tuple(self._by_id[rid] for rid in sorted(seen))
