from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from flaskproof.accessory.runner import (
    BANDIT,
    PIP_AUDIT,
    SEMGREP,
    TOOL_OUTPUT_CAP,
    TOOL_TIMEOUT_SECONDS,
    ToolRun,
    run_suite,
)
from flaskproof.contracts.report import AccessoryFinding, AccessorySection
from flaskproof.contracts.scope import ACCESSORY_FILE
from flaskproof.contracts.serde import dumps_pretty

FINDING_CAP = 200
MESSAGE_LIMIT = 300
NOTE_LIMIT = 200
UNKNOWN_SEVERITY = "UNKNOWN"
KNOWN_SEVERITIES = frozenset({"HIGH", "MEDIUM", "LOW"})
SEMGREP_SEVERITIES = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
INVALID_OUTPUT = "invalid or empty JSON output"
UNSUPPORTED_TOOL = "no parser for this tool"
REQUIREMENTS_PATH = "requirements.txt"
UNKNOWN_PACKAGE = "unknown-package"


def _trim(text: str, limit: int = MESSAGE_LIMIT) -> str:
    cleaned = "".join(ch for ch in text if ch == "\n" or (32 <= ord(ch) != 127))
    collapsed = " ".join(cleaned.split())
    if len(collapsed) <= limit:
        return collapsed
    if limit <= 3:
        return collapsed[:limit]
    return collapsed[: limit - 3] + "..."


def _text(value: object) -> str:
    return _trim(value) if isinstance(value, str) else ""


def _line_number(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 0
    return max(0, value)


def _severity(value: object) -> str:
    if not isinstance(value, str):
        return UNKNOWN_SEVERITY
    mapped = SEMGREP_SEVERITIES.get(value.upper(), value.upper())
    return mapped if mapped in KNOWN_SEVERITIES else UNKNOWN_SEVERITY


def _load_json(stdout: str) -> object | None:
    text = stdout.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except ValueError:
        return None


def _mappings(raw: object) -> tuple[Mapping[str, object], ...]:
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
        return ()
    return tuple(item for item in raw if isinstance(item, Mapping))


def _strings(raw: object) -> tuple[str, ...]:
    if isinstance(raw, (str, bytes)) or not isinstance(raw, Sequence):
        return ()
    return tuple(_text(item) for item in raw if _text(item))


def _records(payload: object, key: str) -> tuple[Mapping[str, object], ...]:
    return _mappings(payload.get(key)) if isinstance(payload, Mapping) else ()


def _mapping_or_empty(value: object) -> Mapping[str, object]:
    return value if isinstance(value, Mapping) else {}


def _ordered(findings: Sequence[AccessoryFinding]) -> tuple[AccessoryFinding, ...]:
    return tuple(sorted(findings, key=lambda item: (item.path, item.line, item.rule_id, item.message)))


def _capped(findings: Sequence[AccessoryFinding]) -> tuple[AccessoryFinding, ...]:
    return _ordered(findings)[:FINDING_CAP]


def parse_bandit(stdout: str) -> tuple[AccessoryFinding, ...]:
    findings: list[AccessoryFinding] = []
    for record in _records(_load_json(stdout), "results"):
        findings.append(
            AccessoryFinding(
                tool=BANDIT,
                rule_id=_text(record.get("test_id")) or _text(record.get("test_name")) or BANDIT,
                path=_text(record.get("filename")),
                line=_line_number(record.get("line_number")),
                message=_text(record.get("issue_text")),
                severity=_severity(record.get("issue_severity")),
            )
        )
    return _capped(findings)


def parse_semgrep(stdout: str) -> tuple[AccessoryFinding, ...]:
    findings: list[AccessoryFinding] = []
    for record in _records(_load_json(stdout), "results"):
        extra = _mapping_or_empty(record.get("extra"))
        start = _mapping_or_empty(record.get("start"))
        findings.append(
            AccessoryFinding(
                tool=SEMGREP,
                rule_id=_text(record.get("check_id")) or SEMGREP,
                path=_text(record.get("path")),
                line=_line_number(start.get("line")),
                message=_text(extra.get("message")),
                severity=_severity(extra.get("severity")),
            )
        )
    return _capped(findings)


def _vulnerability_message(name: str, version: str, rule_id: str, vuln: Mapping[str, object]) -> str:
    parts = [f"{name} {version} is affected by {rule_id}"]
    fixes = ", ".join(_strings(vuln.get("fix_versions")))
    if fixes:
        parts.append(f"fixed in {fixes}")
    detail = _text(vuln.get("description"))
    if detail:
        parts.append(detail)
    aliases = ", ".join(_strings(vuln.get("aliases")))
    if aliases:
        parts.append(f"aliases {aliases}")
    return _trim("; ".join(parts))


def _dependencies(payload: object) -> tuple[Mapping[str, object], ...]:
    if isinstance(payload, Mapping):
        return _mappings(payload.get("dependencies"))
    return _mappings(payload)


def parse_pip_audit(stdout: str) -> tuple[AccessoryFinding, ...]:
    findings: list[AccessoryFinding] = []
    for dependency in _dependencies(_load_json(stdout)):
        name = _text(dependency.get("name")) or UNKNOWN_PACKAGE
        version = _text(dependency.get("version")) or "unknown-version"
        for vuln in _mappings(dependency.get("vulns")):
            rule_id = _text(vuln.get("id")) or PIP_AUDIT
            findings.append(
                AccessoryFinding(
                    tool=PIP_AUDIT,
                    rule_id=rule_id,
                    path=REQUIREMENTS_PATH,
                    line=0,
                    message=_vulnerability_message(name, version, rule_id, vuln),
                    severity=UNKNOWN_SEVERITY,
                )
            )
    return _capped(findings)


PARSERS: dict[str, Callable[[str], tuple[AccessoryFinding, ...]]] = {
    BANDIT: parse_bandit,
    SEMGREP: parse_semgrep,
    PIP_AUDIT: parse_pip_audit,
}


def parse_run(run: ToolRun) -> tuple[tuple[AccessoryFinding, ...], str]:
    if not run.available:
        return (), _trim(run.note or "skipped", NOTE_LIMIT)
    parser = PARSERS.get(run.tool)
    if parser is None:
        return (), UNSUPPORTED_TOOL
    if _load_json(run.stdout) is None:
        return (), INVALID_OUTPUT
    findings = parser(run.stdout)
    suffix = f"; {_trim(run.note, NOTE_LIMIT)}" if run.note else ""
    return findings, f"{len(findings)} finding(s){suffix}"


def build_section(runs: Sequence[ToolRun]) -> AccessorySection:
    tools: list[str] = []
    findings: list[AccessoryFinding] = []
    for run in runs:
        parsed, status = parse_run(run)
        findings.extend(parsed)
        tools.append(f"{run.tool}: {status}")
    return AccessorySection(tools_run=tuple(tools), findings=_ordered(findings))


def collect_section(
    root: Path,
    source_dir: str | Path,
    *,
    timeout: int = TOOL_TIMEOUT_SECONDS,
    max_output: int = TOOL_OUTPUT_CAP,
    rules_file: Path | None = None,
    requirements: Path | None = None,
) -> AccessorySection:
    return build_section(
        run_suite(
            root,
            source_dir,
            timeout=timeout,
            max_output=max_output,
            rules_file=rules_file,
            requirements=requirements,
        )
    )


def write_accessory_section(section: AccessorySection, directory: Path | str) -> Path:
    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    path = target / ACCESSORY_FILE
    path.write_text(dumps_pretty(section), encoding="utf-8", newline="\n")
    return path
