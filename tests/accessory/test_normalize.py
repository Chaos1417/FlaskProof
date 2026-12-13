from __future__ import annotations

import json
from pathlib import Path

import pytest

from flaskproof.accessory.normalize import (
    FINDING_CAP,
    INVALID_OUTPUT,
    MESSAGE_LIMIT,
    UNKNOWN_SEVERITY,
    UNSUPPORTED_TOOL,
    build_section,
    collect_section,
    parse_bandit,
    parse_pip_audit,
    parse_run,
    parse_semgrep,
    write_accessory_section,
)
from flaskproof.accessory.runner import NOT_INSTALLED, ToolRun
from flaskproof.contracts.report import AccessoryFinding, AccessorySection
from flaskproof.contracts.scope import ACCESSORY_FILE
from flaskproof.contracts.serde import dumps_pretty, loads_into

FIXTURES = Path(__file__).resolve().parents[1] / "data" / "accessory"


def _fixture(name: str) -> str:
    return (FIXTURES / name).read_text(encoding="utf-8")


def _bandit_payload(count: int) -> str:
    results = [
        {
            "filename": f"lab/module_{index:03d}.py",
            "line_number": index,
            "issue_text": f"synthetic issue {index}",
            "issue_severity": "MEDIUM",
            "test_id": f"B{index:03d}",
        }
        for index in range(count)
    ]
    return json.dumps({"results": results})


def test_parse_bandit_fixture() -> None:
    findings = parse_bandit(_fixture("bandit_sample.json"))
    assert len(findings) == 3
    assert [(item.path, item.line, item.rule_id) for item in findings] == [
        ("lab/app.py", 10, "B201"),
        ("lab/db.py", 21, "B608"),
        ("lab/run.py", 33, "B101"),
    ]
    assert [item.severity for item in findings] == ["HIGH", "MEDIUM", "LOW"]
    assert all(item.tool == "bandit" for item in findings)
    assert "Werkzeug debugger" in findings[0].message


def test_parse_bandit_caps_and_orders_findings() -> None:
    findings = parse_bandit(_bandit_payload(FINDING_CAP + 50))
    assert len(findings) == FINDING_CAP
    assert findings[0].path == "lab/module_000.py"
    assert [item.path for item in findings] == sorted(item.path for item in findings)


@pytest.mark.parametrize("stdout", ["", "   ", "not json {", "{}", '{"results": "nope"}', "[]"])
def test_parse_bandit_tolerates_unusable_output(stdout: str) -> None:
    assert parse_bandit(stdout) == ()


def test_parse_semgrep_fixture() -> None:
    findings = parse_semgrep(_fixture("semgrep_sample.json"))
    assert [(item.rule_id, item.line, item.severity) for item in findings] == [
        ("flaskproof.flask-debug-true", 10, "HIGH"),
        ("flaskproof.redirect-from-request", 57, "MEDIUM"),
        ("flaskproof.jinja-safe-filter", 24, "LOW"),
    ]
    assert all(item.tool == "semgrep" for item in findings)
    assert findings[0].path == "lab/app.py"


def test_parse_semgrep_tolerates_missing_extra() -> None:
    findings = parse_semgrep(json.dumps({"results": [{"check_id": "local.rule", "path": "a.py"}]}))
    assert findings == (
        AccessoryFinding(
            tool="semgrep",
            rule_id="local.rule",
            path="a.py",
            line=0,
            message="",
            severity=UNKNOWN_SEVERITY,
        ),
    )


@pytest.mark.parametrize("stdout", ["", "not json {", '{"results": []}'])
def test_parse_semgrep_tolerates_unusable_output(stdout: str) -> None:
    assert parse_semgrep(stdout) == ()


def test_parse_pip_audit_fixture() -> None:
    findings = parse_pip_audit(_fixture("pip_audit_sample.json"))
    assert len(findings) == 3
    assert sorted(item.rule_id for item in findings) == [
        "CVE-2099-0001",
        "CVE-2099-0002",
        "PYSEC-2099-000003",
    ]
    assert all(item.tool == "pip-audit" for item in findings)
    assert all(item.path == "requirements.txt" for item in findings)
    assert all(item.line == 0 for item in findings)
    assert all(item.severity == UNKNOWN_SEVERITY for item in findings)
    first = next(item for item in findings if item.rule_id == "CVE-2099-0001")
    assert first.message.startswith("flask 2.0.1 is affected by CVE-2099-0001")
    assert "fixed in 2.2.5, 2.3.2" in first.message
    assert "aliases GHSA-synthetic-0001" in first.message


def test_parse_pip_audit_reads_the_legacy_list_format() -> None:
    findings = parse_pip_audit(_fixture("pip_audit_legacy_sample.json"))
    assert len(findings) == 1
    assert findings[0].rule_id == "CVE-2099-0007"


@pytest.mark.parametrize("stdout", ["", "not json {", '{"dependencies": []}', "[]"])
def test_parse_pip_audit_tolerates_unusable_output(stdout: str) -> None:
    assert parse_pip_audit(stdout) == ()


def test_messages_are_trimmed_and_control_characters_removed() -> None:
    record = {"filename": "lab/app.py", "line_number": 4, "issue_severity": "HIGH", "test_id": "B999"}
    record["issue_text"] = "head\x00\x07 middle\n\n\n\n" + "x" * 5000
    message = parse_bandit(json.dumps({"results": [record]}))[0].message
    assert len(message) == MESSAGE_LIMIT
    assert message.endswith("...")
    assert "\x00" not in message
    assert "\n\n\n" not in message


def _mixed_runs() -> tuple[ToolRun, ...]:
    bandit_out = _fixture("bandit_sample.json")
    audit_out = _fixture("pip_audit_sample.json")
    return (
        ToolRun(tool="bandit", available=True, exit_code=1, stdout=bandit_out, note="exit code 1"),
        ToolRun(tool="semgrep", available=False, exit_code=-1, stdout="", note=NOT_INSTALLED),
        ToolRun(tool="pip-audit", available=True, exit_code=0, stdout=audit_out),
    )


def test_parse_run_reports_a_missing_tool() -> None:
    run = ToolRun(tool="bandit", available=False, exit_code=-1, stdout="", note=NOT_INSTALLED)
    assert parse_run(run) == ((), NOT_INSTALLED)


def test_parse_run_reports_invalid_output() -> None:
    run = ToolRun(tool="semgrep", available=True, exit_code=0, stdout=_fixture("invalid_sample.txt"))
    assert parse_run(run) == ((), INVALID_OUTPUT)


def test_parse_run_reports_an_unknown_tool() -> None:
    run = ToolRun(tool="zap-baseline", available=True, exit_code=0, stdout="{}")
    assert parse_run(run) == ((), UNSUPPORTED_TOOL)


def test_parse_run_keeps_the_tool_note() -> None:
    run = ToolRun(tool="bandit", available=True, exit_code=1, stdout=_fixture("bandit_sample.json"), note="x")
    findings, status = parse_run(run)
    assert len(findings) == 3
    assert status == "3 finding(s); x"


def test_build_section_labels_every_run() -> None:
    section = build_section(_mixed_runs())
    assert section.tools_run == (
        "bandit: 3 finding(s); exit code 1",
        f"semgrep: {NOT_INSTALLED}",
        "pip-audit: 3 finding(s)",
    )
    assert len(section.findings) == 6
    assert "excluded from core scanner metrics" in section.label


def test_build_section_without_runs_is_empty() -> None:
    assert build_section(()) == AccessorySection()


def test_build_section_applies_the_cap_per_tool_not_per_section() -> None:
    runs = tuple(
        ToolRun(tool="bandit", available=True, exit_code=1, stdout=_bandit_payload(FINDING_CAP + 10))
        for _ in range(3)
    )
    assert len(build_section(runs).findings) == 3 * FINDING_CAP


def test_build_section_is_deterministic_and_serializable() -> None:
    runs = _mixed_runs()
    first = build_section(runs)
    assert first == build_section(runs)
    text = dumps_pretty(first)
    assert text == dumps_pretty(build_section(runs))
    assert loads_into(AccessorySection, text) == first


def test_accessory_findings_stay_out_of_the_finding_contract() -> None:
    section = build_section(_mixed_runs())
    assert all(isinstance(item, AccessoryFinding) for item in section.findings)
    assert all(not hasattr(item, "finding_class") for item in section.findings)


def test_write_accessory_section_uses_the_fixed_file_name(tmp_path: Path) -> None:
    section = build_section(_mixed_runs())
    path = write_accessory_section(section, tmp_path / "out")
    assert path.name == ACCESSORY_FILE
    assert path.parent == tmp_path / "out"
    assert loads_into(AccessorySection, path.read_text(encoding="utf-8")) == section


@pytest.fixture
def project_root(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "lab").mkdir(parents=True)
    (root / "requirements.txt").write_text("html5lib>=1.1\n", encoding="utf-8", newline="\n")
    return root


@pytest.fixture
def no_tools(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    empty = tmp_path / "no-tools"
    empty.mkdir()
    monkeypatch.setenv("PATH", str(empty))


def test_collect_section_survives_missing_tools(no_tools: None, project_root: Path) -> None:
    section = collect_section(project_root, "lab")
    expected = tuple(f"{tool}: {NOT_INSTALLED}" for tool in ("bandit", "semgrep", "pip-audit"))
    assert section.tools_run == expected
    assert section.findings == ()


def test_collect_section_rejects_a_source_dir_outside_root(no_tools: None, project_root: Path) -> None:
    section = collect_section(project_root, "../outside")
    assert len(section.tools_run) == 3
    assert all("rejected" in entry for entry in section.tools_run)
    assert section.findings == ()
