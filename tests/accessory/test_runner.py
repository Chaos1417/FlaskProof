from __future__ import annotations

import sys
from pathlib import Path

import pytest

from flaskproof.accessory.runner import (
    EMPTY_ARGUMENTS,
    EXIT_NOT_RUN,
    NOT_INSTALLED,
    REQUIREMENTS_MISSING,
    RULES_FILE_MISSING,
    SOURCE_DIR_REJECTED,
    SUITE_TOOLS,
    ToolRun,
    bandit_command,
    default_rules_file,
    pip_audit_command,
    resolve_source_dir,
    run_suite,
    run_tool,
    semgrep_command,
    suite_commands,
)

ABSENT_TOOL = "flaskproof-definitely-absent-tool"


def _write_script(directory: Path, name: str, body: str) -> Path:
    script = directory / name
    script.write_text(f"import sys\nimport time\n{body}", encoding="utf-8", newline="\n")
    return script


def _run_script(script: Path, cwd: Path, **kwargs: object) -> ToolRun:
    return run_tool(sys.executable, (sys.executable, str(script)), cwd, **kwargs)  # type: ignore[arg-type]


@pytest.fixture
def empty_path(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    directory = tmp_path / "no-tools"
    directory.mkdir()
    monkeypatch.setenv("PATH", str(directory))
    return directory


@pytest.fixture
def project_root(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "src" / "demo").mkdir(parents=True)
    (root / "requirements.txt").write_text("html5lib>=1.1\n", encoding="utf-8", newline="\n")
    return root


def test_missing_tool_is_a_value_not_an_error(tmp_path: Path) -> None:
    run = run_tool(ABSENT_TOOL, (ABSENT_TOOL, "--json"), tmp_path)
    assert run == ToolRun(
        tool=ABSENT_TOOL, available=False, exit_code=EXIT_NOT_RUN, stdout="", note=NOT_INSTALLED
    )


def test_successful_tool_captures_stdout(tmp_path: Path) -> None:
    script = _write_script(tmp_path, "tool.py", "sys.stdout.write('{\"results\": []}')\n")
    run = _run_script(script, tmp_path)
    assert run.available is True
    assert run.exit_code == 0
    assert run.stdout == '{"results": []}'
    assert run.note == ""


def test_non_zero_exit_code_is_reported(tmp_path: Path) -> None:
    script = _write_script(tmp_path, "tool.py", "sys.stderr.write('network unreachable')\nsys.exit(3)\n")
    run = _run_script(script, tmp_path)
    assert run.available is True
    assert run.exit_code == 3
    assert "exit code 3" in run.note
    assert "network unreachable" in run.note


def test_timeout_produces_a_note_without_raising(tmp_path: Path) -> None:
    script = _write_script(tmp_path, "tool.py", "time.sleep(30)\n")
    run = _run_script(script, tmp_path, timeout=1)
    assert run.available is True
    assert run.exit_code == EXIT_NOT_RUN
    assert run.stdout == ""
    assert run.note == "timeout after 1s"


def test_oversize_output_is_truncated(tmp_path: Path) -> None:
    script = _write_script(tmp_path, "tool.py", "sys.stdout.write('A' * 4000)\n")
    run = _run_script(script, tmp_path, max_output=500)
    assert len(run.stdout) == 500
    assert run.note == "output truncated to 500 characters"


def test_unwritable_working_directory_is_an_oserror_value(tmp_path: Path) -> None:
    script = _write_script(tmp_path, "tool.py", "sys.stdout.write('x')\n")
    run = _run_script(script, tmp_path / "missing-dir")
    assert run.available is False
    assert run.exit_code == EXIT_NOT_RUN
    assert run.note.startswith("launch failed: ")


def test_empty_argument_list_is_a_note_not_a_crash(tmp_path: Path) -> None:
    run = run_tool(sys.executable, (), tmp_path)
    assert run.available is True
    assert run.exit_code == EXIT_NOT_RUN
    assert run.note == EMPTY_ARGUMENTS


def test_unusable_argument_value_is_a_note(tmp_path: Path) -> None:
    run = run_tool(sys.executable, (sys.executable, "-c", "print('x\x00y')"), tmp_path)
    assert run.available is False
    assert run.exit_code == EXIT_NOT_RUN
    assert run.note == "launch failed: ValueError"


@pytest.mark.parametrize(
    "candidate",
    ["../escape", "src/../../escape", "/", "/etc", "src/missing", "src/demo/../../.."],
)
def test_resolve_source_dir_rejects_escapes(project_root: Path, candidate: str) -> None:
    assert resolve_source_dir(project_root, candidate) is None


def test_resolve_source_dir_rejects_the_root_itself(project_root: Path) -> None:
    assert resolve_source_dir(project_root, ".") is None
    assert resolve_source_dir(project_root, project_root) is None


def test_resolve_source_dir_accepts_a_directory_under_root(project_root: Path) -> None:
    resolved = resolve_source_dir(project_root, "src/demo")
    assert resolved == (project_root / "src" / "demo").resolve()


def test_commands_are_exact_argument_lists(project_root: Path) -> None:
    source = project_root / "src" / "demo"
    rules = project_root / "rules.yml"
    requirements = project_root / "requirements.txt"
    assert bandit_command(source).args == ("bandit", "-r", str(source), "-f", "json", "-q")
    assert semgrep_command(source, rules).args == (
        "semgrep",
        "--config",
        str(rules),
        "--json",
        "--quiet",
        "--metrics=off",
        str(source),
    )
    assert pip_audit_command(requirements).args == ("pip-audit", "-r", str(requirements), "-f", "json")


def test_semgrep_never_uses_the_registry(project_root: Path) -> None:
    args = semgrep_command(project_root / "src", project_root / "rules.yml").args
    assert "auto" not in args
    assert "--config" in args
    assert args[args.index("--config") + 1].endswith("rules.yml")


def test_suite_commands_skip_tools_without_their_input_file(project_root: Path) -> None:
    commands = suite_commands(project_root / "src", project_root / "absent.yml", project_root / "absent.txt")
    assert tuple(command.tool for command in commands) == SUITE_TOOLS
    assert commands[0].args
    assert commands[1].args == ()
    assert commands[2].args == ()


def test_default_rules_file_ships_with_the_package() -> None:
    rules = default_rules_file()
    assert rules.name == "flask_basic.yml"
    assert rules.is_file()


def test_run_suite_reports_every_tool_as_skipped(empty_path: Path, project_root: Path) -> None:
    runs = run_suite(project_root, "src")
    assert tuple(run.tool for run in runs) == SUITE_TOOLS
    assert all(run.available is False for run in runs)
    assert all(run.note == NOT_INSTALLED for run in runs)


def test_run_suite_rejects_a_source_dir_outside_root(empty_path: Path, project_root: Path) -> None:
    runs = run_suite(project_root, "../elsewhere")
    assert tuple(run.tool for run in runs) == SUITE_TOOLS
    assert all(run.note == SOURCE_DIR_REJECTED for run in runs)
    assert all(run.exit_code == EXIT_NOT_RUN for run in runs)


def test_run_suite_notes_missing_rules_and_requirements(empty_path: Path, project_root: Path) -> None:
    runs = run_suite(
        project_root,
        "src",
        rules_file=project_root / "absent.yml",
        requirements=project_root / "absent.txt",
    )
    by_tool = {run.tool: run for run in runs}
    assert by_tool["semgrep"].note == RULES_FILE_MISSING
    assert by_tool["pip-audit"].note == REQUIREMENTS_MISSING
    assert by_tool["bandit"].note == NOT_INSTALLED


def test_run_suite_uses_the_bundled_rules_file(empty_path: Path, project_root: Path) -> None:
    runs = run_suite(project_root, "src/demo")
    assert runs[1].tool == "semgrep"
    assert runs[1].note == NOT_INSTALLED
