from __future__ import annotations

import shutil
import subprocess
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

EXIT_NOT_RUN = -1
TOOL_TIMEOUT_SECONDS = 120
TOOL_OUTPUT_CAP = 1_000_000
NOTE_LIMIT = 300

BANDIT = "bandit"
SEMGREP = "semgrep"
PIP_AUDIT = "pip-audit"
SUITE_TOOLS = (BANDIT, SEMGREP, PIP_AUDIT)

NOT_INSTALLED = "not installed"
EMPTY_ARGUMENTS = "empty argument list"
RULES_FILE_MISSING = "local semgrep rules file not found; registry config is never used"
SOURCE_DIR_REJECTED = "source directory rejected: not a directory inside the repository root"
REQUIREMENTS_MISSING = "requirements.txt not found"


@dataclass(frozen=True, slots=True, kw_only=True)
class ToolRun:
    tool: str
    available: bool
    exit_code: int
    stdout: str
    note: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class ToolCommand:
    tool: str
    args: tuple[str, ...]


def _trim(text: str, limit: int = NOTE_LIMIT) -> str:
    cleaned = "".join(ch for ch in text if ch == "\n" or (32 <= ord(ch) != 127))
    collapsed = " ".join(cleaned.split())
    if len(collapsed) <= limit:
        return collapsed
    if limit <= 3:
        return collapsed[:limit]
    return collapsed[: limit - 3] + "..."


def default_rules_file() -> Path:
    return Path(__file__).resolve().parent / "rules" / "flask_basic.yml"


def resolve_source_dir(root: Path, source_dir: str | Path) -> Path | None:
    candidate = Path(source_dir)
    if ".." in candidate.parts:
        return None
    resolved = candidate.resolve() if candidate.is_absolute() else (root / candidate).resolve()
    base = root.resolve()
    if not resolved.is_relative_to(base) or resolved == base or not resolved.is_dir():
        return None
    return resolved


def bandit_command(source_dir: Path) -> ToolCommand:
    return ToolCommand(
        tool=BANDIT,
        args=(BANDIT, "-r", str(source_dir), "-f", "json", "-q"),
    )


def semgrep_command(source_dir: Path, rules_file: Path) -> ToolCommand:
    return ToolCommand(
        tool=SEMGREP,
        args=(
            SEMGREP,
            "--config",
            str(rules_file),
            "--json",
            "--quiet",
            "--metrics=off",
            str(source_dir),
        ),
    )


def pip_audit_command(requirements: Path) -> ToolCommand:
    return ToolCommand(
        tool=PIP_AUDIT,
        args=(PIP_AUDIT, "-r", str(requirements), "-f", "json"),
    )


def run_tool(
    tool: str,
    args: Sequence[str],
    cwd: Path,
    timeout: int = TOOL_TIMEOUT_SECONDS,
    max_output: int = TOOL_OUTPUT_CAP,
) -> ToolRun:
    if shutil.which(tool) is None:
        return ToolRun(tool=tool, available=False, exit_code=EXIT_NOT_RUN, stdout="", note=NOT_INSTALLED)
    command = [str(item) for item in args]
    if not command:
        return ToolRun(
            tool=tool, available=True, exit_code=EXIT_NOT_RUN, stdout="", note=_trim(EMPTY_ARGUMENTS)
        )
    try:
        completed = subprocess.run(  # noqa: S603
            command,
            cwd=cwd,
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return ToolRun(
            tool=tool,
            available=True,
            exit_code=EXIT_NOT_RUN,
            stdout="",
            note=_trim(f"timeout after {timeout}s"),
        )
    except (OSError, ValueError) as exc:
        return ToolRun(
            tool=tool,
            available=False,
            exit_code=EXIT_NOT_RUN,
            stdout="",
            note=_trim(f"launch failed: {exc.__class__.__name__}"),
        )
    return _finish(tool, completed, max_output)


def _finish(tool: str, completed: subprocess.CompletedProcess[str], max_output: int) -> ToolRun:
    stdout = completed.stdout or ""
    notes: list[str] = []
    if len(stdout) > max_output:
        stdout = stdout[:max_output]
        notes.append(f"output truncated to {max_output} characters")
    if completed.returncode != 0:
        notes.append(f"exit code {completed.returncode}")
        stderr_note = _trim(completed.stderr or "", 200)
        if stderr_note:
            notes.append(stderr_note)
    return ToolRun(
        tool=tool,
        available=True,
        exit_code=completed.returncode,
        stdout=stdout,
        note=_trim("; ".join(notes)),
    )


def _skipped(tool: str, note: str) -> ToolRun:
    return ToolRun(tool=tool, available=False, exit_code=EXIT_NOT_RUN, stdout="", note=_trim(note))


def suite_commands(
    source_dir: Path,
    rules_file: Path,
    requirements: Path,
) -> tuple[ToolCommand, ...]:
    commands: list[ToolCommand] = [bandit_command(source_dir)]
    commands.append(
        semgrep_command(source_dir, rules_file) if rules_file.is_file() else ToolCommand(tool=SEMGREP, args=())
    )
    commands.append(
        pip_audit_command(requirements) if requirements.is_file() else ToolCommand(tool=PIP_AUDIT, args=())
    )
    return tuple(commands)


def run_suite(
    root: Path,
    source_dir: str | Path,
    *,
    timeout: int = TOOL_TIMEOUT_SECONDS,
    max_output: int = TOOL_OUTPUT_CAP,
    rules_file: Path | None = None,
    requirements: Path | None = None,
) -> tuple[ToolRun, ...]:
    directory = resolve_source_dir(root, source_dir)
    if directory is None:
        return tuple(_skipped(tool, SOURCE_DIR_REJECTED) for tool in SUITE_TOOLS)
    rules = default_rules_file() if rules_file is None else rules_file
    needed = root / "requirements.txt" if requirements is None else requirements
    runs: list[ToolRun] = []
    for command in suite_commands(directory, rules, needed):
        if command.args:
            runs.append(run_tool(command.tool, command.args, root, timeout, max_output))
            continue
        note = RULES_FILE_MISSING if command.tool == SEMGREP else REQUIREMENTS_MISSING
        runs.append(_skipped(command.tool, note))
    return tuple(runs)
