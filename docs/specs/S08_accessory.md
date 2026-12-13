# S08 - accessory/ (optional)

Package `src/flaskproof/accessory/`. Imports: `contracts`, `core`. Accessory output is clearly separated and never enters precision, recall, CVSS counts or the hardened-twin check.

## Files and API
| File | API |
|---|---|
| `runner.py` | `ToolRun(tool, available, exit_code, stdout, note)`; `run_tool(tool: str, args: Sequence[str], cwd: Path, timeout: int = 120, max_output: int = 1_000_000) -> ToolRun` using `subprocess.run(list(args), shell=False, capture_output=True, text=True, timeout=timeout, cwd=cwd)`; `shutil.which` first; missing tool => `available=False`, note `"not installed"`; timeout/oversize => note, no raise |
| `normalize.py` | `parse_bandit(stdout) -> tuple[AccessoryFinding, ...]`, `parse_semgrep(stdout)`, `parse_pip_audit(stdout)`, `build_section(runs) -> AccessorySection` |

## Commands (argument lists, exact)
- Bandit: `["bandit", "-r", <source_dir>, "-f", "json", "-q"]` (exit code 1 means findings, not failure).
- Semgrep: `["semgrep", "--config", <local rules file>, "--json", "--quiet", "--metrics=off", <source_dir>]`. The rules file is `accessory/rules/flask_basic.yml` (about 6 rules: `debug=True`, `render_template_string` with user input, `|safe`, `shell=True`, SQL string formatting in `execute`, `redirect(request.args...)`). If no local rule file exists, skip with a note; never use `--config auto` (it needs the network).
- pip-audit: `["pip-audit", "-r", "requirements.txt", "-f", "json"]`; it needs a vulnerability service; any network failure is a note, not an error.
`source_dir` must be a directory under the repository root (reject paths outside; reject if it contains `..`). Parsers tolerate empty or invalid JSON (return empty tuple plus a note) and cap at 200 findings per tool; messages go through `clean_text`-equivalent trimming (300 chars).

## Pipeline hook
`commands/scan.py` calls the accessory runner only when `--accessory` and `--source-dir` are given, writes `accessory_results.json`, and the report builder includes `AccessorySection`. Findings from accessory tools have `accessory=True` only if converted to `Finding`; v1 keeps them as `AccessoryFinding` in their own section, so no core metric can ever include them.

## Tests
`tests/accessory/`: fake tool scripts created in `tmp_path` (python scripts invoked with `sys.executable`) to test timeout, oversize, missing tool, invalid JSON, parsing fixtures for the three real JSON formats (sample fixtures stored in `tests/data/accessory/`), path-escape rejection.
