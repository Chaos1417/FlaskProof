# CONVENTIONS.md - Coding and testing conventions

These are enforced by `ruff`, `mypy`, and `tests/architecture/test_rules.py`. A rule that is not machine-checked is still binding.

## Style
- Python 3.11+, `from __future__ import annotations` at the top of every module.
- Line length 110. Imports sorted by ruff (`I`). Absolute imports only (`from flaskproof.core.scope_guard import ScopeGuard`).
- Names: `snake_case` functions/variables, `PascalCase` classes, `UPPER_SNAKE` constants. A function name is a verb phrase; a boolean starts with `is_`, `has_`, `can_`.
- Full annotations on every function including tests helpers. `mypy` runs with `disallow_untyped_defs`.
- No inline comments, no block comments, no commented-out code. Allowed comment forms only: `# noqa: RULE`, `# type: ignore[code]`, `# pragma: no cover`. Docstrings are optional and max two lines, only for a contract the name cannot express.
- No TODO, FIXME, XXX, HACK, `NotImplementedError`, or "placeholder" text anywhere.
- File size 150-250 lines, never over 250. Function size under 40 lines; if a function needs more, extract named helpers. Cyclomatic complexity stays low: early returns over nesting.

## Structure
- One class or one cohesive group of pure functions per file. Name the file after what it holds (`scope_guard.py`, `sqli_boolean.py`).
- Dependencies are injected through constructors or `DetectorContext`; no module-level singletons, no global mutable state, no I/O at import time.
- Data crossing module boundaries is a contract dataclass. Internal helper structures may be private dataclasses (`_Name`) in the same file.
- Constants that more than one module needs belong in `contracts/`; otherwise keep them private to the file.
- Prefer tuples over lists in dataclasses and return values (immutability).

## Errors and logging
- Expected failures are values: `HttpResult.error`, `ScopeDenial`, `Confidence.INCONCLUSIVE`. Never use exceptions for control flow in detectors.
- Fatal conditions raise `ScanAborted(reason: ScanStatus, detail: str)` or `ScopeConfigError`. Never `except Exception: pass`. Catch the narrowest exception, convert to a value or re-raise.
- Logging uses `logging` via `core/logs.py` with the redactor attached. Never `print` in library code; CLI commands print through one `emit()` helper. Never log bodies, cookies, headers with credentials, passwords or tokens.

## Determinism
- Time via `Clock`, canaries via `CanaryFactory`, no `random`, `time.time`, `datetime.now` in logic.
- `sorted()` before iterating dicts/sets that influence output. Detectors iterate templates in the fixed order defined in `payloads.py`.
- JSON via `contracts.serde.dumps_pretty` (sorted keys). Never hand-build JSON strings.

## Testing
- `pytest`, files `tests/<area>/test_<module>.py`, mirroring `src`. Tests are typed and have no comments.
- Network tests use real loopback sockets with the stub servers in `tests/support/` or the lab started on port 0; never mock `http.client` for transport tests, never reach the internet.
- Every detector has four tests: vulnerable-positive, hardened-negative, unstable-baseline (random content => inconclusive, no finding), and transport-error/blocked (no finding, no crash). Every public function has at least one test. Every bug fix adds a regression test.
- Test data: synthetic values only (`test-password-not-real`). Assert that secrets never appear in `repr`, logs, JSON, or PDF text.
- Use `FixedClock` and `SequenceCanaryFactory` for determinism; never `time.sleep` in tests.
- Parametrize corpora (URLs, encodings, malformed HTML) instead of copy-pasting tests.
- A failing test is fixed by fixing the code. Never delete, skip, loosen or `xfail` a test to get green; if the test is wrong, explain why and fix it explicitly.

## Git and review
- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `refactor:`), one module per branch, each pull request reviewed by another contributor.
- Before each commit: `python -m scripts.check` and the secret scan.
- Keep code plain enough to explain: public API, algorithm, thresholds, edge cases.

## Windows compatibility
`pathlib.Path` everywhere; `open(..., encoding="utf-8")`; write files with `newline="\n"`; no `fcntl`, no `signal.SIGALRM`, no fork; subprocess uses argument lists; permission assertions guarded by `os.name != "nt"`.
