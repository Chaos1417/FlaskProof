from __future__ import annotations

import re

_DB_ERROR_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "sqlite",
        re.compile(
            r'sqlite3\.(?:Operational|Programming|Integrity)Error'
            r"|unrecognized token:"
            r'|near "[^"]*": syntax error'
            r"|unterminated quoted string"
            r"|SQL logic error"
            r"|no such (?:column|table):",
            re.IGNORECASE,
        ),
    ),
    (
        "mysql",
        re.compile(
            r"You have an error in your SQL syntax|mysql_fetch|MySqlException",
            re.IGNORECASE,
        ),
    ),
    (
        "postgres",
        re.compile(
            r"syntax error at or near|psycopg2\.errors|PG::SyntaxError",
            re.IGNORECASE,
        ),
    ),
    (
        "generic",
        re.compile(
            r"SQLSTATE\[|ORA-\d{5}|ODBC .* Driver|quoted string not properly terminated",
            re.IGNORECASE,
        ),
    ),
)

_TRACEBACK_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"Traceback \(most recent call last\)", re.IGNORECASE),
    re.compile(r'File "[^"\n]+\.py", line \d+', re.IGNORECASE),
    re.compile(r"""[A-Za-z]:\\[^\s<"']+\.py""", re.IGNORECASE),
    re.compile(r"/(?:[\w.-]+/){2,}[\w.-]+\.py", re.IGNORECASE),
)

_DEBUGGER_RE = re.compile(
    r"Werkzeug Debugger|Interactive Console|__debugger__|Console Locked",
    re.IGNORECASE,
)

_BLOCKED_STATUSES = frozenset({403, 406, 429, 501})
_BLOCKED_BODY_RE = re.compile(
    r"blocked by|request blocked|access denied|forbidden|web application firewall|mod_security|request rejected",
    re.IGNORECASE,
)


def find_db_error(text: str) -> str | None:
    for name, pattern in _DB_ERROR_PATTERNS:
        if pattern.search(text):
            return name
    return None


def find_traceback(text: str) -> str | None:
    for pattern in _TRACEBACK_PATTERNS:
        match = pattern.search(text)
        if match is not None:
            return match.group(0)
    return None


def find_debugger_marker(text: str) -> str | None:
    match = _DEBUGGER_RE.search(text)
    return match.group(0) if match is not None else None


def looks_blocked(status: int, text: str) -> bool:
    if status in _BLOCKED_STATUSES:
        return True
    return _BLOCKED_BODY_RE.search(text) is not None
