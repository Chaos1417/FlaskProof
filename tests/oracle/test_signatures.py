from __future__ import annotations

import pytest

from flaskproof.oracle.signatures import (
    find_db_error,
    find_debugger_marker,
    find_traceback,
    looks_blocked,
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("sqlite3.OperationalError: near \"'\": syntax error", "sqlite"),
        ("You have an error in your SQL syntax; check the manual", "mysql"),
        ("psycopg2.errors.SyntaxError: syntax error at or near", "postgres"),
        ("SQLSTATE[42000]: Syntax error", "generic"),
        ("Normal page showing sqlite tutorial and mysql guide", None),
    ],
)
def test_find_db_error(text: str, expected: str | None) -> None:
    assert find_db_error(text) == expected


@pytest.mark.parametrize(
    ("text", "present"),
    [
        ("Traceback (most recent call last):\n  File \"app.py\", line 12", True),
        ('Error in File "/srv/app/main.py", line 44', True),
        (r"C:\Users\dev\app\routes.py failed", True),
        ("Loaded /opt/flaskproof/lab/app.py", True),
        ("Loaded /static/style.css and /app.js", False),
    ],
)
def test_find_traceback(text: str, present: bool) -> None:
    result = find_traceback(text)
    assert (result is not None) is present


@pytest.mark.parametrize(
    ("text", "present"),
    [
        ("<title>Werkzeug Debugger</title>", True),
        ("Interactive Console", True),
        ("var EVALEX = true; __debugger__", True),
        ("Console Locked", True),
        ("Welcome to the debug info page", False),
    ],
)
def test_find_debugger_marker(text: str, present: bool) -> None:
    result = find_debugger_marker(text)
    assert (result is not None) is present


@pytest.mark.parametrize(
    ("status", "text", "expected"),
    [
        (403, "nope", True),
        (429, "slow down", True),
        (200, "Request Rejected by Web Application Firewall", True),
        (200, "Access Denied", True),
        (200, "Welcome to our store", False),
    ],
)
def test_looks_blocked(status: int, text: str, expected: bool) -> None:
    assert looks_blocked(status, text) is expected
