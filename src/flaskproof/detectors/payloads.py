from __future__ import annotations

from flaskproof.contracts.scope import SENTINEL_REDIRECT_URL

SQLI_QUOTES = ("'", '"')
SQLI_BOOLEAN_TEMPLATES = (
    ("numeric", "{v} AND 1=1", "{v} AND 1=2"),
    ("single_quote", "{v}' AND '1'='1", "{v}' AND '1'='2"),
    ("double_quote", '{v}" AND "1"="1', '{v}" AND "1"="2'),
    ("paren_numeric", "{v}) AND (1=1", "{v}) AND (1=2"),
    ("paren_single_quote", "{v}') AND ('1'='1", "{v}') AND ('1'='2"),
)
XSS_BREAKOUTS = (
    ("html_text", "<{c} data-fp=\"1\">"),
    ("quoted_attr_dq", '{c}" {c}="1'),
    ("quoted_attr_sq", "{c}' {c}='1"),
    ("unquoted_attr", "{c} {c}=1"),
)
TRAVERSAL_DEPTHS = tuple(range(1, 5))
TRAVERSAL_VARIANTS = (
    ("plain", "../"),
    ("nested", "....//"),
    ("encoded", "%2e%2e%2f"),
    ("double_encoded", "%252e%252e%252f"),
)
COMMAND_SEPARATORS = (";", "&&", "|", "\n")
REDIRECT_SENTINEL = SENTINEL_REDIRECT_URL
REDIRECT_NAME_HINTS = frozenset(
    {
        "url",
        "next",
        "redirect",
        "redirect_to",
        "return",
        "return_to",
        "returnto",
        "target",
        "dest",
        "destination",
        "goto",
        "continue",
        "link",
        "out",
        "redir",
        "to",
    }
)
TRAVERSAL_NAME_HINTS = frozenset(
    {"file", "filename", "name", "path", "page", "doc", "document", "template", "dir", "folder", "download", "f"}
)


def format_boolean(template: str, value: str) -> str:
    return template.format(v=value or "1")


def format_xss(payload: str, canary: str) -> str:
    return payload.format(c=canary)


def format_traversal(depth: int, variant: str, relpath: str) -> str:
    prefix = dict(TRAVERSAL_VARIANTS)[variant]
    return prefix * depth + relpath


def format_command(separator: str, canary: str) -> str:
    return f"{separator}echo {canary}"
