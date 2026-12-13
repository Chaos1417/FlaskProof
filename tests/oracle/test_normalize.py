from __future__ import annotations

from flaskproof.oracle.normalize import normalize_text


def test_normalize_strips_comments_and_collapses_whitespace() -> None:
    html = "<div>Hello<!-- secret comment -->\n   \t   World</div>"
    assert normalize_text(html) == "<div>Hello World</div>"


def test_normalize_replaces_hidden_token_inputs() -> None:
    html = (
        '<form><input type="hidden" name="csrf_token" value="abc123xyz">'
        '<input name="XSRF-TOKEN" value=\'sec-999\' type=hidden>'
        '<input type="hidden" name="page" value="2">'
        '<input type="text" name="token" value="KeepMe"></form>'
    )
    out = normalize_text(html)
    assert 'value="{tok}"' in out
    assert "abc123xyz" not in out
    assert "sec-999" not in out
    assert 'value="2"' in out
    assert 'value="KeepMe"' in out


def test_normalize_replaces_dynamic_values_in_order() -> None:
    text = (
        "id=550e8400-e29b-41d4-a716-446655440000 "
        "ts=2026-12-13T10:20:30Z "
        "clk=14:05:09 "
        "ep=1700000000123 "
        "hx=deadbeef0123456789abcdef "
        "c=qx7a1b2c3d4"
    )
    out = normalize_text(text)
    assert out == "id={dyn} ts={dyn} clk={dyn} ep={dyn} hx={dyn} c={canary}"


def test_normalize_preserves_case() -> None:
    assert normalize_text("SQLite Error: Near SELECT") == "SQLite Error: Near SELECT"


def test_normalize_strips_nav_script_and_style_chrome() -> None:
    html = (
        "<html><head><style>.x{color:red}</style><script>var csrf='abc';</script></head>"
        "<body><nav><a href=\"/blocked\">Blocked</a></nav><main>books</main></body></html>"
    )
    out = normalize_text(html)
    assert "Blocked" not in out
    assert "var csrf" not in out
    assert "books" in out
