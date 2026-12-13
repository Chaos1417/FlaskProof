from __future__ import annotations

from flaskproof.report.sanitize import clean_text, escape_markup, wrap_lines


def test_clean_text_strips_control_chars_keeps_newline() -> None:
    raw = "hello\x00\x07\x1bworld\nnext\x7fline"
    assert clean_text(raw, 100) == "helloworld\nnextline"


def test_clean_text_replaces_non_latin1_with_question_mark() -> None:
    raw = "abc\u2603def\U0001f600"
    assert clean_text(raw, 100) == "abc?def?"


def test_clean_text_collapses_blank_lines() -> None:
    raw = "a\n\n\n\nb\r\n\r\n\r\nc"
    assert clean_text(raw, 100) == "a\n\nb\n\nc"


def test_clean_text_truncates_with_ellipsis() -> None:
    assert clean_text("abcdefghij", 7) == "abcd..."
    assert clean_text("abcdefghij", 3) == "abc"
    assert clean_text("abcdefghij", 0) == ""


def test_escape_markup_escapes_xml_and_quotes() -> None:
    raw = """<b>&"'</para>"""
    assert escape_markup(raw) == "&lt;b&gt;&amp;&quot;&apos;&lt;/para&gt;"


def test_wrap_lines_wraps_long_lines() -> None:
    line = "x" * 100
    wrapped = wrap_lines(line, width=90)
    assert wrapped.split("\n") == ["x" * 90, "x" * 10]
    assert wrap_lines("short\nline", width=90) == "short\nline"
