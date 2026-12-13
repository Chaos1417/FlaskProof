from __future__ import annotations

import pytest

from flaskproof.detectors.context import locate_contexts


@pytest.mark.parametrize(
    ("html", "canary", "expected"),
    (
        ("<p>qx7test</p>", "qx7test", ("html_text",)),
        ('<div title="qx7test">x</div>', "qx7test", ("quoted_attr_dq",)),
        ("<div title='qx7test'>x</div>", "qx7test", ("quoted_attr_sq",)),
        ("<div title=qx7test>x</div>", "qx7test", ("unquoted_attr",)),
        ("<script>qx7test</script>", "qx7test", ("script",)),
        ("<style>qx7test</style>", "qx7test", ("style",)),
        ("<!-- qx7test -->", "qx7test", ("comment",)),
    ),
)
def test_locate_contexts(html: str, canary: str, expected: tuple[str, ...]) -> None:
    assert locate_contexts(html, canary) == expected


def test_locate_contexts_deduplicates_and_handles_malformed_text() -> None:
    assert locate_contexts("<p>qx7test qx7test</p>", "qx7test") == ("html_text",)
    assert locate_contexts("", "qx7test") == ()
