from __future__ import annotations

import time

from flaskproof.core.thresholds import MAX_TOKENS
from flaskproof.oracle.similarity import similarity, tokenize


def test_tokenize_caps_at_max_tokens() -> None:
    text = " ".join(f"w{i}" for i in range(MAX_TOKENS + 500))
    tokens = tokenize(text)
    assert len(tokens) == MAX_TOKENS


def test_similarity_identical_and_empty() -> None:
    assert similarity("", "") == 1.0
    assert similarity("abc", "") == 0.0
    assert similarity("", "abc") == 0.0
    assert similarity("<div>hello</div>", "<div>hello</div>") == 1.0


def test_similarity_near_and_different() -> None:
    base = " ".join(f"item{i}" for i in range(50))
    near = base + " extra"
    diff = " ".join(f"other{i}" for i in range(50))
    assert similarity(base, near) > 0.95
    assert similarity(base, diff) < 0.5


def test_similarity_two_mib_under_two_seconds() -> None:
    chunk = "<div>alpha beta gamma delta</div> "
    repeats = (2 * 1024 * 1024) // len(chunk)
    left = chunk * repeats
    right = (chunk * (repeats - 1)) + "<div>epsilon</div>"
    start = time.monotonic()
    score = similarity(left, right)
    elapsed = time.monotonic() - start
    assert score > 0.99
    assert elapsed < 2.0
