from __future__ import annotations

import itertools
import re
from difflib import SequenceMatcher

from flaskproof.core.thresholds import MAX_TOKENS

_TOKEN_RE = re.compile(r"<[^>]+>|[^\s<]+")


def tokenize(text: str) -> list[str]:
    return list(itertools.islice((match.group(0) for match in _TOKEN_RE.finditer(text)), MAX_TOKENS))


def similarity(left: str, right: str) -> float:
    if left == right:
        return 1.0
    if not left or not right:
        return 0.0
    tokens_left = tokenize(left)
    tokens_right = tokenize(right)
    if not tokens_left and not tokens_right:
        return 1.0
    if not tokens_left or not tokens_right:
        return 0.0
    matcher = SequenceMatcher(None, tokens_left, tokens_right, autojunk=False)
    quick = matcher.real_quick_ratio()
    if quick < 0.5:
        return quick
    return matcher.ratio()
