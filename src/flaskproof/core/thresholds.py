from __future__ import annotations

from typing import Final

BASELINE_STABLE_MIN: Final[float] = 0.98
BOOLEAN_TRUE_VS_BASE_MIN: Final[float] = 0.95
BOOLEAN_FALSE_VS_BASE_MAX: Final[float] = 0.80
BOOLEAN_TRUE_VS_FALSE_MAX: Final[float] = 0.85
BOOLEAN_REQUIRED_PAIRS: Final[int] = 3
ERROR_REQUIRED_REPEATS: Final[int] = 2
XSS_REQUIRED_REPEATS: Final[int] = 3

MAX_BODY_HEAD_BYTES: Final[int] = 65536
MAX_OBSERVATIONS: Final[int] = 500
MAX_TOKENS: Final[int] = 4000
EXCERPT_CHARS: Final[int] = 300
