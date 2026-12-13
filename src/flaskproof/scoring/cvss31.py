from __future__ import annotations

import math
from dataclasses import dataclass

from flaskproof.contracts.enums import Severity

_PREFIX = "CVSS:3.1/"
_METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
_ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "AV": frozenset({"N", "A", "L", "P"}),
    "AC": frozenset({"L", "H"}),
    "PR": frozenset({"N", "L", "H"}),
    "UI": frozenset({"N", "R"}),
    "S": frozenset({"U", "C"}),
    "C": frozenset({"H", "L", "N"}),
    "I": frozenset({"H", "L", "N"}),
    "A": frozenset({"H", "L", "N"}),
}

_AV_WEIGHTS: dict[str, float] = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC_WEIGHTS: dict[str, float] = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED_WEIGHTS: dict[str, float] = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED_WEIGHTS: dict[str, float] = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI_WEIGHTS: dict[str, float] = {"N": 0.85, "R": 0.62}
_CIA_WEIGHTS: dict[str, float] = {"H": 0.56, "L": 0.22, "N": 0.0}


@dataclass(frozen=True, slots=True, kw_only=True)
class CvssMetrics:
    av: str
    ac: str
    pr: str
    ui: str
    s: str
    c: str
    i: str
    a: str


def parse_vector(vector: str) -> CvssMetrics:
    if not vector.startswith(_PREFIX):
        raise ValueError("vector must start with CVSS:3.1/")
    body = vector[len(_PREFIX) :]
    parts = body.split("/")
    if len(parts) != len(_METRIC_ORDER):
        raise ValueError("vector must contain exactly 8 base metrics")
    parsed: dict[str, str] = {}
    for expected_key, part in zip(_METRIC_ORDER, parts, strict=True):
        key, sep, val = part.partition(":")
        if sep != ":" or key != expected_key:
            raise ValueError(f"expected metric {expected_key}")
        if val not in _ALLOWED_VALUES[key]:
            raise ValueError(f"invalid value {val!r} for {key}")
        parsed[key] = val
    return CvssMetrics(
        av=parsed["AV"],
        ac=parsed["AC"],
        pr=parsed["PR"],
        ui=parsed["UI"],
        s=parsed["S"],
        c=parsed["C"],
        i=parsed["I"],
        a=parsed["A"],
    )


def format_vector(metrics: CvssMetrics) -> str:
    return (
        f"{_PREFIX}"
        f"AV:{metrics.av}/AC:{metrics.ac}/PR:{metrics.pr}/UI:{metrics.ui}/"
        f"S:{metrics.s}/C:{metrics.c}/I:{metrics.i}/A:{metrics.a}"
    )


def roundup(x: float) -> float:
    i = round(x * 100000)
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def base_score(metrics: CvssMetrics) -> float:
    c_val = _CIA_WEIGHTS[metrics.c]
    i_val = _CIA_WEIGHTS[metrics.i]
    a_val = _CIA_WEIGHTS[metrics.a]
    iss = 1.0 - (1.0 - c_val) * (1.0 - i_val) * (1.0 - a_val)
    if metrics.s == "U":
        impact = 6.42 * iss
        pr_val = _PR_UNCHANGED_WEIGHTS[metrics.pr]
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        pr_val = _PR_CHANGED_WEIGHTS[metrics.pr]
    exploitability = (
        8.22
        * _AV_WEIGHTS[metrics.av]
        * _AC_WEIGHTS[metrics.ac]
        * pr_val
        * _UI_WEIGHTS[metrics.ui]
    )
    if impact <= 0.0:
        return 0.0
    if metrics.s == "U":
        return roundup(min(impact + exploitability, 10.0))
    return roundup(min(1.08 * (impact + exploitability), 10.0))


def severity(score: float) -> Severity:
    if score <= 0.0:
        return Severity.NONE
    if score < 4.0:
        return Severity.LOW
    if score < 7.0:
        return Severity.MEDIUM
    if score < 9.0:
        return Severity.HIGH
    return Severity.CRITICAL
