from __future__ import annotations

import html
import re
from collections.abc import Callable, Sequence
from urllib.parse import quote

from flaskproof.contracts.defense import RetestCase
from flaskproof.contracts.enums import CaseKind, FindingClass, HttpMethod
from flaskproof.contracts.findings import Finding

_SQL_KEYWORDS = ("union", "select", "and", "or", "from", "where")


def _url_double_encode(value: str) -> str:
    return quote(quote(value, safe=""), safe="")


def _case_swap_sql(value: str) -> str:
    result = value
    for kw in _SQL_KEYWORDS:
        pattern = re.compile(rf"\b{kw}\b", re.IGNORECASE)
        swapped = "".join(ch.upper() if idx % 2 == 0 else ch.lower() for idx, ch in enumerate(kw))
        result = pattern.sub(swapped, result)
    return result


def _comment_split(value: str) -> str:
    return value.replace(" ", "/**/")


def _tab_whitespace(value: str) -> str:
    return value.replace(" ", "\t")


def _html_entity_encode(value: str) -> str:
    return html.escape(value, quote=True)


def _plus_whitespace(value: str) -> str:
    return value.replace(" ", "+")


_VARIANT_TRANSFORMS: dict[FindingClass, tuple[tuple[str, Callable[[str], str]], ...]] = {
    FindingClass.SQLI_ERROR: (
        ("url_double_encoded", _url_double_encode),
        ("case_swapped", _case_swap_sql),
        ("comment_split", _comment_split),
        ("tab_whitespace", _tab_whitespace),
    ),
    FindingClass.SQLI_BOOLEAN: (
        ("url_double_encoded", _url_double_encode),
        ("case_swapped", _case_swap_sql),
        ("comment_split", _comment_split),
        ("tab_whitespace", _tab_whitespace),
    ),
    FindingClass.XSS_REFLECTED: (
        ("url_double_encoded", _url_double_encode),
        ("tab_whitespace", _tab_whitespace),
        ("html_entity", _html_entity_encode),
        ("case_swapped", str.swapcase),
    ),
    FindingClass.XSS_STORED: (
        ("url_double_encoded", _url_double_encode),
        ("tab_whitespace", _tab_whitespace),
        ("html_entity", _html_entity_encode),
        ("case_swapped", str.swapcase),
    ),
    FindingClass.PATH_TRAVERSAL: (
        ("url_double_encoded", _url_double_encode),
        ("case_swapped", str.upper),
        ("tab_whitespace", _tab_whitespace),
        ("plus_whitespace", _plus_whitespace),
    ),
    FindingClass.OPEN_REDIRECT: (
        ("url_double_encoded", _url_double_encode),
        ("case_swapped", str.swapcase),
        ("tab_whitespace", _tab_whitespace),
        ("plus_whitespace", _plus_whitespace),
    ),
    FindingClass.COMMAND_ECHO: (
        ("url_double_encoded", _url_double_encode),
        ("tab_whitespace", _tab_whitespace),
        ("case_swapped", str.swapcase),
        ("plus_whitespace", _plus_whitespace),
    ),
}


def _parse_method(method: str) -> HttpMethod:
    try:
        return HttpMethod(method.upper())
    except ValueError:
        return HttpMethod.GET


def _build_case(
    finding: Finding,
    *,
    case_id: str,
    kind: CaseKind,
    label: str,
    payload: str,
) -> RetestCase:
    method = _parse_method(finding.method)
    pairs = ((finding.param, payload),) if finding.param else ()
    return RetestCase(
        case_id=case_id,
        kind=kind,
        label=label,
        method=method,
        path=finding.path,
        query=pairs if method == HttpMethod.GET else (),
        form=pairs if method == HttpMethod.POST else (),
        role=finding.role,
    )


def attack_cases(finding: Finding, original_payloads: Sequence[str]) -> tuple[RetestCase, ...]:
    prefix = finding.fingerprint[:8]
    cases: list[RetestCase] = []
    for idx, payload in enumerate(original_payloads, start=1):
        cases.append(
            _build_case(
                finding,
                case_id=f"{prefix}-orig-{idx}",
                kind=CaseKind.ATTACK_ORIGINAL,
                label=f"original_{idx}",
                payload=payload,
            )
        )

    if not original_payloads:
        return tuple(cases)

    base_payload = original_payloads[0]
    transforms = _VARIANT_TRANSFORMS.get(
        finding.finding_class,
        (("url_double_encoded", _url_double_encode),),
    )
    for idx, (label, transform) in enumerate(transforms, start=1):
        cases.append(
            _build_case(
                finding,
                case_id=f"{prefix}-var-{idx}",
                kind=CaseKind.ATTACK_VARIANT,
                label=label,
                payload=transform(base_payload),
            )
        )
    return tuple(cases)
