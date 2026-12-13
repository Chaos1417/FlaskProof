from __future__ import annotations

from flaskproof.contracts.defense import RetestCase
from flaskproof.contracts.enums import CaseKind, HttpMethod
from flaskproof.contracts.findings import Finding
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.surface import Endpoint

_NUMERIC_GENERIC = ("1", "42")
_TEXT_GENERIC = ("alice", "report2024")
_TRICKY_VALUES = ("O'Brien", "select a table", "1 or 2 apples", "a<b")


def _parse_method(method: str) -> HttpMethod:
    try:
        return HttpMethod(method.upper())
    except ValueError:
        return HttpMethod.GET


def _default_value(endpoint: Endpoint | None, param_name: str) -> str:
    if endpoint is None or not param_name:
        return ""
    for param in endpoint.parameters:
        if param.name == param_name:
            return param.default_value
    for form in endpoint.forms:
        for param in form.parameters:
            if param.name == param_name:
                return param.default_value
    return ""


def _build_case(
    finding: Finding,
    *,
    case_id: str,
    kind: CaseKind,
    label: str,
    value: str | None,
) -> RetestCase:
    method = _parse_method(finding.method)
    pairs = ((finding.param, value),) if finding.param and value is not None else ()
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


def benign_cases(
    finding: Finding,
    endpoint: Endpoint | None,
    profile: TargetProfile,
) -> tuple[RetestCase, ...]:
    prefix = finding.fingerprint[:8]
    cases: list[RetestCase] = []
    default_val = _default_value(endpoint, finding.param)
    is_numeric = default_val.isdigit()

    cases.append(
        _build_case(
            finding,
            case_id=f"{prefix}-benign-default",
            kind=CaseKind.BENIGN,
            label="crawled_default",
            value=default_val if finding.param else None,
        )
    )

    if not finding.param:
        return tuple(cases)

    seen_values: set[str] = {default_val}
    idx = 1
    for entry in profile.benign_inputs:
        if entry.param != finding.param:
            continue
        for value in entry.values:
            if value in seen_values:
                continue
            seen_values.add(value)
            cases.append(
                _build_case(
                    finding,
                    case_id=f"{prefix}-benign-prof-{idx}",
                    kind=CaseKind.BENIGN,
                    label=f"profile_{idx}",
                    value=value,
                )
            )
            idx += 1

    generics = _NUMERIC_GENERIC if is_numeric else _TEXT_GENERIC
    for g_idx, value in enumerate(generics, start=1):
        if value in seen_values:
            continue
        seen_values.add(value)
        cases.append(
            _build_case(
                finding,
                case_id=f"{prefix}-benign-gen-{g_idx}",
                kind=CaseKind.BENIGN,
                label=f"generic_{g_idx}",
                value=value,
            )
        )

    if not is_numeric:
        for t_idx, value in enumerate(_TRICKY_VALUES, start=1):
            cases.append(
                _build_case(
                    finding,
                    case_id=f"{prefix}-tricky-{t_idx}",
                    kind=CaseKind.BENIGN_TRICKY,
                    label=f"tricky_{t_idx}",
                    value=value,
                )
            )

    return tuple(cases)
