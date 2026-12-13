from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from flaskproof.contracts.enums import FindingClass
from flaskproof.contracts.evaluation import (
    GroundTruthEntry,
    GroundTruthManifest,
    ZapAlertMatch,
    ZapComparison,
)
from flaskproof.contracts.report import ScanResult
from flaskproof.contracts.taxonomy import match_key
from flaskproof.evaluation.matcher import SCORED_CONFIDENCES

ZAP_CONTEXT_NOTE = "zap comparison is context only and never changes a criterion"


def _as_dict(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        return {}
    return {str(key): item for key, item in value.items()}


def _as_list(value: object) -> list[object]:
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _as_text(value: object) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return ""


def _alert_dicts(document: object) -> list[dict[str, object]]:
    alerts: list[dict[str, object]] = []
    for site in _as_list(_as_dict(document).get("site")):
        for alert in _as_list(_as_dict(site).get("alerts")):
            item = _as_dict(alert)
            if item:
                alerts.append(item)
    return alerts


def _instance_dicts(alert: dict[str, object]) -> list[dict[str, object]]:
    return [_as_dict(instance) for instance in _as_list(alert.get("instances"))]


def _normalize_cwe(value: object) -> str:
    raw = _as_text(value).strip().upper()
    if not raw or raw in {"-1", "0", "NONE"}:
        return ""
    if raw.startswith("CWE-"):
        return raw
    digits = "".join(character for character in raw if character.isdigit())
    return f"CWE-{digits}" if digits else ""


def _path_of(url: str) -> str:
    try:
        path = urlsplit(url).path
    except ValueError:
        return "/"
    return path or "/"


def _path_matches(template: str, path: str) -> bool:
    if template in {"*", path}:
        return True
    if "{" in template:
        prefix = template.split("{", 1)[0]
        return path.startswith(prefix) and len(path) > len(prefix)
    return False


def _mentions_param(alert_name: str, param: str) -> bool:
    phrase = param.replace("-", " ").replace("_", " ").strip().lower()
    if not phrase:
        return False
    body = r"\s+".join(re.escape(part) for part in phrase.split())
    return re.search(rf"(?<![a-z0-9]){body}(?![a-z0-9])", alert_name.lower()) is not None


def _prefer_alert_name(
    candidates: list[GroundTruthEntry], alert_name: str
) -> list[GroundTruthEntry]:
    named = [entry for entry in candidates if _mentions_param(alert_name, entry.param)]
    return named or candidates


def _match_entry(
    cwe: str,
    path: str,
    param: str,
    alert_name: str,
    manifest: GroundTruthManifest,
) -> GroundTruthEntry | None:
    candidates = [entry for entry in manifest.entries if entry.cwe == cwe]
    if not candidates:
        return None
    candidates = _prefer_alert_name(candidates, alert_name)
    by_param = [entry for entry in candidates if entry.param == param]
    if by_param:
        candidates = by_param
    by_path = [entry for entry in candidates if _path_matches(entry.path, path)]
    if by_path:
        candidates = by_path
    return sorted(candidates, key=lambda entry: entry.entry_id)[0]


def _finding_key(
    finding_class: FindingClass, method: str, path: str, param: str, sink: str
) -> tuple[str, ...]:
    return match_key(
        finding_class=finding_class,
        method=method,
        path=path,
        param=param,
        sink=sink,
    )


def _flaskproof_entry_ids(result: ScanResult, manifest: GroundTruthManifest) -> set[str]:
    by_key = {
        match_key(
            finding_class=entry.finding_class,
            method=entry.method.value,
            path=entry.path,
            param=entry.param,
            sink=entry.sink,
        ): entry.entry_id
        for entry in manifest.entries
    }
    found: set[str] = set()
    for finding in result.findings:
        if finding.confidence not in SCORED_CONFIDENCES:
            continue
        entry_id = by_key.get(
            _finding_key(
                finding.finding_class,
                finding.method,
                finding.path,
                finding.param,
                finding.sink,
            )
        )
        if entry_id is not None:
            found.add(entry_id)
    return found


def compare_zap(
    zap_json: Path, result: ScanResult, manifest: GroundTruthManifest
) -> ZapComparison:
    try:
        document: object = json.loads(zap_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ZapComparison(zap_alert_count=0, notes=("zap json could not be read",))
    matches: list[ZapAlertMatch] = []
    matched_ids: set[str] = set()
    for alert in _alert_dicts(document):
        alert_name = _as_text(alert.get("alert"))
        cwe = _normalize_cwe(alert.get("cweid"))
        for instance in _instance_dicts(alert):
            url = _as_text(instance.get("uri"))
            param = _as_text(instance.get("param"))
            entry = _match_entry(cwe, _path_of(url), param, alert_name, manifest) if cwe else None
            if entry is not None:
                matched_ids.add(entry.entry_id)
            matches.append(
                ZapAlertMatch(
                    alert=alert_name,
                    cwe=cwe,
                    url=url,
                    param=param,
                    matched_entry_id=entry.entry_id if entry is not None else None,
                )
            )
    ordered = sorted(
        matches,
        key=lambda item: (item.matched_entry_id or "", item.url, item.param, item.alert),
    )
    matched = tuple(item for item in ordered if item.matched_entry_id is not None)
    only_zap = tuple(item for item in ordered if item.matched_entry_id is None)
    only_flaskproof = tuple(sorted(_flaskproof_entry_ids(result, manifest) - matched_ids))
    notes = (
        f"zap alert instances: {len(matches)}",
        f"unmapped zap alert instances: {len(only_zap)}",
        ZAP_CONTEXT_NOTE,
    )
    return ZapComparison(
        zap_alert_count=len(matches),
        matched=matched,
        only_flaskproof=only_flaskproof,
        only_zap=only_zap,
        notes=notes,
    )