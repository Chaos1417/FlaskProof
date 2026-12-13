from __future__ import annotations

from dataclasses import replace

from flaskproof.contracts.enums import SkipReason
from flaskproof.contracts.scope import Origin
from flaskproof.contracts.surface import (
    CrawlStats,
    Endpoint,
    Form,
    Parameter,
    SkippedUrl,
    SurfaceMap,
)


def _merge_parameters(existing: tuple[Parameter, ...], incoming: tuple[Parameter, ...]) -> tuple[Parameter, ...]:
    by_key: dict[tuple[str, str], Parameter] = {(p.name, p.location.value): p for p in existing}
    for param in incoming:
        key = (param.name, param.location.value)
        if key not in by_key:
            by_key[key] = param
    return tuple(by_key[k] for k in sorted(by_key))


def _merge_forms(existing: tuple[Form, ...], incoming: tuple[Form, ...]) -> tuple[Form, ...]:
    seen: set[Form] = set(existing)
    merged: list[Form] = list(existing)
    for form in incoming:
        if form not in seen:
            seen.add(form)
            merged.append(form)
    return tuple(merged)


class SurfaceBuilder:
    def __init__(self) -> None:
        self._endpoints: dict[str, Endpoint] = {}
        self._skipped: list[SkippedUrl] = []

    def has_key(self, key: str) -> bool:
        return key in self._endpoints

    def add(self, endpoint: Endpoint) -> bool:
        key = endpoint.key
        existing = self._endpoints.get(key)
        if existing is None:
            self._endpoints[key] = endpoint
            return True
        self._endpoints[key] = replace(
            existing,
            parameters=_merge_parameters(existing.parameters, endpoint.parameters),
            forms=_merge_forms(existing.forms, endpoint.forms),
            depth=min(existing.depth, endpoint.depth),
        )
        return False

    def skip(self, url: str, reason: SkipReason) -> None:
        self._skipped.append(SkippedUrl(url=url, reason=reason))

    def build(self, origin: Origin, stats: CrawlStats) -> SurfaceMap:
        endpoints = tuple(self._endpoints[k] for k in sorted(self._endpoints))
        return SurfaceMap(
            origin=origin,
            endpoints=endpoints,
            skipped=tuple(self._skipped),
            stats=stats,
        )
