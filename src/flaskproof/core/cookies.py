from __future__ import annotations

from collections.abc import Sequence


class CookieJar:
    def __init__(self) -> None:
        self._store: dict[str, dict[str, str]] = {}

    def update(self, role: str, set_cookie_values: Sequence[str]) -> None:
        bucket = self._store.setdefault(role, {})
        for raw in set_cookie_values:
            head = raw.split(";", 1)[0].strip()
            name, eq, value = head.partition("=")
            clean_name = name.strip()
            if eq and clean_name:
                bucket[clean_name] = value.strip()

    def pairs(self, role: str) -> tuple[tuple[str, str], ...]:
        bucket = self._store.get(role, {})
        return tuple(sorted(bucket.items()))

    def get(self, role: str, name: str) -> str | None:
        return self._store.get(role, {}).get(name)

    def forget(self, role: str) -> None:
        self._store.pop(role, None)

    def names(self, role: str) -> tuple[str, ...]:
        return tuple(sorted(self._store.get(role, {}).keys()))
