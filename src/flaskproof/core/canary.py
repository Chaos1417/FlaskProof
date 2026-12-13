from __future__ import annotations

import secrets

from flaskproof.contracts.scope import CANARY_PREFIX


class RandomCanaryFactory:
    def new_canary(self) -> str:
        return f"{CANARY_PREFIX}{secrets.token_hex(4)}"


class SequenceCanaryFactory:
    def __init__(self, start: int = 1) -> None:
        self._counter = start

    def new_canary(self) -> str:
        value = f"{CANARY_PREFIX}{self._counter:08x}"
        self._counter += 1
        return value
