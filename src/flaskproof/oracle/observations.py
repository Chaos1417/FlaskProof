from __future__ import annotations

from collections import deque
from urllib.parse import urlsplit

from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.oracle import Observation
from flaskproof.contracts.protocols import Redactor
from flaskproof.core.thresholds import MAX_BODY_HEAD_BYTES, MAX_OBSERVATIONS


class ObservationRing:
    def __init__(
        self,
        max_items: int = MAX_OBSERVATIONS,
        head_bytes: int = MAX_BODY_HEAD_BYTES,
        redactor: Redactor | None = None,
    ) -> None:
        self._max_items = max(1, max_items)
        self._head_bytes = max(0, head_bytes)
        self._redactor = redactor
        self._items: deque[Observation] = deque(maxlen=self._max_items)

    def record(self, request: HttpRequest, result: HttpResult, endpoint_key: str) -> Observation:
        path = urlsplit(request.url).path or "/"
        head_text = result.body[: self._head_bytes].decode("utf-8", "replace")
        headers = result.headers
        if self._redactor is not None:
            headers = self._redactor.redact_headers(headers)
            head_text = self._redactor.redact_text(head_text)
        obs = Observation(
            endpoint_key=endpoint_key,
            method=request.method,
            path=path,
            role=request.role,
            status=result.status,
            headers=headers,
            purpose=request.purpose,
            body_head=head_text,
        )
        self._items.append(obs)
        return obs

    def items(self) -> tuple[Observation, ...]:
        return tuple(self._items)
