from __future__ import annotations

from dataclasses import dataclass

from flaskproof.contracts.enums import BudgetPhase, HttpMethod, RequestPurpose, TransportErrorKind
from flaskproof.contracts.scope import ROLE_ANONYMOUS
from flaskproof.contracts.serde import secret_field


@dataclass(frozen=True, slots=True, kw_only=True)
class HttpRequest:
    method: HttpMethod
    url: str
    query: tuple[tuple[str, str], ...] = ()
    form: tuple[tuple[str, str], ...] = ()
    headers: tuple[tuple[str, str], ...] = ()
    role: str = ROLE_ANONYMOUS
    purpose: RequestPurpose = RequestPurpose.CRAWL
    phase: BudgetPhase = BudgetPhase.CRAWL
    cookies: tuple[tuple[str, str], ...] | None = None


@dataclass(frozen=True, slots=True, kw_only=True)
class TransportError:
    kind: TransportErrorKind
    detail: str = ""


@dataclass(frozen=True, slots=True, kw_only=True)
class HttpResult:
    request: HttpRequest
    status: int = 0
    headers: tuple[tuple[str, str], ...] = ()
    body: bytes = secret_field(b"")
    elapsed_ms: float = 0.0
    truncated: bool = False
    error: TransportError | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status > 0

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def header(self, name: str) -> str | None:
        wanted = name.lower()
        for key, value in self.headers:
            if key.lower() == wanted:
                return value
        return None

    def header_all(self, name: str) -> tuple[str, ...]:
        wanted = name.lower()
        return tuple(value for key, value in self.headers if key.lower() == wanted)
