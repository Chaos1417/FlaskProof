from __future__ import annotations

from dataclasses import dataclass

from flaskproof.contracts.enums import HttpMethod, RequestPurpose
from flaskproof.contracts.http import HttpResult
from flaskproof.contracts.serde import secret_field


@dataclass(frozen=True, slots=True, kw_only=True)
class ResponseSummary:
    status: int
    content_type: str
    length: int
    body_hash: str
    normalized_hash: str
    truncated: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class BaselineRecord:
    endpoint_key: str
    first: ResponseSummary
    second: ResponseSummary
    similarity: float
    stable: bool


@dataclass(frozen=True, slots=True, kw_only=True)
class BaselineHandle:
    record: BaselineRecord
    first: HttpResult
    second: HttpResult


@dataclass(frozen=True, slots=True, kw_only=True)
class Observation:
    endpoint_key: str
    method: HttpMethod
    path: str
    role: str
    status: int
    headers: tuple[tuple[str, str], ...]
    purpose: RequestPurpose = RequestPurpose.CRAWL
    body_head: str = secret_field("")
