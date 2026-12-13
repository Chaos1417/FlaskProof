from __future__ import annotations

from dataclasses import dataclass

from flaskproof.contracts.enums import HttpMethod, ParamLocation, SkipReason
from flaskproof.contracts.ids import path_shape
from flaskproof.contracts.scope import Origin


@dataclass(frozen=True, slots=True, kw_only=True)
class Parameter:
    name: str
    location: ParamLocation
    default_value: str = ""
    input_type: str = "text"
    hidden: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class Form:
    action_path: str
    method: HttpMethod
    enctype: str
    parameters: tuple[Parameter, ...]
    has_csrf_field: bool = False
    mutating: bool = False


@dataclass(frozen=True, slots=True, kw_only=True)
class Endpoint:
    role: str
    method: HttpMethod
    path: str
    url: str
    parameters: tuple[Parameter, ...] = ()
    forms: tuple[Form, ...] = ()
    source: str = "link"
    depth: int = 0
    content_type: str = ""

    @property
    def key(self) -> str:
        names = ",".join(sorted(p.name for p in self.parameters))
        return f"{self.role}|{self.method.value}|{path_shape(self.path)}|{names}"


@dataclass(frozen=True, slots=True, kw_only=True)
class SkippedUrl:
    url: str
    reason: SkipReason


@dataclass(frozen=True, slots=True, kw_only=True)
class CrawlStats:
    urls_visited: int = 0
    urls_discovered: int = 0
    requests_used: int = 0
    forms_found: int = 0
    max_depth_reached: int = 0
    stopped_by: str = "exhausted"


@dataclass(frozen=True, slots=True, kw_only=True)
class SurfaceMap:
    origin: Origin
    endpoints: tuple[Endpoint, ...] = ()
    skipped: tuple[SkippedUrl, ...] = ()
    stats: CrawlStats = CrawlStats()
