from __future__ import annotations

from urllib.parse import parse_qsl, urlsplit

from flaskproof.contracts.enums import BudgetPhase, HttpMethod
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.ids import digest_text, path_shape
from flaskproof.contracts.oracle import BaselineHandle, Observation, ResponseSummary
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.protocols import Redactor, Transport
from flaskproof.contracts.surface import Endpoint
from flaskproof.core.urlcanon import resolve_dot_segments
from flaskproof.oracle.baseline import BaselineCache
from flaskproof.oracle.normalize import normalize_text
from flaskproof.oracle.observations import ObservationRing
from flaskproof.oracle.similarity import similarity


def _endpoint_key_from_request(request: HttpRequest) -> str:
    parsed = urlsplit(request.url)
    path = parsed.path or "/"
    names: set[str] = {k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)}
    names.update(k for k, _ in request.query)
    names.update(k for k, _ in request.form)
    joined = ",".join(sorted(names))
    return f"{request.role}|{request.method.value}|{path_shape(path)}|{joined}"


def _idempotent_posts(profile: TargetProfile | None) -> frozenset[str]:
    if profile is None:
        return frozenset()
    return frozenset(
        resolve_dot_segments(rule.path or "/")
        for rule in profile.mutations
        if rule.method is HttpMethod.POST and rule.idempotent
    )


class ScanOracle:
    def __init__(
        self,
        transport: Transport,
        redactor: Redactor,
        profile: TargetProfile | None = None,
        default_phase: BudgetPhase = BudgetPhase.CRAWL,
    ) -> None:
        self._transport = transport
        self._redactor = redactor
        self._observations = ObservationRing(redactor=redactor)
        self._baselines = BaselineCache(
            fetch=self.fetch,
            similarity_fn=self.similarity,
            summarize_fn=self.summarize,
            idempotent_posts=_idempotent_posts(profile),
            phase=default_phase,
        )

    def fetch(self, request: HttpRequest) -> HttpResult:
        result = self._transport.send(request)
        self._observations.record(request, result, _endpoint_key_from_request(request))
        return result

    def summarize(self, result: HttpResult) -> ResponseSummary:
        raw_ct = result.header("Content-Type") or ""
        main_type = raw_ct.split(";", 1)[0].strip().lower()
        text = result.text
        return ResponseSummary(
            status=result.status,
            content_type=main_type,
            length=len(result.body),
            body_hash=digest_text(text),
            normalized_hash=digest_text(normalize_text(text)),
            truncated=result.truncated,
        )

    def similarity(self, left: HttpResult, right: HttpResult) -> float:
        return similarity(normalize_text(left.text), normalize_text(right.text))

    def baseline(self, endpoint: Endpoint) -> BaselineHandle | None:
        return self._baselines.get(endpoint)

    def observations(self) -> tuple[Observation, ...]:
        return self._observations.items()
