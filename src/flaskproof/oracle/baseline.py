from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from urllib.parse import urlsplit

from flaskproof.contracts.enums import BudgetPhase, HttpMethod, ParamLocation, RequestPurpose
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.oracle import BaselineHandle, BaselineRecord, ResponseSummary
from flaskproof.contracts.surface import Endpoint
from flaskproof.core.thresholds import BASELINE_STABLE_MIN
from flaskproof.core.urlcanon import resolve_dot_segments

FetchFn = Callable[[HttpRequest], HttpResult]
SimilarityFn = Callable[[HttpResult, HttpResult], float]
SummarizeFn = Callable[[HttpResult], ResponseSummary]


def _build_baseline_request(endpoint: Endpoint, phase: BudgetPhase) -> HttpRequest:
    has_query = bool(urlsplit(endpoint.url).query)
    query_pairs: tuple[tuple[str, str], ...] = ()
    if not has_query:
        query_pairs = tuple(
            (p.name, p.default_value)
            for p in endpoint.parameters
            if p.location is ParamLocation.QUERY
        )
    form_pairs: tuple[tuple[str, str], ...] = ()
    if endpoint.method is HttpMethod.POST:
        form_pairs = tuple(
            (p.name, p.default_value)
            for p in endpoint.parameters
            if p.location is ParamLocation.FORM
        )
    return HttpRequest(
        method=endpoint.method,
        url=endpoint.url,
        query=query_pairs,
        form=form_pairs,
        role=endpoint.role,
        purpose=RequestPurpose.BASELINE,
        phase=phase,
    )


class BaselineCache:
    def __init__(
        self,
        fetch: FetchFn,
        similarity_fn: SimilarityFn,
        summarize_fn: SummarizeFn,
        idempotent_posts: frozenset[str] = frozenset(),
        max_entries: int = 150,
        phase: BudgetPhase = BudgetPhase.CRAWL,
    ) -> None:
        self._fetch = fetch
        self._similarity = similarity_fn
        self._summarize = summarize_fn
        self._idempotent_posts = idempotent_posts
        self._max_entries = max(1, max_entries)
        self._phase = phase
        self._cache: OrderedDict[str, BaselineHandle] = OrderedDict()

    def get(self, endpoint: Endpoint, phase: BudgetPhase | None = None) -> BaselineHandle | None:
        key = endpoint.key
        if key in self._cache:
            self._cache.move_to_end(key)
            return self._cache[key]
        if endpoint.method is HttpMethod.POST:
            norm_path = resolve_dot_segments(endpoint.path or "/")
            if norm_path not in self._idempotent_posts:
                return None
        elif endpoint.method is not HttpMethod.GET:
            return None
        req = _build_baseline_request(endpoint, phase or self._phase)
        first = self._fetch(req)
        if not first.ok:
            return None
        second = self._fetch(req)
        if not second.ok:
            return None
        sim = self._similarity(first, second)
        stable = first.status == second.status and sim >= BASELINE_STABLE_MIN
        record = BaselineRecord(
            endpoint_key=key,
            first=self._summarize(first),
            second=self._summarize(second),
            similarity=sim,
            stable=stable,
        )
        handle = BaselineHandle(record=record, first=first, second=second)
        if len(self._cache) >= self._max_entries:
            self._cache.popitem(last=False)
        self._cache[key] = handle
        return handle
