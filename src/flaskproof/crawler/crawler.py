from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from urllib.parse import parse_qsl, urljoin, urlsplit

from flaskproof.contracts.enums import (
    BudgetPhase,
    HttpMethod,
    ParamLocation,
    RequestPurpose,
    ScopeCode,
    SkipReason,
    TransportErrorKind,
)
from flaskproof.contracts.http import HttpRequest
from flaskproof.contracts.ids import path_shape
from flaskproof.contracts.protocols import Clock, Transport
from flaskproof.contracts.scope import HARD_LIMITS, ScanConfig
from flaskproof.contracts.surface import CrawlStats, Endpoint, Parameter, SurfaceMap
from flaskproof.core.errors import PhaseBudgetExhausted, ScopeConfigError, WallClockExceeded
from flaskproof.core.follow import follow_redirects
from flaskproof.core.scope_guard import ScopeGuard
from flaskproof.core.urlcanon import build_url, split_url
from flaskproof.crawler.html_extract import extract_page
from flaskproof.crawler.surface import SurfaceBuilder


def _canonicalize_url(raw_url: str) -> str:
    try:
        parts = split_url(raw_url)
    except ScopeConfigError:
        return raw_url
    return build_url(parts.origin, parts.path, tuple(sorted(parts.query)))


def _candidate_key(role: str, raw_url: str) -> str | None:
    try:
        parsed = urlsplit(raw_url)
    except ValueError:
        return None
    path = parsed.path or "/"
    names = sorted({k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)})
    return f"{role}|{HttpMethod.GET.value}|{path_shape(path)}|{','.join(names)}"


def _query_parameters(raw_url: str) -> tuple[str, tuple[Parameter, ...]]:
    try:
        parts = split_url(raw_url)
        path = parts.path
        pairs = parts.query
    except ScopeConfigError:
        parsed = urlsplit(raw_url)
        path = parsed.path or "/"
        pairs = tuple(parse_qsl(parsed.query, keep_blank_values=True))
    seen: set[str] = set()
    params: list[Parameter] = []
    for name, value in pairs:
        if name in seen:
            continue
        seen.add(name)
        params.append(Parameter(name=name, location=ParamLocation.QUERY, default_value=value))
    return path, tuple(params)


class Crawler:
    def __init__(
        self,
        transport: Transport,
        guard: ScopeGuard,
        config: ScanConfig,
        clock: Clock,
    ) -> None:
        self._transport = transport
        self._guard = guard
        self._config = config
        self._limits = config.limits.clamp_to(HARD_LIMITS)
        self._clock = clock

    def crawl(self, role: str, seeds: Sequence[str] = ("/",)) -> SurfaceMap:
        builder = SurfaceBuilder()
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque()
        start_mono = self._clock.monotonic()
        urls_visited = 0
        urls_discovered = 0
        requests_used = 0
        forms_found = 0
        max_depth_reached = 0
        stopped_by = "exhausted"

        for seed in sorted(seeds):
            resolved = urljoin(self._config.target.base_url, seed)
            canon = _canonicalize_url(resolved)
            if canon not in visited:
                visited.add(canon)
                urls_discovered += 1
                queue.append((canon, 0))

        while queue:
            url, depth = queue.popleft()
            if self._clock.monotonic() - start_mono >= float(self._limits.wall_clock_seconds):
                stopped_by = "wall_clock"
                break
            if depth > self._limits.max_depth:
                builder.skip(url, SkipReason.DEPTH_LIMIT)
                if stopped_by == "exhausted":
                    stopped_by = "depth"
                continue
            if urls_visited >= self._limits.max_urls:
                builder.skip(url, SkipReason.URL_LIMIT)
                stopped_by = "url_limit"
                break
            decision = self._guard.check(url, HttpMethod.GET)
            if not decision.allowed:
                reason = (
                    SkipReason.DESTRUCTIVE_PATH
                    if decision.code is ScopeCode.DESTRUCTIVE_PATH
                    else SkipReason.SCOPE_DENIED
                )
                builder.skip(url, reason)
                continue
            cand_key = _candidate_key(role, url)
            if cand_key is not None and builder.has_key(cand_key):
                builder.skip(url, SkipReason.DUPLICATE)
                continue

            req = HttpRequest(
                method=HttpMethod.GET,
                url=url,
                role=role,
                purpose=RequestPurpose.CRAWL,
                phase=BudgetPhase.CRAWL,
            )
            try:
                results = follow_redirects(self._transport, req, self._limits.max_redirect_hops)
            except PhaseBudgetExhausted:
                stopped_by = "budget"
                break
            except WallClockExceeded:
                stopped_by = "wall_clock"
                break

            requests_used += len(results)
            for hop in results:
                visited.add(_canonicalize_url(hop.request.url))
            final = results[-1]
            if not final.ok:
                if final.error is not None and final.error.kind is TransportErrorKind.SCOPE_DENIED:
                    builder.skip(final.request.url, SkipReason.SCOPE_DENIED)
                continue

            urls_visited += 1
            max_depth_reached = max(max_depth_reached, depth)
            source = "seed" if depth == 0 else "link"
            if len(results) > 1 and results[0].ok:
                init_path, init_params = _query_parameters(results[0].request.url)
                builder.add(
                    Endpoint(
                        role=role,
                        method=HttpMethod.GET,
                        path=init_path,
                        url=results[0].request.url,
                        parameters=init_params,
                        source=source,
                        depth=depth,
                    )
                )
            final_path, query_params = _query_parameters(final.request.url)
            raw_ct = final.header("Content-Type") or ""
            main_ct = raw_ct.split(";", 1)[0].strip().lower()

            if main_ct != "text/html":
                builder.add(
                    Endpoint(
                        role=role,
                        method=HttpMethod.GET,
                        path=final_path,
                        url=final.request.url,
                        parameters=query_params,
                        source=source,
                        depth=depth,
                        content_type=main_ct,
                    )
                )
                continue

            page = extract_page(final.text, final.request.url)
            builder.add(
                Endpoint(
                    role=role,
                    method=HttpMethod.GET,
                    path=final_path,
                    url=final.request.url,
                    parameters=query_params,
                    forms=page.forms,
                    source=source,
                    depth=depth,
                    content_type=main_ct,
                )
            )
            for upload_url in page.upload_urls:
                builder.skip(upload_url, SkipReason.UPLOAD_FORM)
            for form in page.forms:
                forms_found += 1
                form_url = build_url(self._config.target, form.action_path)
                builder.add(
                    Endpoint(
                        role=role,
                        method=form.method,
                        path=form.action_path,
                        url=form_url,
                        parameters=form.parameters,
                        forms=(form,),
                        source="form",
                        depth=depth,
                        content_type=main_ct,
                    )
                )
            for link in sorted(page.links):
                canon_link = _canonicalize_url(link)
                if canon_link in visited:
                    continue
                visited.add(canon_link)
                link_decision = self._guard.check(canon_link, HttpMethod.GET)
                if not link_decision.allowed:
                    reason = (
                        SkipReason.DESTRUCTIVE_PATH
                        if link_decision.code is ScopeCode.DESTRUCTIVE_PATH
                        else SkipReason.SCOPE_DENIED
                    )
                    builder.skip(canon_link, reason)
                    continue
                urls_discovered += 1
                queue.append((canon_link, depth + 1))

        stats = CrawlStats(
            urls_visited=urls_visited,
            urls_discovered=urls_discovered,
            requests_used=requests_used,
            forms_found=forms_found,
            max_depth_reached=max_depth_reached,
            stopped_by=stopped_by,
        )
        return builder.build(self._config.target, stats)
