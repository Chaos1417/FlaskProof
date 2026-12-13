from __future__ import annotations

from dataclasses import replace

from flaskproof.contracts.enums import HttpMethod
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.protocols import Transport
from flaskproof.core.urlcanon import resolve_location

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_GET_REDIRECT_STATUSES = frozenset({301, 302, 303})


def follow_redirects(
    transport: Transport,
    request: HttpRequest,
    max_hops: int,
) -> tuple[HttpResult, ...]:
    results: list[HttpResult] = [transport.send(request)]
    hops = 0
    while hops < max_hops:
        last = results[-1]
        if not last.ok or last.status not in _REDIRECT_STATUSES:
            break
        location = last.header("Location")
        if not location:
            break
        next_url = resolve_location(last.request.url, location)
        if last.status in _GET_REDIRECT_STATUSES:
            next_req = replace(last.request, method=HttpMethod.GET, url=next_url, query=(), form=())
        else:
            next_req = replace(last.request, url=next_url, query=())
        results.append(transport.send(next_req))
        hops += 1
    return tuple(results)
