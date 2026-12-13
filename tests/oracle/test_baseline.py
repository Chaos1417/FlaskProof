from __future__ import annotations

from flaskproof.contracts.enums import HttpMethod, ParamLocation, TransportErrorKind
from flaskproof.contracts.http import HttpRequest, HttpResult, TransportError
from flaskproof.contracts.oracle import ResponseSummary
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.oracle.baseline import BaselineCache
from flaskproof.oracle.normalize import normalize_text
from flaskproof.oracle.similarity import similarity


def _summarize(result: HttpResult) -> ResponseSummary:
    return ResponseSummary(
        status=result.status,
        content_type="text/html",
        length=len(result.body),
        body_hash="h",
        normalized_hash="nh",
        truncated=result.truncated,
    )


def _sim(left: HttpResult, right: HttpResult) -> float:
    return similarity(normalize_text(left.text), normalize_text(right.text))


def _endpoint(method: HttpMethod = HttpMethod.GET, path: str = "/item") -> Endpoint:
    return Endpoint(
        role="anonymous",
        method=method,
        path=path,
        url=f"http://127.0.0.1:5000{path}",
        parameters=(Parameter(name="id", location=ParamLocation.QUERY, default_value="1"),),
    )


def test_baseline_stable_and_cached() -> None:
    calls = 0

    def fake_fetch(req: HttpRequest) -> HttpResult:
        nonlocal calls
        calls += 1
        return HttpResult(request=req, status=200, body=b"<html>Item 1</html>")

    cache = BaselineCache(fake_fetch, _sim, _summarize)
    ep = _endpoint()
    first = cache.get(ep)
    second = cache.get(ep)
    assert first is not None
    assert first.record.stable is True
    assert first.record.similarity == 1.0
    assert second is first
    assert calls == 2


def test_baseline_unstable_returns_unstable_handle() -> None:
    counter = 0

    def fake_fetch(req: HttpRequest) -> HttpResult:
        nonlocal counter
        counter += 1
        words = "alpha beta gamma" if counter == 1 else "delta epsilon zeta"
        return HttpResult(request=req, status=200, body=words.encode("ascii"))

    cache = BaselineCache(fake_fetch, _sim, _summarize)
    handle = cache.get(_endpoint())
    assert handle is not None
    assert handle.record.stable is False


def test_baseline_error_returns_none() -> None:
    def fake_fetch(req: HttpRequest) -> HttpResult:
        return HttpResult(
            request=req,
            error=TransportError(kind=TransportErrorKind.CONNECTION, detail="refused"),
        )

    cache = BaselineCache(fake_fetch, _sim, _summarize)
    assert cache.get(_endpoint()) is None


def test_baseline_post_non_idempotent_returns_none_and_idempotent_works() -> None:
    def fake_fetch(req: HttpRequest) -> HttpResult:
        return HttpResult(request=req, status=200, body=b"ok")

    ep = _endpoint(method=HttpMethod.POST, path="/lookup")
    non_idem = BaselineCache(fake_fetch, _sim, _summarize)
    assert non_idem.get(ep) is None

    idem = BaselineCache(fake_fetch, _sim, _summarize, idempotent_posts=frozenset({"/lookup"}))
    handle = idem.get(ep)
    assert handle is not None
    assert handle.record.stable is True
