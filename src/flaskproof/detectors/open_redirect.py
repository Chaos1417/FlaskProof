from __future__ import annotations

from urllib.parse import urlsplit

from flaskproof.contracts.enums import BudgetPhase, Confidence, FindingClass, HttpMethod, RequestPurpose
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.http import HttpResult
from flaskproof.contracts.ids import path_shape
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.surface import Endpoint, Parameter
from flaskproof.detectors.base import build_finding, is_candidate_param, make_excerpt, with_param
from flaskproof.detectors.payloads import REDIRECT_NAME_HINTS, REDIRECT_SENTINEL

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
BLOCK_STATUSES = frozenset({403, 406, 429, 501})
SENTINEL_HOST = urlsplit(REDIRECT_SENTINEL).hostname


def _location_host(location: str) -> str | None:
    try:
        return urlsplit(location).hostname
    except ValueError:
        return None


class OpenRedirectDetector:
    detector_id = "open_redirect"
    finding_classes = (FindingClass.OPEN_REDIRECT,)
    budget_phase = BudgetPhase.INJECTION_OTHER

    def __init__(self) -> None:
        self._tried: set[tuple[str, str]] = set()

    def applies_to(self, endpoint: Endpoint, param: Parameter) -> bool:
        if endpoint.method is not HttpMethod.GET or not is_candidate_param(param):
            return False
        if param.name.lower() in REDIRECT_NAME_HINTS:
            return True
        default = param.default_value.lower()
        return default.startswith("/") or default.startswith("http")

    def _probe(self, ctx: DetectorContext, endpoint: Endpoint, param: Parameter) -> HttpResult | None:
        request = with_param(
            endpoint,
            param,
            REDIRECT_SENTINEL,
            purpose=RequestPurpose.PROBE,
            phase=self.budget_phase,
        )
        result = ctx.oracle.fetch(request)
        if not result.ok or result.status not in REDIRECT_STATUSES:
            return None
        if result.status in BLOCK_STATUSES:
            return None
        location = result.header("Location")
        if location is None or _location_host(location) != SENTINEL_HOST:
            return None
        return result

    def run(self, ctx: DetectorContext, endpoint: Endpoint, param: Parameter) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase) or not self.applies_to(endpoint, param):
            return ()
        sink_key = (path_shape(endpoint.path), param.name)
        if sink_key in self._tried:
            return ()
        self._tried.add(sink_key)
        first = self._probe(ctx, endpoint, param)
        if first is None:
            return ()
        second = self._probe(ctx, endpoint, param)
        if second is None:
            return ()
        location = first.header("Location") or ""
        evidence = Evidence(
            redacted_excerpt=make_excerpt(ctx, location, SENTINEL_HOST or ""),
            notes=(f"status:{first.status}",),
        )
        return (
            build_finding(
                ctx,
                finding_class=FindingClass.OPEN_REDIRECT,
                endpoint_or_target=endpoint,
                param=param.name,
                sink="location_header",
                confidence=Confidence.CONFIRMED_BEHAVIOR,
                evidence=evidence,
            ),
        )