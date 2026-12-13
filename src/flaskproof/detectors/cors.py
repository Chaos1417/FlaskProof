from __future__ import annotations

from flaskproof.contracts.enums import (
    BudgetPhase,
    Confidence,
    FindingClass,
    HttpMethod,
    RequestPurpose,
)
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.ids import digest_text
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import ROLE_ANONYMOUS, SENTINEL_CORS_ORIGIN
from flaskproof.contracts.surface import Endpoint, SurfaceMap
from flaskproof.core.errors import PhaseBudgetExhausted
from flaskproof.detectors.base import build_finding

_MAX_CANDIDATES = 12


def _has_cors_reflection(result: HttpResult) -> bool:
    acao = (result.header("Access-Control-Allow-Origin") or "").strip()
    acac = (result.header("Access-Control-Allow-Credentials") or "").strip().lower()
    return acao == SENTINEL_CORS_ORIGIN and acac == "true"


class CorsDetector:
    detector_id = "cors"
    finding_classes = (FindingClass.CORS_MISCONFIG,)
    budget_phase = BudgetPhase.ACCESS_CONFIG

    def run(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase):
            return ()
        role = self._pick_role(ctx)
        candidates = self._select_candidates(ctx, surface)
        findings: list[Finding] = []
        for endpoint in candidates:
            if ctx.budget.exhausted(self.budget_phase):
                break
            finding = self._probe_endpoint(ctx, endpoint, role)
            if finding is not None:
                findings.append(finding)
        return tuple(findings)

    def _pick_role(self, ctx: DetectorContext) -> str:
        preferred = next((acct.role for acct in ctx.profile.accounts if acct.role != ROLE_ANONYMOUS), None)
        if preferred is None and ctx.profile.logins:
            preferred = next((flow.role for flow in ctx.profile.logins if flow.role != ROLE_ANONYMOUS), None)
        if preferred is None:
            return ROLE_ANONYMOUS
        if preferred not in ctx.sessions.roles() and not ctx.sessions.login(preferred):
            return ROLE_ANONYMOUS
        return preferred

    def _select_candidates(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Endpoint, ...]:
        selected: list[Endpoint] = []
        seen_paths: set[str] = set()
        for endpoint in sorted(surface.endpoints, key=lambda item: item.key):
            if endpoint.method is not HttpMethod.GET or endpoint.path in seen_paths:
                continue
            is_api = endpoint.path.startswith("/api")
            is_json = False
            if not is_api:
                try:
                    baseline = ctx.oracle.baseline(endpoint)
                except PhaseBudgetExhausted:
                    break
                if baseline is not None and "json" in baseline.record.first.content_type.lower():
                    is_json = True
            if is_api or is_json:
                seen_paths.add(endpoint.path)
                selected.append(endpoint)
            if len(selected) >= _MAX_CANDIDATES:
                break
        return tuple(selected)

    def _fetch_with_origin(self, ctx: DetectorContext, endpoint: Endpoint, role: str) -> HttpResult:
        cookies = () if role == ROLE_ANONYMOUS else ctx.sessions.cookies(role)
        return ctx.oracle.fetch(
            HttpRequest(
                method=HttpMethod.GET,
                url=endpoint.url,
                headers=(("Origin", SENTINEL_CORS_ORIGIN),),
                role=role,
                purpose=RequestPurpose.PROBE,
                phase=self.budget_phase,
                cookies=cookies,
            )
        )

    def _probe_endpoint(self, ctx: DetectorContext, endpoint: Endpoint, role: str) -> Finding | None:
        first = self._fetch_with_origin(ctx, endpoint, role)
        if not first.ok or not _has_cors_reflection(first):
            return None
        if ctx.budget.exhausted(self.budget_phase):
            return None
        second = self._fetch_with_origin(ctx, endpoint, role)
        if not second.ok or not _has_cors_reflection(second):
            return None
        evidence = Evidence(
            probe_hashes=(digest_text(first.text), digest_text(second.text)),
            redacted_excerpt=f"Access-Control-Allow-Origin: {SENTINEL_CORS_ORIGIN}; Access-Control-Allow-Credentials: true",
            notes=(f"origin={SENTINEL_CORS_ORIGIN}", f"role={role}"),
        )
        return build_finding(
            ctx,
            finding_class=FindingClass.CORS_MISCONFIG,
            endpoint_or_target=endpoint,
            param="origin",
            sink="reflected_with_credentials",
            confidence=Confidence.CONFIRMED_BEHAVIOR,
            evidence=evidence,
        )
