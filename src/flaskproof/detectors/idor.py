from __future__ import annotations

from flaskproof.contracts.enums import (
    BudgetPhase,
    Confidence,
    FindingClass,
    HttpMethod,
    ParamLocation,
    RequestPurpose,
)
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.ids import digest_text
from flaskproof.contracts.profile import ObjectOwnership
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import ROLE_ANONYMOUS, Origin
from flaskproof.contracts.surface import Endpoint, SurfaceMap
from flaskproof.detectors.base import build_finding, make_excerpt


class IdorDetector:
    detector_id = "idor"
    finding_classes = (FindingClass.IDOR,)
    budget_phase = BudgetPhase.ACCESS_CONFIG

    def run(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase):
            return ()
        findings: list[Finding] = []
        logged_roles: set[str] = set(ctx.sessions.roles())
        for item in ctx.profile.ownerships:
            if ctx.budget.exhausted(self.budget_phase):
                break
            if not self._ensure_role(ctx, item.owner_role, logged_roles):
                continue
            if not self._ensure_role(ctx, item.attacker_role, logged_roles):
                continue
            finding = self._probe_ownership(ctx, surface.origin, item)
            if finding is not None:
                findings.append(finding)
        return tuple(findings)

    def _ensure_role(self, ctx: DetectorContext, role: str, logged_roles: set[str]) -> bool:
        if role == ROLE_ANONYMOUS or role in logged_roles:
            return True
        if not ctx.sessions.login(role):
            return False
        logged_roles.add(role)
        return True

    def _request_for(
        self,
        ctx: DetectorContext,
        origin: Origin,
        item: ObjectOwnership,
        role: str,
        purpose: RequestPurpose,
    ) -> HttpRequest:
        cookies = () if role == ROLE_ANONYMOUS else ctx.sessions.cookies(role)
        if item.location is ParamLocation.PATH_SEGMENT:
            resolved = item.path_template.replace(f"{{{item.param}}}", item.object_id)
            return HttpRequest(
                method=HttpMethod.GET,
                url=f"{origin.base_url}{resolved}",
                role=role,
                purpose=purpose,
                phase=self.budget_phase,
                cookies=cookies,
            )
        return HttpRequest(
            method=HttpMethod.GET,
            url=f"{origin.base_url}{item.path_template}",
            query=((item.param, item.object_id),),
            role=role,
            purpose=purpose,
            phase=self.budget_phase,
            cookies=cookies,
        )

    def _fetch(
        self,
        ctx: DetectorContext,
        origin: Origin,
        item: ObjectOwnership,
        role: str,
        purpose: RequestPurpose,
    ) -> HttpResult:
        return ctx.oracle.fetch(self._request_for(ctx, origin, item, role, purpose))

    def _probe_ownership(
        self,
        ctx: DetectorContext,
        origin: Origin,
        item: ObjectOwnership,
    ) -> Finding | None:
        owner_res = self._fetch(ctx, origin, item, item.owner_role, RequestPurpose.POSITIVE_CONTROL)
        if not owner_res.ok or item.marker not in owner_res.text:
            return None
        anon_res = self._fetch(ctx, origin, item, ROLE_ANONYMOUS, RequestPurpose.CONTROL)
        if not anon_res.ok or item.marker in anon_res.text:
            return None
        first = self._fetch(ctx, origin, item, item.attacker_role, RequestPurpose.PROBE)
        if not first.ok or item.marker not in first.text:
            return None
        if ctx.budget.exhausted(self.budget_phase):
            return None
        second = self._fetch(ctx, origin, item, item.attacker_role, RequestPurpose.PROBE)
        if not second.ok or item.marker not in second.text:
            return None
        endpoint = Endpoint(
            role=item.attacker_role,
            method=HttpMethod.GET,
            path=item.path_template,
            url=f"{origin.base_url}{item.path_template}",
        )
        evidence = Evidence(
            baseline_hash=digest_text(anon_res.text),
            probe_hashes=(digest_text(first.text), digest_text(second.text)),
            redacted_excerpt=make_excerpt(ctx, second.text, item.marker),
            notes=(f"owner={item.owner_role}", f"attacker={item.attacker_role}"),
        )
        return build_finding(
            ctx,
            finding_class=FindingClass.IDOR,
            endpoint_or_target=endpoint,
            param=item.param,
            sink=item.location.value,
            confidence=Confidence.CONFIRMED_BEHAVIOR,
            evidence=evidence,
        )
