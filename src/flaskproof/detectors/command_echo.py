from __future__ import annotations

from flaskproof.contracts.enums import BudgetPhase, Confidence, FindingClass, HttpMethod, RequestPurpose
from flaskproof.contracts.findings import Evidence, Finding
from flaskproof.contracts.http import HttpRequest, HttpResult
from flaskproof.contracts.profile import CommandEndpoint
from flaskproof.contracts.protocols import DetectorContext
from flaskproof.contracts.scope import ROLE_ANONYMOUS, Origin
from flaskproof.contracts.surface import Endpoint, SurfaceMap
from flaskproof.detectors.base import build_finding, make_excerpt
from flaskproof.detectors.payloads import COMMAND_SEPARATORS, format_command

SEPARATOR_NAMES = {";": "semicolon", "&&": "andand", "|": "pipe", "\n": "newline"}
BLOCK_STATUSES = frozenset({403, 406, 429, 501})


class CommandEchoDetector:
    detector_id = "command_echo"
    finding_classes = (FindingClass.COMMAND_ECHO,)
    budget_phase = BudgetPhase.INJECTION_OTHER

    def run(self, ctx: DetectorContext, surface: SurfaceMap) -> tuple[Finding, ...]:
        if ctx.budget.exhausted(self.budget_phase):
            return ()
        findings: list[Finding] = []
        for command_endpoint in sorted(ctx.profile.command_endpoints, key=lambda item: item.path):
            finding = self._probe_endpoint(ctx, surface.origin, command_endpoint)
            if finding is not None:
                findings.append(finding)
        return tuple(findings)

    def _request(self, origin: Origin, command_endpoint: CommandEndpoint, value: str) -> HttpRequest:
        url = f"{origin.base_url}{command_endpoint.path}"
        pairs = ((command_endpoint.param, value),)
        if command_endpoint.method is HttpMethod.POST:
            return HttpRequest(
                method=command_endpoint.method,
                url=url,
                form=pairs,
                role=ROLE_ANONYMOUS,
                purpose=RequestPurpose.PROBE,
                phase=self.budget_phase,
            )
        return HttpRequest(
            method=command_endpoint.method,
            url=url,
            query=pairs,
            role=ROLE_ANONYMOUS,
            purpose=RequestPurpose.PROBE,
            phase=self.budget_phase,
        )

    def _probe(self, ctx: DetectorContext, origin: Origin, command_endpoint: CommandEndpoint, value: str) -> HttpResult | None:
        result = ctx.oracle.fetch(self._request(origin, command_endpoint, value))
        if not result.ok or result.status in BLOCK_STATUSES:
            return None
        return result

    def _probe_endpoint(
        self,
        ctx: DetectorContext,
        origin: Origin,
        command_endpoint: CommandEndpoint,
    ) -> Finding | None:
        for separator in COMMAND_SEPARATORS:
            if ctx.budget.exhausted(self.budget_phase):
                return None
            canary = ctx.canaries.new_canary()
            result = self._probe(ctx, origin, command_endpoint, format_command(separator, canary))
            if result is None or not self._echoed(result.text, canary):
                continue
            repeat_canary = ctx.canaries.new_canary()
            repeat = self._probe(ctx, origin, command_endpoint, format_command(separator, repeat_canary))
            if repeat is None or not self._echoed(repeat.text, repeat_canary):
                return None
            endpoint = Endpoint(
                role=ROLE_ANONYMOUS,
                method=command_endpoint.method,
                path=command_endpoint.path,
                url=f"{origin.base_url}{command_endpoint.path}",
            )
            evidence = Evidence(
                canary=repeat_canary,
                redacted_excerpt=make_excerpt(ctx, repeat.text, repeat_canary),
                notes=(f"separator:{SEPARATOR_NAMES[separator]}",),
            )
            return build_finding(
                ctx,
                finding_class=FindingClass.COMMAND_ECHO,
                endpoint_or_target=endpoint,
                param=command_endpoint.param,
                sink="echo",
                confidence=Confidence.CONFIRMED_BEHAVIOR,
                evidence=evidence,
            )
        return None

    @staticmethod
    def _echoed(text: str, canary: str) -> bool:
        return text.count(canary) > text.count(f"echo {canary}")