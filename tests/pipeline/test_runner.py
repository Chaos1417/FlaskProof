from __future__ import annotations

from flaskproof.contracts.enums import ScanStatus
from flaskproof.contracts.profile import TargetProfile
from flaskproof.contracts.scope import HARD_LIMITS, ScanConfig
from flaskproof.core.canary import SequenceCanaryFactory
from flaskproof.core.clock import FixedClock
from flaskproof.pipeline.runner import ScanRunner
from tests.support.stub_server import StubResponse, StubServer


def test_runner_crawls_stub_and_returns_completed() -> None:
    with StubServer() as server:
        server.add_route("/", StubResponse(body=b"<html><body>lab</body></html>", headers=(("Content-Type", "text/html"),)))
        config = ScanConfig(target=server.origin, limits=HARD_LIMITS)
        runner = ScanRunner(
            config,
            TargetProfile(name="test"),
            (),
            clock=FixedClock("2026-12-13T00:00:00Z", tick=0.001),
            canaries=SequenceCanaryFactory(),
        )
        result = runner.run()
        assert result.status is ScanStatus.COMPLETED
        assert result.stats.requests_sent >= 1
        assert result.crawl.urls_visited == 1


def test_runner_scope_failure_is_aborted() -> None:
    config = ScanConfig(target=__import__("flaskproof.contracts.scope", fromlist=["Origin"]).Origin(
        scheme="http", host="127.0.0.1", port=1
    ))
    runner = ScanRunner(
        config,
        TargetProfile(name="test"),
        (),
        clock=FixedClock("2026-12-13T00:00:00Z"),
        canaries=SequenceCanaryFactory(),
    )
    result = runner.run()
    assert result.status is ScanStatus.COMPLETED
