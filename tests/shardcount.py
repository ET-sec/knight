"""The count of tests a unit test shard ran, and the seconds each module took, for CI (GA-314).

CI's policy job fails when the shards between them ran fewer tests than the floor in scripts/ci-floor.toml, so a
module dropped from every shard, a filter added to pytest's options or a conftest.py that deselects tests cannot pass
unseen. Each shard's pytest step sets KNIGHT_SHARD_COUNT=1 (scripts/check_repo.py SHARD_ENV). With it set, the
process that sees every report writes `collected=<n>` to the file GITHUB_OUTPUT names, which the shard job publishes
as its `collected` output, and prints the count and the seconds of each module in one block of lines, each starting
with `knight-shard`, for balancing the shards by time. Without it nothing is registered, so a local run is unchanged.

The count is what pytest's own summary counts as passed, skipped, failed, xfailed and xpassed, each test once: a
test's call report, or its setup report when it was skipped before its body ran, and a module skipped as a whole,
whose skip pytest reports once from collection. A test whose setup errors is not counted, and the error fails the
shard anyway. Under pytest-xdist the controller receives every worker's reports and a worker sees only its own, so
only the controller counts; without xdist the one process is the controller. A module's seconds add up every phase
of every test in it, which is the time it holds a worker.
"""

from __future__ import annotations

import os

import pytest

SWITCH = "KNIGHT_SHARD_COUNT"
PREFIX = "knight-shard"


class Counter:
    """Counts each test pytest reports once, and adds up each module's seconds."""

    def __init__(self) -> None:
        self.ran: set[str] = set()
        self.seconds: dict[str, float] = {}

    def pytest_collectreport(self, report: pytest.CollectReport) -> None:
        if report.skipped:
            self.ran.add(report.nodeid)

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        module = report.nodeid.split("::", 1)[0]
        self.seconds[module] = self.seconds.get(module, 0.0) + report.duration
        if report.when == "call" or (report.when == "setup" and report.skipped):
            self.ran.add(report.nodeid)

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self) -> None:
        output = os.environ.get("GITHUB_OUTPUT")
        if output:
            with open(output, "a", encoding="utf-8") as f:
                f.write(f"collected={len(self.ran)}\n")

    def pytest_terminal_summary(self, terminalreporter) -> None:
        terminalreporter.write_line(f"{PREFIX} collected {len(self.ran)}")
        for module, seconds in sorted(self.seconds.items()):
            terminalreporter.write_line(f"{PREFIX} seconds {seconds:.3f} {module}")


def pytest_configure(config: pytest.Config) -> None:
    """Register the counter in the controller, only when the shard's switch is on; tests/conftest.py calls this."""
    if os.environ.get(SWITCH) == "1" and not hasattr(config, "workerinput"):
        config.pluginmanager.register(Counter(), "knight-shard-count")
