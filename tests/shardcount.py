"""The count of tests a unit test shard passed, and the seconds each module took, for CI (GA-314).

CI's policy job fails when the shards between them passed fewer tests than the floor in scripts/ci-floor.toml, so a
module dropped from every shard, a filter added to pytest's options or a conftest.py that deselects or skips tests
cannot pass unseen. Each shard's pytest step sets KNIGHT_SHARD_COUNT=1 (scripts/check_repo.py SHARD_ENV). With it set,
the process that sees every report takes the path GITHUB_OUTPUT names out of the environment, and at the end writes
`collected=<n>` there, which the shard job publishes as its `collected` output, then `failed=<n>`, `xfailed=<n>` and
`xpassed=<n>`, the shard step's outputs beside it. It also prints the four counts and the seconds of each module in
one block of lines, each starting with `knight-shard`, for balancing the shards by time. Without the switch nothing
is registered and the environment is left alone, so a local run is unchanged.

What taking GITHUB_OUTPUT away guards against is a test that reads it and writes to the file by accident. The runner's
other file commands, GITHUB_ENV, GITHUB_PATH, GITHUB_STATE and GITHUB_STEP_SUMMARY, sit in the same directory with the
same name suffix, so they are taken away too, before pytest-xdist starts a worker. A test written to raise the count
can still find the file: it can list the runner's directory, or read the controller's starting environment from
/proc, which taking a variable out of os.environ does not change. A process with the runner's user id that sets out
to write that file is beyond what a counter inside pytest can stop, and is left to review, like a test that edits the
checker. scripts/check_repo.py refuses the pytest hooks that can rewrite a test's result (check_test_hooks), the
cheap way to turn failing tests into passes while the count stays up.

The count, `collected`, is the tests that passed, each once: a test whose call report passed and none of whose
reports failed. An xfail test can never fail, so it is never counted (finding M3 of the 2026-11-06 review): one that
failed as expected or never ran, with run=False, is published as xfailed, and one that passed as xpassed, which
pyproject.toml's xfail_strict makes a failure. `failed` is every test with a failed report in any phase, so an error
in setup or teardown counts there too. A test skipped in any way, by a marker, a module's pytestmark, a fixture, an
autouse fixture, its own body or a module skipped whole, passes nothing, so a conftest.py that skips every test brings
the count to 0. Under pytest-xdist the controller receives every worker's reports and a worker sees only its own, so
only the controller counts; without xdist the one process is the controller. A module's seconds add up every phase of
every test in it, which is the time it holds a worker.
"""

from __future__ import annotations

import os

import pytest

SWITCH = "KNIGHT_SHARD_COUNT"
PREFIX = "knight-shard"
# The runner's file commands other than GITHUB_OUTPUT; each names a file beside the output file.
FILE_COMMANDS = ("GITHUB_ENV", "GITHUB_PATH", "GITHUB_STATE", "GITHUB_STEP_SUMMARY")


class Counter:
    """Counts each test that passed once, and apart from it each that failed, xfailed or xpassed, adds up each
    module's seconds, and writes the counts to `output`."""

    def __init__(self, output: str | None) -> None:
        self.output = output
        self.passed: set[str] = set()
        self.failed: set[str] = set()
        self.xfailed: set[str] = set()
        self.xpassed: set[str] = set()
        self.seconds: dict[str, float] = {}

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        module = report.nodeid.split("::", 1)[0]
        self.seconds[module] = self.seconds.get(module, 0.0) + report.duration
        # pytest gives an xfail test's report wasxfail when it failed as expected, never ran or, not strict, passed.
        if hasattr(report, "wasxfail"):
            (self.xpassed if report.passed else self.xfailed).add(report.nodeid)
        elif report.failed:
            self.failed.add(report.nodeid)
        elif report.when == "call" and report.passed:
            self.passed.add(report.nodeid)

    def counts(self) -> dict[str, int]:
        """The tests that passed, as `collected`, then those that failed, xfailed and xpassed, each test once."""
        return {"collected": len(self.passed - self.failed - self.xfailed - self.xpassed),
                "failed": len(self.failed), "xfailed": len(self.xfailed - self.failed),
                "xpassed": len(self.xpassed - self.failed)}

    @pytest.hookimpl(trylast=True)
    def pytest_sessionfinish(self) -> None:
        if self.output:
            with open(self.output, "a", encoding="utf-8") as f:
                f.write("".join(f"{name}={n}\n" for name, n in self.counts().items()))

    def pytest_terminal_summary(self, terminalreporter) -> None:
        for name, n in self.counts().items():
            terminalreporter.write_line(f"{PREFIX} {name} {n}")
        for module, seconds in sorted(self.seconds.items()):
            terminalreporter.write_line(f"{PREFIX} seconds {seconds:.3f} {module}")


def pytest_configure(config: pytest.Config) -> None:
    """Register the counter in the controller, only when the shard's switch is on, and take GITHUB_OUTPUT and the
    other file commands from the environment before any test or worker starts; tests/conftest.py calls this."""
    if os.environ.get(SWITCH) == "1" and not hasattr(config, "workerinput"):
        for name in FILE_COMMANDS:
            os.environ.pop(name, None)
        config.pluginmanager.register(Counter(os.environ.pop("GITHUB_OUTPUT", None)), "knight-shard-count")
