"""Runs one job of .github/workflows/ci.yml on another system, Kali, Ubuntu under Windows Subsystem for Linux 2 (WSL2) or
macOS: `python scripts/ci_job.py --this-machine-is-for-one-job lab-6`, from the root of a clone, as a user who may use sudo.

It reads the job from ci.yml and runs its steps in their order with their own commands, so the tests of a job stand in one
place and every system runs the same ones. An action (`uses:`) is not run: ACTIONS says what stands in for each, and a job
that uses another one is refused. A step's `if:` may be always() or failure(), and an expression in an `env:` may be
runner.temp; anything else is refused before the first step.

After the steps it counts what pytest ran. Every skipped test is printed by name under its reason, which has a count. The job fails when
a step failed, when a pytest step left no report, and when no test ran. With --system and a name it also fails on a skip that
scripts/system-skips.toml does not allow this job on that system: another reason, or more tests than the number there.

The steps set the machine up for the job: they write under /etc and restart Docker. So it starts only where CI is `true` in the
environment, as on GitHub's runners, or where --this-machine-is-for-one-job says that the machine was made for this.
With --leave-out and a step's name that step is left out and named, for a system it is not written for: the runner's own
workflow does that step's work before. --basetemp is pytest's own option, for a system whose sockets want a short path.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import tempfile
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

import yaml

CI = Path(".github/workflows/ci.yml")
SKIPS = Path("scripts/system-skips.toml")
# What stands in for each action the test jobs use. On Kali and WSL2
# scripts/system_setup.sh does the first three; on macOS the workflow does.
ACTIONS = {
    "actions/checkout": "the clone this runs in",
    "open-policy-agent/setup-opa": "the opa already on the path, checked against its SHA-256",
    "actions/setup-python": "the Python already on the path",
    "actions/upload-artifact": "nothing: the file stays on this machine",
}
CONDITIONS = (None, "always()", "failure()")
SHELLS = {None: ["bash", "-e"], "bash": ["bash", "--noprofile", "--norc", "-eo", "pipefail"]}
EXPRESSION = re.compile(r"\$\{\{\s*(.*?)\s*\}\}")


class Refused(ValueError):
    """The job holds something this program does not know how to run."""


def label(step: dict[str, Any]) -> str:
    return str(step.get("name") or step.get("uses") or str(step.get("run")).splitlines()[0])


def counted(step: dict[str, Any]) -> bool:
    """Whether the step is one pytest command, which gets a report of its own."""
    text = str(step.get("run", "")).strip()
    return "\n" not in text and " -m pytest " in text


def check(job: dict[str, Any]) -> list[dict[str, Any]]:
    """The job's steps, or Refused with every reason."""
    wrong = []
    for step in job["steps"]:
        if "uses" in step and str(step["uses"]).split("@")[0] not in ACTIONS:
            wrong.append(f"{label(step)}: no stand-in for this action")
        if step.get("if") not in CONDITIONS:
            wrong.append(f"{label(step)}: the condition {step['if']!r}")
        if "run" not in step:
            continue
        if step.get("shell") not in SHELLS:
            wrong.append(f"{label(step)}: the shell {step['shell']!r}")
        if extra := set(step) - {"name", "id", "if", "shell", "env", "run"}:
            wrong.append(f"{label(step)}: the keys {sorted(extra)}")
        text = str(step["run"]).strip()
        # `pytest-of-` is the folder of a run's files, which one step copies from.
        if re.search(r"\bpytest\b(?!-of-)", text) and not counted(step):
            wrong.append(f"{label(step)}: runs pytest in a form whose tests this program does not count")
        named = EXPRESSION.findall(text) + [e for v in step.get("env", {}).values() for e in EXPRESSION.findall(str(v))]
        if unknown := sorted(set(named) - {"runner.temp"}):
            wrong.append(f"{label(step)}: the expressions {unknown}")
    if wrong:
        raise Refused("; ".join(wrong))
    return list(job["steps"])


def assignments(text: str) -> dict[str, str]:
    """The NAME=value lines a step wrote to GITHUB_ENV. The form for a value of several lines is refused."""
    found = {}
    for line in filter(None, text.splitlines()):
        name, equals, value = line.partition("=")
        if not equals or "<<" in name:
            raise Refused(f"a line of GITHUB_ENV is not NAME=value: {line!r}")
        found[name] = value
    return found


def counts(report: Path) -> tuple[int, dict[str, list[str]]]:
    """How many tests ran, and the names of those skipped for each reason, from pytest's JUnit report."""
    ran, skipped = 0, dict[str, list[str]]()
    for case in ET.parse(report).getroot().iter("testcase"):
        left_out = case.find("skipped")
        if left_out is None:
            ran += case.find("error") is None
        else:
            # For a module skipped whole pytest puts its own two words there and the reason in the text.
            said = left_out.get("message")
            named = "::".join(filter(None, (case.get("classname"), case.get("name"))))
            skipped.setdefault(str(left_out.text if said == "collection skipped" else said), []).append(named)
    return ran, skipped


def most_first(skipped: dict[str, list[str]]) -> list[tuple[str, list[str]]]:
    return sorted(skipped.items(), key=lambda row: -len(row[1]))


def unallowed(skipped: dict[str, list[str]], allowed: dict[str, int]) -> list[str]:
    """Each reason that left out more tests than the list allows, where a reason it does not name is allowed none."""
    return [f"{len(names)} skipped, and scripts/system-skips.toml allows {allowed.get(reason, 0)}: {reason}"
            for reason, names in most_first(skipped) if len(names) > allowed.get(reason, 0)]


def run(name: str, reports: Path, leave_out: tuple[str, ...] = (), system: str | None = None,
        basetemp: str | None = None) -> int:
    ci = yaml.safe_load(CI.read_text(encoding="utf-8"))
    allowed = None
    if system is not None:
        allowed = tomllib.loads(SKIPS.read_text(encoding="utf-8")).get(system, {}).get(name)
        if allowed is None:
            raise Refused(f"scripts/system-skips.toml has no table {system}.{name}")
    if name not in ci["jobs"]:
        raise Refused(f"ci.yml has no job {name}")
    steps = check(ci["jobs"][name])
    if missing := [wanted for wanted in leave_out if [label(step) for step in steps].count(wanted) != 1]:
        raise Refused(f"job {name} has no one step named {missing[0]!r} to leave out")
    if held := [label(step) for step in steps if label(step) in leave_out and counted(step)]:
        raise Refused(f"{held[0]!r} runs tests, so it cannot be left out")
    temp = Path(tempfile.mkdtemp(prefix="ci-job-"))
    reports.mkdir(parents=True, exist_ok=True)
    env = os.environ | {"CI": "true", "GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted", "RUNNER_TEMP": str(temp),
                        "GITHUB_WORKSPACE": str(Path.cwd()), "GITHUB_ENV": str(temp / "env"), "GITHUB_OUTPUT": str(temp / "output")}
    failed: list[str] = []
    expected: list[Path] = []
    for number, step in enumerate(steps, 1):
        title = f"{number} of {len(steps)}, {label(step)}"
        condition = step.get("if")
        if (failed and condition is None) or (not failed and condition == "failure()"):
            print(f"== step {title}: left out, since {'a step before it failed' if failed else 'no step failed'}", flush=True)
            continue
        if "uses" in step:
            print(f"== step {title}: in its place, {ACTIONS[str(step['uses']).split('@')[0]]}", flush=True)
            continue
        text = EXPRESSION.sub(str(temp), str(step["run"]))
        tests = counted(step)
        if label(step) in leave_out:
            print(f"== step {title}: left out, as asked", flush=True)
            continue
        print(f"== step {title}", flush=True)
        if tests:
            expected.append(reports / f"{name}-{number}.xml")
            text = f"{text.strip()} --junitxml={expected[-1]}{f' --basetemp={basetemp}' if basetemp else ''}\n"
        script = temp / f"step-{number}.sh"
        script.write_text(text, encoding="utf-8")
        for file in ("env", "output"):
            (temp / file).write_text("", encoding="utf-8")
        own = {key: EXPRESSION.sub(str(temp), str(value)) for key, value in step.get("env", {}).items()}
        code = subprocess.run([*SHELLS[step.get("shell")], str(script)], env=env | own, check=False).returncode
        env |= assignments((temp / "env").read_text(encoding="utf-8"))
        if code != 0:
            failed.append(f"{label(step)} (exit {code})")
            print(f"== step {number} FAILED, exit {code}", flush=True)
    ran, skipped = 0, dict[str, list[str]]()
    for report in expected:
        if not report.is_file():
            failed.append(f"{report.stem} left no report")
            continue
        some, others = counts(report)
        ran += some
        for reason, names in others.items():
            skipped.setdefault(reason, []).extend(names)
    print(f"== {name}: {ran} tests ran, {sum(map(len, skipped.values()))} skipped", flush=True)
    for reason, names in most_first(skipped):
        print(f"== {name}: skipped {len(names)}: {reason}", *(f"==   {n}" for n in sorted(names)), sep="\n", flush=True)
    if ran == 0:
        failed.append("no test ran")
    if allowed is not None:
        failed += unallowed(skipped, allowed)
    for why in failed:
        print(f"== {name}: FAILED: {why}", flush=True)
    return 1 if failed else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Runs one job of ci.yml on this machine.")
    parser.add_argument("--leave-out", action="append", default=[], metavar="NAME", help="leave out the step of this name")
    parser.add_argument("--system", help="hold the skips to this system's tables in scripts/system-skips.toml")
    parser.add_argument("--basetemp", metavar="DIR", help="the folder for the tests' own files, emptied first")
    parser.add_argument("--this-machine-is-for-one-job", action="store_true", dest="made_for_it",
                        help="needed outside CI: the steps write under /etc and restart Docker")
    parser.add_argument("job")
    asked = parser.parse_args()
    if not asked.made_for_it and os.environ.get("CI") != "true":
        print("ci_job.py: the steps write under /etc and restart Docker; on a machine made for this one job, say so with "
              "--this-machine-is-for-one-job", file=sys.stderr)
        return 2
    try:
        return run(asked.job, Path(os.environ.get("REPORTS", "ci-reports")).resolve(), tuple(asked.leave_out), asked.system,
                   asked.basetemp)
    except Refused as refused:
        print(f"ci_job.py: {refused}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
