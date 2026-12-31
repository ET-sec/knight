"""Re-record every golden the lab chain feeds, in the chain's order, and check that a second pass moves nothing.

A change to a chain entry on the lab path, the criteria table, the tool catalog, a tool.lock or a report line moves the
golden files, and each feeds the next. The report pairs and the runner parity fixtures are written by their own tests
under KNIGHT_PARITY_WRITE=1 (tests/parity.py, the `golden` helper of tests/test_report.py), the demo bundle and its
goldens by scripts/make_demo.py, and METRICS.md from the demo's metrics golden by scripts/make_metrics.py. By hand that
is five steps, and the joust pair, whose chain is the lab engagement and the joust ingest, is the one that gets missed.

    python scripts/regolden.py           writes nothing: runs every golden's test and make_metrics.py --check
    python scripts/regolden.py --write   runs the chain twice, prints each file that moved, then checks as above

With --write the first pass rewrites what moved and the second must move nothing: the chain reaches a fixed point or the
script exits 1. The demo's sealed records under demo/ are made with fresh keys at every build, so the fixed point is
judged on the goldens of WRITTEN alone and demo/ is counted. Any other file that moves in any pass exits 1, since a test
then wrote a golden this script does not name; tests/test_parity.py holds WRITTEN to every file a writer can move.

Run it from the repository root on a developer's machine, with KNIGHT_TEST_OPA naming an Open Policy Agent (OPA)
release binary, and review the diff before committing it. It refuses while CI is set, as every writer it starts does,
and it refuses a pytest run whose summary counts anything but the tests it named, passed: a test that skips for want of
the binary writes nothing and exits 0. It imports the standard library alone.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WRITE = "KNIGHT_PARITY_WRITE"
REPORT = "tests/test_report.py::"
# Each file the chain writes, with the test or script that writes it, in the chain's order.
WRITTEN = {
    "tests/fixtures/report/golden-lab-full.md": REPORT + "test_the_golden_lab_reports_match",
    "tests/fixtures/report/golden-lab-sanitized.md": REPORT + "test_the_golden_lab_reports_match",
    "tests/fixtures/report/golden-lab-5-full.md": REPORT + "test_the_golden_lab_reports_match",
    "tests/fixtures/report/golden-lab-5-sanitized.md": REPORT + "test_the_golden_lab_reports_match",
    "tests/fixtures/report/golden-m5-lab-full.md": REPORT + "test_the_golden_m5_lab_reports_match",
    "tests/fixtures/report/golden-m5-lab-sanitized.md": REPORT + "test_the_golden_m5_lab_reports_match",
    "tests/fixtures/report/m5-signatures.json": REPORT + "test_the_golden_m5_lab_reports_match",
    "tests/fixtures/report/golden-m7-lab-full.md": "tests/test_report_m7_lab.py::test_the_golden_m7_lab_reports_match",
    "tests/fixtures/report/golden-m7-lab-sanitized.md": "tests/test_report_m7_lab.py::test_the_golden_m7_lab_reports_match",
    "tests/fixtures/report/m6-signatures.json": "tests/test_report_m6_lab.py::test_the_golden_m6_lab_reports_match",
    "tests/fixtures/report/golden-m6-lab-full.md": "tests/test_report_m6_lab.py::test_the_golden_m6_lab_reports_match",
    "tests/fixtures/report/golden-m6-lab-sanitized.md": "tests/test_report_m6_lab.py::test_the_golden_m6_lab_reports_match",
    "tests/fixtures/report/golden-m3b-lab-full.md": REPORT + "test_the_golden_m3b_lab_reports_match_from_a_hand_built_chain",
    "tests/fixtures/report/golden-m3b-lab-sanitized.md": REPORT + "test_the_golden_m3b_lab_reports_match_from_a_hand_built_chain",
    "tests/fixtures/report/m3b-signatures.json": REPORT + "test_the_golden_m3b_lab_reports_match_from_a_hand_built_chain",
    "tests/fixtures/report/m3b-findings.json": REPORT + "test_the_golden_m3b_lab_reports_match_from_a_hand_built_chain",
    "tests/fixtures/report/report-4-plant-full.md": REPORT + "test_a_chain_with_a_plant_renders_its_section_9_golden_pair",
    "tests/fixtures/report/report-4-plant-sanitized.md": REPORT + "test_a_chain_with_a_plant_renders_its_section_9_golden_pair",
    "tests/fixtures/report/report-5-plant-full.md": REPORT + "test_a_chain_with_a_plant_renders_its_section_9_golden_pair_under_report_5",
    "tests/fixtures/report/report-5-plant-sanitized.md": REPORT + "test_a_chain_with_a_plant_renders_its_section_9_golden_pair_under_report_5",
    "tests/fixtures/report/report-6-plant-full.md": REPORT + "test_a_chain_with_a_plant_and_relay_calls_renders_its_report_6_golden_pair",
    "tests/fixtures/report/report-6-plant-sanitized.md": REPORT + "test_a_chain_with_a_plant_and_relay_calls_renders_its_report_6_golden_pair",
    "tests/fixtures/report/golden-lab-joust-full.md": "tests/test_report_joust.py::test_the_golden_lab_joust_reports_match",
    "tests/fixtures/report/golden-lab-joust-sanitized.md": "tests/test_report_joust.py::test_the_golden_lab_joust_reports_match",
    "tests/fixtures/runner/run.json": "tests/test_run.py::test_what_a_run_call_leaves_behind_is_unchanged",
    "tests/fixtures/runner/osint.json": "tests/test_osint.py::test_what_an_osint_call_leaves_behind_is_unchanged",
    "tests/fixtures/demo/golden-demo-full.md": "scripts/make_demo.py",
    "tests/fixtures/demo/golden-demo-sanitized.md": "scripts/make_demo.py",
    "tests/fixtures/demo/golden-metrics.json": "scripts/make_demo.py",
    "docs/METRICS.md": "scripts/make_metrics.py",
}
# Tests that write the runner fixtures too, or read what the writers wrote: run in both passes, after their writers.
ALSO_WRITE = ("tests/test_run.py::test_a_family_4_call_keeps_its_record_bytes",)
ALSO_CHECK = (
    REPORT + "test_the_golden_m5_lab_reports_lint_with_rule_9_clean",
    "tests/test_demo.py::test_a_fresh_build_has_the_committed_file_list_and_chain_length",
    "tests/test_demo.py::test_the_demo_reports_equal_their_goldens_byte_for_byte",
    "tests/test_demo.py::test_the_demo_metrics_equal_their_golden",
)
# The folder make_demo.py rebuilds with fresh keys at every build: its moves are counted, never judged.
UNSTABLE = "demo/"
# The words of pytest's summary line that count an outcome; warnings are not outcomes.
OUTCOME = re.compile(r"(\d+) (passed|skipped|failed|errors?|xfailed|xpassed|deselected)\b")


def writers(kind: str) -> list[str]:
    """The node ids of WRITTEN whose file is under tests/fixtures/`kind`/, each once, in their order there."""
    return list(dict.fromkeys(test for path, test in WRITTEN.items() if path.startswith(f"tests/fixtures/{kind}/")))


def passed_all(output: str, count: int) -> bool:
    """Whether pytest's last summary line in `output` counts `count` tests passed and no other outcome."""
    lines = [line for line in output.splitlines() if line.strip()]
    return bool(lines) and OUTCOME.findall(lines[-1]) == [(str(count), "passed")]


def pytest(nodes: list[str], env: dict[str, str], basetemp: Path | None, name: str) -> bool:
    """Run `nodes` in one pytest run and say whether each of them passed and nothing else happened."""
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *nodes]
    if basetemp is not None:
        basetemp.mkdir(parents=True, exist_ok=True)
        cmd.append(f"--basetemp={basetemp / re.sub(r'[^a-z0-9]+', '-', name)}")
    done = subprocess.run(cmd, cwd=ROOT, env=env, check=False, capture_output=True, text=True)
    if done.returncode == 0 and passed_all(done.stdout, len(nodes)):
        print(f"{name}: {len(nodes)} passed")
        return True
    print(done.stdout[-4000:], end="")
    print(done.stderr[-2000:], end="", file=sys.stderr)
    print(f"{name}: refuse: pytest exit {done.returncode}, and its summary must count {len(nodes)} passed and nothing "
          "else; a skip means tests/conftest.py did not take the binary KNIGHT_TEST_OPA names", file=sys.stderr)
    return False


def script(args: list[str], env: dict[str, str], name: str) -> bool:
    """Run one script of scripts/ and say whether it exited 0."""
    done = subprocess.run([sys.executable, *args], cwd=ROOT, env=env, check=False, capture_output=True, text=True)
    if done.returncode == 0:
        print(f"{name}: exit 0")
        return True
    print(done.stdout[-4000:], end="")
    print(done.stderr[-2000:], end="", file=sys.stderr)
    print(f"{name}: refuse: exit {done.returncode}", file=sys.stderr)
    return False


def snapshot() -> dict[str, str]:
    """The SHA-256 of every file git tracks or would track, by its path from the repository root."""
    listed = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"], cwd=ROOT, check=True,
                            capture_output=True).stdout.decode("utf-8").split("\0")
    return {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in listed if name and (ROOT / name).is_file()}


def moved(before: dict[str, str], after: dict[str, str]) -> list[str]:
    """The paths whose bytes differ between two snapshots, or that only one of them holds."""
    return sorted(name for name in before.keys() | after.keys() if before.get(name) != after.get(name))


def write_pass(env: dict[str, str], basetemp: Path | None, n: int) -> bool:
    """One pass of the chain: the report goldens, then the runner fixtures, under the write switch; then the demo; then METRICS.md."""
    on = {**env, WRITE: "1"}
    return (pytest(writers("report"), on, basetemp, f"pass {n} report goldens")
            and pytest([*writers("runner"), *ALSO_WRITE], on, basetemp, f"pass {n} runner fixtures")
            and script(["scripts/make_demo.py"], env, f"pass {n} make_demo.py")
            and script(["scripts/make_metrics.py"], env, f"pass {n} make_metrics.py"))


def check_pass(env: dict[str, str], basetemp: Path | None) -> bool:
    """Every golden's own test without the write switch, then make_metrics.py --check."""
    nodes = [node for node in dict.fromkeys(WRITTEN.values()) if "::" in node]
    return (pytest([*nodes, *ALSO_WRITE, *ALSO_CHECK], env, basetemp, "check goldens")
            and script(["scripts/make_metrics.py", "--check"], env, "check make_metrics.py --check"))


def judge(name: str, files: list[str], fixed: bool) -> bool:
    """Print what moved in one pass; refuse a file outside WRITTEN and, once the chain must be at its fixed point, any golden."""
    goldens = [f for f in files if f in WRITTEN]
    stray = [f for f in files if f not in WRITTEN and not f.startswith(UNSTABLE)]
    for f in goldens:
        print(f"{name}: moved {f}")
    print(f"{name}: {len(goldens)} goldens moved, {len(files) - len(goldens) - len(stray)} files under {UNSTABLE} rebuilt")
    for f in stray:
        print(f"{name}: refuse: {f} moved, and it is no golden this script names; add it to WRITTEN or find what wrote it", file=sys.stderr)
    if fixed and goldens:
        print(f"{name}: refuse: a second pass moved {len(goldens)} goldens, so the chain did not reach a fixed point", file=sys.stderr)
        return False
    return not stray


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Re-record the golden chain, or check it.")
    parser.add_argument("--write", action="store_true", help="rewrite every golden that moved, twice, then check")
    parser.add_argument("--basetemp", type=Path, help="a folder for pytest's temporary files, one under it per run")
    args = parser.parse_args(argv)
    if "CI" in os.environ:
        print("refuse: CI is set; the goldens are rewritten on a developer's machine and their diff reviewed", file=sys.stderr)
        return 2
    if not os.environ.get("KNIGHT_TEST_OPA"):
        print("refuse: set KNIGHT_TEST_OPA to an OPA release binary; the golden tests run the policy gate", file=sys.stderr)
        return 2
    env = {key: value for key, value in os.environ.items() if key != WRITE}
    env.update(PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
    for n in (1, 2) if args.write else ():
        before = snapshot()
        if not write_pass(env, args.basetemp, n) or not judge(f"pass {n}", moved(before, snapshot()), fixed=n == 2):
            return 1
    before = snapshot()
    checked = check_pass(env, args.basetemp)
    if not judge("check", moved(before, snapshot()), fixed=True):
        return 1
    return 0 if checked else 1


if __name__ == "__main__":
    sys.exit(main())
