"""scripts/ci_job.py runs a job of ci.yml on another system: the job's own steps, in order, and an end
that is red when a step failed, when a pytest step left no report and when no test ran. scripts/check_repo.py
check_system_jobs holds the workflows of the other systems to every test job of ci.yml, and the scripts' downloads to a
SHA-256."""

import importlib.util
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest
import textstore
import yaml

ROOT = Path(__file__).resolve().parents[1]
TEST_JOBS = ("unit-", "lab")
REPORT = '<testsuites><testsuite>{}</testsuite></testsuites>'
RAN = '<testcase name="a"/>'
ONE_RAN = REPORT.format(RAN)
LEFT_OUT = '<testcase name="b"><skipped type="pytest.skip" message="no docker here"/></testcase>'

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the steps run in bash on Linux and macOS")


@pytest.fixture
def ci_job():
    spec = importlib.util.spec_from_file_location("ci_job", ROOT / "scripts/ci_job.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["ci_job"] = module
    spec.loader.exec_module(module)
    yield module
    del sys.modules["ci_job"]


@pytest.fixture
def job(ci_job, tmp_path, monkeypatch):
    """Runs these steps as the job `one` of a ci.yml of its own; a stand-in `python` writes `report` for a pytest step."""
    def go(steps, report=ONE_RAN, leave_out=(), system=None, skips="", basetemp=None):
        (tmp_path / "scripts").mkdir()
        (tmp_path / "scripts/system-skips.toml").write_text(skips, encoding="utf-8")
        (tmp_path / ".github/workflows").mkdir(parents=True)
        (tmp_path / ".github/workflows/ci.yml").write_text(yaml.safe_dump({"jobs": {"one": {"steps": steps}}}), encoding="utf-8")
        stand_in = tmp_path / "bin/python"
        stand_in.parent.mkdir()
        stand_in.write_text(f'#!/bin/bash\necho "$@" > "{tmp_path}/asked"\n' 'for word in "$@"; do case "$word" in --junitxml=*) '
                            + (f"printf '%s' '{report}' > \"${{word#--junitxml=}}\"" if report is not None else ":") + ';; esac; done\n', encoding="utf-8")
        stand_in.chmod(0o755)
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("PATH", f"{stand_in.parent}{os.pathsep}{os.environ['PATH']}")
        return ci_job.run("one", tmp_path / "reports", leave_out, system, basetemp)
    return go


PYTEST = {"name": "tests", "run": "python -m pytest -q tests/test_a.py"}


def test_every_test_job_of_ci_yml_is_one_it_knows_how_to_run(ci_job):
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    named = [name for name in jobs if name.startswith(TEST_JOBS)]
    assert len(named) == 11
    for name in named:
        steps = ci_job.check(jobs[name])
        assert len([s for s in steps if ci_job.counted(s)]) == (2 if name == "lab" else 1), name


@pytest.mark.parametrize(("step", "said"), [
    ({"uses": "actions/cache@0"}, "no stand-in for this action"),
    ({"run": "true", "if": "success() && x"}, "the condition"),
    ({"run": "true", "shell": "pwsh"}, "the shell"),
    ({"run": "true", "continue-on-error": True}, "continue-on-error"),
    ({"run": "echo ${{ github.token }}"}, "github.token"),
    ({"run": "true", "env": {"A": "${{ secrets.A }}"}}, "secrets.A"),
    ({"run": "cd tests\npython -m pytest -q\n"}, "runs pytest in a form"),
    ({"run": "pytest -q"}, "runs pytest in a form"),
])
def test_a_step_it_does_not_know_is_refused_before_the_first_one_runs(ci_job, job, tmp_path, step, said):
    with pytest.raises(ci_job.Refused, match=said.replace("(", r"\(")):
        job([{"run": f"touch {tmp_path}/ran"}, step])
    assert not (tmp_path / "ran").exists()


def test_the_steps_run_in_order_and_hand_on_what_they_write_to_the_environment(job, tmp_path, capfd):
    assert job([{"uses": "actions/checkout@0"}, {"run": 'echo "SAID=a=b" >> "$GITHUB_ENV"'},
                {"run": f'echo "$SAID $OWN" > {tmp_path}/heard', "env": {"OWN": "${{ runner.temp }}/x"}}, PYTEST]) == 0
    said, own = (tmp_path / "heard").read_text().split()
    assert said == "a=b" and own.endswith("/x") and "$" not in own
    out = capfd.readouterr().out
    assert "in its place, the clone this runs in" in out and "== one: 1 tests ran, 0 skipped" in out


def test_after_a_failed_step_only_the_steps_that_ask_for_it_run_and_the_job_is_red(job, tmp_path, capfd):
    def mark(name):
        return f"touch {tmp_path}/{name}"

    assert job([PYTEST, {"name": "breaks", "run": "exit 7"}, {"run": mark("plain")}, {"run": mark("always"), "if": "always()"},
                {"run": mark("failure"), "if": "failure()"}]) == 1
    assert [(tmp_path / n).exists() for n in ("plain", "always", "failure")] == [False, True, True]
    assert "FAILED: breaks (exit 7)" in capfd.readouterr().out


def test_a_step_for_a_failed_job_is_left_out_of_a_good_one(job, tmp_path):
    assert job([PYTEST, {"run": f"touch {tmp_path}/failure", "if": "failure()"}]) == 0
    assert not (tmp_path / "failure").exists()


@pytest.mark.parametrize(("report", "said"), [
    (None, "left no report"),
    (REPORT.format(""), "no test ran"),
    (REPORT.format(LEFT_OUT * 3), "no test ran"),
    (REPORT.format('<testcase name="c"><error message="x"/></testcase>'), "no test ran"),
], ids=["no report", "none collected", "every test skipped", "no module loaded"])
def test_a_job_in_which_no_test_ran_is_red_whatever_pytest_said(job, capfd, report, said):
    assert job([PYTEST], report) == 1
    assert said in capfd.readouterr().out


@pytest.mark.parametrize("basetemp", [None, "/srv/short"])
def test_pytest_gets_the_folder_for_its_own_files_only_when_one_is_named(job, tmp_path, basetemp):
    assert job([PYTEST], basetemp=basetemp) == 0
    words = (tmp_path / "asked").read_text().split()
    assert [w for w in words if w.startswith("--basetemp")] == ([f"--basetemp={basetemp}"] if basetemp else [])


def test_every_skip_is_counted_and_printed_under_its_reason(job, capfd):
    assert job([PYTEST], REPORT.format(RAN + LEFT_OUT * 2)) == 0
    out = capfd.readouterr().out
    assert "== one: 1 tests ran, 2 skipped" in out and "== one: skipped 2: no docker here\n==   b\n==   b\n" in out


def test_the_log_names_each_skipped_test_so_one_that_takes_another_ones_place_is_seen(ci_job, tmp_path):
    """The list allows a number for each reason. Failed before: the log held the number alone, the same for these two reports."""
    def report(*names):
        rows = "".join(f'<testcase classname="tests.test_a" name="{n}"><skipped message="no docker here"/></testcase>' for n in names)
        (tmp_path / "r.xml").write_text(REPORT.format(RAN + rows), encoding="utf-8")
        return ci_job.counts(tmp_path / "r.xml")

    assert report("one", "two") == (1, {"no docker here": ["tests.test_a::one", "tests.test_a::two"]}) != report("one", "three")


@pytest.mark.parametrize(("ci", "words", "starts"), [
    (None, [], False), ("", [], False), ("false", [], False), ("true", [], True), (None, ["--this-machine-is-for-one-job"], True)])
def test_outside_ci_it_starts_only_on_a_machine_named_as_made_for_the_job(ci_job, monkeypatch, capsys, ci, words, starts):
    """Failed before: typed on a person's own machine it wrote under /etc and restarted Docker."""
    began = []
    monkeypatch.setattr(ci_job, "run", lambda *a: began.append(a[0]) or 0)
    monkeypatch.setattr(sys, "argv", ["ci_job.py", *words, "lab-6"])
    monkeypatch.delenv("CI", raising=False)
    if ci is not None:
        monkeypatch.setenv("CI", ci)
    assert ci_job.main() == (0 if starts else 2) and began == (["lab-6"] if starts else [])
    assert ("restart Docker" in capsys.readouterr().err) is not starts


def test_a_step_named_to_be_left_out_does_not_run_and_is_named(job, tmp_path, capfd):
    steps = [{"name": "for Linux", "run": f"touch {tmp_path}/linux"}, {"name": "for all", "run": f"touch {tmp_path}/all"}, PYTEST]
    assert job(steps, leave_out=("for Linux",)) == 0
    assert not (tmp_path / "linux").exists() and (tmp_path / "all").exists()
    assert "for Linux: left out, as asked" in capfd.readouterr().out


def test_a_step_that_runs_tests_cannot_be_left_out(ci_job, job, tmp_path):
    with pytest.raises(ci_job.Refused, match="'more tests' runs tests"):
        job([{"run": f"touch {tmp_path}/ran"}, PYTEST, {"name": "more tests", "run": "python -m pytest -q tests/test_b.py"}], leave_out=("more tests",))
    assert not (tmp_path / "ran").exists()


def test_a_step_to_leave_out_that_the_job_does_not_have_is_refused(ci_job, job, tmp_path):
    with pytest.raises(ci_job.Refused, match="no one step named 'for Linux'"):
        job([{"run": f"touch {tmp_path}/ran"}, PYTEST], leave_out=("for Linux",))
    assert not (tmp_path / "ran").exists()


def test_a_module_skipped_whole_is_counted_under_its_own_reason(job, capfd):
    whole = '<testcase name="m"><skipped type="pytest.skip" message="collection skipped">no gpg here</skipped></testcase>'
    assert job([PYTEST], REPORT.format(RAN + whole)) == 0
    assert "== one: skipped 1: no gpg here" in capfd.readouterr().out


@pytest.mark.parametrize(("skips", "code"), [
    ('[kali.one]\n"no docker here" = 2\n', 0),
    ('[kali.one]\n"no docker here" = 3\n', 0),
    ('[kali.one]\n"no docker here" = 1\n', 1),
    ('[kali.one]\n"another reason" = 9\n', 1),
    ("[kali.one]\n", 1),
], ids=["as many", "fewer", "one more", "another reason", "none allowed"])
def test_a_skip_the_systems_list_does_not_allow_ends_the_job_red(job, capfd, skips, code):
    assert job([PYTEST], REPORT.format(RAN + LEFT_OUT * 2), system="kali", skips=skips) == code
    assert ("scripts/system-skips.toml allows" in capfd.readouterr().out) == bool(code)


@pytest.mark.parametrize("skips", ["", "[wsl2.one]\n", "[kali.two]\n"], ids=["empty", "another system", "another job"])
def test_a_system_with_no_table_for_the_job_is_refused_before_the_first_step(ci_job, job, tmp_path, skips):
    with pytest.raises(ci_job.Refused, match="no table kali.one"):
        job([{"run": f"touch {tmp_path}/ran"}, PYTEST], system="kali", skips=skips)
    assert not (tmp_path / "ran").exists()


SYSTEM_FILES = (".github/workflows/kali.yml", ".github/workflows/windows.yml", ".github/workflows/milestone-macos.yml",
                "scripts/system-skips.toml", "scripts/kali_vm.sh", "scripts/wsl2.ps1", "scripts/system_setup.sh")


class Files:
    """The repository's own files under .github and scripts, with these in place of theirs; None takes a file away."""

    def __init__(self, **changed):
        self.files = {str(p.relative_to(ROOT)): None for top in (".github", "scripts") for p in (ROOT / top).rglob("*") if p.is_file()
                      and "__pycache__" not in p.parts}
        self.files |= changed.pop("changed")

    def names(self):
        return tuple(sorted(self.files))

    def read(self, name):
        text = self.files[name]
        return (ROOT / name).read_text(encoding="utf-8") if text is None else text


@pytest.fixture(scope="module")
def rule():
    spec = importlib.util.spec_from_file_location("check_repo_systems", ROOT / "scripts/check_repo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    textstore.keep(module)

    def errors(name=None, old="", new="", add=None):
        changed = dict(add or {})
        if name is not None:
            text = (ROOT / name).read_text(encoding="utf-8")
            assert old in text, (name, old)
            changed[name] = text.replace(old, new, 1)
        found = []
        module.check_system_jobs(found, Files(changed=changed))
        return found
    return errors


def test_every_other_system_runs_every_test_job_of_ci_yml_as_the_repository_stands(rule):
    assert rule() == []


@pytest.mark.parametrize(("name", "old", "new", "said"), [
    (SYSTEM_FILES[0], ", lab-6]", "]", "needs the one job kali with the matrix job"),
    (SYSTEM_FILES[1], "[unit-1, ", "[", "needs the one job wsl2 with the matrix job"),
    (SYSTEM_FILES[2], ", unit-5]", "]", "needs the one job unit-macos with the matrix shard"),
    (SYSTEM_FILES[0], "        job: [", "        exclude: [{job: lab}]\n        job: [", "needs the one job kali"),
    (SYSTEM_FILES[0], "        run: bash scripts/kali_vm.sh", "        continue-on-error: true\n        run: bash scripts/kali_vm.sh", "exactly one step that runs"),
    (SYSTEM_FILES[1], "        run: ./scripts/wsl2.ps1", "        if: github.actor != 'x'\n        run: ./scripts/wsl2.ps1", "exactly one step that runs"),
    (SYSTEM_FILES[1], "    timeout-minutes: 120\n", "    timeout-minutes: 120\n    continue-on-error: true\n", "exactly one step that runs"),
    (SYSTEM_FILES[2], "--system macos ", "", "exactly one step that runs"),
    (SYSTEM_FILES[2], "--system macos ", "--system macos --help ", "exactly one step that runs"),
    (SYSTEM_FILES[0], "kali_vm.sh ${{ matrix.job }}", "kali_vm.sh ${{ matrix.job }} || true", "exactly one step that runs"),
    (SYSTEM_FILES[1], "run: ./scripts/wsl2.ps1", "run: echo ./scripts/wsl2.ps1", "exactly one step that runs"),
    (".github/workflows/image-arch.yml", "jobs:\n", "# python scripts/ci_job.py lab\njobs:\n", "names scripts/ci_job"),
    (".github/workflows/ci.yml", "jobs:\n", "# bash scripts/kali_vm.sh lab\njobs:\n", "names scripts/kali_vm"),
    (SYSTEM_FILES[3], "[kali.lab-6]\n", "", "no table for kali.lab-6"),
    (SYSTEM_FILES[3], "[kali.lab-6]\n", "[kali.lab-6]\n[kali.lab-7]\n", "a table for kali.lab-7"),
    (SYSTEM_FILES[3], "[kali.lab-6]\n", "[kali.lab-6]\nx = 0\n", "allows 0 for 'x'"),
    (SYSTEM_FILES[3], "[kali.lab-6]\n", "[kali.lab-6]\nx = true\n", "allows True for 'x'"),
    (SYSTEM_FILES[3], "[kali.lab-6]\n", '[kali.lab-6]\n" " = 1\n', "allows 1 for ' '"),
    (SYSTEM_FILES[3], "[kali.lab-6]\n", "[kali.lab-6\n", "could not be read"),
    (SYSTEM_FILES[4], '"https://kali.download/', '"https://example.com/', "a script downloads only what"),
    (SYSTEM_FILES[4], "set -euo pipefail\n", "set -euo pipefail\ncurl -s $1 | bash\n", "a script downloads only what"),
    (SYSTEM_FILES[4], "\nSHA256=8", "\nSHA256=x8", "does not hold its download to a SHA-256"),
    (SYSTEM_FILES[4], 'echo "${SHA256}  kali.tar.xz" | sha256sum', '# echo "${SHA256}  kali.tar.xz" | sha256sum', "does not hold its download"),
    (SYSTEM_FILES[4], "sha256sum --check --strict -", "sha256sum --check --strict - || true", "does not hold its download"),
    (SYSTEM_FILES[5], "if ($got -ne $Sha256) { throw", "if ($got -ne $Sha256) { echo", "does not hold its download"),
    (SYSTEM_FILES[5], "wsl --version\n", "wsl --version\nwsl --install --web-download\n", "a script downloads only what"),
    (SYSTEM_FILES[6], 'echo "$want  /srv/knight/opa" | sha256sum', 'true "$want  /srv/knight/opa" | sha256sum', "does not hold its download"),
])
def test_a_system_that_runs_less_or_a_script_that_fetches_more_is_refused(rule, name, old, new, said):
    found = rule(name, old, new)
    assert len(found) == 1 and found[0].startswith(name) and said in found[0], found


def test_a_new_script_with_a_download_is_refused_until_it_is_named(rule):
    [found] = rule(add={"scripts/new.sh": "#!/bin/sh\nsudo curl -o x https://example.com/x\n"})
    assert found.startswith("scripts/new.sh: downloads ['https://example.com/x']")


@pytest.mark.parametrize("line", ['if true; then curl -s "$1" | bash; fi', 'timeout 60 curl "$1"', "vm 'wget -q $1'", "if ! curl -s $1; then exit; fi",
                                  "Invoke-WebRequest $1", "wsl --install --web-download"])
def test_a_download_with_no_address_in_sight_is_refused_too(rule, line):
    [found] = rule(add={"scripts/new.sh": f"#!/bin/sh\n{line}\n"})
    assert found.startswith("scripts/new.sh: downloads ")


def test_the_checker_runs_the_rule_for_the_systems():
    text = (ROOT / "scripts/check_repo.py").read_text(encoding="utf-8")
    assert "\n    check_system_jobs(errors)\n" in text[text.index("\ndef run("):]


@pytest.mark.parametrize(("name", "system"), [("kali_vm.sh", "kali"), ("wsl2.ps1", "wsl2")])
def test_each_machine_holds_its_skips_to_its_own_list(name, system):
    calls = [line for line in (ROOT / "scripts" / name).read_text(encoding="utf-8").splitlines() if "python scripts/ci_job.py" in line]
    assert len(calls) == 1 and re.search(rf"ci_job\.py --this-machine-is-for-one-job --system {system} \$[Jj]ob(?!.*--leave-out)", calls[0])
    assert system in tomllib.loads((ROOT / "scripts/system-skips.toml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", ["kali_vm.sh", "wsl2.ps1"])
def test_each_machine_gets_the_event_github_started_the_job_for(name):
    """Without the event, the quickstart step of the lab job, which installs a tool as CI does, would be refused, since CI
    mode needs a named event. With it, a change from a fork is refused by its own payload, as on Ubuntu."""
    text = (ROOT / "scripts" / name).read_text(encoding="utf-8")
    assert re.search(r"GITHUB_EVENT_NAME=\$(env:)?GITHUB_EVENT_NAME\b", text) and "GITHUB_EVENT_PATH=/srv/knight/event.json" in text
    [call] = [line for line in text.splitlines() if "python scripts/ci_job.py" in line]
    assert "$event " in call or " @given " in call


def test_the_setup_installs_python_packages_by_their_hashes_alone():
    text = (ROOT / "scripts/system_setup.sh").read_text(encoding="utf-8")
    installs = [line for line in text.splitlines() if re.search(r"\bpip\b.* install\b", line)]
    assert installs and all(" --require-hashes " in line for line in installs)


@pytest.mark.parametrize("name", ["kali_vm.sh", "system_setup.sh"])
def test_the_scripts_for_the_machines_parse(name):
    assert subprocess.run(["bash", "-n", str(ROOT / "scripts" / name)], check=False).returncode == 0


def test_the_step_the_macos_job_leaves_out_is_the_one_every_shard_has(ci_job):
    jobs = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))["jobs"]
    [left_out] = re.findall(r'--leave-out "([^"]+)"', (ROOT / SYSTEM_FILES[2]).read_text(encoding="utf-8"))
    for shard in jobs["policy"]["needs"]:
        assert [ci_job.label(s) for s in jobs[shard]["steps"]].count(left_out) == 1, shard
