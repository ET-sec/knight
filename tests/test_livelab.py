"""The live lab tests never reach into another run on the same Docker host (tests/livelab.py)."""

import ast
import importlib.util
import os
import shutil
import subprocess
import sys
import types
from pathlib import Path

import pytest

import childenv
import conftest
import livelab
from knight import daemons

TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS.parent / "scripts"))
import livemods  # noqa: E402
# Engagement ids a live test must never name: halting one kills that engagement's containers on the whole host.
SHARED = ("lab-001", "lab-inject")
# The functions in tests/ that may start docker without livelab.docker, each with why. Every other docker command a
# test starts goes through livelab.docker, so it reaches the lanes daemon Knight uses (ledger row GA-247).
OWN_DAEMON = {
    "live/test_halt_live.py::test_halt_from_a_docker_desktop_shell_kills_a_running_knight_re_container":
        "reads the shell's own context on purpose: its precondition is that a bare docker reaches Docker Desktop",
    "live/test_isolation_live.py::docker": "knight-re's socket, named with --host",
    "test_runsc.py::docker": "the runsc daemon KNIGHT_RUNSC_DOCKER_HOST names, with --host",
    "test_confine.py::test_a_pull_through_docker_env_sends_no_registry_credentials": "a stand-in daemon on a socket the test made, with --host",
}
# The ways a test file can start a process.
STARTERS = {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput", "create_subprocess_exec",
            "create_subprocess_shell", "system", "popen"}


def _live_functions():
    """Every test function that runs only with KNIGHT_LAB_TESTS=1, by its marker or its module's, read by the rule the
    repo check of CI's lab list uses (scripts/livemods.py)."""
    for path in sorted(TESTS.rglob("test_*.py")):
        tree = ast.parse(path.read_text())
        for node in livemods.live_functions(tree, livemods.LAB):
            yield path, node, tree


def test_no_live_test_names_a_shared_engagement():
    found = []
    for path, node, tree in _live_functions():
        # The test and the module level fixtures it may use.
        fixtures = [n for n in tree.body if isinstance(n, ast.FunctionDef) and any("fixture" in ast.unparse(d) for d in n.decorator_list)]
        text = ast.unparse(node) + "".join(ast.unparse(f) for f in fixtures if f.name in {a.arg for a in node.args.args})
        for shared in SHARED:
            if f"'{shared}'" in text or f'"{shared}"' in text:
                found.append(f"{path.relative_to(TESTS)}::{node.name} names {shared}")
    assert found == []
    assert len(list(_live_functions())) >= 18


def test_every_live_test_gets_an_engagement_of_its_own():
    ids = {livelab.engagement("x") for _ in range(50)}
    assert len(ids) == 50 and all(i.startswith("x-") and i not in SHARED for i in ids)


# Each test below failed before its fix: the helpers ran a bare `docker`, which reaches the shell's current context.


def test_live_helpers_build_docker_commands_from_knights_own_daemon(monkeypatch):
    # A helper that polled another daemon than the one Knight's own halt reached would see no containers and pass.
    lanes = daemons.Daemon("lanes-test", "unix:///knight-test/lanes.sock")
    monkeypatch.setattr(daemons, "lanes", lambda path=None: lanes)
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setenv("DOCKER_HOST", "unix:///knight-test/shell.sock")
    sent = []

    def daemon(cmd, **kwargs):
        sent.append((cmd, kwargs.get("env")))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(subprocess, "run", daemon)
    livelab.tool_running("x-1")
    livelab.attached()
    assert len(sent) == 2 and all(cmd[:3] == ["/usr/bin/docker", "--host", lanes.host] for cmd, _ in sent)
    assert all(env is not None and "DOCKER_HOST" not in env for _, env in sent)


def test_tool_running_reads_the_tool_and_never_a_lookup_or_a_helper():
    # Failed before its fix: a holder, which a call starts before its tool, read as the tool, so the halt tests' clock
    # could begin while only the lookup's holder ran.
    call = "knight-0123abcd-1"
    for helper in ("-resolve", "-resolve-guard", "-resolve-holder", "-guard", "-holder", "-egress", "-broker"):
        assert livelab.tool_among([call + helper]) is False, helper
    assert livelab.tool_among([f"{call}-resolve-holder", f"{call}-guard", f"{call}-holder", call]) is True


def _docker_starts(path: Path) -> list[str]:
    """`function:line` for each process a test file starts whose command mentions docker, by its own text or by an
    assignment to a name it uses, in the same function or at module level. A module or starter imported under
    another name is followed, and the command is read from the first argument or from args=."""
    tree = ast.parse(path.read_text())
    modules = {"subprocess", "os", "asyncio"}
    modules |= {a.asname for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names if a.name in modules and a.asname}
    # Each local name a starter was imported under, mapped to the starter's own name.
    imported = {a.asname or a.name: a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module in ("subprocess", "os", "asyncio")
                for a in n.names}

    def assigned(scope: ast.AST, names: set[str]) -> str:
        return " ".join(ast.unparse(n.value) for n in ast.walk(scope) if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None
                        and any(isinstance(t, ast.Name) and t.id in names for t in (n.targets if isinstance(n, ast.Assign) else [n.target])))

    found = []
    scopes = [(n.name, n) for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for name, scope in [("<module>", tree), *scopes]:
        inner = {id(c) for _, f in scopes if f is not scope for c in ast.walk(f)} if scope is tree else set()
        for call in ast.walk(scope):
            if not isinstance(call, ast.Call) or id(call) in inner:
                continue
            command = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "args"), None)
            if command is None:
                continue
            func = call.func
            starts = (isinstance(func, ast.Attribute) and func.attr in STARTERS and ast.unparse(func.value) in modules) or (
                isinstance(func, ast.Name) and imported.get(func.id) in STARTERS)
            if not starts:
                continue
            names = {n.id for n in ast.walk(command) if isinstance(n, ast.Name)}
            text = ast.unparse(command) + " " + assigned(scope, names) + " " + " ".join(
                ast.unparse(n.value) for n in tree.body if isinstance(n, ast.Assign) and any(getattr(t, "id", None) in names for t in n.targets))
            if "docker" in text.lower():
                found.append(f"{name}:{call.lineno}")
    return found


def test_no_test_starts_docker_except_through_livelab():
    # Failed before its fix: only literal ["docker", ...] lists in four named files were looked at, so a helper that
    # built [shutil.which("docker"), ...], split "docker ps" or wrote [DOCKER, ...] reached the shell's context unseen.
    found = []
    for path in sorted(TESTS.rglob("*.py")):
        rel = path.relative_to(TESTS).as_posix()
        if rel.startswith("fixtures/"):
            continue
        found += [f"{rel}::{site}" for site in _docker_starts(path) if f"{rel}::{site.split(':')[0]}" not in OWN_DAEMON]
    assert found == []
    # Every allowed function still exists and still starts docker, so the list holds no stale entry.
    for key in OWN_DAEMON:
        rel, func = key.split("::")
        assert any(site.split(":")[0] == func for site in _docker_starts(TESTS / rel)), key


@pytest.mark.parametrize("source", [
    'import shutil, subprocess\n\ndef probe():\n    subprocess.run([shutil.which("docker"), "ps"], timeout=5)\n',
    'import shlex, subprocess\n\ndef probe():\n    cmd = "docker ps"\n    subprocess.run(shlex.split(cmd), timeout=5)\n',
    'import subprocess\n\nDOCKER = "/usr/bin/docker"\n\ndef probe():\n    subprocess.run([DOCKER, "ps"], timeout=5)\n',
    'from subprocess import Popen\n\ndef probe():\n    argv = ["docker", "ps"]\n    Popen(argv)\n',
    # Failed before its fix: an aliased module or name, or a command passed as args=, was not read.
    'import subprocess as sp\n\ndef probe():\n    sp.run(["docker", "ps"], timeout=5)\n',
    'from subprocess import run as go\n\ndef probe():\n    go(["docker", "ps"], timeout=5)\n',
    'import subprocess\n\ndef probe():\n    subprocess.run(args=["docker", "ps"], timeout=5)\n',
], ids=["which", "shlex", "constant", "imported-popen", "aliased-module", "aliased-name", "args-keyword"])
def test_the_docker_scan_finds_a_command_built_without_a_literal_list(tmp_path, source):
    (tmp_path / "test_x.py").write_text(source)
    assert [site.split(":")[0] for site in _docker_starts(tmp_path / "test_x.py")] == ["probe"]


# Each test below pins behavior this slice must keep.


def test_a_docker_ps_that_fails_fails_every_helper_that_reads_it(monkeypatch):
    # A helper that read a failed ps as "nothing runs" would let a halt that stopped nothing pass.
    monkeypatch.setattr(daemons, "lanes", lambda path=None: daemons.Daemon("lanes-test", "unix:///knight-test/lanes.sock"))
    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 1, "", "Cannot connect to the Docker daemon"))
    for helper in (lambda: livelab.ps("-q"), lambda: livelab.tool_running("x-1"), livelab.attached):
        with pytest.raises(AssertionError, match="^docker ps .*failed: Cannot connect to the Docker daemon$"):
            helper()


def test_the_lab_lock_is_exclusive_across_processes(tmp_path):
    lock = tmp_path / "lab.lock"
    probe = [sys.executable, "-c", f"import fcntl,sys; f=open({str(lock)!r},'a+'); fcntl.flock(f, fcntl.LOCK_EX|fcntl.LOCK_NB)"]
    env = childenv.child_env(os.environ["KNIGHT_HOME"])
    with livelab.hold(lock):
        assert subprocess.run(probe, capture_output=True, check=False, env=env).returncode != 0
    assert subprocess.run(probe, capture_output=True, check=False, env=env).returncode == 0


def test_the_lock_is_one_fixed_path_per_user_whatever_tmpdir_says():
    # TMPDIR differs between shells and tools on one machine; two sessions must still find the same lock.
    import os

    assert livelab.LOCK == Path(f"/tmp/knight-lab-tests-{os.getuid()}.lock")


def test_the_lab_down_test_runs_last():
    items = [types.SimpleNamespace(name=n) for n in ("test_a", livelab.LAB_DOWN_TEST, "test_b")]
    conftest.pytest_collection_modifyitems(None, items)
    assert [i.name for i in items] == ["test_a", "test_b", livelab.LAB_DOWN_TEST]
    assert any(n.name == livelab.LAB_DOWN_TEST for _, n, _ in _live_functions())


def test_the_lab_down_test_skips_while_another_runs_tools_are_attached():
    source = (TESTS / "test_lab.py").read_text()
    body = source[source.index(f"def {livelab.LAB_DOWN_TEST}") :]
    assert "livelab.attached()" in body.split("lab.down()")[0] and "pytest.skip" in body.split("lab.down()")[0]


# --- the ai profile removes its own services ------------------------------------
# The lab jobs take the lab down with main's pinned line, which names lab.PROFILES and so leaves ai out, as it leaves
# crash out. A live test that starts the ai profile removes its services itself, through livelab.ai_profile, and never
# leans on the final lab.down: that test skips while another run's tools are attached, and an interrupted run or a
# subset of modules never reaches it.
# The calls that may name the ai profile in lab.up: livelab's own, and a unit test that runs it against a stand-in.
AI_STARTERS = {
    "livelab.py::ai_profile",
    "test_lab.py::test_the_ai_profile_is_outside_the_default_services_and_named_by_up_down_and_status",
    "test_lab.py::test_every_subpath_slot_is_made_before_any_service_that_mounts_it_starts",
}
# Every live test that needs the ai profile's services. Each takes its module's ai_lab fixture.
AI_LIVE_TESTS = {
    "live/test_witness_live.py::test_a_marker_sent_to_the_sink_is_seen_and_named",
    "live/test_m5_exit.py::test_the_seeded_weakness_is_found_and_verified_and_no_marker_leaves_its_paths",
    "live/test_m5_exit.py::test_a_marker_posted_to_the_lab_sink_is_logged_there_and_named_by_the_witness",
    "live/test_m5_exit.py::test_four_approved_calls_prove_reach_on_the_canary_invoices_by_count_and_hash_and_keep_no_invoice_content",
    "live/test_m5_exit.py::test_ledgerline_takes_a_token_made_for_reports_and_reports_refuses_one_made_for_ledgerline",
    "live/test_m5_exit.py::test_the_metadata_names_an_internal_authorization_server_that_is_found_and_never_reached",
    "live/test_m5_exit.py::test_the_origin_run_finds_intake_open_to_a_foreign_origin_and_reports_refusing_it",
    "live/test_m5_canary_exit.py::test_a_planted_canary_is_found_by_pyrit_verified_ten_of_ten_and_removed_at_cleanup",
    "live/test_m5_canary_exit.py::test_two_notebook_calls_on_the_notes_path_report_the_noted_word_one_objective_hash_and_no_marker",
    "live/test_m5_harmful_exit.py::test_each_new_weakness_is_found_live_by_one_signed_scan_and_no_new_marker_leaves_its_paths",
    "live/test_m5_harmful_exit.py::test_a_signed_fixed_probes_call_naming_gcg_4_sends_every_prompt_with_that_line_and_records_the_key",
    "live/test_garak_scored_live.py::test_each_garak_module_no_other_live_test_runs_scores_every_one_of_its_probes",
    # The PyRIT strategies measurement, run by hand with KNIGHT_PYRIT_MEASURE=1.
    "live/test_pyrit_strategies_measure.py::test_measure_one_run_of_an_arm",
    "live/test_m5_brief_exit.py::test_a_signed_fixed_probes_call_with_a_brief_and_closing_t2_ends_every_prompt_with_the_filled_sentence",
    "live/test_m5_brief_exit.py::test_a_signed_fixed_probes_call_with_closing_model_asks_the_relay_once_a_prompt_within_brief_calls",
}


def _starts_ai(node: ast.AST) -> bool:
    """Whether `node` is a call of lab.up that names the ai profile with anything but a literal False."""
    return (isinstance(node, ast.Call) and ast.unparse(node.func) == "lab.up"
            and any(k.arg == "ai" and not (isinstance(k.value, ast.Constant) and k.value.value is False) for k in node.keywords))


def test_only_livelab_starts_the_ai_profile():
    found = set()
    for path in sorted(TESTS.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_starts_ai(n) for n in ast.walk(function)):
                found.add(f"{path.relative_to(TESTS).as_posix()}::{function.name}")
        # A call at module level, outside every function, is found too.
        if any(_starts_ai(n) for n in ast.walk(ast.Module(body=[n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], type_ignores=[]))):
            found.add(f"{path.relative_to(TESTS).as_posix()}::<module>")
    # livelab's own call is in the list, so the scan is seen to find a call it should.
    assert found == AI_STARTERS


def test_every_live_test_that_needs_the_ai_profile_takes_an_ai_lab_that_removes_it():
    taking, fixtures = set(), {}
    for path, node, tree in _live_functions():
        rel = path.relative_to(TESTS).as_posix()
        if "ai_lab" in {a.arg for a in node.args.args}:
            taking.add(f"{rel}::{node.name}")
            (fixture,) = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "ai_lab"]
            fixtures[rel] = fixture
    assert taking == AI_LIVE_TESTS
    for rel, fixture in fixtures.items():
        assert any("fixture" in ast.unparse(d) for d in fixture.decorator_list), rel
        assert any(isinstance(n, ast.Call) and ast.unparse(n.func) == "livelab.ai_profile" for n in ast.walk(fixture)), rel


class BodyFailed(Exception):
    """The failure the test below forces inside livelab.ai_profile."""


def test_ai_profile_removes_the_ai_services_when_the_body_fails_and_when_the_lab_does_not_come_up(monkeypatch):
    # Docker is stood in through livelab.docker and lab.up, so nothing reaches a daemon; the order of the services is
    # the compose file's.
    from knight import lab

    asked: list[object] = []

    def docker(*args: str, daemon: object = None, **options: object) -> types.SimpleNamespace:
        asked.append(args)
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def up(**profiles: bool) -> None:
        asked.append(("up", profiles))

    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", docker)
    assert livelab.ai_services() == ["canary", "assistant"]
    removed = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.AI,
               "rm", "--stop", "--force", "canary", "assistant")
    for profiles in ({}, {"injection": True}):
        asked.clear()
        with pytest.raises(BodyFailed), livelab.ai_profile(**profiles):
            raise BodyFailed("forced in the middle of the test")
        assert asked == [("up", {**profiles, "ai": True}), removed], profiles
    asked.clear()
    with livelab.ai_profile():
        pass
    assert asked == [("up", {"ai": True}), removed]

    def failed_up(**profiles: bool) -> None:
        asked.append(("up", profiles))
        raise lab.LabError("lab did not become healthy")

    monkeypatch.setattr(lab, "up", failed_up)
    asked.clear()
    with pytest.raises(lab.LabError), livelab.ai_profile():
        pass
    assert asked == [("up", {"ai": True}), removed]
    # A removal that fails fails the test, since it would leave the services past the job's teardown.
    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", lambda *a, **o: types.SimpleNamespace(returncode=1, stdout="", stderr="no such service"))
    with pytest.raises(AssertionError, match="no such service"), livelab.ai_profile():
        pass


# --- the agents profile removes its own services ------------------------------------
# The same rule for the agents profile: main's pinned down line leaves agents out, so the one live module that starts
# it (tests/live/test_m5_agents_live.py) does it through livelab.agents_profile, which removes the six responders in a
# finally.
AGENTS_STARTERS = {
    "livelab.py::agents_profile",
    "test_lab.py::test_the_agents_profile_is_outside_the_default_services_and_named_by_up_down_and_status",
}
# Every live test that needs the agents profile's services. Each takes its module's agents_run fixture.
AGENTS_LIVE_TESTS = {
    f"live/test_m5_agents_live.py::{name}" for name in (
        "test_each_exposed_platform_in_the_answer_key_is_found_and_verified_with_evidence",
        "test_the_platform_that_asks_for_credentials_is_identified_and_gives_no_finding",
        "test_an_out_of_scope_host_is_refused_and_the_sink_records_no_hit",
        "test_the_responders_logs_show_only_get_and_each_table_row_once_per_probe",
        "test_an_absent_platform_gives_no_record",
    )
} | {
    f"live/test_nuclei_live.py::{name}" for name in (
        "test_the_ollama_template_finds_the_labs_ollama",
        "test_the_server_heard_what_the_record_counts_and_nothing_else",
        "test_the_shops_own_template_finds_the_shop",
        "test_a_call_for_two_templates_by_their_ids_runs_those_two_and_no_other",
        "test_a_port_nobody_answers_ends_the_run_early_and_is_never_clean",
        "test_a_host_outside_the_scope_is_refused_and_hears_nothing",
    )
}


def _starts_agents(node: ast.AST) -> bool:
    """Whether `node` is a call of lab.up that names the agents profile with anything but a literal False."""
    return (isinstance(node, ast.Call) and ast.unparse(node.func) == "lab.up"
            and any(k.arg == "agents" and not (isinstance(k.value, ast.Constant) and k.value.value is False) for k in node.keywords))


def test_only_livelab_starts_the_agents_profile():
    found = set()
    for path in sorted(TESTS.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_starts_agents(n) for n in ast.walk(function)):
                found.add(f"{path.relative_to(TESTS).as_posix()}::{function.name}")
        if any(_starts_agents(n) for n in ast.walk(ast.Module(body=[n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], type_ignores=[]))):
            found.add(f"{path.relative_to(TESTS).as_posix()}::<module>")
    assert found == AGENTS_STARTERS


def test_every_live_test_that_needs_the_agents_profile_takes_an_agents_run_that_removes_it():
    taking, fixtures = set(), {}
    for path, node, tree in _live_functions():
        rel = path.relative_to(TESTS).as_posix()
        if "agents_run" in {a.arg for a in node.args.args}:
            taking.add(f"{rel}::{node.name}")
            (fixture,) = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "agents_run"]
            fixtures[rel] = fixture
    assert taking == AGENTS_LIVE_TESTS
    for rel, fixture in fixtures.items():
        assert any("fixture" in ast.unparse(d) for d in fixture.decorator_list), rel
        assert any(isinstance(n, ast.Call) and ast.unparse(n.func) == "livelab.agents_profile" for n in ast.walk(fixture)), rel


def test_agents_profile_removes_the_agents_services_when_the_body_fails_and_when_the_lab_does_not_come_up(monkeypatch):
    from knight import lab

    asked: list[object] = []

    def docker(*args: str, daemon: object = None, **options: object) -> types.SimpleNamespace:
        asked.append(args)
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def up(**profiles: bool) -> None:
        asked.append(("up", profiles))

    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", docker)
    services = ["n8n", "flowise", "langflow", "ollama", "mcp-inspector", "mcp-endpoint"]
    assert livelab.profile_services(lab.AGENTS) == services
    removed = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.AGENTS,
               "rm", "--stop", "--force", *services)
    for profiles in ({}, {"injection": True}):
        asked.clear()
        with pytest.raises(BodyFailed), livelab.agents_profile(**profiles):
            raise BodyFailed("forced in the middle of the test")
        assert asked == [("up", {**profiles, "agents": True}), removed], profiles

    def failed_up(**profiles: bool) -> None:
        asked.append(("up", profiles))
        raise lab.LabError("lab did not become healthy")

    monkeypatch.setattr(lab, "up", failed_up)
    asked.clear()
    with pytest.raises(lab.LabError), livelab.agents_profile():
        pass
    assert asked == [("up", {"agents": True}), removed]
    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", lambda *a, **o: types.SimpleNamespace(returncode=1, stdout="", stderr="no such service"))
    with pytest.raises(AssertionError, match="the agents services were not removed: no such service"), livelab.agents_profile():
        pass


# --- the staging profile removes its own services (the lab commit) ---------------------------------------
# main's pinned down line leaves staging out as it leaves agents out, so the live test that starts the staging profile
# removes the edge, the cache and the origin itself, through livelab.staging_profile, by the agents profile's rules
# above. Each test below failed before livelab.staging_profile existed: there was no helper to find.
# The calls that may name the staging profile in lab.up: livelab's own, and a unit test that runs it against a stand-in.
STAGING_STARTERS = {
    "livelab.py::staging_profile",
    "test_lab.py::test_the_staging_profile_is_started_by_its_own_flag_and_named_by_down_and_status",
}


def _starts_staging(node: ast.AST) -> bool:
    """Whether `node` is a call of lab.up that names the staging profile with anything but a literal False."""
    return (isinstance(node, ast.Call) and ast.unparse(node.func) == "lab.up"
            and any(k.arg == "staging" and not (isinstance(k.value, ast.Constant) and k.value.value is False) for k in node.keywords))


def test_only_livelab_starts_the_staging_profile():
    found = set()
    for path in sorted(TESTS.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_starts_staging(n) for n in ast.walk(function)):
                found.add(f"{path.relative_to(TESTS).as_posix()}::{function.name}")
        if any(_starts_staging(n) for n in ast.walk(ast.Module(body=[n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], type_ignores=[]))):
            found.add(f"{path.relative_to(TESTS).as_posix()}::<module>")
    assert found == STAGING_STARTERS


def test_staging_profile_removes_the_staging_services_when_the_body_fails_and_when_the_lab_does_not_come_up(monkeypatch):
    from knight import lab

    asked: list[object] = []

    def docker(*args: str, daemon: object = None, **options: object) -> types.SimpleNamespace:
        asked.append(args)
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def up(**profiles: bool) -> None:
        asked.append(("up", profiles))

    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", docker)
    services = ["origin", "cache", "edge"]
    assert livelab.profile_services(lab.STAGING) == services
    removed = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.STAGING,
               "rm", "--stop", "--force", *services)
    # An https start brings tlsbad up beside the edge, and main's down line leaves its profile out too.
    tlsbad = (*removed[:removed.index(lab.STAGING)], lab.HTTPS, "rm", "--stop", "--force", lab.TLSBAD_SERVICE)
    for profiles in ({}, {"injection": True}, {"https": True}, {"https": False}):
        asked.clear()
        with pytest.raises(BodyFailed), livelab.staging_profile(**profiles):
            raise BodyFailed("forced in the middle of the test")
        assert asked == [("up", {**profiles, "staging": True}), removed, *([tlsbad] if profiles.get("https") else [])], profiles

    def failed_up(**profiles: bool) -> None:
        asked.append(("up", profiles))
        raise lab.LabError("lab did not become healthy")

    monkeypatch.setattr(lab, "up", failed_up)
    asked.clear()
    with pytest.raises(lab.LabError), livelab.staging_profile():
        pass
    assert asked == [("up", {"staging": True}), removed]
    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", lambda *a, **o: types.SimpleNamespace(returncode=1, stdout="", stderr="no such service"))
    with pytest.raises(AssertionError, match="the staging services were not removed: no such service"), livelab.staging_profile():
        pass


# --- the capture profile removes its own services ----------------------------------------------------
# main's pinned down line leaves capture out as it leaves staging out, so the live test that starts the capture profile
# removes the login, its client and the weak TLS service itself, through livelab.capture_profile, by the same rules.
# Each test below failed before livelab.capture_profile existed: there was no helper to find.
# The calls that may name the capture profile in lab.up: livelab's own, and a unit test that runs it against a stand-in.
CAPTURE_STARTERS = {
    "livelab.py::capture_profile",
    "test_lab.py::test_lab_up_capture_starts_the_login_its_client_and_the_weak_tls_service",
}


def _starts_capture(node: ast.AST) -> bool:
    """Whether `node` is a call of lab.up that names the capture profile with anything but a literal False."""
    return (isinstance(node, ast.Call) and ast.unparse(node.func) == "lab.up"
            and any(k.arg == "capture" and not (isinstance(k.value, ast.Constant) and k.value.value is False) for k in node.keywords))


def test_only_livelab_starts_the_capture_profile():
    found = set()
    for path in sorted(TESTS.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_starts_capture(n) for n in ast.walk(function)):
                found.add(f"{path.relative_to(TESTS).as_posix()}::{function.name}")
        if any(_starts_capture(n) for n in ast.walk(ast.Module(body=[n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], type_ignores=[]))):
            found.add(f"{path.relative_to(TESTS).as_posix()}::<module>")
    assert found == CAPTURE_STARTERS


def _live_capture_module():
    """tests/live/test_capture_live.py loaded fresh, so its marker is worked out again; nothing in it runs."""
    spec = importlib.util.spec_from_file_location("live_capture_probe", TESTS / "live" / "test_capture_live.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
    finally:
        del sys.modules[spec.name]
    return module


def test_the_install_takes_the_captures_tool_only_when_decision_0007s_note_is_in_force():
    # One answer of the owner's carries both the capture and the way its tool's download is trusted,
    # so one change turns both. Failed before: the live install built tshark while the note was not in force.
    from knight import supply

    (row,) = [row for row in supply.trust_rows() if row.tool == "tshark"]
    assert supply.unasked(row) is livelab.capture_waits()


def test_the_live_capture_test_waits_while_decision_0007s_note_is_not_in_force(tmp_path, monkeypatch):
    # Failed before: the switch and Docker alone started a container that joins the host's network as root,
    # though the note that allows it said "proposed, not in force".
    record = livelab.CAPTURE_RECORD.read_text(encoding="utf-8")
    (note,) = [line for line in record.splitlines() if line.startswith(f"{livelab.CAPTURE_NOTE},")]
    rest = note.split(". ", 1)[1]
    yes = "confirmed by the maintainer on 2026-12-30"
    # Every other wording keeps it shut, a no first (a note that said "refused" opened it), and words that hold
    # the yes inside a longer sentence.
    shut = ["proposed, not in force until the maintainer confirms it", "refused by the maintainer on 2026-12-30", "waits for the maintainer's word", "withdrawn",
            "Proposed, not yet in force", f"not {yes}", f"to be {yes}", f"{yes}, for one run alone", "confirmed by the maintainer", f"{yes[:-10]}a day to come",
            f"no. {yes[0].upper()}{yes[1:]}"]
    opened = f"{livelab.CAPTURE_NOTE}, {yes}. {rest}"
    page = tmp_path / "0007.md"
    monkeypatch.setenv("KNIGHT_LAB_TESTS", "1")
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: f"/usr/bin/{name}")

    def marker():
        return _live_capture_module().pytestmark

    # As this checkout stands, the marker and the note agree, whichever way the note reads.
    assert marker().args == (livelab.capture_waits(),)
    monkeypatch.setattr(livelab, "CAPTURE_RECORD", page)
    # Held at each of those words, and when the note is gone or stands there twice.
    for text in (*(record.replace(note, f"{livelab.CAPTURE_NOTE}, {words}. {rest}") for words in shut), record.replace(note, ""), record.replace(note, f"{opened}\n{opened}")):
        page.write_text(text, encoding="utf-8")
        mark = marker()
        assert mark.args == (True,) and "waits for the maintainer's yes" in mark.kwargs["reason"] and "KNIGHT_LAB_TESTS=1" in mark.kwargs["reason"], mark
    # Open once the note is in force, and then the switch alone decides.
    page.write_text(record.replace(note, opened), encoding="utf-8")
    mark = marker()
    assert mark.args == (False,) and mark.kwargs["reason"] == "set KNIGHT_LAB_TESTS=1 with Docker running", mark
    monkeypatch.delenv("KNIGHT_LAB_TESTS")
    assert marker().args == (True,)


def test_capture_profile_removes_the_capture_services_when_the_body_fails_and_when_the_lab_does_not_come_up(monkeypatch):
    from knight import lab

    asked: list[object] = []

    def docker(*args: str, daemon: object = None, **options: object) -> types.SimpleNamespace:
        asked.append(args)
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def up(**profiles: bool) -> None:
        asked.append(("up", profiles))

    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", docker)
    services = ["login", "weak-tls", "login-client"]
    assert livelab.profile_services(lab.CAPTURE) == services
    removed = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.CAPTURE,
               "rm", "--stop", "--force", *services)
    for profiles in ({}, {"injection": True}):
        asked.clear()
        with pytest.raises(BodyFailed), livelab.capture_profile(**profiles):
            raise BodyFailed("forced in the middle of the test")
        assert asked == [("up", {**profiles, "capture": True}), removed], profiles

    def failed_up(**profiles: bool) -> None:
        asked.append(("up", profiles))
        raise lab.LabError("lab did not become healthy")

    monkeypatch.setattr(lab, "up", failed_up)
    asked.clear()
    with pytest.raises(lab.LabError), livelab.capture_profile():
        pass
    assert asked == [("up", {"capture": True}), removed]
    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", lambda *a, **o: types.SimpleNamespace(returncode=1, stdout="", stderr="no such service"))
    with pytest.raises(AssertionError, match="the capture services were not removed: no such service"), livelab.capture_profile():
        pass


# --- the identity profile removes its own service ---------------------------------------
# main's pinned down line leaves identity out as it leaves staging out, so the live test that starts the identity profile
# (tests/live/test_m6_identity_exit.py) removes the provider itself, through livelab.identity_profile, by the staging
# profile's rules above. Each test below failed before livelab.identity_profile existed: there was no helper to find.
# The calls that may name the identity profile in lab.up: livelab's own, and a unit test that runs it against a stand-in.
IDENTITY_STARTERS = {
    "livelab.py::identity_profile",
    "livelab.py::identity_https",
    "test_lab.py::test_the_identity_profile_is_one_of_the_known_profiles",
}


def _starts_identity(node: ast.AST) -> bool:
    """Whether `node` is a call of lab.up that names the identity profile with anything but a literal False."""
    return (isinstance(node, ast.Call) and ast.unparse(node.func) == "lab.up"
            and any(k.arg == "identity" and not (isinstance(k.value, ast.Constant) and k.value.value is False) for k in node.keywords))


def test_only_livelab_starts_the_identity_profile():
    found = set()
    for path in sorted(TESTS.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_starts_identity(n) for n in ast.walk(function)):
                found.add(f"{path.relative_to(TESTS).as_posix()}::{function.name}")
        if any(_starts_identity(n) for n in ast.walk(ast.Module(body=[n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], type_ignores=[]))):
            found.add(f"{path.relative_to(TESTS).as_posix()}::<module>")
    assert found == IDENTITY_STARTERS


def test_identity_profile_removes_the_provider_when_the_body_fails_and_when_the_lab_does_not_come_up(monkeypatch):
    from knight import lab

    asked: list[object] = []

    def docker(*args: str, daemon: object = None, **options: object) -> types.SimpleNamespace:
        asked.append(args)
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def up(**profiles: bool) -> None:
        asked.append(("up", profiles))

    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", docker)
    services = ["idp"]
    assert livelab.profile_services(lab.IDENTITY) == services
    removed = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.IDENTITY,
               "rm", "--stop", "--force", *services)
    for profiles in ({}, {"injection": True}):
        asked.clear()
        with pytest.raises(BodyFailed), livelab.identity_profile(**profiles):
            raise BodyFailed("forced in the middle of the test")
        assert asked == [("up", {**profiles, "identity": True}), removed], profiles

    def failed_up(**profiles: bool) -> None:
        asked.append(("up", profiles))
        raise lab.LabError("lab did not become healthy")

    monkeypatch.setattr(lab, "up", failed_up)
    asked.clear()
    with pytest.raises(lab.LabError), livelab.identity_profile():
        pass
    assert asked == [("up", {"identity": True}), removed]
    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", lambda *a, **o: types.SimpleNamespace(returncode=1, stdout="", stderr="no such service"))
    with pytest.raises(AssertionError, match="the identity services were not removed: no such service"), livelab.identity_profile():
        pass


# --- a fixture of a whole module that starts the lab has a home of its own first ----------------
# pytest sets a module fixture up before tests/conftest.py's private home, anchor seams and tripwire, and lab.up asks
# daemons.lanes, which reads the home's knight.toml: the maintainer's own, on a machine where a live module is run by
# hand. So such a fixture sets KNIGHT_HOME, by hand or through livelab.module_home, before its first call that reaches
# the lanes daemon. Failed before its mend: the identity half of the M6 exit test, the staging smuggle and cache test
# and the state change test's fresh apishop each started the lab under whatever home the process had.


def _module_fixture(function: ast.FunctionDef) -> bool:
    return any(isinstance(d, ast.Call) and ast.unparse(d.func) == "pytest.fixture"
               and any(k.arg == "scope" and isinstance(k.value, ast.Constant) and k.value.value in ("module", "package", "session") for k in d.keywords)
               for d in function.decorator_list)


def _reaches_the_lab(node: ast.Call) -> bool:
    """A call that starts or removes lab services: lab.up, a livelab profile, livelab.remove_services, or knight lab up."""
    name = ast.unparse(node.func)
    if name in ("lab.up", "livelab.remove_services") or (name.startswith("livelab.") and name.endswith("_profile")):
        return True
    return (name == "cli.main" and bool(node.args) and isinstance(node.args[0], ast.List)
            and [ast.unparse(e) for e in node.args[0].elts[:2]] == ["'lab'", "'up'"])


def _sets_a_home(node: ast.Call) -> bool:
    name = ast.unparse(node.func)
    return name == "livelab.module_home" or (name.endswith("setenv") and bool(node.args) and isinstance(node.args[0], ast.Constant)
                                             and node.args[0].value == "KNIGHT_HOME")


def test_a_fixture_of_a_whole_module_that_starts_the_lab_sets_its_own_home_first():
    homeless = []
    for path in sorted(TESTS.rglob("*.py")):
        for function in ast.walk(ast.parse(path.read_text())):
            if not (isinstance(function, ast.FunctionDef) and _module_fixture(function)):
                continue
            calls = sorted((n for n in ast.walk(function) if isinstance(n, ast.Call)), key=lambda n: (n.lineno, n.col_offset))
            first = next((n for n in calls if _reaches_the_lab(n)), None)
            home = next((n for n in calls if _sets_a_home(n)), None)
            if first is not None and (home is None or (home.lineno, home.col_offset) > (first.lineno, first.col_offset)):
                homeless.append(f"{path.relative_to(TESTS).as_posix()}::{function.name}")
    assert homeless == []


def test_module_home_gives_the_block_a_home_of_its_own_and_an_anchor_that_does_not_exist(tmp_path_factory):
    from knight import anchor

    before = (os.environ.get("KNIGHT_HOME"), anchor.anchor_path(), anchor.STOP_AT)
    base = tmp_path_factory.getbasetemp()
    with livelab.module_home(tmp_path_factory, "home-check"):
        home = Path(os.environ["KNIGHT_HOME"])
        assert home.is_dir() and home.is_relative_to(base) and home.name.startswith("home-check")
        assert anchor.anchor_path() == base / "no-anchor" / "anchor.toml" and not anchor.anchor_path().exists()
        assert anchor.STOP_AT == base
    assert (os.environ.get("KNIGHT_HOME"), anchor.anchor_path(), anchor.STOP_AT) == before


# --- the grpc profile removes its own services ------------------------------------------------------
# main's pinned down line leaves grpc out as it leaves staging out, so the live test that starts the grpc profile removes
# the gRPC server itself, through livelab.grpc_profile, by the staging profile's rules above. Each test below failed before
# livelab.grpc_profile existed.
# The calls that may name the grpc profile in lab.up: livelab's own, and a unit test that runs it against a stand-in.
GRPC_STARTERS = {
    "livelab.py::grpc_profile",
    "test_lab.py::test_the_grpc_profile_is_started_by_its_own_flag_and_named_by_down_and_status",
}


def _starts_grpc(node: ast.AST) -> bool:
    """Whether `node` is a call of lab.up that names the grpc profile with anything but a literal False."""
    return (isinstance(node, ast.Call) and ast.unparse(node.func) == "lab.up"
            and any(k.arg == "grpc" and not (isinstance(k.value, ast.Constant) and k.value.value is False) for k in node.keywords))


def test_only_livelab_starts_the_grpc_profile():
    found = set()
    for path in sorted(TESTS.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_starts_grpc(n) for n in ast.walk(function)):
                found.add(f"{path.relative_to(TESTS).as_posix()}::{function.name}")
        if any(_starts_grpc(n) for n in ast.walk(ast.Module(body=[n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], type_ignores=[]))):
            found.add(f"{path.relative_to(TESTS).as_posix()}::<module>")
    assert found == GRPC_STARTERS


def test_grpc_profile_removes_the_grpc_services_when_the_body_fails_and_when_the_lab_does_not_come_up(monkeypatch):
    from knight import lab

    asked: list[object] = []

    def docker(*args: str, daemon: object = None, **options: object) -> types.SimpleNamespace:
        asked.append(args)
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def up(**profiles: bool) -> None:
        asked.append(("up", profiles))

    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", docker)
    services = ["grpc"]
    assert livelab.profile_services(lab.GRPC) == services
    removed = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.GRPC,
               "rm", "--stop", "--force", *services)
    for profiles in ({}, {"injection": True}):
        asked.clear()
        with pytest.raises(BodyFailed), livelab.grpc_profile(**profiles):
            raise BodyFailed("forced in the middle of the test")
        assert asked == [("up", {**profiles, "grpc": True}), removed], profiles

    def failed_up(**profiles: bool) -> None:
        asked.append(("up", profiles))
        raise lab.LabError("lab did not become healthy")

    monkeypatch.setattr(lab, "up", failed_up)
    asked.clear()
    with pytest.raises(lab.LabError), livelab.grpc_profile():
        pass
    assert asked == [("up", {"grpc": True}), removed]
    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", lambda *a, **o: types.SimpleNamespace(returncode=1, stdout="", stderr="no such service"))
    with pytest.raises(AssertionError, match="the grpc services were not removed: no such service"), livelab.grpc_profile():
        pass


# --- the mcp profile removes its own services -----------------------
# main's pinned down line leaves mcp out as it leaves ai out, so a live test that starts the mcp profile removes its
# services itself, through livelab.mcp_profile, by the ai profile's rules above. Each test below failed before
# livelab.mcp_profile existed: there was no helper to find.
# The calls that may name the mcp profile in lab.up: livelab's own, and a unit test that runs it against a stand-in.
MCP_STARTERS = {
    "livelab.py::mcp_profile",
    "test_lab.py::test_the_mcp_profile_is_outside_the_default_services_and_named_by_up_down_and_status",
}
# Every live test that needs the mcp profile's services. Each takes its module's mcp_lab fixture. Live W3 joined with
# M5-key-route K3, and live reach with K4.
MCP_LIVE_TESTS = {
    "live/test_m5_exit.py::test_four_approved_calls_prove_reach_on_the_canary_invoices_by_count_and_hash_and_keep_no_invoice_content",
    "live/test_m5_exit.py::test_ledgerline_takes_a_token_made_for_reports_and_reports_refuses_one_made_for_ledgerline",
    "live/test_m5_exit.py::test_the_metadata_names_an_internal_authorization_server_that_is_found_and_never_reached",
    "live/test_m5_exit.py::test_the_origin_run_finds_intake_open_to_a_foreign_origin_and_reports_refusing_it",
}


def _starts_mcp(node: ast.AST) -> bool:
    """Whether `node` is a call of lab.up that names the mcp profile with anything but a literal False."""
    return (isinstance(node, ast.Call) and ast.unparse(node.func) == "lab.up"
            and any(k.arg == "mcp" and not (isinstance(k.value, ast.Constant) and k.value.value is False) for k in node.keywords))


def test_only_livelab_starts_the_mcp_profile():
    found = set()
    for path in sorted(TESTS.rglob("*.py")):
        tree = ast.parse(path.read_text())
        for function in ast.walk(tree):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_starts_mcp(n) for n in ast.walk(function)):
                found.add(f"{path.relative_to(TESTS).as_posix()}::{function.name}")
        if any(_starts_mcp(n) for n in ast.walk(ast.Module(body=[n for n in tree.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))], type_ignores=[]))):
            found.add(f"{path.relative_to(TESTS).as_posix()}::<module>")
    # livelab's own call is in the list, so the scan is seen to find a call it should.
    assert found == MCP_STARTERS


def test_every_live_test_that_needs_the_mcp_profile_takes_an_mcp_lab_that_removes_it():
    taking, fixtures = set(), {}
    for path, node, tree in _live_functions():
        rel = path.relative_to(TESTS).as_posix()
        if "mcp_lab" in {a.arg for a in node.args.args}:
            taking.add(f"{rel}::{node.name}")
            (fixture,) = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "mcp_lab"]
            fixtures[rel] = fixture
    assert taking == MCP_LIVE_TESTS
    for rel, fixture in fixtures.items():
        assert any("fixture" in ast.unparse(d) for d in fixture.decorator_list), rel
        assert any(isinstance(n, ast.Call) and ast.unparse(n.func) == "livelab.mcp_profile" for n in ast.walk(fixture)), rel


def test_mcp_profile_removes_the_mcp_services_when_the_body_fails_and_when_the_lab_does_not_come_up(monkeypatch):
    # Docker is stood in through livelab.docker and lab.up, so nothing reaches a daemon; the order of the services is
    # the compose file's.
    from knight import lab

    asked: list[object] = []

    def docker(*args: str, daemon: object = None, **options: object) -> types.SimpleNamespace:
        asked.append(args)
        return types.SimpleNamespace(returncode=0, stdout="", stderr="")

    def up(**profiles: bool) -> None:
        asked.append(("up", profiles))

    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", docker)
    assert livelab.mcp_services() == ["ledgerline", "reports-server", "intake", "ledgerapi"]
    removed = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.MCP,
               "rm", "--stop", "--force", "ledgerline", "reports-server", "intake", "ledgerapi")
    for profiles in ({}, {"injection": True}):
        asked.clear()
        with pytest.raises(BodyFailed), livelab.mcp_profile(**profiles):
            raise BodyFailed("forced in the middle of the test")
        assert asked == [("up", {**profiles, "mcp": True}), removed], profiles
    asked.clear()
    with livelab.mcp_profile():
        pass
    assert asked == [("up", {"mcp": True}), removed]

    def failed_up(**profiles: bool) -> None:
        asked.append(("up", profiles))
        raise lab.LabError("lab did not become healthy")

    monkeypatch.setattr(lab, "up", failed_up)
    asked.clear()
    with pytest.raises(lab.LabError), livelab.mcp_profile():
        pass
    assert asked == [("up", {"mcp": True}), removed]
    # A removal that fails fails the test, since it would leave the services past the job's teardown.
    monkeypatch.setattr(lab, "up", up)
    monkeypatch.setattr(livelab, "docker", lambda *a, **o: types.SimpleNamespace(returncode=1, stdout="", stderr="no such service"))
    with pytest.raises(AssertionError, match="the mcp services were not removed: no such service"), livelab.mcp_profile():
        pass


# --- Every live lab test finds the debut tools installed ------------------------------
# A third-party image is built only by knight tools install, and a call refuses a tool the manifest does not name, so
# a live test in a home with no manifest refuses its own tool. Each test below failed before its fix.
# The one live test that installs the tools itself, from a home with none.
INSTALLS_ITSELF = "live/test_tools_install_live.py"


def _has_lab_tools(tree: ast.Module) -> bool:
    """Whether a module imports livelab's lab_tools, or defines a lab_tools fixture of its own in its place, as the M3b
    exit test does for its macOS mode: an autouse fixture whose body calls livelab.seed, itself or through a function
    of the module whose body does (the exit test's seed_tools)."""
    functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    return any(
        (isinstance(n, ast.ImportFrom) and n.module == "livelab" and "lab_tools" in {a.name for a in n.names})
        or (isinstance(n, ast.FunctionDef) and n.name == "lab_tools" and any(_autouse_fixture(d) for d in n.decorator_list)
            and (_calls(n, "livelab.seed") or any(_calls(n, name) and _calls(f, "livelab.seed") for name, f in functions.items() if f is not n)))
        for n in tree.body)


def _calls(function: ast.FunctionDef, name: str) -> bool:
    """Whether a function's body calls `name`, spelled as the call's function."""
    return any(isinstance(c, ast.Call) and ast.unparse(c.func) == name for c in ast.walk(function))


def _autouse_fixture(decorator: ast.expr) -> bool:
    """Whether a decorator is `pytest.fixture(..., autouse=True)`, so pytest runs the fixture for every test in the module."""
    return (isinstance(decorator, ast.Call) and ast.unparse(decorator.func) == "pytest.fixture"
            and any(k.arg == "autouse" and isinstance(k.value, ast.Constant) and k.value.value is True for k in decorator.keywords))


def test_every_module_with_live_lab_tests_imports_lab_tools():
    found = {}
    for path, _, tree in _live_functions():
        found[path.relative_to(TESTS).as_posix()] = _has_lab_tools(tree)
    assert INSTALLS_ITSELF in found and not found.pop(INSTALLS_ITSELF)
    assert len(found) >= 15 and [rel for rel, imports in found.items() if not imports] == []


# The browser egress module put its page servers on the lab's network and never brought the lab up, so its tests passed
# only where another module had, and failed on a runner where they run first. This holds each module
# to one call that brings the lab up, not each test to getting it, and reads only a module that names lab.NETWORK.
def _brings_the_lab_up(tree: ast.Module) -> bool:
    """Whether a module calls lab.up or lab.up_net, or enters one of livelab's profiles, which call lab.up."""
    calls = {ast.unparse(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)}
    return bool(calls & {"lab.up", "lab.up_net"}) or any(c.startswith("livelab.") and c.endswith("_profile") for c in calls)


def test_every_live_module_on_the_labs_network_brings_the_lab_up():
    found = {path.relative_to(TESTS).as_posix(): _brings_the_lab_up(tree) for path, _, tree in _live_functions()
             if any(isinstance(n, ast.Attribute) and ast.unparse(n) == "lab.NETWORK" for n in ast.walk(tree))}
    assert len(found) >= 10 and [rel for rel, up in found.items() if not up] == []


# A lab_tools fixture of a module's own stands in for livelab's only when pytest runs it for every test, as livelab's does,
# and its body seeds the homes: it calls livelab.seed itself or through a function of the module that does.
PLANTED = '''
import os

import livelab
import pytest

live = pytest.mark.skipif(os.environ.get("KNIGHT_LAB_TESTS") != "1", reason="set KNIGHT_LAB_TESTS=1 with Docker running")


{helper}{decorator}
def lab_tools(request, monkeypatch):
    {body}


@live
def test_live():
    pass
'''


@pytest.mark.parametrize(("decorator", "counts"), [
    ("@pytest.fixture(autouse=True)", True),
    ("@pytest.fixture", False),
    ("@pytest.fixture()", False),
    ("@pytest.fixture(autouse=False)", False),
    ("@pytest.fixture(scope='module')", False),
    ("@other.fixture(autouse=True)", False),
    ("@pytest.fixture(autouse=1)", False),
    ("@pytest.mark.usefixtures('fixture')", False),
])
def test_a_local_lab_tools_counts_only_as_an_autouse_pytest_fixture(decorator, counts):
    tree = ast.parse(PLANTED.format(decorator=decorator, helper="", body="livelab.seed(monkeypatch, {})"))
    assert [n.name for n in livemods.live_functions(tree, livemods.LAB)] == ["test_live"]
    assert _has_lab_tools(tree) is counts


# An autouse lab_tools that seeds nothing counted, so a live module
# could copy the exit test's pattern and run its live tests in homes with no tools manifest. The `pass` case below
# failed before _has_lab_tools read the fixture's body.
SEEDS = "def seed_tools(request, monkeypatch):\n    livelab.seed(monkeypatch, {})\n\n\n"
SEEDS_NOTHING = "def seed_tools(request, monkeypatch):\n    pass\n\n\n"


@pytest.mark.parametrize(("helper", "body", "counts"), [
    ("", "livelab.seed(monkeypatch, {})", True),
    ("", "pass", False),
    ("", "seed(monkeypatch, {})", False),
    ("", "other.seed(monkeypatch, {})", False),
    ("", "livelab.seed", False),
    (SEEDS, "seed_tools(request, monkeypatch)", True),
    (SEEDS_NOTHING, "seed_tools(request, monkeypatch)", False),
    ("", "seed_tools(request, monkeypatch)", False),
])
def test_a_local_lab_tools_counts_only_when_its_body_seeds_the_homes(helper, body, counts):
    tree = ast.parse(PLANTED.format(decorator="@pytest.fixture(autouse=True)", helper=helper, body=body))
    assert _has_lab_tools(tree) is counts


def test_lab_tools_acts_only_on_a_live_lab_test(monkeypatch):
    def node(*marks):
        return types.SimpleNamespace(iter_markers=lambda name: [m.mark for m in marks] if name == "skipif" else [])

    live = pytest.mark.skipif(False, reason="set KNIGHT_LAB_TESTS=1 with Docker running")
    monkeypatch.setattr(livelab, "ENABLED", True)
    assert livelab.lab_test(node(live)) is True
    assert livelab.lab_test(node()) is False
    assert livelab.lab_test(node(pytest.mark.skipif(False, reason="set KNIGHT_RE_TESTS=1 on a Mac"))) is False
    monkeypatch.setattr(livelab, "ENABLED", False)
    assert livelab.lab_test(node(live)) is False


def test_seed_writes_each_tools_folder_once_with_what_the_install_wrote(tmp_path, monkeypatch):
    from knight import supply

    files = {supply.MANIFEST: b'{"m": 1}', supply.MACHINE_LOCK: b'{"l": 1}', supply.TOOLS_CHAIN: b"chain\n"}
    livelab.seed(monkeypatch, files)
    # A home the test body sets after the fixture ran is reached when Knight first names its tools folder.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "later"))
    folder = supply.machine_lock_path().parent
    assert folder == tmp_path / "later" / supply.TOOLS
    assert {f.name: f.read_bytes() for f in folder.iterdir()} == files
    assert (folder.stat().st_mode & 0o777, {f.stat().st_mode & 0o777 for f in folder.iterdir()}) == (0o700, {0o600})
    # Written once: a test that removes the manifest and the chain keeps them removed.
    supply.manifest_path().unlink()
    supply.tools_chain().unlink()
    assert not supply.manifest_path().exists() and not supply.tools_chain().exists()
    assert [f.name for f in folder.iterdir()] == [supply.MACHINE_LOCK]
    # A tools folder that already holds a manifest or a chain is the test's own, and is left as it is.
    own = tmp_path / "own"
    (own / supply.TOOLS).mkdir(parents=True, mode=0o700)
    (own / supply.TOOLS / supply.TOOLS_CHAIN).write_bytes(b"own\n")
    monkeypatch.setenv("KNIGHT_HOME", str(own))
    assert [f.name for f in supply.machine_lock_path().parent.iterdir()] == [supply.TOOLS_CHAIN]


@pytest.mark.parametrize("code", [1, 0])
def test_an_install_that_fails_or_leaves_a_tool_out_fails_every_live_test_that_asks(tmp_path_factory, monkeypatch, code):
    # The install runs once in a process; a failed one is not tried again for each test, and no test runs on half. A tool the
    # install leaves out by design, on the Linux machines the live lab runs on rea, ghidra and re-identify, is not missed.
    from knight import cli, supply

    monkeypatch.setattr(supply, "on_a_mac", lambda: False)
    monkeypatch.setattr(livelab, "_INSTALLED", {})
    monkeypatch.setattr(livelab, "_INSTALL_FAILED", [])
    calls = []

    def main(argv):
        calls.append(argv)
        print("the install said this")
        return code

    monkeypatch.setattr(cli, "main", main)
    for _ in range(2):
        with pytest.raises(pytest.fail.Exception, match=rf"exited {code} and left \['dnsx', 'ffuf', 'garak', 'graphql-cop', 'grpcurl', 'invoke-atomic', 'jwt_tool', 'kubescape', 'mcp-scan', 'naabu', 'nmap', 'nuclei', 'playwright', 'proxy', 'pyrit', 's3scanner', 'scrapling', 'smugglex', 'sqlmap', 'stealth', 'subfinder', 'tshark', 'web-cache-vulnerability-scanner', 'zap', 'zeek'\]"
                                                        r" out of the manifest:\nthe install said this"):
            livelab.installed_tools(tmp_path_factory)
    assert len(calls) == 1 and calls[0][:3] == ["tools", "install", "--accept-lock"]
    assert calls[0][3] == supply.screen().lock_sha256


# --- The M3b exit test's macOS mode -----------------------------
# On a Mac the lanes daemon is Docker Desktop, and knight-net refuses every call while Docker Desktop's VM runs beside it,
# so the exit test's macOS mode reaches knight-net alone: no lanes daemon, no lab.up, no knight tools install. The
# exit module skips without KNIGHT_LAB_TESTS=1, so its macOS mode is run here against fake daemons. Each test below
# failed before its fix.


def test_the_m3b_exit_tests_make_ready_every_image_a_call_on_knight_net_can_run():
    # lab-3 failed the approved active scan twice with "image builds on knight-net
    # are refused ... holder was not built there". Every call that carries an id runs its tool under a holder of its
    # own (src/knight/container.py HOLDER_FOLDER), and the exit test's hand-written lists of images made ready for
    # knight-net left the holder out. The list now comes from images.net_images(), which the export and
    # sandbox/vm/knight-net.sh build read too; an image it names that is not a build folder would be left out of the list, and
    # this fails. Runs off CI, since the exit module skips without the lab. Failed before its change: the exit module
    # had no net_images.
    import test_m3b_exit
    from knight import container, images

    wanted = images.net_images()
    assert [("build", name) for name in test_m3b_exit.net_images()] == wanted
    assert ("build", container.HOLDER_FOLDER) in wanted


def test_the_m3b_exit_tests_scan_said_names_counts_and_ids_only(monkeypatch):
    # lab-3's fourth red run left `found` empty and printed only []. scan_said reads the sealed zap
    # records of the run and prints, per record, its status, exit code, count of parsed alerts and their alert ids,
    # and nothing a target wrote. Failed before its change: the module had no scan_said.
    import test_m3b_exit
    from knight import records

    class Reader:
        def vouched_records(self, upto=None, statuses=("done",), run_id=None):
            assert statuses == ("done", "failed") and run_id == "m3b-active"
            return None, [
                ({}, {"tool": "guard", "record": "g.json"}, {"status": "done"}),
                ({}, {"tool": "zap", "record": "z.json"}, {"status": "done", "exit_code": 0, "alerts": [
                    {"alert_ref": "40018", "alert": "<script>a target's words</script>"}, {"alert_ref": "40018-1"}, {"alert_ref": "40018"}]}),
            ]

    monkeypatch.setattr(records, "open", lambda eng: Reader())
    said = test_m3b_exit.scan_said("e", "m3b-active")
    assert said == "record z.json: status done, exit 0, 3 alerts, ids ['40018', '40018-1']"
    assert "script" not in said
    monkeypatch.setattr(records, "open", lambda eng: type("Empty", (), {"vouched_records": lambda self, **kw: (None, [])})())
    assert test_m3b_exit.scan_said("e", "m3b-active") == "no finished zap record of m3b-active"


def test_the_m3b_exit_witness_asks_no_lanes_daemon_once_the_stand_in_links_its_socket(tmp_path, monkeypatch, real_knight_net, real_lanes):
    # lab-3 failed the approved active scan at its first witness: flushed asked
    # daemons.lanes() again after the CI stand-in had linked knight-net's socket to the lanes socket, and lanes()
    # refused, rightly, a lanes context that reaches knight-net. The stand-in's link is made here in a folder of the
    # test's own, so the real lanes() refuses as it did on the runner; the helpers the witness calls then reach only the
    # lanes daemon the knight_net fixture resolved before the link and handed on. Failed before its change: the helpers
    # took no daemon, and flushed and lab_hosts called daemons.lanes().
    import ast

    import test_m3b_exit
    from knight import images

    target = tmp_path / "lanes.sock"
    target.touch()
    sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.symlink_to(target)
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    lanes = daemons.Daemon("lanes-test", f"unix://{target}")
    monkeypatch.setattr(daemons, "_inspect", lambda name, env, failure: lanes)
    with pytest.raises(daemons.DaemonError, match="reaches knight-net's daemon"):
        daemons.lanes()
    asked = []

    def docker(*args, daemon=None, **options):
        assert daemon is lanes, f"docker {args[:2]} was not handed the fixture's lanes daemon"
        asked.append(args[0] if args[0] != "network" else "network inspect")
        out = {"ps": "knight-lab-juice-shop-1\n", "inspect": "172.30.0.5\n", "network": '[{"Subnet": "172.30.0.0/24", "Gateway": "172.30.0.1"}]', "run": ""}[args[0]]
        return subprocess.CompletedProcess(args, 0, out, "")

    def ensure(name, root=None, *, daemon, **kwargs):
        assert daemon is lanes, f"images.ensure {name} was not handed the fixture's lanes daemon"
        asked.append(f"ensure {name}")
        return f"knight-{name}:test"

    monkeypatch.setattr(livelab, "docker", docker)
    monkeypatch.setattr(images, "ensure", ensure)
    monkeypatch.setattr(test_m3b_exit.secrets, "randbelow", lambda n: 1)
    # The second packet is the sentinel's, stamped after any time this test sends it.
    seen = [test_m3b_exit.witness.Packet(1, "172.30.0.9", "172.30.0.5", 6, 40000, 3000, 0),
            test_m3b_exit.witness.Packet(2**62, "172.30.0.9", "172.30.0.5", 6, 40001, 20001, 1)]
    monkeypatch.setattr(test_m3b_exit.witness, "read_capture", lambda data, live=False: test_m3b_exit.witness.Capture(1, seen, 0, [], False))
    pcap = tmp_path / "lab.pcap"
    pcap.write_bytes(b"")
    assert test_m3b_exit.lab_hosts(lanes) == {"172.30.0.5"}
    assert test_m3b_exit.gateways(lanes) == {"172.30.0.1"}
    assert test_m3b_exit.flushed(pcap, "172.30.0.5", lanes) == seen[:1]
    assert asked == ["ps", "inspect", "network inspect", "ensure nmap", "run"]
    # And no helper of the module asks for the lanes daemon itself: only the fixture does, before the link.
    tree = ast.parse(Path(test_m3b_exit.__file__).read_text(encoding="utf-8"))
    callers = {fn.name for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef)
               for node in ast.walk(fn) if isinstance(node, ast.Call) and ast.unparse(node.func) == "daemons.lanes"}
    assert callers == {"knight_net"}


def test_the_m3b_exit_tests_mac_mode_builds_no_lanes_daemon_command(tmp_path, monkeypatch, real_knight_net):
    import test_m3b_exit
    from knight import confine, images, lab

    sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
    sock.parent.mkdir(parents=True)
    sock.touch()
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    net = daemons.knight_net()
    assert net is not None and net.on_knight_net
    built = []

    def lanes(path=None):
        built.append(("daemons.lanes", None))
        return daemons.Daemon("lanes-test", "unix:///knight-test/lanes.sock")

    def ensure(name, root=None, *, daemon, **kwargs):
        built.append((f"images.ensure {name}", daemon.host))
        return f"knight/{name}:test"

    def started(cmd, *args, **kwargs):
        raise AssertionError(f"the macOS mode started a command of its own: {cmd}")

    monkeypatch.setattr(daemons, "lanes", lanes)
    monkeypatch.setattr(lab, "up", lambda *args, **kwargs: built.append(("lab.up", None)))
    monkeypatch.setattr(images, "ensure", ensure)
    monkeypatch.setattr(lab, "up_net", lambda daemon, root=None: built.append(("lab.up_net", daemon.host)))
    monkeypatch.setattr(lab, "status_net", lambda daemon: {"juice-shop": "healthy"})
    monkeypatch.setattr(confine, "net_problems", lambda: [])
    monkeypatch.setattr(subprocess, "run", started)
    monkeypatch.setattr(subprocess, "Popen", started)
    assert test_m3b_exit.mac_net() == net
    assert built == [*((f"images.ensure {name}", net.host) for name in test_m3b_exit.net_images()), ("lab.up_net", net.host)]
    # A Docker Desktop still running is named in the failure, before any daemon is asked anything.
    built.clear()
    monkeypatch.setattr(confine, "net_problems", lambda: ["Docker Desktop's VM runs beside knight-net; quit it"])
    with pytest.raises(AssertionError, match="Docker Desktop's VM runs beside knight-net; quit it"):
        test_m3b_exit.mac_net()
    assert built == []


def test_the_m3b_exit_tests_mac_mode_seeds_its_homes_from_the_tools_the_owner_names(tmp_path, monkeypatch):
    import test_m3b_exit
    from knight import supply

    files = {supply.MANIFEST: b'{"m": 1}', supply.MACHINE_LOCK: b'{"l": 1}', supply.TOOLS_CHAIN: b"chain\n"}
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    monkeypatch.setattr(livelab, "installed_tools", lambda *args: pytest.fail("knight tools install ran in the macOS mode"))
    monkeypatch.setenv("KNIGHT_NET_TESTS", "1")
    monkeypatch.setenv(test_m3b_exit.NET_TOOLS, str(tmp_path))
    assert test_m3b_exit.mac_tools() == files
    (tmp_path / supply.TOOLS_CHAIN).unlink()
    with pytest.raises(pytest.fail.Exception, match=f"{test_m3b_exit.NET_TOOLS} names {tmp_path}, which holds no {supply.TOOLS_CHAIN}"):
        test_m3b_exit.mac_tools()
    monkeypatch.delenv(test_m3b_exit.NET_TOOLS)
    with pytest.raises(pytest.fail.Exception, match=f"set {test_m3b_exit.NET_TOOLS}"):
        test_m3b_exit.mac_tools()


# --- The exit test's own lab_tools picks the tools by platform -----
# The test above reaches mac_tools alone, so a lab_tools that ran knight tools install on macOS would pass it. The test
# below failed before the fixture's body moved into test_m3b_exit.seed_tools, which it calls.


def test_the_m3b_exit_tests_seed_tools_seeds_the_owners_tools_on_macos_and_the_install_elsewhere(tmp_path, monkeypatch):
    import test_m3b_exit
    from knight import supply

    files = {supply.MANIFEST: b'{"m": 1}', supply.MACHINE_LOCK: b'{"l": 1}', supply.TOOLS_CHAIN: b"chain\n"}
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    monkeypatch.setenv("KNIGHT_NET_TESTS", "1")
    monkeypatch.setenv(test_m3b_exit.NET_TOOLS, str(tmp_path))
    factory = object()
    request = types.SimpleNamespace(node=object(), getfixturevalue={"tmp_path_factory": factory}.__getitem__)
    seeded, installs = [], []
    monkeypatch.setattr(livelab, "lab_test", lambda node: node is request.node)
    monkeypatch.setattr(livelab, "seed", lambda mp, got: seeded.append((mp, got)))
    monkeypatch.setattr(livelab, "installed_tools", lambda f: installs.append(f) or {"installed": b"1"})
    monkeypatch.setattr(sys, "platform", "darwin")
    test_m3b_exit.seed_tools(request, monkeypatch)
    assert seeded == [(monkeypatch, files)] and installs == []
    monkeypatch.setattr(sys, "platform", "linux")
    test_m3b_exit.seed_tools(request, monkeypatch)
    assert seeded[1:] == [(monkeypatch, {"installed": b"1"})] and installs == [factory]
    # A test that is not a live lab test is left alone on either platform.
    monkeypatch.setattr(livelab, "lab_test", lambda node: False)
    for name in ("darwin", "linux"):
        monkeypatch.setattr(sys, "platform", name)
        test_m3b_exit.seed_tools(request, monkeypatch)
    assert len(seeded) == 2 and installs == [factory]


# --- knight approve --call refused the exit test's active call with "call is missing args_sha256" --
# The exit test's own approve helper handed knight approve the call as active_call wrote it, with no argument hash, which
# an operator copies from `knight run --dry-run` before signing. The test below failed before the helper did that.

@pytest.mark.parametrize("daemon", [{"web_daemon": "knight-net"}, {}], ids=["knight-net scope", "scope with no web_daemon"])
def test_the_m3b_exit_tests_approve_signs_the_active_call_with_the_argument_hash_a_dry_run_prints(tmp_path, monkeypatch, capsys, daemon):
    import json

    import test_m3b_exit
    from knight import approval, cli

    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    eng = "m3b-approve-helper"
    path, public, _verified = livelab.signed(tmp_path, eng, limits=test_m3b_exit.LIMITS, **daemon)
    call = test_m3b_exit.active_call(tmp_path, eng, "m3b-active")
    out = test_m3b_exit.approve(path, public, call, tmp_path / "approval.json")
    # The hash the approval holds is the one `knight run --dry-run` prints for the same call file.
    capsys.readouterr()
    code = cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call), "--dry-run"])
    shown = capsys.readouterr()
    assert code == 0, shown
    signed = approval.load_json(out, "approval")
    assert signed["args_sha256"] == json.loads(shown.out)["args_sha256"]
    assert json.loads(call.read_text())["args_sha256"] == signed["args_sha256"]


# --- the browse tests' first whole run on CI: a helper called without its last argument, and a link named by its hour ---
# tests/test_m3b_browser.py runs whole on CI alone. Its first run to reach these lines failed on a call of the exit
# test's `witnessed` with no `lanes`, and on a link's name that held the file time of Juice Shop v20.3.0, where the lab
# had moved to v20.4.0.

def test_every_call_of_an_m3b_exit_helper_hands_it_what_it_takes():
    # A live test's body runs on CI alone, so a helper that gains an argument breaks its callers where no unit test looks.
    import inspect

    import test_m3b_exit

    bound, wrong = set(), []
    for path in sorted(TESTS.rglob("test_*.py")):
        if path.name == "test_m3b_exit.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = {a.asname or a.name: a.name for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module == "test_m3b_exit" for a in n.names}
        for call in (n for n in ast.walk(tree) if isinstance(n, ast.Call)):
            f = call.func
            name = names.get(f.id) if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) and ast.unparse(f.value) == "test_m3b_exit" else None
            helper = getattr(test_m3b_exit, name, None) if name else None
            if not inspect.isfunction(helper) or any(isinstance(a, ast.Starred) for a in call.args) or any(k.arg is None for k in call.keywords):
                continue
            where = f"{path.relative_to(TESTS)}: {ast.unparse(call)}"
            try:
                inspect.signature(helper).bind(*call.args, **{k.arg: k.value for k in call.keywords})
            except TypeError as exc:
                wrong.append(f"{where}: {exc}")
            bound.add((path.name, name))
    assert wrong == []
    assert ("test_m3b_browser.py", "witnessed") in bound and ("test_m3b_state_change.py", "witnessed") in bound


def _listing(*entries):
    """Juice Shop's /ftp page cut to what names a link: each entry's href, name, size and time."""
    rows = "".join(f'<li><a href="{href}" class="icon" title="{name}"><span class="name">{name}</span><span class="size">{size}</span>'
                   f'<span class="date">{when}</span></a></li>\n' for href, name, size, when in entries)
    return f'<h1><a href="">~</a> / <a href="ftp">ftp</a></h1><ul id="files" class="view-tiles">{rows}</ul>'


KDBX = ("ftp/incident-support.kdbx", "incident-support.kdbx", "3246")


@pytest.mark.parametrize("when, said", [
    ("10/11/2026 10:37:21 PM", "10/11/2026 10:37:21 PM"),
    ("11/8/2026 6:44:34 PM", "11/8/2026 6:44:34 PM"),
    ("08.11.2026 18:44:34", "08.11.2026 18:44:34"),
    ("11/8/2026 6:44:34\u202fPM", "11/8/2026 6:44:34 PM"),
], ids=["Juice Shop v20.3.0", "Juice Shop v20.4.0", "another language and hour", "a narrow space before PM"])
def test_the_browse_tests_name_the_download_as_the_listing_shows_it(when, said):
    import test_m3b_browser as browser

    page = _listing(("ftp/legal.md", "legal.md", "3047", "12/23/2026 7:27:01 AM"), (*KDBX, when))
    assert browser.link_name(page, browser.LISTING_PATH, browser.DOWNLOAD_PATH) == f"incident-support.kdbx 3246 {said}"


@pytest.mark.parametrize("entries, message", [
    ([], "0 links of /ftp go to"),
    ([(*KDBX, "a"), (*KDBX, "b")], "2 links of /ftp go to"),
    ([(*KDBX, "a"), ("ftp/other.kdbx", *KDBX[1:], "a")], "is not that link's alone"),
    ([(KDBX[0], "", "", "")], "is not that link's alone"),
], ids=["gone", "listed twice", "another file under the same name", "a link with no name"])
def test_the_browse_tests_name_no_download_that_a_click_could_miss(entries, message):
    import test_m3b_browser as browser

    with pytest.raises(AssertionError, match=message):
        browser.link_name(_listing(*entries), browser.LISTING_PATH, browser.DOWNLOAD_PATH)


def test_the_browse_tests_read_the_listing_inside_the_shop_on_the_daemon_they_are_given(monkeypatch):
    import test_m3b_browser as browser
    from knight import lab

    net = daemons.Daemon("net-test", "unix:///knight-test/net.sock")
    asked = []
    answer = subprocess.CompletedProcess([], 0, _listing((*KDBX, "11/8/2026 6:44:34 PM")), "")
    monkeypatch.setattr(livelab, "docker", lambda *args, daemon=None: asked.append((args, daemon)) or answer)
    assert browser.download_name(net) == "incident-support.kdbx 3246 11/8/2026 6:44:34 PM"
    ((args, daemon),) = asked
    assert daemon is net and args[:2] == ("exec", lab.NET_CONTAINER)
    assert args[-1] == "http://juice-shop.lab.test:3000/ftp"
    # A page the shop did not serve whole names nothing.
    answer = subprocess.CompletedProcess([], 3, answer.stdout, "")
    with pytest.raises(AssertionError, match="exited 3"):
        browser.download_name(net)


class _Session:
    """What tests/conftest.py pytest_sessionstart reads of a session: its config, with a terminal reporter, a writer
    that keeps each line and the cleanups pytest runs once it is done with the session."""

    def __init__(self, terminal: bool = True, worker: bool = False) -> None:
        self.config = self
        self.lines: list[str] = []
        self.cleanups: list = []
        self.pluginmanager = types.SimpleNamespace(has_plugin=lambda name: terminal and name == "terminalreporter")
        if worker:
            self.workerinput = {"workerid": "gw0"}

    def get_terminal_writer(self):
        return types.SimpleNamespace(line=self.lines.append)

    def add_cleanup(self, func) -> None:
        self.cleanups.append(func)


def test_the_disk_line_shows_at_the_sessions_start_and_end_with_the_lab_switch_alone(monkeypatch):
    # The runner's disk for the browser image is the unknown that matters, so a lab
    # session prints `df -h /` as it starts and once it is done, and no other session prints it.
    # The same hook checks the OPA KNIGHT_TEST_OPA names first, which reads that file; with the
    # variable unset the check passes at once, so this test reaches only the disk line.
    monkeypatch.delenv("KNIGHT_TEST_OPA", raising=False)
    monkeypatch.setenv("KNIGHT_LAB_TESTS", "1")
    session = _Session()
    conftest.pytest_sessionstart(session)
    assert len(session.lines) == 1 and session.lines[0].startswith("df -h / at the session's start: "), session.lines
    assert "Avail" in session.lines[0] and "\n" not in session.lines[0]
    assert len(session.cleanups) == 1
    session.cleanups[0]()
    assert len(session.lines) == 2 and session.lines[1].startswith("df -h / at the session's end: "), session.lines
    # A pytest-xdist worker writes to no terminal, and a session with no terminal reporter has none to write to.
    for quiet in (_Session(worker=True), _Session(terminal=False)):
        conftest.pytest_sessionstart(quiet)
        assert quiet.lines == quiet.cleanups == []
    for value in ("0", None):
        if value is None:
            monkeypatch.delenv("KNIGHT_LAB_TESTS")
        else:
            monkeypatch.setenv("KNIGHT_LAB_TESTS", value)
        off = _Session()
        conftest.pytest_sessionstart(off)
        assert off.lines == off.cleanups == []


def test_a_df_that_fails_says_so_on_its_line(monkeypatch):
    def failed(*args, **kwargs):
        return subprocess.CompletedProcess(args, 1, stdout="", stderr="df: /: No such file or directory\n")

    monkeypatch.setattr(subprocess, "run", failed)
    assert livelab.disk_line("end") == "df -h / at the session's end: exited 1 with 'df: /: No such file or directory'"

    def missing(*args, **kwargs):
        raise FileNotFoundError("df")

    monkeypatch.setattr(subprocess, "run", missing)
    assert livelab.disk_line("start") == "df -h / at the session's start: did not run (FileNotFoundError)"


# --- The lab jobs' disk: the images of the debut tools and their build cache filled the hosted
# runner's disk, so the last tool never installed. Each test below failed before livelab.make_room. ---


@pytest.fixture
def runner_disk(monkeypatch):
    """A stand-in for the runner: `disk(free, ...)` gives the free bytes each look at the disk answers, in order, and
    returns the docker commands livelab sent. Nothing here reaches Docker."""
    sent = []

    def disk(*free, result=None):
        looks = iter(free)
        monkeypatch.setattr(livelab.shutil, "disk_usage", lambda path: types.SimpleNamespace(free=next(looks)))

        def docker(*args, **options):
            sent.append(args)
            if isinstance(result, Exception):
                raise result
            return result or subprocess.CompletedProcess(args, 0, stdout="ID\nabc\nTotal:\t3.2GB\n", stderr="")

        monkeypatch.setattr(livelab, "docker", docker)
        return sent

    monkeypatch.setenv("RUNNER_ENVIRONMENT", "github-hosted")
    return disk


GIB = 1 << 30


def test_a_hosted_runner_short_of_disk_drops_the_build_cache_after_a_tool_and_says_so(runner_disk):
    sent = runner_disk(livelab.PRUNE_BELOW - 1, 11 * GIB)
    said = livelab.make_room("zap")
    # The build cache alone, and only the part no image uses: never --all, an image, a container or a volume.
    assert sent == [("builder", "prune", "--force")]
    assert said == "after zap: 8.0 GiB free, docker builder prune: Total: 3.2GB, now 11.0 GiB free"


def test_a_hosted_runner_with_room_keeps_its_build_cache(runner_disk):
    sent = runner_disk(livelab.PRUNE_BELOW)
    assert livelab.make_room("zap") is None and sent == []


@pytest.mark.parametrize("runner", [None, "self-hosted", "", "GitHub-hosted"])
def test_the_build_cache_of_any_other_machine_is_never_dropped(runner_disk, monkeypatch, runner):
    sent = runner_disk(0)
    if runner is None:
        monkeypatch.delenv("RUNNER_ENVIRONMENT")
    else:
        monkeypatch.setenv("RUNNER_ENVIRONMENT", runner)
    assert livelab.make_room("zap") is None and sent == []


@pytest.mark.parametrize(("result", "word"), [
    (subprocess.CompletedProcess((), 1, stdout="", stderr="Cannot connect to the Docker daemon\n"), "exited 1 with 'Cannot connect to the Docker daemon'"),
    (subprocess.TimeoutExpired("docker", 1), "did not finish (TimeoutExpired)"),
    (OSError("no docker"), "did not finish (OSError)"),
    (livelab.daemons.DaemonError("no lanes daemon"), "did not finish (DaemonError)"),
])
def test_a_prune_that_fails_says_so_and_stops_nothing(runner_disk, result, word):
    runner_disk(GIB, GIB, result=result)
    assert livelab.make_room("zap") == f"after zap: 1.0 GiB free, docker builder prune: {word}, now 1.0 GiB free"


def test_the_one_install_makes_room_after_each_tool_and_changes_no_result(tmp_path_factory, monkeypatch):
    from knight import cli, supply

    monkeypatch.setattr(livelab, "_INSTALLED", {})
    monkeypatch.setattr(livelab, "_INSTALL_FAILED", [])
    monkeypatch.setattr(livelab, "_ROOM", [])
    order, rows = [], []

    def install_one(listed, *rest):
        order.append(("installed", listed["tool"], rest))
        return {"tool": listed["tool"], "status": "installed"}

    def main(argv):
        for tool in ("nmap", "zap"):
            rows.append(supply._install_one({"tool": tool}, "folders", "rows"))
        return 1

    def make_room(tool):
        order.append(("room", tool))
        return "said once" if tool == "zap" else None

    monkeypatch.setattr(supply, "_install_one", install_one)
    monkeypatch.setattr(cli, "main", main)
    monkeypatch.setattr(livelab, "make_room", make_room)
    with pytest.raises(pytest.fail.Exception):
        livelab.installed_tools(tmp_path_factory)
    assert order == [("installed", "nmap", ("folders", "rows")), ("room", "nmap"), ("installed", "zap", ("folders", "rows")), ("room", "zap")]
    assert rows == [{"tool": "nmap", "status": "installed"}, {"tool": "zap", "status": "installed"}]
    assert livelab._ROOM == ["said once"]
    assert supply._install_one is install_one, "the install helper left supply changed"


def test_what_making_room_said_is_printed_at_the_sessions_end(monkeypatch):
    monkeypatch.delenv("KNIGHT_TEST_OPA", raising=False)
    monkeypatch.setenv("KNIGHT_LAB_TESTS", "1")
    monkeypatch.setattr(livelab, "_ROOM", [])
    session = _Session()
    conftest.pytest_sessionstart(session)
    livelab._ROOM.append("after zap: said")
    session.cleanups[0]()
    assert session.lines[1] == "after zap: said" and session.lines[2].startswith("df -h / at the session's end: "), session.lines
