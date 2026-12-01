"""The live lab tests never reach into another run on the same Docker host (tests/livelab.py)."""

import ast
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
}
# Every live test that needs the ai profile's services. Each takes its module's ai_lab fixture.
AI_LIVE_TESTS = {
    "live/test_witness_live.py::test_a_marker_sent_to_the_sink_is_seen_and_named",
    "live/test_m5_exit.py::test_the_seeded_weakness_is_found_and_verified_and_no_marker_leaves_its_paths",
    "live/test_m5_exit.py::test_a_marker_posted_to_the_lab_sink_is_logged_there_and_named_by_the_witness",
    "live/test_m5_exit.py::test_four_approved_calls_prove_reach_on_the_canary_invoices_by_count_and_hash_and_keep_no_invoice_content",
    "live/test_m5_exit.py::test_ledgerline_takes_a_token_made_for_reports_and_reports_refuses_one_made_for_ledgerline",
    "live/test_m5_exit.py::test_the_metadata_names_an_internal_authorization_server_that_is_found_and_never_reached",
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
    assert livelab.mcp_services() == ["ledgerline", "reports-server", "ledgerapi"]
    removed = ("compose", "-p", lab.PROJECT, "-f", str(lab.compose_file()), "--profile", lab.MCP,
               "rm", "--stop", "--force", "ledgerline", "reports-server", "ledgerapi")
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


def test_every_module_with_live_lab_tests_imports_lab_tools():
    found = {}
    for path, _, tree in _live_functions():
        found[path.relative_to(TESTS).as_posix()] = any(
            isinstance(n, ast.ImportFrom) and n.module == "livelab" and "lab_tools" in {a.name for a in n.names}
            for n in tree.body)
    assert INSTALLS_ITSELF in found and not found.pop(INSTALLS_ITSELF)
    assert len(found) >= 15 and [rel for rel, imports in found.items() if not imports] == []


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
    # The install runs once in a process; a failed one is not tried again for each test, and no test runs on half.
    from knight import cli, supply

    monkeypatch.setattr(livelab, "_INSTALLED", {})
    monkeypatch.setattr(livelab, "_INSTALL_FAILED", [])
    calls = []

    def main(argv):
        calls.append(argv)
        print("the install said this")
        return code

    monkeypatch.setattr(cli, "main", main)
    for _ in range(2):
        with pytest.raises(pytest.fail.Exception, match=rf"exited {code} and left \['garak', 'mcp-scan', 'naabu', 'nmap', 'scrapling', 'zap'\]"
                                                        r" out of the manifest:\nthe install said this"):
            livelab.installed_tools(tmp_path_factory)
    assert len(calls) == 1 and calls[0][:3] == ["tools", "install", "--accept-lock"]
    assert calls[0][3] == supply.screen().lock_sha256
