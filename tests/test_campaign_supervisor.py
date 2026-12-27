"""The campaign loop's supervisor rule (the campaign loop plan).

The supervisor reads no text a target wrote: importing it loads the chain, the failure classes, the scope verifier
and the standard library, and no parser, plan, findings, verifier, dispatch, run, evidence or model module. It
starts each child with a fixed argument list, a fixed environment and no shell, and holds no approval or batch code.
"""

import ast
import errno
import io
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import childenv
import fdlist

from knight import campaign, cli, dispatch, paths, run
from test_decision import home, keys, signed  # noqa: F401 - fixtures

ROOT = Path(__file__).resolve().parents[1]


def test_importing_campaign_loads_no_parser_evidence_reader_or_model_module(tmp_path):
    code = ("import sys; before = sorted(m for m in sys.modules if m.startswith('knight')); import knight.campaign; "
            "print(before); print(sorted(m for m in sys.modules if m.startswith('knight') and m not in before))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True, cwd=ROOT, env=childenv.child_env(tmp_path / "home"))
    shim, added = out.stdout.splitlines()
    assert shim == str(["knight", "knight.anchor", "knight.mode", "knight.passkey", "knight.paths"])
    loaded = ast.literal_eval(added)
    # The notebook's slots are sealed by knight.records under the engagement's key, and a note's bytes are kept in
    # a call's sealed stream, so the loop's supervisor loads no module that opens either and never reads a note.
    assert not [m for m in loaded if m in ("knight.records", "knight.evidence", "knight.keystore", "knight.reader", "knight.modelshim")]
    assert added == str(["knight.addresses", "knight.audit", "knight.campaign", "knight.failure", "knight.naming", "knight.scope"])
    # The model reserve and the plants in place are read by copied kinds and words, so neither the model
    # modules, the steering rules nor the graph they come from is loaded.
    assert not [m for m in loaded if m in ("knight.consult", "knight.modelpipe", "knight.graph") or m == "knight.rules" or m.startswith("knight.rules.")]


FORBIDDEN = {"approval", "batch", "approvals", "decide", "keystore", "records", "evidence", "plan", "run", "dispatch", "verifier", "findings", "parse", "parsers"}
# The options of today's commands that hand a run signed approvals or a batch, each as argparse would take a prefix of it.
SIGNED_OPTIONS = ("--approvals", "--approval", "--batch")


def imported_names(tree):
    """Every module name and every imported name, each dotted part on its own: `from knight.approval import x` gives
    knight, approval and x; `import knight.batch` gives knight and batch."""
    found = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom):
            found |= set((n.module or "").split(".")) | {part for a in n.names for part in a.name.split(".")}
        elif isinstance(n, ast.Import):
            found |= {part for a in n.names for part in a.name.split(".")}
    return found


def signed_words(tree):
    words = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
    return {w for w in words if w in ("approve", "batch") or (len(w) > 3 and any(option.startswith(w) for option in SIGNED_OPTIONS))}


def test_campaign_holds_no_approval_or_batch_code():
    tree = ast.parse((ROOT / "src" / "knight" / "campaign.py").read_text())
    assert not imported_names(tree) & FORBIDDEN
    assert not signed_words(tree)


def test_the_approval_check_sees_a_module_import_a_dotted_import_and_an_abbreviated_option():
    for source in ("from knight.approval import load", "import knight.batch", "from knight import keystore as k", "from .records import read"):
        assert imported_names(ast.parse(source)) & FORBIDDEN, source
    for source in ("argv = ['--appro', 'x']", "argv = ['--bat']", "argv = ['--approvals']", "word = 'approve'"):
        assert signed_words(ast.parse(source)), source
    assert not signed_words(ast.parse("argv = ['--workers', '--per-target', '--json', '--']"))


def test_no_evidence_key_is_unwrapped_and_no_evidence_reader_loaded_after_a_whole_loop(tmp_path):
    # A whole loop in a child Python of its own, with stand-in children that write what the real ones write: what the
    # supervisor imported by the end of it is read from that child's sys.modules.
    from test_decision import signed

    from knight import scope

    home = tmp_path / "home"
    home.mkdir()
    (home / "knight.toml").write_text('[evidence]\ncustody = "file"\n', encoding="utf-8")
    keys = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(*keys)
    path = signed(tmp_path, keys, campaign={"goal": {"kind": "rules_exhausted"}, "verify": False},
                  limits={"loop_turns_max": 2, "loop_calls_max": 50, "loop_tool_seconds_max": 7200, "loop_requests_max": 1000})
    out = subprocess.run([sys.executable, "-c", WHOLE_LOOP, str(path), str(keys[1])], check=False, capture_output=True, text=True, cwd=ROOT,
                         env=childenv.child_env(home))
    assert out.returncode == 0, out.stderr
    code, loaded, kinds = out.stdout.splitlines()
    turn = ["loop_turn", "plan", "loop_reserve", "call", "loop_turn_end"]
    assert code == "0" and kinds == str(["loop_started", *turn, *turn, "loop_stopped"])
    # This pins the campaign module's own loads, the supervisor run as a library. `knight campaign start` runs it
    # inside cli.py's process, which imports those modules at its top for its other commands.
    # No evidence key, record, parser, plan, run, dispatch, verifier, findings or model module was
    # loaded here. The scope
    # verifier's schema check finds the schema folder through gate.repo_root, and gate loads opa, which loads the
    # approval module: that is the scope verifier's own load, the same for `knight scope verify`, and the supervisor
    # calls nothing in it. The list is held whole, so any module a later change loads is seen here. The scope
    # verifier checks the `.sig` with both halves of the signer pair, so it loads the signer and the allowance
    # register the signer reads.
    assert not {m.split(".")[1] for m in eval(loaded) if m.count(".") == 1} & (FORBIDDEN - {"approval"}), loaded
    # Scope reads the account prefix from the leaf accountsource, never from accounts. An audit entry's reason hides this
    # machine's folders, and paths asks confine where the virtual machines live, so confine and layout, which it imports,
    # are loaded.
    assert eval(loaded) == ["knight", "knight.accountsource", "knight.addresses", "knight.allowances", "knight.anchor", "knight.approval",
                            "knight.audit", "knight.campaign", "knight.confine", "knight.failure", "knight.gate", "knight.layout", "knight.mac_ranges", "knight.mode", "knight.naming", "knight.observe",
                            "knight.opa", "knight.output", "knight.passkey", "knight.paths", "knight.schema", "knight.scope", "knight.signer"]


def test_a_scope_that_lists_two_account_reads_is_checked_with_no_parser_loaded(tmp_path):
    # The supervisor checks its scope before each step, so what that check loads, the supervisor holds. Both checks are read
    # to their end: the accounts pass, and a marker out of shape is the last but one of the item's refusals. The list is held
    # whole, so any module a later change loads is seen here, one FORBIDDEN does not name too.
    code = ("import sys\nfrom knight import scope\n"
            "step = {'kind': 'json', 'path': '/login', 'username_field': 'user', 'password_field': 'pass', 'session': {'kind': 'bearer', 'name': 'token'},\n"
            "        'check_path': '/me', 'port': 3000}\n"
            "accounts = [{'id': i, 'target': 'shop.lab.test', 'role': 'customer', 'credential_ref': 'shop-' + i, 'signin': step} for i in ('actor', 'owner')]\n"
            "item = {'target': 'shop.lab.test', 'scheme': 'https', 'port': 3000, 'path': '/notes/1', 'account': 'actor', 'owner_account': 'owner'}\n"
            "for marker in ('knight-note-1', 'short'):\n"
            "    doc = {'targets': ['shop.lab.test'], 'knowledge': {'level': 'gray_box'}, 'accounts': accounts, 'access_control': [{**item, 'marker': marker}]}\n"
            "    print(scope.account_problem(doc), scope.access_control_problem(doc))\n"
            "print(sorted(m for m in sys.modules if m.startswith('knight.')))\n")
    out = subprocess.run([sys.executable, "-c", code], check=True, capture_output=True, text=True, cwd=ROOT, env=childenv.child_env(tmp_path / "home"))
    passed, refused, loaded = out.stdout.splitlines()
    assert passed == "None None" and refused.startswith("None access_control entry 1 has a marker that is not the swap profile's marker")
    assert ast.literal_eval(loaded) == ["knight.accountsource", "knight.addresses", "knight.anchor", "knight.mode", "knight.naming", "knight.passkey",
                                        "knight.paths", "knight.scope", "knight.verify", "knight.verify.access"]


WHOLE_LOOP = """
import json, sys
from pathlib import Path
from knight import audit, campaign
SHA = "ab" * 32

def runner(argv, capture, seconds):
    if argv[0] == "plan" and "--estimate" not in argv:
        rules, run_id, out, scope_sha = (argv[argv.index(f) + 1] for f in ("--rules", "--run-id", "--calls-out", "--expect-scope"))
        audit.append("lab-001", "plan", {"sha256": SHA, "file": "p.plan", "rules": rules, "scope_sha256": scope_sha,
                                         "candidates": [{"rank": 1}], "needs_signature": [], "skipped": []})
        Path(out).write_text(json.dumps([{"engagement": "lab-001", "run_id": run_id, "rank": 1, "plan_sha256": SHA}]))
        return campaign.Child(0)
    if argv[0] == "plan":
        return campaign.Child(0, json.dumps({"plan_sha256": SHA, "jobs": [{"rank": 1, "requests": 1, "requests_bound": "at_most",
                                                                              "timeout_seconds": 120}]}).encode())
    for c in json.loads(Path(argv[argv.index("--calls") + 1]).read_text()):
        audit.append("lab-001", "call", {"run_id": c["run_id"], "status": "done"})
    return campaign.Child(0)

code = campaign.Supervisor("lab-001", Path(sys.argv[1]), Path(sys.argv[2]), ["web-1"], runner=runner, say=lambda line: None).start()
print(code)
print(sorted(m for m in sys.modules if m.startswith("knight")))
print([e["kind"] for e in audit.read("lab-001")])
"""


class FakePopen:
    """Stands in for subprocess.Popen: records what it was given, ends at once with exit 3 and, when its output is
    read, prints `{"a": 1}`. Its pid is no child of this Python's, so os.waitid finds it ended (ChildProcessError)."""

    seen: dict = {}

    def __init__(self, argv, **kwargs):
        FakePopen.seen = {"argv": argv, **kwargs}
        self.pid, self.returncode = 4242, 3
        self.stdout = io.BytesIO(b'{"a": 1}') if kwargs.get("stdout") == subprocess.PIPE else None

    def poll(self):
        return self.returncode

    def wait(self, timeout=None):
        return self.returncode


def still_running(raises=None):
    """_exited for a child that never ends, or whose first look is interrupted by `raises`."""
    def exited(proc):
        if raises is not None:
            raise raises
        return False
    return exited


def test_a_child_is_started_with_no_shell_a_fixed_environment_its_own_group_and_the_lock(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "a key the child never gets")
    monkeypatch.setenv("PYTHONSTARTUP", "/x")
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(campaign.subprocess, "Popen", FakePopen)
    sent = []
    monkeypatch.setattr(campaign.os, "killpg", lambda pid, sig: sent.append((pid, sig)))
    child = campaign.real_runner(["plan", "--estimate", "p", "--json"], True, 12.5, (7,))
    # A child that ended by itself still has its group killed, since a process it started may live on in it.
    assert sent == [(4242, signal.SIGKILL)]
    seen = FakePopen.seen
    assert child == campaign.Child(3, b'{"a": 1}')
    assert seen["argv"] == [sys.executable, "-P", "-m", "knight.cli", "plan", "--estimate", "p", "--json"]
    assert seen["shell"] is False and seen["stdin"] == subprocess.DEVNULL and seen["stdout"] == subprocess.PIPE and seen["close_fds"] is True
    assert seen["pass_fds"] == (7,) and seen["start_new_session"] is True
    assert "stderr" not in seen or seen["stderr"] is None
    assert seen["env"] == {"PATH": "/usr/bin:/bin", "KNIGHT_HOME": str(paths.home().absolute()), **{k: v for k, v in campaign.child_env().items() if k not in ("PATH", "KNIGHT_HOME")}}
    monkeypatch.setenv("PYTHONPATH", str(childenv.NOANCHOR))
    assert campaign.child_env()["PYTHONPATH"] == campaign.KNIGHT_SRC
    assert seen["env"]["PYTHONPATH"] == str(ROOT / "src") == campaign.KNIGHT_SRC
    assert set(seen["env"]) <= {*campaign.CHILD_ENV, "KNIGHT_HOME", "PYTHONPATH"} and "ANTHROPIC_API_KEY" not in seen["env"] and "PYTHONSTARTUP" not in seen["env"]
    # A step that does not read the child's output leaves it to the terminal.
    assert campaign.real_runner(["run"], False, 1.0) == campaign.Child(3, None) and FakePopen.seen["stdout"] is None and FakePopen.seen["pass_fds"] == ()
    assert sent == [(4242, signal.SIGKILL)] * 2


def fake_waitid(monkeypatch, waitid):
    """Puts `waitid` in place of os.waitid, and the names the grace calls it with where this Python has none (macOS
    before Python 3.13 has no os.waitid), so the grace's looks are pinned on every system."""
    monkeypatch.setattr(campaign.os, "waitid", waitid, raising=False)
    for name, value in (("P_PID", 1), ("WEXITED", 4), ("WNOWAIT", 0x1000000)):
        if not hasattr(os, name):
            monkeypatch.setattr(campaign.os, name, value, raising=False)


def test_an_interrupted_supervisor_stops_its_child_and_its_group(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(campaign.subprocess, "Popen", FakePopen)
    monkeypatch.setattr(campaign, "_exited", still_running(KeyboardInterrupt()))
    sent = []
    monkeypatch.setattr(campaign.os, "killpg", lambda pid, sig: sent.append((pid, sig)))
    fake_waitid(monkeypatch, lambda idtype, pid, options: object())
    with pytest.raises(KeyboardInterrupt):
        campaign.real_runner(["run"], False, 60.0)
    # The group is sent the kill after the grace whether the child ended or not.
    assert sent == [(4242, signal.SIGTERM), (4242, signal.SIGKILL)]


class Proc:
    pid = 4343

    def __init__(self, events):
        self.events = events

    def wait(self, timeout=None):
        self.events.append(("reaped", timeout))


@pytest.mark.parametrize("during", ["terminate", "grace"])
def test_a_second_interrupt_cuts_the_grace_and_never_the_kill(monkeypatch, during):
    events = []

    def killpg(pid, sig):
        events.append(("signal", sig))
        if during == "terminate" and sig == signal.SIGTERM:
            raise KeyboardInterrupt

    def waitid(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(campaign.os, "killpg", killpg)
    fake_waitid(monkeypatch, waitid)
    campaign._stop_group(Proc(events))
    assert events == [("signal", signal.SIGTERM), ("signal", signal.SIGKILL), ("reaped", None)]


def test_the_group_is_killed_before_its_leader_is_reaped(monkeypatch):
    # The leader ends during the grace: it is seen without being reaped, so the group's id is not free when the kill
    # is sent.
    events = []
    monkeypatch.setattr(campaign.os, "killpg", lambda pid, sig: events.append(("signal", sig)))
    fake_waitid(monkeypatch, lambda idtype, pid, options: events.append(("seen", options & campaign.os.WNOWAIT != 0)) or object())
    campaign._stop_group(Proc(events))
    assert events == [("signal", signal.SIGTERM), ("seen", True), ("signal", signal.SIGKILL), ("reaped", None)]


class Clock:
    """time.monotonic and time.sleep for the grace: a pause moves the clock on by its seconds and is recorded."""

    def __init__(self, events):
        self.events, self.now = events, 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.events.append(("pause", seconds))
        self.now += seconds


@pytest.mark.parametrize("group", ["lives", "only-the-ended-leader", "gone", "interrupt"])
def test_with_no_waitid_the_grace_looks_at_the_group_without_reaping_its_leader(monkeypatch, group):
    # macOS before Python 3.13 has no os.waitid. The grace looks at the group with signal 0, which reaps nothing, and
    # ends when no process of it is left but the unreaped leader (macOS refuses a signal to a group of zombies with
    # EPERM) or none at all; a group that lives on is given the whole grace. A second interrupt cuts the grace short
    # and never the kill, and the leader is reaped only after the kill.
    events = []
    clock = Clock(events)
    looks = []

    def killpg(pid, sig):
        if sig != 0:
            events.append(("signal", sig))
            if sig == signal.SIGKILL and group != "lives":
                raise PermissionError(1, "Operation not permitted")
            return
        looks.append(clock.now)
        if group == "interrupt":
            raise KeyboardInterrupt
        if len(looks) == 3 and group == "only-the-ended-leader":
            raise PermissionError(1, "Operation not permitted")
        if len(looks) == 3 and group == "gone":
            raise ProcessLookupError(3, "No such process")

    monkeypatch.delattr(campaign.os, "waitid", raising=False)
    monkeypatch.setattr(campaign.os, "killpg", killpg)
    monkeypatch.setattr(campaign.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(campaign.time, "sleep", clock.sleep)
    campaign._stop_group(Proc(events))
    pauses = [e for e in events if e[0] == "pause"]
    assert events == [("signal", signal.SIGTERM), *pauses, ("signal", signal.SIGKILL), ("reaped", None)]
    assert {seconds for _, seconds in pauses} <= {0.05}
    if group == "lives":
        # The whole grace, and no more than one pause past it.
        assert campaign.KILL_GRACE_SECONDS <= clock.now < campaign.KILL_GRACE_SECONDS + 0.05 + 1e-6
    else:
        assert len(pauses) == (0 if group == "interrupt" else 2)


def test_the_grace_before_the_kill_is_the_dispatchers_settle_bound(monkeypatch):
    # A run child stopped at a halt or at its time settles its workers for up to dispatch.SETTLE_GRACE_SECONDS after
    # the interrupt SIGTERM becomes, so a child whose group lives on is sent SIGKILL no sooner than that.
    events = []
    clock = Clock(events)
    kills = []

    def killpg(pid, sig):
        events.append(("signal", sig))
        if sig == signal.SIGKILL:
            kills.append(clock.now)

    monkeypatch.setattr(campaign.os, "killpg", killpg)
    fake_waitid(monkeypatch, lambda idtype, pid, options: None)
    monkeypatch.setattr(campaign.time, "monotonic", clock.monotonic)
    monkeypatch.setattr(campaign.time, "sleep", clock.sleep)
    campaign._stop_group(Proc(events))
    assert events[0] == ("signal", signal.SIGTERM) and events[-2:] == [("signal", signal.SIGKILL), ("reaped", None)]
    assert len(kills) == 1
    assert dispatch.SETTLE_GRACE_SECONDS <= kills[0] < dispatch.SETTLE_GRACE_SECONDS + 0.05 + 1e-6


@pytest.mark.parametrize("raises, waitid", [(KeyboardInterrupt(), True), (KeyboardInterrupt(), False), (None, True), (None, False)],
                         ids=["interrupt with waitid", "interrupt without waitid", "time out with waitid", "time out without waitid"])
def test_a_group_left_with_only_its_ended_leader_still_ends_the_stop_as_it_was_asked(tmp_path, monkeypatch, raises, waitid):
    # macOS answers a signal to a group whose only member is its unreaped leader with EPERM. The leader ends on
    # SIGTERM, so the kill after the grace meets that group: the stop still ends with the interrupt raised again,
    # which the loop records as operator_stop, or with the child timed out, never with the error.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(campaign.subprocess, "Popen", FakePopen)
    monkeypatch.setattr(campaign, "_exited", still_running(raises))
    sent = []
    ended = []

    def killpg(pid, sig):
        sent.append((pid, sig))
        if ended:
            raise PermissionError(1, "Operation not permitted")
        ended.append(sig)

    monkeypatch.setattr(campaign.os, "killpg", killpg)
    if waitid:
        fake_waitid(monkeypatch, lambda idtype, pid, options: object())
    else:
        monkeypatch.delattr(campaign.os, "waitid", raising=False)
    if isinstance(raises, KeyboardInterrupt):
        with pytest.raises(KeyboardInterrupt):
            campaign.real_runner(["run"], False, 60.0)
    else:
        assert campaign.real_runner(["run"], False, 0.0) == campaign.Child(3, None, timed_out=True)
    # Without os.waitid the grace looked once, with signal 0, and found only the ended leader.
    assert sent == [(4242, signal.SIGTERM), *([] if waitid else [(4242, 0)]), (4242, signal.SIGKILL)]


def test_a_child_past_its_time_is_stopped_with_its_group(tmp_path, monkeypatch):
    # A real child of this Python that would wait a minute; the supervisor holds it to half a second.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-c", "import time; time.sleep(60)"))
    began = time.monotonic()
    child = campaign.real_runner(["plan"], True, 0.5)
    assert child.timed_out is True and child.code == -signal.SIGTERM and child.out is None
    assert time.monotonic() - began < 30



def test_a_halt_while_a_child_runs_stops_it_with_its_group(tmp_path, monkeypatch):
    # The supervisor looks for a halt between short waits: the second look finds one, and the child, which would wait
    # a minute, is stopped as at its time and said to be halted.
    monkeypatch.setattr(campaign, "child_env", lambda: childenv.child_env(tmp_path / "home"))
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-c", "import time; time.sleep(60)"))
    looks, waits = [], []
    exited = campaign._exited
    monkeypatch.setattr(campaign, "_exited", lambda proc: waits.append(1) or exited(proc))
    began = time.monotonic()
    child = campaign.real_runner(["plan"], True, 60.0, halted=lambda: looks.append(time.monotonic()) or len(looks) >= 2)
    took = time.monotonic() - began
    assert child == campaign.Child(-signal.SIGTERM, None, halted=True) and len(looks) == 2
    assert looks[0] - began <= campaign.HALT_LOOK_SECONDS + 1 and took < 30
    # The halt is looked for once a HALT_LOOK_SECONDS, and the child between short waits, not in a busy loop.
    assert looks[1] - looks[0] >= campaign.HALT_LOOK_SECONDS - 0.1
    assert 2 <= len(waits) <= took / campaign.CHILD_LOOK_SECONDS + 5

GROUP = """
import os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, signal.SIG_IGN) if sys.argv[2] == "leader-ignores" else None
grandchild = subprocess.Popen([sys.executable, "-c", "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(120)"])
open(sys.argv[1], "w").write(str(grandchild.pid))
time.sleep(120)
"""


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc, which only Linux has")
@pytest.mark.parametrize("leader", ["leader-ends", "leader-ignores"])
def test_a_child_past_its_time_is_stopped_with_every_process_of_its_group(tmp_path, monkeypatch, leader):
    # The child starts a grandchild that ignores SIGTERM, as the osint parse child does; the leader ends on SIGTERM
    # or ignores it too. Every process of the group is gone after the stop, and a leader that ignored SIGTERM ends by SIGKILL.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(campaign, "KILL_GRACE_SECONDS", 1)
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-c", GROUP))
    pid_file = tmp_path / "grandchild.pid"
    child = campaign.real_runner([str(pid_file), leader], False, 10.0)
    assert child.timed_out is True and child.code == (-signal.SIGTERM if leader == "leader-ends" else -signal.SIGKILL)
    grandchild = int(pid_file.read_text())
    deadline = time.monotonic() + 20
    while _alive(grandchild) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _alive(grandchild)


LEFT = """
import os, signal, subprocess, sys
grandchild = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
open(sys.argv[1], "w").write(str(grandchild.pid))
os.kill(os.getpid(), signal.SIGKILL) if sys.argv[2] == "killed" else os._exit(0)
"""


@pytest.mark.parametrize("ends", ["exits", "killed"])
def test_a_child_that_ends_by_itself_or_by_a_signal_leaves_no_process_of_its_group(tmp_path, monkeypatch, ends):
    # The child starts a grandchild in its own group and ends, by itself or by a signal from outside, within its time.
    # The runner kills the group once the child is reaped, so the grandchild does not live on. It is not this
    # Python's child: its new parent reaps it, and then no signal finds it.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-c", LEFT))
    pid_file = tmp_path / "grandchild.pid"
    child = campaign.real_runner([str(pid_file), ends], False, 30.0)
    assert child == campaign.Child(0 if ends == "exits" else -signal.SIGKILL, None)
    grandchild = int(pid_file.read_text())
    try:
        deadline = time.monotonic() + 15
        while _signalled(grandchild) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not _signalled(grandchild)
    finally:
        if _signalled(grandchild):
            os.kill(grandchild, signal.SIGKILL)


def _signalled(pid):
    """Whether a signal still finds the process, as it finds a zombie not yet reaped."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def _alive(pid):
    """Whether the process runs: a zombie waiting for its reaper has stopped."""
    try:
        state = (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return False
    return state != "Z"


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc, which only Linux has")
def test_the_loop_lock_stays_held_while_a_child_lives(tmp_path, monkeypatch):
    # The supervisor's own descriptor is closed, as when it is killed outright; the child it handed the lock to
    # still holds it, so a second loop cannot take it until the child is gone.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    go = tmp_path / "go"
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-c", "import os, sys, time\nwhile not os.path.exists(sys.argv[1]): time.sleep(0.02)"))
    lock = campaign.LoopLock("lab-001", paths.home())
    lock.take("L-first")
    done = []
    child = threading.Thread(target=lambda: done.append(campaign.real_runner([str(go)], False, 60.0, (lock.fd,))))
    child.start()
    try:
        # The child has the descriptor once it runs Python: wait for its process to exist, then let the parent go.
        deadline = time.monotonic() + 30
        while not [p for p in Path("/proc").iterdir() if p.name.isdigit() and _cmdline(p).endswith(str(go))] and time.monotonic() < deadline:
            time.sleep(0.02)
        lock.release()
        with pytest.raises(campaign.StartError, match="another campaign loop holds"):
            campaign.LoopLock("lab-001", paths.home()).take("L-second")
    finally:
        go.write_text("")
        child.join(30)
    assert done == [campaign.Child(0, None)]
    second = campaign.LoopLock("lab-001", paths.home())
    second.take("L-second")
    second.release()


def _cmdline(proc):
    try:
        return (proc / "cmdline").read_bytes().replace(b"\0", b" ").decode("utf-8", "replace").strip()
    except OSError:
        return ""


def test_the_real_runner_starts_this_python_with_no_shell(tmp_path, monkeypatch):
    # One real child: the Knight command of this checkout, asked for its help, with no shell between.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    child = campaign.real_runner(["campaign", "start", "--help"], True, 120.0)
    assert child.code == 0 and b"usage: knight campaign start" in child.out


def test_what_a_child_left_cannot_be_changed():
    import dataclasses

    with pytest.raises(dataclasses.FrozenInstanceError):
        campaign.Child(0).code = 1  # type: ignore[misc]


def test_the_grace_pauses_between_looks_and_ends_when_the_leader_was_already_reaped(monkeypatch):
    events = []
    answers = iter([None, None, ChildProcessError(10, "No child processes")])

    def waitid(*args):
        answer = next(answers)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr(campaign.os, "killpg", lambda pid, sig: events.append(("signal", sig)))
    fake_waitid(monkeypatch, waitid)
    monkeypatch.setattr(campaign.time, "sleep", lambda seconds: events.append(("pause", seconds)))
    campaign._stop_group(Proc(events))
    assert events == [("signal", signal.SIGTERM), ("pause", 0.05), ("pause", 0.05), ("signal", signal.SIGKILL), ("reaped", None)]


@pytest.mark.skipif(sys.platform != "linux", reason="reads /proc, which only Linux has")
def test_the_loop_lock_before_it_is_taken_while_held_and_after_it_is_released(tmp_path):
    import typing

    assert typing.get_type_hints(campaign.LoopLock) == {"path": Path, "fd": int | None}
    lock = campaign.LoopLock("lab-001", tmp_path)
    assert lock.fd is None and lock.held_by() is False
    with pytest.raises(AssertionError):
        lock.identity()
    lock.release()
    lock.take("L1")
    lock.release()
    # Released, it holds no file, though the file is there.
    assert lock.path.exists() and lock.held_by() is False
    # A longer holder line written before is replaced whole.
    lock.path.write_text("pid 1 loop L-an-earlier-holder-with-a-longer-line\n")
    lock.take("L2")
    assert lock.path.read_text() == f"pid {os.getpid()} loop L2\n"
    # A second start refused while the lock is held leaves no descriptor open.
    second = campaign.LoopLock("lab-001", tmp_path)
    before = fdlist.count()
    with pytest.raises(campaign.StartError, match="another campaign loop holds"):
        second.take("L3")
    assert fdlist.count() == before and second.fd is None
    # A link put where the file was names another file than the one held; no file there names none.
    os.rename(lock.path, lock.path.with_name("loop.real"))
    os.symlink(lock.path.with_name("loop.real"), lock.path)
    assert lock.held_by() is False
    os.unlink(lock.path)
    assert lock.held_by() is False
    lock.release()
    assert lock.fd is None
    # A second release closes nothing: the number may be another file's by now.
    other = os.open(os.devnull, os.O_RDONLY)
    try:
        lock.release()
        os.fstat(other)
    finally:
        os.close(other)


def test_the_loop_lock_is_never_taken_through_a_link_put_where_its_file_goes(tmp_path):
    # The open refuses a link at the lock's path, so nothing is made or locked where the link points.
    lock = campaign.LoopLock("lab-001", tmp_path)
    lock.take("L1")
    lock.release()
    os.unlink(lock.path)
    target = tmp_path / "elsewhere"
    os.symlink(target, lock.path)
    with pytest.raises(OSError) as raised:
        lock.take("L2")
    assert raised.value.errno == errno.ELOOP and lock.fd is None and not target.exists()


# The exits the supervisor reads from each child, by the function of cli.py that returns them. campaign.py names each
# exit once and cli.py returns it by that name, so neither side can change one alone.
CHILD_EXITS = {
    "_run": {"RUN_DONE", "RUN_FAILED", "RUN_REFUSED", "RUN_HALTED", "RUN_ERROR", "RUN_HELD"},
    "_verify_findings": {"VERIFY_DONE", "VERIFY_UNSETTLED", "VERIFY_HALTED", "VERIFY_HELD"},
    "_plan": {"PLAN_MADE", "PLAN_EMPTY", "ESTIMATE_MADE"},
    "_findings": {"GOAL_MET", "GOAL_UNMET"},
}


def _given(node):
    """What a returned expression can give, through a conditional expression: `campaign.X` as X, and a whole number as
    itself."""
    if isinstance(node, ast.IfExp):
        return _given(node.body) | _given(node.orelse)
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "campaign":
        return {node.attr}
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return {node.value}
    return set()


def test_cli_returns_each_exit_the_supervisor_reads_by_its_name_in_campaign():
    tree = ast.parse((ROOT / "src" / "knight" / "cli.py").read_text())
    functions = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}
    for name, exits in CHILD_EXITS.items():
        given = set().union(*(_given(r.value) for r in ast.walk(functions[name]) if isinstance(r, ast.Return) and r.value is not None))
        assert exits <= given, (name, exits - given)
        assert all(isinstance(getattr(campaign, e), int) for e in exits)


def test_the_supervisor_compares_a_childs_exit_with_names_alone():
    # Every comparison of a child's `code` in campaign.py is with a name, so no exit is written there as a number; below
    # 0 is a signal, which no child exits with.
    tree = ast.parse((ROOT / "src" / "knight" / "campaign.py").read_text())
    compares = [n for n in ast.walk(tree) if isinstance(n, ast.Compare) and isinstance(n.left, ast.Attribute) and n.left.attr == "code"]
    assert compares
    for n in compares:
        for op, side in zip(n.ops, n.comparators, strict=True):
            if isinstance(op, ast.Lt) and isinstance(side, ast.Constant) and side.value == 0:
                continue
            names = side.elts if isinstance(side, ast.Tuple) else [side]
            assert all(isinstance(x, ast.Name) for x in names), ast.unparse(n)


def test_the_exits_people_read_keep_their_numbers():
    # The numbers knight run, knight verify, knight plan and knight findings --goal-check have always exited with, and
    # the decision record and docs/engineering/known-gaps.md name.
    assert (campaign.RUN_DONE, campaign.RUN_FAILED, campaign.RUN_REFUSED, campaign.RUN_HALTED) == (0, 1, 2, 3)
    # Outside 0 to 3, which run_step reads as a failed step.
    assert campaign.RUN_ERROR == 4
    assert (campaign.VERIFY_DONE, campaign.VERIFY_UNSETTLED, campaign.VERIFY_HALTED) == (0, 1, 3)
    assert (campaign.PLAN_MADE, campaign.PLAN_EMPTY, campaign.ESTIMATE_MADE) == (0, 1, 0)
    assert (campaign.GOAL_MET, campaign.GOAL_UNMET) == (0, 1)


CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "recon", "tool": "nmap", "profile": "tcp-top100", "target": "juice-shop.lab.test"}


def run_calls(tmp_path, keys, monkeypatch, results):
    """knight run --calls under a signed scope, with a dispatcher that hands back `results` (a function of the keyword
    arguments it was given) and runs nothing."""
    path = signed(tmp_path, keys)
    calls = tmp_path / "calls.json"
    calls.write_text(json.dumps([CALL, CALL]))
    monkeypatch.setattr(dispatch, "execute_many", lambda calls, verified, public, **kwargs: results(kwargs))
    return cli.main(["run", "--scope", str(path), "--pub", str(keys[1]), "--calls", str(calls)])


def test_a_run_with_a_failed_call_and_a_refused_call_exits_refused(home, tmp_path, keys, monkeypatch):
    # The supervisor reads unrecorded refusals only from RUN_REFUSED (the chain holds no refusal under the run id while
    # the child says one was made), so a failed call beside a refused one must not hide the refusal behind RUN_FAILED.
    failed = run.Result("failed", dict(CALL), reasons=["the tool exited 1"])
    refused = run.Result("refused", dict(CALL), reasons=["stand-in refusal"])
    assert run_calls(tmp_path, keys, monkeypatch, lambda kwargs: dispatch.Results([failed, refused])) == campaign.RUN_REFUSED
    assert run_calls(tmp_path, keys, monkeypatch, lambda kwargs: dispatch.Results([failed, failed])) == campaign.RUN_FAILED
    halted = run.Result("halted", dict(CALL), reasons=["halted"])
    assert run_calls(tmp_path, keys, monkeypatch, lambda kwargs: dispatch.Results([refused, halted])) == campaign.RUN_HALTED


@pytest.mark.parametrize(("status", "code"), [("done", campaign.RUN_ERROR), ("failed", campaign.RUN_ERROR), ("refused", campaign.RUN_REFUSED),
                                              ("halted", campaign.RUN_HALTED)])
def test_a_run_that_ends_with_entries_the_chain_did_not_take_never_exits_done(home, tmp_path, keys, monkeypatch, status, code):
    # The entries that say why the run stopped, and set its legal hold, are missing, so its end is no plain one.
    ended = dispatch.Results([run.Result(status, dict(CALL), reasons=["stand-in"])])
    ended.unwritten = ("credential_revoke", "authorization_revoked")
    assert run_calls(tmp_path, keys, monkeypatch, lambda kwargs: ended) == code


def test_a_run_whose_worker_died_after_some_calls_exits_error(home, tmp_path, keys, monkeypatch):
    # A worker that dies leaves its calls refused as `not run: the dispatcher stopped`, which the chain never holds, so
    # RUN_REFUSED would read as refusals the chain hides (injection suspected). The run says it met an error instead.
    failed = run.Result("failed", dict(CALL), reasons=["the tool exited 1"])
    left = run.Result("refused", dict(CALL), reasons=["not run: the dispatcher stopped (a worker raised AuditError)"])

    def died(kwargs):
        kwargs.get("on_died", lambda why: None)("a worker raised AuditError")
        return dispatch.Results([failed, left])

    assert run_calls(tmp_path, keys, monkeypatch, died) == campaign.RUN_ERROR
    # A halt still says halted first.
    halted = run.Result("halted", dict(CALL), reasons=["halted"])

    def died_halted(kwargs):
        kwargs.get("on_died", lambda why: None)("a worker raised AuditError")
        return dispatch.Results([halted, left])

    assert run_calls(tmp_path, keys, monkeypatch, died_halted) == campaign.RUN_HALTED


def test_a_run_whose_worker_thread_could_not_start_exits_error(home, tmp_path, keys, monkeypatch, capsys):
    # The dispatcher tells on_died, then raises the error that stopped a worker thread from starting, after the workers
    # it started have run their calls.
    def died(kwargs):
        kwargs.get("on_died", lambda why: None)("a worker thread could not start (can't start new thread)")
        raise RuntimeError("can't start new thread")

    assert run_calls(tmp_path, keys, monkeypatch, died) == campaign.RUN_ERROR
    assert "a worker thread could not start" in capsys.readouterr().err


def test_a_run_refused_before_any_call_still_exits_refused(home, tmp_path, keys, monkeypatch):
    # An error before any call, with no worker started, is a refusal as before: the supervisor reads RUN_REFUSED with
    # nothing under the run id as a failed step.
    def before(kwargs):
        raise run.RunError("workers must be 1 to 8")

    assert run_calls(tmp_path, keys, monkeypatch, before) == campaign.RUN_REFUSED


@pytest.mark.skipif(not hasattr(os, "waitid"), reason="the child is watched without being reaped only where os.waitid is")
@pytest.mark.parametrize("capture", [False, True])
def test_a_child_that_ends_by_itself_is_reaped_only_after_its_group_is_killed(tmp_path, monkeypatch, capture):
    # The child's end is seen without reaping it, the group is sent SIGKILL while the
    # child's process id still names it, and only then is the child reaped, so the group's id is never free for
    # another process before the kill.
    monkeypatch.setattr(campaign, "child_env", lambda: childenv.child_env(tmp_path / "home"))
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-c", "print('{}')"))
    seen = []
    signal_group = campaign._signal_group

    def watched(group, sig):
        if sig == signal.SIGKILL:
            try:
                seen.append(os.waitid(os.P_PID, group, os.WEXITED | os.WNOHANG | os.WNOWAIT) is not None)
            except ChildProcessError:
                seen.append("reaped")
        signal_group(group, sig)

    monkeypatch.setattr(campaign, "_signal_group", watched)
    child = campaign.real_runner(["x"], capture, 30.0)
    assert child == campaign.Child(0, b"{}\n" if capture else None) and seen == [True]


class Polled:
    pid = 4545

    def __init__(self, answers):
        self.answers = list(answers)

    def poll(self):
        return self.answers.pop(0)


def test_a_child_is_seen_ended_without_being_reaped_where_waitid_is_and_by_poll_where_it_is_not(monkeypatch):
    looks = []
    answers = iter([None, object(), ChildProcessError(10, "No child processes")])

    def waitid(idtype, pid, options):
        looks.append((idtype, pid, options))
        answer = next(answers)
        if isinstance(answer, BaseException):
            raise answer
        return answer

    fake_waitid(monkeypatch, waitid)
    proc = Polled([])
    assert [campaign._exited(proc) for _ in range(3)] == [False, True, True]
    assert looks == [(campaign.os.P_PID, 4545, campaign.os.WEXITED | campaign.os.WNOHANG | campaign.os.WNOWAIT)] * 3
    monkeypatch.delattr(campaign.os, "waitid", raising=False)
    proc = Polled([None, 0])
    assert [campaign._exited(proc), campaign._exited(proc)] == [False, True]


def test_a_child_whose_output_is_more_than_a_pipe_holds_ends_and_is_read_whole(tmp_path, monkeypatch):
    monkeypatch.setattr(campaign, "child_env", lambda: childenv.child_env(tmp_path / "home"))
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-c", "import sys; sys.stdout.write('x' * 300000)"))
    began = time.monotonic()
    assert campaign.real_runner(["x"], True, 30.0) == campaign.Child(0, b"x" * 300000)
    assert time.monotonic() - began < 20


SANDBOXED = """
import json, sys, time
from knight import parsers, sandbox
# The very parser child, started by sandbox._Child in a session of its own, here without sandbox-exec, which only
# macOS has; its input is left open, as a run child's is while it feeds a tool's output.
sandbox._argv = lambda spec_, **more: [sys.executable, "-I", "-c", sandbox.BOOT, json.dumps(sys.path), spec_]
child = sandbox._Child(sandbox.spec(parsers.get("ffuf_json_v1")), roots=[], hidden=[], table=False)
child.feed(b'{"results": [')
open(sys.argv[1], "w").write(str(child.pid))
time.sleep(120)
"""


def test_a_parser_child_ends_when_the_run_child_that_started_it_is_stopped(tmp_path, monkeypatch):
    # The parser child is in a session of its own, so the kill of the run child's
    # group misses it. It ends anyway: its input pipe closes with the run child, it answers the input it has, and its
    # answer meets a pipe no one reads. Its CPU limit (parserchild.CPU_SECONDS) bounds a parse that is still running.
    monkeypatch.setattr(campaign, "child_env", lambda: childenv.child_env(tmp_path / "home"))
    monkeypatch.setattr(campaign, "KILL_GRACE_SECONDS", 1)
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-c", SANDBOXED))
    pid_file = tmp_path / "parser.pid"
    # Stopped as at a halt once the parser child is started, which a loaded host may take a while to reach.
    child = campaign.real_runner([str(pid_file)], False, 120.0, halted=lambda: pid_file.exists() and pid_file.read_text() != "")
    assert child.halted is True
    parser = int(pid_file.read_text())
    deadline = time.monotonic()
    try:
        while _signalled(parser) and time.monotonic() < deadline + 15:
            time.sleep(0.05)
        assert not _signalled(parser)
    finally:
        if _signalled(parser):
            os.kill(parser, signal.SIGKILL)


def test_an_interrupt_while_the_output_reader_starts_still_stops_the_child_and_its_group(tmp_path, monkeypatch):
    # The reader of a child's output starts after the child does, so an
    # interrupt (or a thread that cannot start) there must stop the child with its group as any other.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    monkeypatch.setattr(campaign.subprocess, "Popen", FakePopen)
    sent = []
    monkeypatch.setattr(campaign.os, "killpg", lambda pid, sig: sent.append((pid, sig)))
    fake_waitid(monkeypatch, lambda idtype, pid, options: object())

    class Unstarted:
        def __init__(self, **kwargs):
            pass

        def start(self):
            raise KeyboardInterrupt

    monkeypatch.setattr(campaign.threading, "Thread", Unstarted)
    with pytest.raises(KeyboardInterrupt):
        campaign.real_runner(["plan", "--estimate", "p", "--json"], True, 60.0)
    assert sent == [(4242, signal.SIGTERM), (4242, signal.SIGKILL)]


LATE = """
import subprocess, sys
subprocess.Popen([sys.executable, "-c", "import sys, time; time.sleep(0.5); sys.stdout.write('late'); sys.stdout.flush()"])
sys.stdout.write("early")
sys.stdout.flush()
"""


def test_a_child_has_ended_only_once_its_output_has(tmp_path, monkeypatch):
    # The child exits at once; a process it started in its group writes to the same output half a second later. The
    # step reads the whole output, as communicate did, before the group is killed.
    monkeypatch.setattr(campaign, "child_env", lambda: childenv.child_env(tmp_path / "home"))
    monkeypatch.setattr(campaign, "CHILD_COMMAND", (sys.executable, "-c", LATE))
    assert campaign.real_runner(["x"], True, 30.0) == campaign.Child(0, b"earlylate")


ESCAPED = """
import subprocess, sys, time
# A process in a session of its own, outside the group the supervisor kills, that holds the child's output open.
# Its error output goes nowhere, so only the output the reader waits on is held, not this test's pipe.
escaped = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], stderr=subprocess.DEVNULL, start_new_session=True)
open(sys.argv[1], "w").write(str(escaped.pid))
time.sleep(60)
"""

ENDS = """
import os, sys
from knight import campaign
campaign.CHILD_COMMAND = (sys.executable, "-c", sys.argv[1])
pid_file = sys.argv[2]
# Stopped as at a halt once the escaped process is started, which a loaded host may take a while to reach.
child = campaign.real_runner([pid_file], True, 120.0, halted=lambda: os.path.exists(pid_file) and open(pid_file).read() != "")
print(child.halted, flush=True)
"""


def test_a_process_that_escaped_the_group_and_holds_the_output_open_does_not_keep_the_supervisor_from_ending(tmp_path):
    # The output reader is a daemon thread: a stopped child returns, and the supervisor's own Python then ends, while a
    # process outside the group still holds the output the reader waits on (a minute here).
    pid_file = tmp_path / "escaped.pid"
    env = childenv.child_env(tmp_path / "home")
    began = time.monotonic()
    try:
        done = subprocess.run([sys.executable, "-c", ENDS, ESCAPED, str(pid_file)], check=False, env=env, capture_output=True, timeout=45)
        took = time.monotonic() - began
        assert done.returncode == 0 and done.stdout == b"True\n", done.stderr
        assert pid_file.read_text() != "" and took < 40
    finally:
        if pid_file.exists() and pid_file.read_text() != "" and _signalled(int(pid_file.read_text())):
            os.kill(int(pid_file.read_text()), signal.SIGKILL)
