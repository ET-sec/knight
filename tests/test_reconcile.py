"""knight reconcile: a commit with no outcome becomes `abandoned`, a slot held by a call whose kill was
not confirmed is released once the kill is, and the containers of a call with no open commit are killed as
orphans, each only while no live process holds the call's lease.

The command runs through cli.main against the fake backend (tests/fakebackend.py). The chain is set up with
plain audit.append, as a run would have left it. The crash tests run a call, or a reconcile, in a child process
that dies by os._exit at one point of the crash table (map section 3) and run knight reconcile in the parent,
with the dead child's containers `place`d on the parent's fake daemon. Each test below failed before its change.
"""

from __future__ import annotations

import json
import os
import secrets
import shutil
import subprocess
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from opabin import needs_opa

import dockerargv
import dockercli
import dockerinfo
import fakebackend
from knight import audit, cli, commit, container, daemons, decision, failure, guard, profile, reconcile, records, run, scope

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "scope" / "lab.yaml"
ENGAGEMENT = "lab-001"
ADDRESS = "172.18.0.2"
# What a commit on the fake daemon records about it (run.py keeps these three of its identity).
DAEMON = {"name": "test", "host": "unix:///knight-test/docker.sock", "id": "test-daemon"}
SHA = "0" * 64
REF = {"sha256": SHA, "rank": 1, "entry": 0}
CLAIM = {"plan_sha256": SHA, "plan_entry": 0, "rank": 1, "key": "scout/naabu", "target": "juice-shop.lab.test"}
SCAN = {"engagement": ENGAGEMENT, "run_id": "r1", "lane": "scout", "tool": "naabu", "target": "juice-shop.lab.test", "inputs": {"port_profile": "top100"}}
NAABU_JSON = b'{"host":"172.18.0.2","ip":"172.18.0.2","port":3000,"protocol":"tcp","tls":false}\n'


@pytest.fixture
def fake(monkeypatch):
    return fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=ADDRESS))


@pytest.fixture
def verified(tmp_path):
    path = tmp_path / "lab.yaml"
    shutil.copy(EXAMPLE, path)
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), private, public, path


def _reconcile(capsys, *more):
    code = cli.main(["reconcile", ENGAGEMENT, *more])
    out, err = capsys.readouterr()
    return code, out, err


def _entries():
    return audit.read(ENGAGEMENT)


def _kinds():
    return [e["kind"] for e in _entries()]


def _start(call_id, *, plan=None, claim=None, deadline=None, run_id="r1"):
    """A commit as run.execute writes it (commit.entry_data), on the fake daemon."""
    data = {
        "call_id": call_id,
        "run_id": run_id,
        "lane": "scout",
        "tool": "naabu",
        "plan": plan,
        "daemon": dict(DAEMON),
        "target": "juice-shop.lab.test",
        "address": ADDRESS,
        "deadline": (deadline or datetime.now(UTC) + timedelta(minutes=4)).strftime(commit.DEADLINE_FORMAT),
    }
    if claim is not None:
        data["claim"] = claim
    return audit.append(ENGAGEMENT, audit.CALL_STARTED, data)


def _outcome(start, status="failed", **more):
    """The call's own `call` entry naming its start, as run._record_call writes one."""
    d = start["data"]
    data = {"call_id": d["call_id"], "status": status, "run_id": d["run_id"], "lane": d["lane"], "tool": d["tool"], "target": d["target"],
            "plan": d["plan"], "daemon": d["daemon"], "start_entry": start["seq"], "reasons": [], **more}
    return audit.append(ENGAGEMENT, "call", data)


def _kill_calls(fake):
    return [e for e in fake.events if e[0] == "kill_call"]


def _leases():
    folder = records.home() / "leases" / ENGAGEMENT
    return sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []


def _dies(fn, code):
    """Run `fn` in a child process that must leave by os._exit(code)."""
    with warnings.catch_warnings():
        # The child runs only Knight's own code and leaves by os._exit, so a thread of the parent's is never waited on.
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            fn()
        finally:
            os._exit(3)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == code


def _dying_append(kind, code):
    """audit.append that dies with `code` right after writing an entry of `kind`, or, for `call`, just before it."""
    real = audit.append

    def append(engagement, k, data, *a, **kw):
        if k == kind == "call":
            os._exit(code)
        entry = real(engagement, k, data, *a, **kw)
        if k == kind:
            os._exit(code)
        return entry

    return append


def _planned_sweep(verified, monkeypatch):
    """A recorded plan and its rank 1, the first-look naabu sweep, as a call; the gate says yes to it."""
    from knight import plan

    doc = plan.make(ENGAGEMENT, verified[3], verified[2])
    decision.record_plan(doc, "p.json")
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: run.gate.Decision(True, []))
    return doc, dict(SCAN, plan_sha256=doc["sha256"], rank=1)


@needs_opa
def test_a_commit_with_no_outcome_becomes_abandoned_and_closes_its_claim(verified, fake, capsys):
    # The exit criterion: a call whose process died after its commit held its claim, and so refused every plan, until
    # a halt reached its daemon. knight reconcile kills what is left of it and closes it as `abandoned`.
    from knight import plan

    doc = plan.make(ENGAGEMENT, verified[3], verified[2])
    entry = decision.record_plan(doc, "p.json")["seq"]
    call_id = secrets.token_hex(16)
    start = _start(call_id, plan={"sha256": doc["sha256"], "rank": 1, "entry": entry}, claim=dict(CLAIM, plan_sha256=doc["sha256"], plan_entry=entry))
    guard = fake.place(ENGAGEMENT, "scout", role="guard", call_id=call_id)
    assert decision.open_claims(_entries())
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    last = _entries()[-1]
    assert last["kind"] == "call" and last["data"]["status"] == "abandoned"
    assert last["data"]["failure_class"] == failure.UNKNOWN_OUTCOME and "unstopped" not in last["data"]
    assert last["data"]["start_entry"] == start["seq"] and last["data"]["call_id"] == call_id
    assert guard.state == "removed" and f"entry {start['seq']}" in out
    assert decision.open_claims(_entries()) == [] and audit.open_starts(_entries()) == []
    # An abandoned call is never a refusal: no run credential counts it.
    assert not failure.counted(last["data"])
    decision.record_plan(plan.make(ENGAGEMENT, verified[3], verified[2]), "p2.json")


def test_a_live_call_is_left_alone(fake, capsys):
    # A process that still runs its call holds the call's lease; reconcile kills nothing of it and writes nothing.
    from knight import reconcile

    call_id = secrets.token_hex(16)
    held_r, held_w = os.pipe()
    done_r, done_w = os.pipe()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            with reconcile.lease(ENGAGEMENT, call_id):
                os.write(held_w, b"1")
                os.read(done_r, 1)
        finally:
            os._exit(0)
    try:
        assert os.read(held_r, 1) == b"1"
        start = _start(call_id)
        box = fake.place(ENGAGEMENT, "scout", call_id=call_id)
        before = _entries()
        code, out, _ = _reconcile(capsys)
        assert code == 1
        assert _entries() == before and box.state == "running" and _kill_calls(fake) == []
        assert f"entry {start['seq']}" in out and "lease" in out
    finally:
        os.write(done_w, b"1")
        os.waitpid(pid, 0)


def test_the_orphan_sweep_leaves_alone_a_live_call_that_has_not_committed_yet(fake, capsys):
    # A call whose process still runs and has not reached its commit has no open start, so only its
    # lease keeps the orphan sweep off its guard and its lookup. No test held a lease with no start behind it.
    from knight import reconcile

    call_id = secrets.token_hex(16)
    held_r, held_w = os.pipe()
    done_r, done_w = os.pipe()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            with reconcile.lease(ENGAGEMENT, call_id):
                os.write(held_w, b"1")
                os.read(done_r, 1)
        finally:
            os._exit(0)
    try:
        assert os.read(held_r, 1) == b"1"
        tool_guard = fake.place(ENGAGEMENT, "scout", role="guard", call_id=call_id)
        lookup = fake.place(ENGAGEMENT, "scout", role="resolve", call_id=call_id, state="created")
        code, out, _ = _reconcile(capsys)
        assert code == 1
        assert tool_guard.state == "running" and lookup.state == "created"
        assert _kill_calls(fake) == [] and "orphan_killed" not in _kinds()
        assert f"call {call_id}" in out and "is live, its process holds its lease" in out
    finally:
        os.write(done_w, b"1")
        os.waitpid(pid, 0)


def test_a_daemon_that_answers_with_another_id_leaves_the_call_abandoned_unstopped(monkeypatch, capsys):
    # The start recorded daemon id test-daemon; the daemon at that socket now says it is another, so
    # nothing it lists can confirm the call's containers are gone. The call is abandoned unstopped, it keeps its start,
    # its claim and its address, and reconcile removes nothing on a daemon that is not the one the call ran on.
    other = fakebackend.install(monkeypatch, fakebackend.FakeBackend(default_address=ADDRESS, daemon_id="other"))
    call_id = secrets.token_hex(16)
    start = _start(call_id, plan=REF, claim=CLAIM)
    box = other.place(ENGAGEMENT, "scout", role="guard", call_id=call_id)
    code, out, _ = _reconcile(capsys)
    assert code == 1, out
    last = _entries()[-1]
    assert last["kind"] == "call" and last["data"]["status"] == "abandoned" and last["data"]["unstopped"] is True
    reason = " ".join(last["data"]["reasons"])
    assert "now reports id other" in reason and "not test-daemon" in reason
    entries = _entries()
    assert [w["seq"] for w in audit.open_starts(entries)] == [start["seq"]]
    assert [c["seq"] for c in decision.open_claims(entries)] == [start["seq"]]
    assert commit.holders(entries, ADDRESS) == [start["seq"]]
    assert box.state == "running" and _kill_calls(other) == []


def test_a_kill_the_daemon_does_not_confirm_stays_held_until_a_later_reconcile_confirms_it(fake, capsys):
    # The daemon answers with the recorded id but still lists the call's container after the kill.
    # The call is abandoned unstopped and holds its claim and its address; once a later reconcile sees the kill
    # confirmed, a slot_release frees them.
    call_id = secrets.token_hex(16)
    start = _start(call_id, plan=REF, claim=CLAIM)
    box = fake.place(ENGAGEMENT, "scout", call_id=call_id)
    fake.kill_call_fails = "permission denied"
    code, out, _ = _reconcile(capsys)
    assert code == 1, out
    last = _entries()[-1]
    assert last["kind"] == "call" and last["data"]["status"] == "abandoned" and last["data"]["unstopped"] is True
    assert "still listed" in " ".join(last["data"]["reasons"])
    entries = _entries()
    assert "slot_release" not in _kinds() and box.state == "running"
    assert [w["seq"] for w in audit.open_starts(entries)] == [start["seq"]]
    assert [c["seq"] for c in decision.open_claims(entries)] == [start["seq"]]
    assert commit.holders(entries, ADDRESS) == [start["seq"]]
    fake.kill_call_fails = None
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    last = _entries()[-1]
    assert last["kind"] == "slot_release" and last["data"]["how"] == "kill_confirmed" and last["data"]["start_entry"] == start["seq"]
    entries = _entries()
    assert box.state == "removed" and audit.open_starts(entries) == [] and decision.open_claims(entries) == [] and commit.holders(entries, ADDRESS) == []


def test_an_unreachable_daemon_gives_abandoned_unstopped_and_a_slot_that_stays_held(fake, capsys):
    # With the daemon down nothing can confirm the call's containers are gone, so its outcome says so and its claim
    # and its address stay held: nothing but a confirmed kill, or a halt that reaches the daemon, releases them.
    call_id = secrets.token_hex(16)
    start = _start(call_id, plan=REF, claim=CLAIM)
    fake.down = "Cannot connect to the Docker daemon"
    code, out, _ = _reconcile(capsys)
    assert code == 1
    last = _entries()[-1]
    assert last["kind"] == "call" and last["data"]["status"] == "abandoned" and last["data"]["unstopped"] is True
    assert last["data"]["failure_class"] == failure.UNKNOWN_OUTCOME and "did not answer" in " ".join(last["data"]["reasons"])
    entries = _entries()
    assert [w["seq"] for w in audit.open_starts(entries)] == [start["seq"]]
    assert [c["seq"] for c in decision.open_claims(entries)] == [start["seq"]]
    assert commit.holders(entries, ADDRESS) == [start["seq"]]
    code, _, _ = _reconcile(capsys)
    assert code == 1 and _entries() == entries


def test_a_slot_release_closes_an_unstopped_start_and_its_claim():
    # open_starts and open_claims read no `slot_release`, so a call whose kill was not confirmed held its address and
    # its claim for good.
    start = _start(secrets.token_hex(16), plan=REF, claim=CLAIM)
    _outcome(start, unstopped=True)
    assert audit.open_starts(_entries()) and decision.open_claims(_entries())
    audit.append(ENGAGEMENT, "slot_release", {"start_entry": start["seq"], "call_id": start["data"]["call_id"], "how": "kill_confirmed"})
    entries = _entries()
    assert audit.open_starts(entries) == [] and decision.open_claims(entries) == [] and commit.holders(entries, ADDRESS) == []
    assert "slot_release" in decision.NO_FACT and "orphan_killed" in decision.NO_FACT


def test_a_confirmed_kill_writes_slot_release_and_frees_the_claim_and_the_address(fake, capsys):
    # The call's own outcome said its kill was not confirmed; once its daemon answers and lists none of its
    # containers after a kill, reconcile releases its slot.
    call_id = secrets.token_hex(16)
    start = _start(call_id, plan=REF, claim=CLAIM)
    _outcome(start, unstopped=True, failure_class=failure.TOOL)
    box = fake.place(ENGAGEMENT, "scout", call_id=call_id)
    assert commit.holders(_entries(), ADDRESS) == [start["seq"]]
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    last = _entries()[-1]
    assert last["kind"] == "slot_release" and last["data"]["how"] == "kill_confirmed"
    assert last["data"]["start_entry"] == start["seq"] and last["data"]["call_id"] == call_id
    assert box.state == "removed"
    entries = _entries()
    assert audit.open_starts(entries) == [] and decision.open_claims(entries) == [] and commit.holders(entries, ADDRESS) == []
    assert [e["kind"] for e in entries].count("call") == 1


def test_orphans_without_a_commit_are_killed_and_recorded(fake, capsys):
    # A process that died before its commit, or a container left behind by a call that is closed, has no open start
    # for a halt to follow; reconcile finds them by their knight.call label and records them in one entry.
    orphan = secrets.token_hex(16)
    tool_guard = fake.place(ENGAGEMENT, "scout", role="guard", call_id=orphan)
    lookup = fake.place(ENGAGEMENT, "scout", role="resolve", call_id=orphan, state="created")
    lookup_guard = fake.place(ENGAGEMENT, "scout", role="guard", call_id=orphan)
    closed = secrets.token_hex(16)
    _outcome(_start(closed), status="done")
    straggler = fake.place(ENGAGEMENT, "scout", call_id=closed)
    elsewhere = fake.place("lab-002", "scout", call_id=secrets.token_hex(16))
    unlabelled = fake.place(ENGAGEMENT, "scout")
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    last = _entries()[-1]
    assert last["kind"] == "orphan_killed" and _kinds().count("orphan_killed") == 1
    killed = {c["call_id"]: sorted(c["containers"]) for c in last["data"]["calls"]}
    assert killed == {orphan: sorted([tool_guard.id, lookup.id, lookup_guard.id]), closed: [straggler.id]}
    assert all(b.state == "removed" for b in (tool_guard, lookup, lookup_guard, straggler))
    assert elsewhere.state == "running" and unlabelled.state == "running"
    assert orphan in out and closed in out


def test_an_orphan_whose_kill_is_not_confirmed_is_left_and_recorded_beside_the_one_removed(fake, capsys, monkeypatch):
    # No test had the orphan sweep meet a kill the daemon did not confirm. The removed orphan is
    # recorded under `calls`; the other stays running, is recorded under `unconfirmed` and is named on a LEFT line,
    # so reconcile exits 1.
    gone, stuck = sorted(secrets.token_hex(16) for _ in range(2))
    gone_box = fake.place(ENGAGEMENT, "scout", role="guard", call_id=gone)
    stuck_box = fake.place(ENGAGEMENT, "scout", role="guard", call_id=stuck)
    real_kill = fake.kill_call
    why = f"the Docker daemon test at unix:///knight-test/docker.sock still listed {stuck_box.id} of call {stuck}: permission denied"

    def kill_call(call_id):
        if call_id == stuck:
            fake.events.append(("kill_call", call_id, [stuck_box.id]))
            raise daemons.UnconfirmedError(why, [], [stuck_box.id])
        return real_kill(call_id)

    monkeypatch.setattr(fake, "kill_call", kill_call)
    code, out, _ = _reconcile(capsys)
    assert code == 1, out
    assert f"LEFT: call {stuck} on the Docker daemon test at unix:///knight-test/docker.sock: {why}" in out
    last = _entries()[-1]
    assert last["kind"] == "orphan_killed" and _kinds().count("orphan_killed") == 1
    daemon = {"name": "test", "host": "unix:///knight-test/docker.sock"}
    assert last["data"]["calls"] == [{"daemon": daemon, "call_id": gone, "containers": [gone_box.id]}]
    assert last["data"]["unconfirmed"] == [{"daemon": daemon, "call_id": stuck, "containers": [stuck_box.id], "reason": why}]
    assert gone_box.state == "removed" and stuck_box.state == "running" and _leases() == []


def test_reconcile_twice_changes_nothing(fake, capsys):
    call_id = secrets.token_hex(16)
    _start(call_id, plan=REF, claim=CLAIM)
    fake.place(ENGAGEMENT, "scout", call_id=call_id)
    fake.place(ENGAGEMENT, "scout", call_id=secrets.token_hex(16))
    assert _reconcile(capsys)[0] == 0
    entries, kills = _entries(), len(_kill_calls(fake))
    code, out, _ = _reconcile(capsys)
    assert code == 0 and _entries() == entries and len(_kill_calls(fake)) == kills
    assert "nothing" in out
    assert _leases() == []


def test_reconcile_on_a_torn_tail_refuses_and_names_the_repair(fake, capsys):
    # A chain whose last write never finished cannot say which calls are open, so reconcile kills nothing and names
    # the two commands that can act on it: the signed repair, and the halt, which kills whatever the chain says.
    call_id = secrets.token_hex(16)
    _start(call_id)
    box = fake.place(ENGAGEMENT, "scout", call_id=call_id)
    with audit.chain_path(ENGAGEMENT).open("a", encoding="utf-8") as fh:
        fh.write('{"seq": 1, "kind": "call"')
    code, _, err = _reconcile(capsys)
    assert code == 2
    assert f"knight audit repair {ENGAGEMENT}" in err and f"knight halt {ENGAGEMENT}" in err
    assert box.state == "running" and _kill_calls(fake) == []


def test_legacy_starts_without_a_call_id_are_reported_not_touched(fake, capsys):
    # A start an older Knight wrote names no call, so no lease or label ties a container to it: knight halt reaches it.
    legacy = audit.append(ENGAGEMENT, audit.CALL_STARTED, {"run_id": "r0", "lane": "scout", "tool": "nmap", "daemon": dict(DAEMON)})
    box = fake.place(ENGAGEMENT, "scout")
    code, out, _ = _reconcile(capsys)
    assert code == 1
    assert f"entry {legacy['seq']}" in out and f"knight halt {ENGAGEMENT}" in out
    assert _entries()[-1]["seq"] == legacy["seq"] and box.state == "running" and _kill_calls(fake) == []


def test_the_deadline_release_stays_off_until_enabled(fake, monkeypatch, capsys):
    # The release after the hard deadline rests on the guard's drop at its deadline, which only the lab job's live
    # test shows; until the owner turns it on, a slot whose kill is not confirmed stays held past any deadline.
    from knight import reconcile

    assert reconcile.DEADLINE_RELEASE is False and reconcile.RELEASE_MARGIN_SECONDS == 300
    now = datetime.now(UTC)
    old = _start(secrets.token_hex(16), deadline=now - timedelta(minutes=10))
    recent = _start(secrets.token_hex(16), deadline=now - timedelta(minutes=4))
    fake.down = "Cannot connect to the Docker daemon"
    assert _reconcile(capsys)[0] == 1
    assert _reconcile(capsys)[0] == 1
    assert "slot_release" not in _kinds() and len(audit.open_starts(_entries())) == 2
    monkeypatch.setattr(reconcile, "DEADLINE_RELEASE", True)
    code, out, _ = _reconcile(capsys)
    assert code == 1
    releases = [e for e in _entries() if e["kind"] == "slot_release"]
    assert [(e["data"]["start_entry"], e["data"]["how"]) for e in releases] == [(old["seq"], "deadline_passed")]
    assert [w["seq"] for w in audit.open_starts(_entries())] == [recent["seq"]]


# --- the crash table (map section 3): a child dies at one point, the parent reconciles -----------------------


@needs_opa
def test_crash_point_1_death_before_the_commit_leaves_orphans_that_reconcile_kills(verified, fake, monkeypatch, capsys):
    _, call = _planned_sweep(verified, monkeypatch)
    fake.answers = {"naabu.port_discovery": lambda r: NAABU_JSON}
    fake.on_guard_start = lambda r: None if r.resolving else os._exit(17)
    _dies(lambda: run.execute(dict(call), verified[0], verified[2]), 17)
    assert audit.CALL_STARTED not in _kinds() and decision.open_claims(_entries()) == []
    # The dead child's lease file names its call; its containers are put on the parent's daemon as it left them.
    (call_id,) = _leases()
    tool_guard = fake.place(ENGAGEMENT, "scout", role="guard", run_id="r1", call_id=call_id)
    lookup = fake.place(ENGAGEMENT, "scout", role="resolve", run_id="r1", call_id=call_id, state="created")
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    last = _entries()[-1]
    assert last["kind"] == "orphan_killed"
    assert [(c["call_id"], sorted(c["containers"])) for c in last["data"]["calls"]] == [(call_id, sorted([tool_guard.id, lookup.id]))]
    assert tool_guard.state == lookup.state == "removed" and _leases() == []


@needs_opa
def test_crash_point_2_death_after_the_commit_is_abandoned_and_its_rank_stays_claimed(verified, fake, monkeypatch, capsys):
    _, call = _planned_sweep(verified, monkeypatch)
    fake.answers = {"naabu.port_discovery": lambda r: NAABU_JSON}

    def child():
        audit.append = _dying_append(audit.CALL_STARTED, 18)
        run.execute(dict(call), verified[0], verified[2])

    _dies(child, 18)
    start = _entries()[-1]
    assert start["kind"] == audit.CALL_STARTED
    call_id = start["data"]["call_id"]
    tool_guard = fake.place(ENGAGEMENT, "scout", role="guard", run_id="r1", call_id=call_id)
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    last = _entries()[-1]
    assert last["kind"] == "call" and last["data"]["status"] == "abandoned" and "unstopped" not in last["data"]
    entries = _entries()
    assert decision.open_claims(entries) == [] and commit.holders(entries, start["data"]["address"]) == []
    assert tool_guard.state == "removed"
    # The plan rank stays spent: the same job needs a new plan.
    again = run.execute(dict(call), verified[0], verified[2])
    assert again.status == "refused" and "already claimed" in " ".join(again.reasons)


@needs_opa
def test_crash_point_4_death_before_the_outcome_entry_is_abandoned(verified, fake, monkeypatch, capsys):
    _, call = _planned_sweep(verified, monkeypatch)
    fake.answers = {"naabu.port_discovery": lambda r: NAABU_JSON}

    def child():
        audit.append = _dying_append("call", 19)
        run.execute(dict(call), verified[0], verified[2])

    _dies(child, 19)
    start = _entries()[-1]
    assert start["kind"] == audit.CALL_STARTED and any(records.run_dir(ENGAGEMENT, "r1").iterdir())
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    last = _entries()[-1]
    assert last["kind"] == "call" and last["data"]["status"] == "abandoned" and last["data"]["start_entry"] == start["seq"]
    assert audit.open_starts(_entries()) == [] and decision.open_claims(_entries()) == []


@needs_opa
def test_crash_point_5_a_torn_write_refuses_reconcile_and_halt_still_kills(verified, fake, monkeypatch, capsys, real_stop_containers):
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    _, call = _planned_sweep(verified, monkeypatch)
    fake.answers = {"naabu.port_discovery": lambda r: NAABU_JSON}

    def child():
        audit.append = _dying_append(audit.CALL_STARTED, 18)
        run.execute(dict(call), verified[0], verified[2])

    _dies(child, 18)
    call_id = _entries()[-1]["data"]["call_id"]
    tool_guard = fake.place(ENGAGEMENT, "scout", role="guard", run_id="r1", call_id=call_id)
    # The write a dying process cut short.
    with audit.chain_path(ENGAGEMENT).open("a", encoding="utf-8") as fh:
        fh.write('{"seq": 3, "kind": "call", "data": {"status": "do')
    code, _, err = _reconcile(capsys)
    assert code == 2 and "knight audit repair" in err and "knight halt" in err
    assert tool_guard.state == "running"
    cli.main(["halt", ENGAGEMENT, "--reason", "a torn chain"])
    assert tool_guard.state == "killed"


def test_crash_point_6_death_inside_reconcile_after_the_kill_is_finished_by_the_next_run(fake, capsys):
    call_id = secrets.token_hex(16)
    start = _start(call_id, plan=REF, claim=CLAIM)
    box = fake.place(ENGAGEMENT, "scout", role="guard", call_id=call_id)

    def child():
        audit.append = _dying_append("call", 20)
        cli.main(["reconcile", ENGAGEMENT])

    _dies(child, 20)
    assert _entries()[-1]["seq"] == start["seq"]
    # The child removed the guard on its own copy of the fake daemon before it died; a real daemon would not list it
    # again, so the parent's copy is told the same. The next reconcile then finds nothing to remove and still settles.
    box.state = "removed"
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    assert [e for e in fake.events if e[0] == "kill_call"] == [("kill_call", call_id, [])]
    calls = [e for e in _entries() if e["kind"] == "call"]
    assert len(calls) == 1 and calls[0]["data"]["status"] == "abandoned" and "unstopped" not in calls[0]["data"]
    assert calls[0]["data"]["containers_removed"] == [] and calls[0]["data"]["start_entry"] == start["seq"]
    assert audit.open_starts(_entries()) == [] and _leases() == []


def test_reconcile_lists_knight_net_when_its_socket_is_there(fake, capsys, monkeypatch, tmp_path, real_knight_net):
    # knight-net is a third daemon, so an orphan a dead process left there, with no start in the
    # chain to name its daemon, is found by knight-net's socket alone, as knight-re's is. Failed before the change: no
    # knight-net name existed, so reconcile never asked knight-net and the orphan ran on.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    sock = tmp_path / "vms" / "knight-net" / "sock" / "docker.sock"
    host = f"unix://{sock}"
    found = [(d.name, d.host) for d in reconcile._daemons([], reconcile.Report(ENGAGEMENT))]
    assert found == [("test", DAEMON["host"])]
    sock.parent.mkdir(parents=True)
    sock.touch()
    found = [(d.name, d.host) for d in reconcile._daemons([], reconcile.Report(ENGAGEMENT))]
    assert found == [("test", DAEMON["host"]), ("knight-net", host)]
    net = fakebackend.FakeBackend(daemon=daemons.Daemon("knight-net", host), daemon_id="net-1")
    fakebackend.install(monkeypatch, fake, net)
    orphan = secrets.token_hex(16)
    box = net.place(ENGAGEMENT, "web", role="guard", call_id=orphan)
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    last = _entries()[-1]
    assert last["kind"] == "orphan_killed" and box.state == "removed"
    assert last["data"]["calls"] == [{"daemon": {"name": "knight-net", "host": host}, "call_id": orphan, "containers": [box.id]}]


def test_daemons_skips_knight_net_when_its_socket_cannot_be_read(fake, monkeypatch, tmp_path, real_knight_net):
    # reconcile.py 383: a knight-net instance volume that cannot be read is left out, not crashed on.
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))

    def boom():
        raise OSError("the knight-net instance volume cannot be read")

    monkeypatch.setattr(reconcile.daemons, "knight_net", boom)
    found = [(d.name, d.host) for d in reconcile._daemons([], reconcile.Report(ENGAGEMENT))]
    assert found == [("test", DAEMON["host"])]


# --- A tool's container runs without --rm, so a crash between its wait and its removal leaves it exited ---------
# Docker.run reads the container's State and only then removes it (docker rm -f in a finally), so a Knight process
# that dies between the two leaves the container exited, with its call's labels, and its guard still running. The
# crash half failed before F3's reader (41de7c08: the container ran with --rm and nothing ran after its wait); the
# sweep and reconcile halves pin what clears it, so a later change cannot assume a halt's sweep does.

NMAP = profile.load("scout", "nmap")
# nmap's profile with no `output` key: the unwrapped path, whose docker run takes no control stream on its stdin.
UNWRAPPED = profile.Profile({key: value for key, value in NMAP.data.items() if key != "output"})


def _crashes_after_the_wait(monkeypatch, log, prof, argv, spec, commit_step=None):
    """Docker.run on the test daemon in a process that dies once the tool's docker run has returned, at the State read
    before the removal, so nothing Docker.run does after it runs. Each docker command it sends is a line of `log`, and
    it holds the call's lease, as run.execute does. It runs in a forked child, so its patches never reach the test."""

    def popen(cmd, **kwargs):
        if Path(str(cmd[0])).name != "docker":
            return dockercli.REAL_POPEN(cmd, **kwargs)
        with log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(list(cmd)) + "\n")
        if dockerargv.sub(cmd) == "inspect":
            # The process is killed here, after the wait: its finally never runs.
            os._exit(23)
        return dockerinfo.Process(list(cmd), b"<nmaprun/>", b"", 0, False, stdin=kwargs.get("stdin"))

    from knight import reconcile

    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(shutil, "which", lambda name, *a, **k: dockercli.DOCKER if name == "docker" else dockercli.REAL_WHICH(name, *a, **k))
    monkeypatch.setattr(guard, "start", lambda *a, **k: a[2])
    monkeypatch.setattr(guard, "stop", lambda name, *, daemon: None)
    # The guard's own address, read at the commit with a docker inspect of its own (main's guard.source_address), is
    # answered here, so the only docker inspect this process sends is the tool's State read it dies at.
    monkeypatch.setattr(guard, "source_address", lambda name, network, toward, **_: fakebackend.SOURCE_ADDRESSES[6 if ":" in toward else 4])
    with reconcile.lease(ENGAGEMENT, spec.call_id):
        container.Docker(daemons.lanes()).run(prof, argv, "knight-nmap:test", spec, name="knight-crash", timeout=7, commit=commit_step)


@pytest.mark.parametrize("phase", ["lookup", "tool"])
def test_a_crash_between_the_wait_and_the_remove_leaves_an_exited_container_reconcile_removes_and_a_sweep_does_not(
    phase, monkeypatch, capsys, tmp_path, real_sweep, real_drop_all,
):
    # lookup: a name lookup's container, before the call's commit, so no start names the call and reconcile's orphan
    # pass removes it. tool: the tool's container, after the commit, so the start is open and reconcile's first pass
    # abandons the call and removes it. Both remove by the call's label (Backend.kill_call: docker ps -a, docker rm -f).
    call_id = secrets.token_hex(16)
    lookup = phase == "lookup"
    spec = container.Isolation(
        "knight-lab", "r1", ENGAGEMENT, "scout", allowed=guard.EMBEDDED_RESOLVER if lookup else ADDRESS,
        guard_image="knight-guard:test", mode=container.RESOLVE if lookup else container.GUARDED, call_id=call_id,
        attempt=1, deadline=datetime.now(UTC) + timedelta(minutes=4),
    )
    if lookup:
        prof, argv, step = NMAP, NMAP.resolve_argv("juice-shop.lab.test"), None
    else:
        prof, argv, step = UNWRAPPED, ["nmap", "-sT", "--top-ports", "100", ADDRESS], (lambda **_: _start(call_id) and None)
    log = tmp_path / "sent.jsonl"
    _dies(lambda: _crashes_after_the_wait(monkeypatch, log, prof, argv, spec, step), 23)

    # The process sent the container's docker run and the State read it died at, and no docker rm -f; the run carried
    # no --rm, so the daemon keeps the container, exited, with the labels of the call.
    sent = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [dockerargv.sub(cmd) for cmd in sent] == ["run", "inspect"]
    assert "--rm" not in dockerargv.args(sent[0])
    labels = dict(value.split("=", 1) for flag, value in zip(sent[0], sent[0][1:], strict=False) if flag == "--label")
    assert labels["knight.call"] == call_id and labels["knight.engagement"] == ENGAGEMENT
    assert [w["data"]["call_id"] for w in audit.open_starts(_entries())] == ([call_id] if phase == "tool" else [])
    assert _leases() == [call_id]

    # The daemon as the dead process left it: the exited container, and its guard, removed after it, still running.
    engine = dockercli.Engine(DAEMON["host"], DAEMON["id"])
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    keys = {key.removeprefix("knight."): value for key, value in labels.items()}
    left = engine.leave(**keys)
    guard_id = engine.start(**keys, role="guard")

    # A halt's sweep: its docker kill lists running containers only and its removal created ones only, so the guard is
    # killed and the exited container stays.
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    (row,) = audit.sweep(ENGAGEMENT, twice=True)
    assert row["reached"] is True and row["killed"] == [guard_id] and engine.killed == [guard_id]
    assert list(engine.exited) == [left] and engine.removed == []
    assert not any(left in cmd for cmd in docker.argvs)

    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    assert engine.exited == {} and engine.running == {} and engine.removed == [left]
    swept = [dockerargv.args(cmd) for cmd in docker.argvs]
    assert ["ps", "-a", "--format", dockercli.CALL_FORMAT, "--filter", f"label=knight.call={call_id}"] in swept
    assert ["rm", "-f", "--", left] in swept
    last = _entries()[-1]
    if phase == "lookup":
        daemon = {"name": DAEMON["name"], "host": DAEMON["host"]}
        assert last["kind"] == "orphan_killed" and last["data"]["calls"] == [{"daemon": daemon, "call_id": call_id, "containers": [left]}]
    else:
        assert last["kind"] == "call" and last["data"]["status"] == "abandoned" and "unstopped" not in last["data"]
        assert last["data"]["containers_removed"] == [left]
    assert audit.open_starts(_entries()) == [] and _leases() == []
