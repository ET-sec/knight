"""knight reconcile: a commit with no outcome becomes `abandoned`, a slot held by a call whose kill was
not confirmed is released once the kill is, and the containers of a call with no open commit are killed as
orphans, each only while no live process holds the call's lease.

The command runs through cli.main against the fake backend (tests/fakebackend.py). The chain is set up with
plain audit.append, as a run would have left it. The crash tests run a call, or a reconcile, in a child process
that dies by os._exit at one point of the crash table (map section 3) and run knight reconcile in the parent,
with the dead child's containers `place`d on the parent's fake daemon. Each test below failed before its change.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
import typing
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from opabin import needs_opa

import childenv
import dockerargv
import dockercli
import dockerinfo
import fakebackend
import fdlist
from knight import audit, cli, commit, container, daemons, decision, failure, guard, profile, reconcile, records, run, scope
from knight.anchor import AnchorError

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


@pytest.mark.parametrize("closed", [False, True])
def test_a_dead_call_on_a_binary_keeps_the_binarys_name_and_gains_no_target(verified, fake, monkeypatch, capsys, closed):
    # A call of lane re commits its artifact and no target (commit.subject). The abandoned outcome copied the target alone,
    # so the chain, and every report on it, lost the one word that says which binary the dead call was on.
    call_id, sha = secrets.token_hex(16), "ab" * 32
    asked = {"run_id": "r1", "lane": "re", "tool": "re-identify", "artifact": sha}
    start = audit.append(ENGAGEMENT, audit.CALL_STARTED, commit.entry_data(asked, daemon=dict(DAEMON), plan=None, address=None, call_id=call_id))
    if closed:
        _halt_reaching_the_daemon(monkeypatch)
        _resumed(verified)
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    (ended,) = [e["data"] for e in _entries() if e["kind"] == "call"]
    assert ended["status"] == reconcile.ABANDONED and ended["start_entry"] == start["seq"]
    assert ended.get("artifact") == sha and "target" not in ended


@pytest.mark.parametrize("held, named", [({"target": "a.test"}, {"target": "a.test"}), ({}, {"target": None}), (None, {"target": None})])
def test_an_abandoned_outcome_names_what_its_start_names_and_a_start_that_names_nothing_stops_no_reconcile(held, named):
    ended = reconcile._abandoned({"seq": 4, "data": held}, "c", "said", [], unstopped=False)
    assert {k: ended[k] for k in ("target", "artifact") if k in ended} == named


def test_a_call_that_ended_unknown_is_left_failed_and_never_settled_done(verified, fake, capsys):
    # OOM-FC Q2(b), reconcile: a call whose memory verdict was unknown wrote its own failed call entry (run.MEM_NO_DOCKER
    # here), which closes its start, so reconcile settles nothing of it. It is never written done or released as a clean
    # end: its one call entry stays failed with the fixed reason, and no start is left open.
    call_id = secrets.token_hex(16)
    start = _start(call_id)
    _outcome(start, status="failed", failure_class=failure.INFRA_TRANSIENT, reasons=[run.MEM_NO_DOCKER])
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    calls = [e for e in _entries() if e["kind"] == "call" and e["data"]["call_id"] == call_id]
    assert len(calls) == 1
    assert calls[0]["data"]["status"] == "failed" and calls[0]["data"]["reasons"] == [run.MEM_NO_DOCKER]
    assert audit.open_starts(_entries()) == []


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
    # The parent keeps no writing end of this pipe, so a child that ends before it holds the lease reads as an end of
    # file here and fails the test at once; it used to be a wait with no end.
    os.close(held_w)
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
    # The parent keeps no writing end of this pipe, so a child that ends before it holds the lease reads as an end of
    # file here and fails the test at once; it used to be a wait with no end.
    os.close(held_w)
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


# An off-lab knight-net call holds the net
# relay's one port, so its start names the relay (commit.entry_data's `net_relay`), and a second such call asks one more
# slot in commit.check, as though per_target were 1, over every open start that names a relay.
RELAY = {"pid": 4242, "started": 1766300000.123456}
OFF_LAB = "203.0.113.7"


def _relay_start(call_id, address=OFF_LAB):
    data = commit.entry_data(dict(SCAN, lane="web", tool="zap"), daemon=dict(DAEMON), plan=None, address=address, call_id=call_id,
                             deadline=datetime.now(UTC) + timedelta(minutes=4), net_relay=dict(RELAY))
    return audit.append(ENGAGEMENT, audit.CALL_STARTED, data)


def _relay_verdict(verified, address="198.51.100.20", relay=True):
    return commit.check(_entries(), dict(SCAN, lane="web", tool="zap", target=address), nonce=None, ref=None, verified_scope=verified[0],
                        expect_entry=None, address=address, per_target=4, net_relay=relay)


def test_a_start_names_its_relay_only_when_it_has_one():
    with_relay = commit.entry_data(dict(SCAN), daemon=dict(DAEMON), plan=None, address=OFF_LAB, net_relay=dict(RELAY))
    # `net_relay`, never `relay`, which the recording relay's entry names.
    assert with_relay["net_relay"] == RELAY and "relay" not in with_relay
    # A call with no relay keeps the start's older shape, so every lab call's entry is byte for byte as before.
    assert not {"relay", "net_relay"} & set(commit.entry_data(dict(SCAN), daemon=dict(DAEMON), plan=None, address=ADDRESS))


def test_a_start_says_whether_it_carried_a_credential_when_its_tool_can():
    # True when it did, false for a tool that can and did not (written by the run
    # loop's start_credential), and nothing at all otherwise, so every other start keeps its bytes.
    assert commit.entry_data(dict(SCAN), daemon=dict(DAEMON), plan=None, address=OFF_LAB, credential=True)["credential"] is True
    assert "credential" not in commit.entry_data(dict(SCAN), daemon=dict(DAEMON), plan=None, address=OFF_LAB)
    # False is written too, for a tool that can carry one and did not.
    assert commit.entry_data(dict(SCAN), daemon=dict(DAEMON), plan=None, address=OFF_LAB, credential=False)["credential"] is False


def test_a_second_off_lab_knight_net_call_waits_for_the_relay_slot_uncounted(verified, fake, capsys):
    first = _relay_start(secrets.token_hex(16))
    assert commit.relay_holders(_entries()) == [first["seq"]]
    # Another address, and per_target 4: the relay's one port still holds the second call back, as infra_transient,
    # which no run credential counts.
    verdict = _relay_verdict(verified)
    assert verdict.reason == commit.relay_busy([first["seq"]]) and verdict.failure_class == failure.INFRA_TRANSIENT
    assert f"audit chain entry {first['seq']}" in verdict.reason and "net relay" in verdict.reason
    assert not failure.counted({"status": "refused", "failure_class": verdict.failure_class})
    # A call that opens no relay (a lab call) never asks the slot.
    assert _relay_verdict(verified, relay=False).reason is None
    # Once the first call's outcome names its start, the slot is free and the second runs.
    _outcome(first, status="done")
    assert commit.relay_holders(_entries()) == [] and _relay_verdict(verified).reason is None


def test_a_relay_start_of_a_call_that_died_holds_the_slot_until_reconcile_abandons_it(verified, fake, capsys):
    # The call's process died after its commit, so its start has no outcome and holds the slot; the
    # next off-lab call is refused infra_transient. knight reconcile takes the free lease and abandons the start, which
    # frees the relay slot with its address slot.
    call_id = secrets.token_hex(16)
    start = _relay_start(call_id)
    fake.place(ENGAGEMENT, "web", role="guard", call_id=call_id)
    assert _relay_verdict(verified).failure_class == failure.INFRA_TRANSIENT
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    last = _entries()[-1]
    assert last["kind"] == "call" and last["data"]["status"] == "abandoned" and last["data"]["start_entry"] == start["seq"]
    assert commit.relay_holders(_entries()) == [] and _relay_verdict(verified).reason is None


def test_a_relay_start_reconcile_cannot_confirm_stays_unstopped_and_keeps_the_slot(verified, fake, capsys):
    # When the daemon does not confirm the call's containers are gone, the abandon is unstopped and the slot stays
    # held, so the next off-lab call is still refused: fail closed.
    start = _relay_start(secrets.token_hex(16))
    fake.down = "Cannot connect to the Docker daemon"
    code, _, _ = _reconcile(capsys)
    assert code == 1
    last = _entries()[-1]
    assert last["kind"] == "call" and last["data"]["status"] == "abandoned" and last["data"]["unstopped"] is True
    assert commit.relay_holders(_entries()) == [start["seq"]]
    assert _relay_verdict(verified).failure_class == failure.INFRA_TRANSIENT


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


def _chain_fails_for(monkeypatch, lost, first):
    """What the pass needs of the chain fails for the start at entry `first` alone: its entry on a full disk, its entry
    for a held lock, or the read before its kill."""
    real, entries, reads = audit.append, audit.entries, []

    def append(engagement, kind, data, *args, **kwargs):
        if data.get("start_entry") == first and lost != "its_read":
            raise audit.LockTimeout("the lock is held") if lost == "a_held_lock" else OSError(28, "No space left on device")
        return real(engagement, kind, data, *args, **kwargs)

    def read(engagement):
        reads.append(1)
        if lost == "its_read" and len(reads) == 2:
            raise audit.LockTimeout("the lock is held")
        return entries(engagement)

    monkeypatch.setattr(audit, "append", append)
    monkeypatch.setattr(audit, "entries", read)


@pytest.mark.parametrize("lost", ["a_full_disk", "a_held_lock", "its_read"])
def test_a_start_the_chain_fails_for_never_ends_the_pass(fake, monkeypatch, capsys, lost):
    # A full disk, or a lock held as the second read came, ended the pass where it stood, with an error that said
    # nothing had been done. The calls behind it kept their containers running.
    ids = [secrets.token_hex(16) for _ in range(2)]
    starts = [_start(c) for c in ids]
    boxes = [fake.place(ENGAGEMENT, "scout", call_id=c) for c in ids]
    orphan = fake.place(ENGAGEMENT, "scout", call_id=secrets.token_hex(16))
    with monkeypatch.context() as patch:
        _chain_fails_for(patch, lost, starts[0]["seq"])
        report = reconcile.reconcile(ENGAGEMENT)
    assert boxes[1].state == "removed" and orphan.state == "removed"
    assert boxes[0].state == ("running" if lost == "its_read" else "removed")
    assert report["unreached"] == [starts[0]["seq"]] and any(ids[1] in done for done in report["done"])
    said = "No space left" if lost == "a_full_disk" else "the lock is held"
    assert [why for why in report["left"] if why.startswith(f"entry {starts[0]['seq']} ") and said in why]
    assert [e["data"]["start_entry"] for e in _entries() if e["kind"] == "call"] == [starts[1]["seq"]]
    # The next pass finishes the one that was left.
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    assert boxes[0].state == "removed" and {w["seq"] for w in audit.open_starts(audit.entries(ENGAGEMENT))} == set()


def test_an_orphan_pass_that_cannot_read_the_chain_says_it_swept_nothing(fake, monkeypatch):
    # knightd reads `unswept`: a call it put back in its queue would meet the containers of its last attempt by name.
    orphan = fake.place(ENGAGEMENT, "scout", call_id=secrets.token_hex(16))
    _outcome(_start(secrets.token_hex(16)), status="done")
    real, reads = audit.entries, []

    def read(engagement):
        reads.append(1)
        if len(reads) == 2:
            raise audit.LockTimeout("the lock is held")
        return real(engagement)

    monkeypatch.setattr(audit, "entries", read)
    report = reconcile.reconcile(ENGAGEMENT)
    assert orphan.state == "running" and report["unswept"] == ["any daemon"]
    assert len(report["left"]) == 1 and report["left"][0].startswith("the orphans: left as it is: ")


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


# --- a start a halt closed with no outcome (chain 1 link 3) ---------------------------------
# A halt whose sweep reached the daemon a start recorded closes that start in audit.open_starts with no outcome entry.
# Reconcile settled only what open_starts returns, so such a call kept no outcome entry for good. Each test below that
# names a halt-closed start failed before its change; the others pin what reconcile did before it.


def _halt_reaching_the_daemon(monkeypatch):
    """A real audit.halt whose sweep reports the fake daemon answering with the id every start records, so the halt
    entry reaches each start on it and audit.open_starts closes them; its stopped pass meets the fake daemon."""
    row = {"name": DAEMON["name"], "host": DAEMON["host"], "reached": True, "id": DAEMON["id"], "guards_dropped": [], "killed": [], "error": None}
    monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [dict(row)])
    audit.halt(ENGAGEMENT, "the run died", "op")
    (halt,) = [e for e in _entries() if e["kind"] == "halt"]
    return halt


def _resumed(verified):
    audit.resume(ENGAGEMENT, verified[0]["operator"], verified[1], verified[2], verified_scope=verified[0])


def _osint_start(call_id):
    """An osint lookup's start as osint.execute writes it, on the fake daemon."""
    deadline = (datetime.now(UTC) + timedelta(minutes=6)).strftime(commit.DEADLINE_FORMAT)
    return audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": call_id, "run_id": "r1", "lane": "osint", "tool": "crtsh", "plan": None,
                                                        "daemon": dict(DAEMON), "address": "192.0.2.10", "deadline": deadline})


@pytest.mark.parametrize("lane", ["scout", "osint"])
def test_a_start_a_halt_closed_with_no_outcome_gets_one_abandoned_outcome_and_a_second_reconcile_writes_nothing(verified, fake, monkeypatch, capsys, lane):
    call_id = secrets.token_hex(16)
    start = _start(call_id, plan=REF, claim=CLAIM) if lane == "scout" else _osint_start(call_id)
    halt = _halt_reaching_the_daemon(monkeypatch)
    _resumed(verified)
    entries = _entries()
    assert entries[-1]["kind"] == "resume" and halt["seq"] > start["seq"] and audit.reached_by(halt["data"], start["data"]["daemon"])
    assert audit.open_starts(entries) == [] and [e["seq"] for e in audit.no_outcome_starts(entries)] == [start["seq"]]
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    kind = "call" if lane == "scout" else "osint_query"
    (outcome,) = [e for e in _entries() if e["kind"] == kind and e["data"].get("start_entry") == start["seq"]]
    assert outcome["seq"] == _entries()[-1]["seq"]
    data = outcome["data"]
    assert data["status"] == reconcile.ABANDONED and data["call_id"] == call_id and data["failure_class"] == failure.UNKNOWN_OUTCOME
    assert "unstopped" not in data and data["containers_removed"] == [] and data["daemon"] == DAEMON
    assert f"halt at entry {halt['seq']}" in data["reasons"][0]
    # The reached arm, pinned as it was written before the replaced arm got its own words.
    assert data["reasons"] == [f"the process that ran this call ended after its commit and before its outcome; the halt at entry {halt['seq']} "
                               "reached its daemon and closed its start, so reconcile did not ask that daemon again"]
    if lane == "scout":
        assert (data["run_id"], data["lane"], data["tool"], data["target"], data["plan"]) == ("r1", "scout", "naabu", "juice-shop.lab.test", REF)
    # The halt reached the daemon and removed what it held; reconcile does not ask it to kill the call again.
    assert _kill_calls(fake) == []
    assert f"entry {start['seq']}" in out and "abandoned" in out
    entries = _entries()
    assert audit.no_outcome_starts(entries) == [] and audit.open_starts(entries) == [] and decision.open_claims(entries) == []
    # Settled once: a second reconcile writes nothing and says so.
    code, out, _ = _reconcile(capsys)
    assert code == 0 and _entries() == entries and "nothing" in out
    assert _leases() == []


def test_an_open_start_is_settled_as_before_beside_a_start_a_halt_closed(verified, fake, monkeypatch, capsys):
    # The start after the resume is open: its daemon is asked to remove the call's containers, as before. The start the
    # halt closed gets its abandoned outcome too, without asking the daemon, in chain order.
    closed_id, open_id = secrets.token_hex(16), secrets.token_hex(16)
    closed_start = _start(closed_id)
    _halt_reaching_the_daemon(monkeypatch)
    _resumed(verified)
    open_start = _start(open_id, plan=REF, claim=CLAIM)
    box = fake.place(ENGAGEMENT, "scout", call_id=open_id)
    assert [e["seq"] for e in audit.open_starts(_entries())] == [open_start["seq"]]
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    abandoned = [e for e in _entries() if e["kind"] == "call" and e["data"]["status"] == reconcile.ABANDONED]
    assert [e["data"]["start_entry"] for e in abandoned] == [open_start["seq"], closed_start["seq"]]
    assert box.state == "removed" and [e[1] for e in _kill_calls(fake)] == [open_id]
    assert abandoned[0]["data"]["containers_removed"] == [box.id] and "unstopped" not in abandoned[0]["data"]
    assert "halt" not in abandoned[0]["data"]["reasons"][0]
    assert audit.no_outcome_starts(_entries()) == [] and decision.open_claims(_entries()) == []


def test_a_start_a_halt_closed_after_its_call_entry_is_untouched(verified, fake, monkeypatch, capsys):
    start = _start(secrets.token_hex(16))
    _outcome(start, status="done")
    _halt_reaching_the_daemon(monkeypatch)
    _resumed(verified)
    before = _entries()
    code, out, _ = _reconcile(capsys)
    assert code == 0 and _entries() == before and "nothing" in out and _kill_calls(fake) == []


def test_a_start_a_halt_closed_in_a_closed_engagement_is_left_as_the_close_found_it(fake, monkeypatch, capsys):
    # Close does not refuse such a start, and a closed chain takes no outcome: reconcile writes nothing and leaves
    # nothing to report for it, as before.
    _start(secrets.token_hex(16))
    _halt_reaching_the_daemon(monkeypatch)
    audit.append(ENGAGEMENT, audit.CLOSED, {"engagement": ENGAGEMENT})
    before = _entries()
    code, out, _ = _reconcile(capsys)
    assert code == 0 and _entries() == before and "nothing" in out


def test_a_start_a_halt_closed_whose_call_is_still_live_is_left_alone(verified, fake, monkeypatch, capsys):
    # After a halt the call's own process may still be on its way to writing its outcome, holding its lease: reconcile
    # writes nothing for it and says it is live, as for an open start.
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
    os.close(held_w)
    try:
        assert os.read(held_r, 1) == b"1"
        start = _start(call_id)
        _halt_reaching_the_daemon(monkeypatch)
        assert audit.open_starts(_entries()) == []
        before = _entries()
        code, out, _ = _reconcile(capsys)
        assert code == 1 and _entries() == before and _kill_calls(fake) == []
        assert f"entry {start['seq']}" in out and "lease" in out
    finally:
        os.write(done_w, b"1")
        os.waitpid(pid, 0)
    # Once the process has gone and written nothing, the next reconcile abandons the call.
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    assert [e["data"]["start_entry"] for e in _entries() if e["kind"] == "call"] == [start["seq"]]


# Car 1's mutation run: the guards of reconcile's pass over starts a halt closed, pinned.


@pytest.mark.parametrize("call_id", [None, "not-a-call-id"])
def test_a_start_a_halt_closed_with_no_call_id_is_left_as_it_is_and_not_reported(verified, fake, monkeypatch, capsys, call_id):
    # A start with no call id, or one no lease can be named for, has no lease to say its process has ended: the halt
    # closed it, so reconcile takes no lease, writes nothing and reports nothing for it, as before its halt-closed pass.
    _start(call_id)
    _halt_reaching_the_daemon(monkeypatch)
    _resumed(verified)
    before = _entries()
    code, out, _ = _reconcile(capsys)
    assert code == 0 and _entries() == before and "nothing" in out, out
    assert _left_lines(out) == [] and _kill_calls(fake) == [] and _leases() == []


def test_a_start_a_halt_closed_whose_call_writes_its_outcome_while_reconcile_takes_its_lease_gets_no_second(verified, fake, monkeypatch, capsys):
    # The call's own process may write its outcome and end between reconcile's first read of the chain and its lease.
    # Under the lease reconcile reads the chain again, finds the start named, and leaves it: no abandoned entry, and no
    # refused append named as left.
    call_id = secrets.token_hex(16)
    start = _start(call_id)
    _halt_reaching_the_daemon(monkeypatch)
    _resumed(verified)
    real = reconcile.try_lease
    wrote = []

    @contextlib.contextmanager
    def outcome_first(engagement, cid):
        if cid == call_id and not wrote:
            wrote.append(_outcome(start, status="done"))
        with real(engagement, cid) as free:
            yield free

    monkeypatch.setattr(reconcile, "try_lease", outcome_first)
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    assert wrote and [e["data"]["status"] for e in _entries() if e["kind"] == "call"] == ["done"]
    assert _left_lines(out) == [] and _kill_calls(fake) == [] and _leases() == []


@pytest.mark.parametrize("lane", ["scout", "osint"])
def test_a_start_a_halt_closed_whose_call_writes_its_outcome_after_the_lease_is_refused_by_the_chain_with_its_outcome_named(verified, fake, monkeypatch, capsys, lane):
    # The call's outcome lands after reconcile read the chain under the lease and before its abandoned entry: the
    # chain's own check, under its lock, refuses that entry and names the outcome that won, and reconcile names the
    # start as left with those words.
    call_id = secrets.token_hex(16)
    start = _start(call_id) if lane == "scout" else _osint_start(call_id)
    _halt_reaching_the_daemon(monkeypatch)
    _resumed(verified)
    real = reconcile._closed_by
    wrote = []

    def outcome_first(entries, started):
        wrote.append(audit.append(ENGAGEMENT, "call", {"call_id": call_id, "status": "done", "start_entry": start["seq"], "reasons": []}))
        return real(entries, started)

    monkeypatch.setattr(reconcile, "_closed_by", outcome_first)
    code, out, _ = _reconcile(capsys)
    assert code == 1, out
    kind = "call" if lane == "scout" else "osint_query"
    (left,) = _left_lines(out)
    assert left.startswith(f"entry {start['seq']} (") and left.endswith(
        f"the audit chain took no {kind} entry: the call started at entry {start['seq']} already has its outcome at entry {wrote[0]['seq']}")
    assert [e["seq"] for e in _entries() if e["kind"] in ("call", "osint_query")] == [wrote[0]["seq"]]


@pytest.mark.parametrize("lane", ["scout", "osint"])
def test_a_start_a_halt_closed_whose_abandoned_entry_the_chain_refuses_is_named_left_and_never_said_abandoned(verified, fake, monkeypatch, capsys, lane):
    # When the chain takes no abandoned entry for such a start, reconcile names it as left with the chain's refusal and
    # does not also say it abandoned the call.
    call_id = secrets.token_hex(16)
    start = _start(call_id) if lane == "scout" else _osint_start(call_id)
    _halt_reaching_the_daemon(monkeypatch)
    _resumed(verified)
    real = audit.append

    def refusing(engagement, kind, data, *args, **kwargs):
        if kind in ("call", "osint_query"):
            raise audit.AuditError("the chain refused it for this test")
        return real(engagement, kind, data, *args, **kwargs)

    monkeypatch.setattr(audit, "append", refusing)
    before = _entries()
    code, out, _ = _reconcile(capsys)
    assert code == 1, out
    assert _entries() == before and "abandoned" not in out
    kind = "call" if lane == "scout" else "osint_query"
    (left,) = _left_lines(out)
    assert left.startswith(f"entry {start['seq']} (") and f"the audit chain took no {kind} entry: the chain refused it for this test" in left
    assert [e["seq"] for e in audit.no_outcome_starts(_entries())] == [start["seq"]]


# --- a start a halt_incomplete closed since its daemon was replaced (the read of R) -------------
# The halt could not reach that daemon and reconcile does not ask it, so nothing confirmed the call's containers
# stopped: the abandoned outcome carries `unstopped`, as _settle's does when its daemon reports another id, and its
# reason says so. Each test below failed before its change.

REPLACED_ID = "replaced-daemon"


def _halt_with_the_daemon_replaced(monkeypatch, fake):
    """A real audit.halt whose sweep finds the socket every start recorded answering with another id: the halt's row
    reaches that new daemon, and the `halt_incomplete` after it reports the recorded one replaced (audit.replaced), so
    audit.open_starts closes each start on it with no outcome."""
    fake.daemon_id = REPLACED_ID
    row = {"name": DAEMON["name"], "host": DAEMON["host"], "reached": True, "id": REPLACED_ID, "guards_dropped": [], "killed": [], "error": None}
    monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [dict(row)])
    audit.halt(ENGAGEMENT, "the run died", "op")
    (halt,) = [e for e in _entries() if e["kind"] == "halt"]
    (gap,) = [e for e in _entries() if e["kind"] == audit.HALT_INCOMPLETE]
    assert gap["seq"] == halt["seq"] + 1 and not audit.reached_by(halt["data"], DAEMON)
    return gap


@pytest.mark.parametrize("lane", ["scout", "osint"])
def test_a_start_a_halt_incomplete_closed_on_a_replaced_daemon_is_abandoned_unstopped(verified, fake, monkeypatch, capsys, lane):
    call_id = secrets.token_hex(16)
    start = _start(call_id, plan=REF, claim=CLAIM) if lane == "scout" else _osint_start(call_id)
    gap = _halt_with_the_daemon_replaced(monkeypatch, fake)
    _resumed(verified)
    entries = _entries()
    assert entries[-1]["kind"] == "resume" and start["seq"] in audit.replaced(gap["data"])
    assert audit.open_starts(entries) == [] and [e["seq"] for e in audit.no_outcome_starts(entries)] == [start["seq"]]
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    kind = "call" if lane == "scout" else "osint_query"
    (outcome,) = [e for e in _entries() if e["kind"] == kind and e["data"].get("start_entry") == start["seq"]]
    data = outcome["data"]
    assert data["status"] == reconcile.ABANDONED and data["call_id"] == call_id and data["failure_class"] == failure.UNKNOWN_OUTCOME
    # Nothing confirmed the call's containers stopped, so the entry says so: `unstopped` in _settle's shape, no removal.
    assert data["unstopped"] is True and data["containers_removed"] == [] and data["daemon"] == DAEMON
    assert data["reasons"] == [f"the process that ran this call ended after its commit and before its outcome; the halt_incomplete at entry "
                               f"{gap['seq']} closed its start: its daemon was replaced and could not be asked, so nothing confirmed its "
                               "containers stopped"]
    # Neither the replaced daemon nor the one now at its socket is asked to kill the call.
    assert _kill_calls(fake) == []
    assert f"entry {start['seq']}" in out and "abandoned" in out and "unstopped" in out
    # The halt_incomplete closed the start, its claim and its address before this entry, and an unstopped outcome
    # written after that closing opens none of them again.
    entries = _entries()
    assert audit.no_outcome_starts(entries) == [] and audit.open_starts(entries) == [] and decision.open_claims(entries) == []
    assert commit.holders(entries, ADDRESS) == []
    # Settled once: a second reconcile writes nothing and says so.
    code, out, _ = _reconcile(capsys)
    assert code == 0 and _entries() == entries and "nothing" in out
    assert _leases() == []


def test_a_halt_before_the_start_is_never_named_as_the_entry_that_closed_it(verified, fake, monkeypatch, capsys):
    # An earlier halt reached the same daemon before the call started; the start was closed later by a halt_incomplete
    # that reported that daemon replaced. The words and `unstopped` come from that later entry, never the earlier
    # halt.
    reached = {"name": DAEMON["name"], "host": DAEMON["host"], "reached": True, "id": DAEMON["id"], "guards_dropped": [], "killed": [], "error": None}
    monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [dict(reached)])
    audit.halt(ENGAGEMENT, "an earlier halt", "op")
    _resumed(verified)
    call_id = secrets.token_hex(16)
    start = _start(call_id)
    fake.daemon_id = REPLACED_ID
    replaced = dict(reached, id=REPLACED_ID)
    monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [dict(replaced)])
    audit.halt(ENGAGEMENT, "the run died", "op")
    gap = [e for e in _entries() if e["kind"] == audit.HALT_INCOMPLETE][-1]
    assert start["seq"] in audit.replaced(gap["data"])
    _resumed(verified)
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    (outcome,) = [e for e in _entries() if e["kind"] == "call" and e["data"].get("start_entry") == start["seq"]]
    assert outcome["data"]["unstopped"] is True
    assert outcome["data"]["reasons"] == [f"the process that ran this call ended after its commit and before its outcome; the halt_incomplete at entry "
                                          f"{gap['seq']} closed its start: its daemon was replaced and could not be asked, so nothing confirmed its "
                                          "containers stopped"]


def test_a_halt_incomplete_that_names_another_gap_is_never_named_as_the_entry_that_closed_the_start(verified, fake, monkeypatch, capsys):
    # A halt that could not reach another daemon writes a halt_incomplete that does not name this start, which stays
    # open; a later halt reaches its daemon and closes it. The words come from that halt and the entry carries no
    # `unstopped`, never the words of the halt_incomplete before it.
    call_id = secrets.token_hex(16)
    start = _start(call_id)
    other = {"name": "other", "host": "unix:///knight-test/other.sock", "reached": False, "id": None, "guards_dropped": [], "killed": [], "error": "refused"}
    monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [dict(other)])
    audit.halt(ENGAGEMENT, "an earlier halt", "op")
    (gap,) = [e for e in _entries() if e["kind"] == audit.HALT_INCOMPLETE]
    assert gap["seq"] > start["seq"] and start["seq"] not in audit.replaced(gap["data"])
    assert [w["seq"] for w in audit.open_starts(_entries())] == [start["seq"]]
    _resumed(verified)
    reached = {"name": DAEMON["name"], "host": DAEMON["host"], "reached": True, "id": DAEMON["id"], "guards_dropped": [], "killed": [], "error": None}
    monkeypatch.setattr(audit, "sweep", lambda *args, **kwargs: [dict(reached)])
    audit.halt(ENGAGEMENT, "the run died", "op")
    halt = [e for e in _entries() if e["kind"] == "halt"][-1]
    _resumed(verified)
    assert audit.open_starts(_entries()) == [] and [e["seq"] for e in audit.no_outcome_starts(_entries())] == [start["seq"]]
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    (outcome,) = [e for e in _entries() if e["kind"] == "call" and e["data"].get("start_entry") == start["seq"]]
    assert "unstopped" not in outcome["data"]
    assert outcome["data"]["reasons"] == [f"the process that ran this call ended after its commit and before its outcome; the halt at entry {halt['seq']} "
                                          "reached its daemon and closed its start, so reconcile did not ask that daemon again"]


def test_a_start_no_halt_closed_gets_the_closing_words_of_neither_and_is_unstopped(verified, fake, monkeypatch, capsys):
    # A start closed with no outcome by neither a halt nor a halt_incomplete: here a slot_release naming it, written by
    # hand, since reconcile's own is written only after an unstopped outcome. No entry confirmed its containers stopped,
    # so its abandoned entry says so and carries `unstopped`.
    call_id = secrets.token_hex(16)
    start = _start(call_id)
    audit.append(ENGAGEMENT, audit.SLOT_RELEASE, {"start_entry": start["seq"], "call_id": call_id, "daemon": dict(DAEMON), "how": "deadline_passed",
                                                  "reason": "written by hand for this test"})
    assert audit.open_starts(_entries()) == [] and [e["seq"] for e in audit.no_outcome_starts(_entries())] == [start["seq"]]
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    (outcome,) = [e for e in _entries() if e["kind"] == "call" and e["data"].get("start_entry") == start["seq"]]
    assert outcome["data"]["unstopped"] is True and _kill_calls(fake) == []
    assert outcome["data"]["reasons"] == ["the process that ran this call ended after its commit and before its outcome; its start was closed with no "
                                          "outcome, and nothing confirmed its containers stopped"]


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
# that dies between the two leaves the container exited, with its call's labels, and its guard still running. The crash
# half failed before: the container ran with --rm and nothing ran after its wait. The
# crashed call's lease is free, so reconcile removes the leftover by the call label; and, a halt's
# lease-aware sweep removes it too (the "a halt's sweep removes a crash's stopped leftover" section below).

NMAP = profile.load("scout", "nmap")
# nmap's profile with no `output` key: the unwrapped path, whose docker run takes no control stream on its stdin.
UNWRAPPED = profile.Profile({key: value for key, value in NMAP.data.items() if key != "output"})


# The format of the one docker inspect that reads a guard's own address (guard.source_address), and an address for it.
NETWORKS_FORMAT = "{{json .NetworkSettings.Networks}}"
ADDRESS_OF_GUARD = "172.18.0.250"


def _crashes_after_the_wait(monkeypatch, log, prof, argv, spec, commit_step=None):
    """Docker.run on the test daemon in a process that dies once the tool's docker run has returned, at the State read
    before the removal, so nothing Docker.run does after it runs. Each docker command it sends is a line of `log`, and
    it holds the call's lease, as run.execute does. It runs in a forked child, so its patches never reach the test."""

    def popen(cmd, **kwargs):
        if Path(str(cmd[0])).name != "docker":
            return dockercli.REAL_POPEN(cmd, **kwargs)
        with log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(list(cmd)) + "\n")
        sub = dockerargv.sub(cmd)
        holder = any(isinstance(w, str) and w.endswith("-holder") for w in cmd)
        if sub == "info":
            # The holder's default-runtime read and cgroup driver read (OOM-FC): this daemon's default
            # runtime is runc, so the holder is not refused and the tool runs.
            return dockerinfo.Process(list(cmd), (b"runc\n" if "{{.DefaultRuntime}}" in cmd else b"systemd\n"), b"", 0, False)
        if holder and sub == "exec":
            # The holder's "before" read: a clean, fresh parent, so the tool runs; the holder's run and rm fall through.
            return dockerinfo.Process(list(cmd), b"oom_kill 0\noom 0\nprocs 1\nlocalevents 0\n", b"", 0, False)
        if sub == "inspect" and NETWORKS_FORMAT in dockerargv.args(cmd):
            # The guard's own address, read once the guard is up and before the tool (guard.source_address): answered
            # as a daemon answers it, so the process goes on to the tool's run.
            return dockerinfo.Process(list(cmd), json.dumps({spec.network: {"IPAddress": ADDRESS_OF_GUARD}}).encode(), b"", 0, False)
        if sub == "inspect":
            # The tool container's State, read after the wait: the process is killed here, so its finally never runs.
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

    # The holder starts (a holder that could not start would fail the call closed with no tool run), reads its clean
    # "before" count, and the tool then runs; the crash at the tool's State read leaves both the tool's container and
    # the holder's, each carrying the call's labels, which the very kill_call sweep this test checks removes together.
    monkeypatch.setattr(container.Docker, "holder_image", lambda self, *a, **k: "knight-holder:test")
    with reconcile.lease(ENGAGEMENT, spec.call_id):
        container.Docker(daemons.lanes()).run(prof, argv, "knight-nmap:test", spec, name="knight-crash", timeout=7, commit=commit_step)


@pytest.mark.parametrize("phase", ["lookup", "tool"])
def test_a_crash_between_the_wait_and_the_remove_leaves_an_exited_container_reconcile_removes(
    phase, monkeypatch, capsys, tmp_path, real_sweep, real_drop_all,
):
    # lookup: a name lookup's container, before the call's commit, so no start names the call and reconcile's orphan
    # pass removes it. tool: the tool's container, after the commit, so the start is open and reconcile's first pass
    # abandons the call and removes it. Both remove by the call's label (Backend.kill_call: docker ps -a, docker rm -f).
    call_id = secrets.token_hex(16)
    lookup = phase == "lookup"
    spec = container.Isolation(
        "knight-lab", "r1", ENGAGEMENT, "scout", allowed=guard.EMBEDDED_RESOLVER if lookup else ADDRESS,
        guard_image="knight-guard:test", holder_image="knight-holder:test", mode=container.RESOLVE if lookup else container.GUARDED, call_id=call_id,
        attempt=1, deadline=datetime.now(UTC) + timedelta(minutes=4),
    )
    if lookup:
        prof, argv, step = NMAP, NMAP.resolve_argv("juice-shop.lab.test"), None
    else:
        prof, argv, step = UNWRAPPED, ["nmap", "-sT", "--top-ports", "100", ADDRESS], (lambda **_source: _start(call_id) and None)
    log = tmp_path / "sent.jsonl"
    _dies(lambda: _crashes_after_the_wait(monkeypatch, log, prof, argv, spec, step), 23)

    # The process sent the container's docker run and the State read it died at, and no docker rm -f; the run carried
    # no --rm, so the daemon keeps the container, exited, with the labels of the call.
    # The guard's own address read, if the call made one before its tool, is left out: it is no command of the tool's.
    # OOM-FC: before the tool, the holder reads the default runtime and the cgroup driver (two info), runs itself and
    # reads its "before" count (run, exec); then the tool's own run and the State read it died at.
    sent = [cmd for cmd in (json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()) if NETWORKS_FORMAT not in dockerargv.args(cmd)]
    assert [dockerargv.sub(cmd) for cmd in sent] == ["info", "info", "run", "exec", "run", "inspect"]
    (tool_run,) = [cmd for cmd in sent if dockerargv.sub(cmd) == "run" and not any(isinstance(w, str) and w.endswith("-holder") for w in cmd)]
    assert "--rm" not in dockerargv.args(tool_run)
    labels = dict(value.split("=", 1) for flag, value in zip(tool_run, tool_run[1:], strict=False) if flag == "--label")
    assert labels["knight.call"] == call_id and labels["knight.engagement"] == ENGAGEMENT
    assert [w["data"]["call_id"] for w in audit.open_starts(_entries())] == ([call_id] if phase == "tool" else [])
    assert _leases() == [call_id]

    # The daemon as the dead process left it: the exited container, with the labels the real docker run argv carried,
    # and its guard, removed after it, still running. Both a halt's lease-aware sweep and reconcile clear it, each by
    # the call's label; the crashed call's lease file is still on disk but free, since its process died.
    engine = dockercli.Engine(DAEMON["host"], DAEMON["id"])
    dockercli.DockerCLI(engine).install(monkeypatch)
    keys = {key.removeprefix("knight."): value for key, value in labels.items()}
    left = engine.leave(**keys)
    guard_id = engine.start(**keys, role="guard")

    # The halt's lease-aware sweep: the free lease lets it remove the exited leftover (swept, never killed) and it kills
    # the guard. Then reconcile finds nothing left to remove.
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    _halt_file()
    (row,) = audit._sweep_stopped(ENGAGEMENT, None, audit.sweep(ENGAGEMENT, twice=True), halt=True, remove=True)
    audit.halt_path(ENGAGEMENT).unlink()  # only the halt's two steps were wanted here, not a halted engagement
    assert row["killed"] == [guard_id] and row["swept"] == [left] and "left" not in row
    assert engine.killed == [guard_id] and engine.removed == [left] and engine.exited == {} and engine.running == {}

    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    if phase == "lookup":
        # No container remains, so reconcile's orphan pass finds and records none.
        assert "orphan_killed" not in [e["kind"] for e in _entries()] and "nothing" in out
    else:
        # The open start is abandoned, but its containers are already gone, so none is recorded removed.
        last = _entries()[-1]
        assert last["kind"] == "call" and last["data"]["status"] == "abandoned" and "unstopped" not in last["data"]
        assert last["data"]["containers_removed"] == []
    assert _leases() == []
    assert audit.open_starts(_entries()) == [] and _leases() == []


# --- A halt's sweep removes a crash's stopped leftover, lease-aware, in its own `swept` field ----------

def _sweep_one(monkeypatch):
    """Install one dockercli engine for the real halt sweep and fix the second pass gap to zero; return (engine, docker)."""
    engine = dockercli.Engine(DAEMON["host"], DAEMON["id"])
    docker = dockercli.DockerCLI(engine).install(monkeypatch)
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    return engine, docker


def _halt_rows():
    """The daemon rows of a real halt: its halt file, both kill sweeps, the catch-up sweep, then the stopped pass."""
    return audit.halt(ENGAGEMENT, "drill", "op")["daemons"]


def _short_stopped_pass(monkeypatch, seconds=0.3):
    """Give only the stopped pass a short limit, with no margin. The kill sweeps before it keep the real limit, so a
    loaded machine cannot make a kill sweep late and turn a test of a slow stopped step into a flake."""
    real = audit._sweep_stopped

    def short(*args, **kwargs):
        with monkeypatch.context() as patch:
            patch.setattr(audit, "SWEEP_SECONDS", seconds)
            patch.setattr(audit, "STOPPED_MARGIN", 0.0)
            return real(*args, **kwargs)

    monkeypatch.setattr(audit, "_sweep_stopped", short)


def _from_the_second_kill_pass(monkeypatch, change):
    """Run `change` just before the daemon's second kill pass starts, and not before.

    Tied to the kill itself, not to a patched clock or sleep: any thread of the process may call time.sleep, a thread an
    earlier test left behind among them, and a switch hung on it can fire before the first pass (it did, in a long run).
    """
    real_kill = container.Docker.kill
    passes = {"n": 0}

    def kill(self, engagement, lane=None):
        passes["n"] += 1
        if passes["n"] == 2:
            change()
        return real_kill(self, engagement, lane)

    monkeypatch.setattr(container.Docker, "kill", kill)


def _halt_file():
    """Write the engagement's halt file as `audit.halt` does, for a test that runs the stopped pass without the halt's entries."""
    path = audit.halt_path(ENGAGEMENT)
    audit.paths.private_dir(path.parent)
    audit.paths.replace_private(path, json.dumps({"engagement": ENGAGEMENT, "halted": True}).encode("utf-8"))


def test_a_halt_sweep_removes_an_exited_holder_whose_lease_is_free(monkeypatch, real_sweep, real_drop_all):
    # A crashed call's process is gone, so its lease is free and its holder is left exited. The sweep's kill and
    # remove_created never reach an exited container; the lease-aware stopped step removes it by its call label and
    # records it in `swept`, never in `killed`. A running guard beside it is killed (it runs with --rm, so it is gone).
    engine, docker = _sweep_one(monkeypatch)
    call_id = secrets.token_hex(16)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    guard_id = engine.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
    (row,) = _halt_rows()
    assert row["reached"] is True and row["id"] == DAEMON["id"] and row.get("error") is None
    assert row["killed"] == [guard_id] and row["swept"] == [holder] and "unconfirmed" not in row and "left" not in row
    assert engine.killed == [guard_id] and engine.removed == [holder] and engine.exited == {} and engine.running == {}
    assert _leases() == []  # the lease the sweep took to remove it is dropped again


def test_a_halt_sweep_removes_a_dead_container_whose_lease_is_free(monkeypatch, real_sweep, real_drop_all):
    # A container the daemon could not fully remove is left dead; the stopped step lists it and removes it by its call.
    engine, docker = _sweep_one(monkeypatch)
    dead = engine.die(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    (row,) = _halt_rows()
    assert row["reached"] is True and row["killed"] == [] and row["swept"] == [dead] and "left" not in row
    assert engine.removed == [dead] and engine.dead == {}


def test_a_halt_sweep_leaves_a_stopped_container_whose_lease_a_live_process_holds(monkeypatch, real_sweep, real_drop_all):
    # A held lease means a process holds the lease now (a live call that owns the cleanup, or a reconcile/close/second
    # sweep reading it): the halt leaves it alone and reports its id in `held`, never swept or left, without keeping the
    # row from `reached`. This is the live-call case: the halt's kill left it exited, its own run removes it.
    engine, docker = _sweep_one(monkeypatch)
    call_id = secrets.token_hex(16)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    with reconcile.lease(ENGAGEMENT, call_id):
        (row,) = _halt_rows()
    assert row["reached"] is True and row["swept"] == [] and "left" not in row and "unconfirmed" not in row
    assert row["held"] == [holder]
    assert engine.removed == [] and list(engine.exited) == [holder]


def test_a_held_lease_by_a_second_holder_is_reported_held_not_a_live_call(monkeypatch, real_sweep, real_drop_all):
    # A lease held by a second holder (a concurrent reconcile, close or second sweep), not the call's own live
    # process, still reads as held. The halt leaves that leftover to whoever holds the lease and reports it in `held`,
    # without claiming a live call owns it and without clearing `reached`.
    engine, docker = _sweep_one(monkeypatch)
    call_id = secrets.token_hex(16)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    # A second holder takes the lease with try_lease (as reconcile's orphan pass does), not the call's own run.
    with reconcile.try_lease(ENGAGEMENT, call_id) as free:
        assert free is True  # this holder got it; the call's own process is not running
        (row,) = _halt_rows()
    assert row["reached"] is True and row["held"] == [holder] and row["swept"] == [] and "left" not in row
    assert engine.removed == [] and list(engine.exited) == [holder]


def test_a_halt_sweep_leaves_and_reports_a_stopped_container_with_no_call_id(monkeypatch, real_sweep, real_drop_all):
    # A stopped leftover with no call id cannot be tied to a lease, so Knight cannot tell whether a live process owns
    # it: it is left and reported, never removed on a guess, and the row does not read clean.
    engine, docker = _sweep_one(monkeypatch)
    bare = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", run="r1")  # no call id
    (row,) = _halt_rows()
    assert row["reached"] is False and row["left"] == [bare] and row["swept"] == []
    # The reason a leftover is left is kept in `left_why`, apart from `error` (the real failures), so a later pass that
    # removes it never leaves a stale "left X" on the row.
    assert row.get("error") is None and "no call id" in row["left_why"] and bare in row["left_why"]
    assert engine.removed == [] and list(engine.exited) == [bare]


def test_a_halt_sweep_leaves_another_engagements_stopped_container_alone(monkeypatch, real_sweep, real_drop_all):
    # Only the swept engagement's label is listed, so another engagement's exited leftover is never seen or removed.
    engine, docker = _sweep_one(monkeypatch)
    mine = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    theirs = engine.leave(engagement="lab-002", lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    (row,) = _halt_rows()
    assert row["swept"] == [mine] and "left" not in row
    assert engine.removed == [mine] and list(engine.exited) == [theirs]
    assert not any(theirs in cmd for cmd in docker.argvs)


def test_a_halt_sweep_leaves_an_exited_container_with_no_knight_label_alone(monkeypatch, real_sweep, real_drop_all):
    # A container with no Knight label is none of Knight's: the engagement-labelled docker ps never lists it.
    engine, docker = _sweep_one(monkeypatch)
    mine = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    stranger = engine.leave()
    (row,) = _halt_rows()
    assert row["swept"] == [mine] and "left" not in row
    assert engine.removed == [mine] and list(engine.exited) == [stranger]
    assert not any(stranger in cmd for cmd in docker.argvs)


def test_a_halt_sweep_reports_a_free_lease_removal_the_daemon_refuses_as_unconfirmed(monkeypatch, real_sweep, real_drop_all):
    # The lease is free, but docker rm -f is refused and the container is still listed. A removal the daemon did not
    # confirm is `unconfirmed` (it may still be there), not `left` (which is only a leftover Knight will not remove on a
    # guess); the row is not reached-and-clean and the halt that reads it exits non-zero.
    engine, docker = _sweep_one(monkeypatch)
    call_id = secrets.token_hex(16)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    engine.rm_stuck[holder] = "Error response from daemon: permission denied"
    (row,) = _halt_rows()
    assert row["reached"] is False and row["unconfirmed"] == [holder] and "left" not in row and row["swept"] == []
    # The refused removal is the stopped step's failure, in its own field; the kill answered, so it has no error.
    assert holder in row["stopped_error"] and row["error"] is None and audit.answered(row) is True
    assert engine.removed == [] and list(engine.exited) == [holder]


def test_a_sweep_whose_lease_check_cannot_anchor_the_home_keeps_its_kill_record(monkeypatch, real_sweep, real_drop_all):
    # try_lease resolves the lease path from a strict home, which raises AnchorError under a
    # relative or unanchored KNIGHT_HOME the halt is built to run under. The stopped step must not let that crash the
    # daemon's sweep thread and lose its row: the guard is still killed, the daemon id is still read, and the exited
    # leftover is left and reported rather than removed on a home Knight cannot trust.
    engine, docker = _sweep_one(monkeypatch)
    guard_id = engine.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")

    @contextlib.contextmanager
    def unanchored(engagement, call_id):
        raise AnchorError("the anchor pins another home")
        yield  # pragma: no cover - never reached

    monkeypatch.setattr(reconcile, "try_lease", unanchored)
    (row,) = _halt_rows()
    assert row["killed"] == [guard_id] and row["id"] == DAEMON["id"] and row["swept"] == []
    assert row["left"] == [holder] and audit.answered(row) is True and row["reached"] is False
    assert engine.removed == [] and list(engine.exited) == [holder]


def test_a_no_call_leftover_leaves_the_daemon_answered_and_out_of_kill_error(monkeypatch, real_stop_containers, real_drop_all):
    # A no-call-id leftover is left and reported and keeps the row from clean, but the daemon answered its kill, so it
    # still counts as `answered`: a single daemon with a confirmed kill and such a leftover never reads as "reached no
    # Docker daemon", and a lane stop or revoked proof does not record the leftover as an unconfirmed kill.
    engine, docker = _sweep_one(monkeypatch)
    guard_id = engine.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
    bare = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", run="r1")  # no call id
    (row,) = _halt_rows()
    assert row["reached"] is False and row["left"] == [bare] and audit.answered(row) is True
    assert row["killed"] == [guard_id] and row.get("error") is None and "no call id" in row["left_why"]
    # Through stop_containers (lane stop, revoked proof): the kill is confirmed, so kill_error stays empty, and the
    # no-call leftover is carried in `left`, so the entry that records the stop names it rather than reading clean.
    engine.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
    bare2 = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", run="r1")
    stopped = audit.stop_containers(ENGAGEMENT)
    # The first halt left `bare` (a no-call leftover is never removed), and this stop leaves bare2 too, so both are in left.
    assert stopped.errors == [] and sorted(stopped.left) == sorted([bare, bare2])


def test_a_halt_sweep_twice_is_clean_the_second_time(monkeypatch, real_sweep, real_drop_all):
    # Once the free-lease leftover is removed the daemon lists none, so a second halt removes nothing and reads clean.
    engine, docker = _sweep_one(monkeypatch)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    (first,) = _halt_rows()
    assert first["swept"] == [holder] and engine.removed == [holder]
    (second,) = _halt_rows()
    assert second["reached"] is True and second["swept"] == [] and "left" not in second


def test_a_revoked_authorization_sweep_leaves_a_free_lease_leftover_and_reports_it(monkeypatch, real_stop_containers, real_drop_all):
    # A lane stop and a revoked proof (the one-pass paths, run inside a live run) do not remove a stopped
    # leftover, even one whose lease is free. Removing it would have to take the call's lease, and a knight-net call in
    # another lane would then read that call as live and slip past the spent-daemon check. The revoked sweep lists the
    # leftover, takes no lease, removes nothing, and reports it in `left` (never `swept`); a halt or reconcile clears it.
    engine, docker = _sweep_one(monkeypatch)
    call_id = secrets.token_hex(16)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    guard_id = engine.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
    before = _leases()
    killed = audit.stop_containers(ENGAGEMENT)
    assert list(killed) == [guard_id] and killed.swept == [] and killed.left == [holder] and killed.errors == []
    # Nothing removed, no lease taken (the leftover stays exited and the lease set is unchanged).
    assert engine.removed == [] and list(engine.exited) == [holder] and _leases() == before


def test_a_lane_stop_takes_no_lease_of_a_stopped_leftover_so_a_dead_net_call_is_never_read_as_held(monkeypatch, real_stop_containers, real_drop_all):
    # A lane stop and a revoked proof take no lease when they list a stopped leftover, so a dead
    # knight-net call's lease is never read as held during the stop. If the stop took the lease (as a halt does), a
    # knight-net call in another lane would read that call as live (run._lease_held) and slip past the spent-daemon check
    # (run.net_chain_refusal) before the lease dropped. With no lease taken, the other lane's check refuses at every
    # moment of the stop: the check itself is called here, while the stop lists the leftover,
    # wherever a removal would run under the lease, and after the stop.
    net = {"name": daemons.KNIGHT_NET, "host": "unix:///knight-test/net.sock", "id": "net-daemon"}
    engine = dockercli.Engine(net["host"], net["id"])
    dockercli.DockerCLI(dockercli.Engine(DAEMON["host"], DAEMON["id"]), engine).install(monkeypatch)
    call_id = secrets.token_hex(16)
    # A knight-net call that crashed after its commit: its start is on the chain with no outcome, its process is gone
    # (so its lease is free), and it left a stopped holder on knight-net's daemon.
    audit.append(ENGAGEMENT, audit.CALL_STARTED, {"call_id": call_id, "run_id": "r1", "lane": "web", "tool": "nmap", "plan": None, "daemon": net, "target": "t.lab.test", "address": ADDRESS})
    holder = engine.leave(engagement=ENGAGEMENT, lane="web", role="holder", call=call_id, run="r1")
    # Spy on both lease primitives, so a mutant that took the lease by either one (not only try_lease) is caught: the
    # claim is that the one-pass path takes no lease at all, not merely that it avoids try_lease.
    taken: list[str] = []
    real_try, real_lease = reconcile.try_lease, reconcile.lease
    monkeypatch.setattr(reconcile, "try_lease", lambda e, c: taken.append(("try_lease", c)) or real_try(e, c))
    monkeypatch.setattr(reconcile, "lease", lambda e, c: taken.append(("lease", c)) or real_lease(e, c))
    # The other lane's call asks its check while the stop is at work: when the leftover is listed, and inside any
    # removal by the call's label (which runs under the lease, were one taken).
    asked: list[tuple[str, tuple[str, str, str | None] | None]] = []
    real_listed, real_kill_call = container.Docker.labelled_stopped, container.Docker.kill_call

    def listed(self, engagement, lane=None):
        found = real_listed(self, engagement, lane)
        asked.append(("listing", run.net_chain_refusal(net["id"], ENGAGEMENT)))
        return found

    def kill_call(self, *args, **kwargs):
        asked.append(("removal", run.net_chain_refusal(net["id"], ENGAGEMENT)))
        return real_kill_call(self, *args, **kwargs)

    monkeypatch.setattr(container.Docker, "labelled_stopped", listed)
    monkeypatch.setattr(container.Docker, "kill_call", kill_call)
    killed = audit.stop_containers(ENGAGEMENT, "web")
    asked.append(("after", run.net_chain_refusal(net["id"], ENGAGEMENT)))
    # The one-pass path took no lease of any kind, removed nothing, and listed-and-left the leftover.
    assert taken == [] and killed.left == [holder] and killed.swept == [] and engine.removed == []
    # Every time it was asked, the other lane's check refused the call for the dead call's unanswered start: on each of
    # the two daemons' listings and after the stop, and never from inside a removal, since none ran.
    assert [when for when, _ in asked] == ["listing", "listing", "after"]
    for _, refused in asked:
        assert refused is not None and "takes no further call" in refused[0] and "outcome was never written" in refused[0]
    assert run._lease_held(ENGAGEMENT, call_id) is False


def test_a_halt_of_a_live_calls_running_tool_and_holder_leaves_them_to_their_own_cleanup(monkeypatch, real_sweep, real_drop_all):
    # The live-call case: a real docker kill of the tool and holder (both no --rm) leaves them exited, but
    # their call's lease is held by the live process, so the sweep leaves them to that process's own cleanup. Each id is
    # in `killed` exactly once (from the kill); `swept` is empty; the row reads clean across both passes; nothing races.
    engine, docker = _sweep_one(monkeypatch)
    call_id = secrets.token_hex(16)
    tool = engine.start(engagement=ENGAGEMENT, lane="scout", role="tool", call=call_id, run="r1")
    holder = engine.start(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    with reconcile.lease(ENGAGEMENT, call_id):
        (row,) = _halt_rows()
    assert row["reached"] is True and "left" not in row and "unconfirmed" not in row
    assert sorted(row["killed"]) == sorted([tool, holder]) and row["killed"].count(tool) == 1 and row["killed"].count(holder) == 1
    assert row["swept"] == [] and engine.removed == []
    assert sorted(engine.exited) == sorted([tool, holder])


def test_a_halt_of_a_free_lease_running_orphan_kills_then_sweeps_it_each_field_once(monkeypatch, real_sweep, real_drop_all):
    # The mirror: the process is gone (lease free) but its tool and holder were still running. The kill stops them (each
    # once in `killed`) and the lease-aware step removes the exited remains (each once in `swept`), in its own field, so
    # neither field double-counts the same container.
    engine, docker = _sweep_one(monkeypatch)
    call_id = secrets.token_hex(16)
    tool = engine.start(engagement=ENGAGEMENT, lane="scout", role="tool", call=call_id, run="r1")
    holder = engine.start(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    (row,) = _halt_rows()
    assert row["reached"] is True and "left" not in row
    assert sorted(row["killed"]) == sorted([tool, holder]) and row["killed"].count(tool) == 1
    assert sorted(row["swept"]) == sorted([tool, holder]) and row["swept"].count(tool) == 1
    assert sorted(engine.removed) == sorted([tool, holder])


def test_a_lane_scoped_sweep_leaves_another_lanes_stopped_leftover(monkeypatch, real_stop_containers, real_drop_all):
    # A lane stop lists only its own lane's stopped leftovers (the lane passes through to labelled_stopped), so another
    # lane's exited container is never seen, reported or removed.
    engine, docker = _sweep_one(monkeypatch)
    scout = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    web = engine.leave(engagement=ENGAGEMENT, lane="web", role="holder", call=secrets.token_hex(16), run="r1")
    killed = audit.stop_containers(ENGAGEMENT, "scout")
    assert killed.left == [scout] and killed.swept == [] and killed.errors == [] and killed.stopped_errors == []
    assert engine.removed == [] and sorted(engine.exited) == sorted([scout, web])
    assert not any(web in cmd for cmd in docker.argvs)


# --- The stopped step runs after the last kill pass, banked, to a deadline ----------------------

def test_the_stopped_step_runs_once_after_the_second_pass_not_on_the_first(monkeypatch, real_sweep, real_drop_all):
    # The stopped listing happens once, after the second kill pass, so the first kill pass does its kill
    # and returns at once and the second kill's start never waits on the leftovers. Before this fix the stopped step
    # ran on both passes (two listings, the first in pass one), which delayed the second kill.
    engine, docker = _sweep_one(monkeypatch)
    for _ in range(3):
        engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    _halt_rows()
    stopped_listings = [i for i, cmd in enumerate(docker.argvs) if "status=exited" in cmd and "--format" in cmd]
    # remove_created lists `status=created` once per kill pass, so two of them bracket the two passes; the stopped listing
    # runs once and after the second pass's remove_created, never on the first pass (before this fix there were two).
    created = [i for i, cmd in enumerate(docker.argvs) if "status=created" in " ".join(cmd)]
    assert len(stopped_listings) == 1 and len(created) == 2 and stopped_listings[0] > created[1]


def test_a_slow_stopped_step_still_yields_a_row_that_names_the_killed_ids(monkeypatch, real_sweep, real_drop_all):
    # The kill rows are whole before the stopped pass starts, so a stopped step so slow its thread is
    # abandoned at SWEEP_SECONDS still leaves a row that names what was killed, never an empty one, and says in the
    # step's own field that it did not finish.
    engine, docker = _sweep_one(monkeypatch)
    tool = engine.start(engagement=ENGAGEMENT, lane="scout", role="tool", call=secrets.token_hex(16), run="r1")  # killed in pass one, then left exited
    _short_stopped_pass(monkeypatch)
    gate = threading.Event()  # released in finally, so the abandoned sweep thread never bleeds into a later test
    real_listed = container.Docker.labelled_stopped

    def slow(self, engagement, lane=None):
        gate.wait(5.0)  # the main join abandons the thread at SWEEP_SECONDS while this blocks
        return real_listed(self, engagement, lane)

    monkeypatch.setattr(container.Docker, "labelled_stopped", slow)
    try:
        (row,) = _halt_rows()
    finally:
        gate.set()
    assert row["killed"] == [tool] and row["reached"] is False and row["error"] is None and audit.answered(row) is True
    assert "did not finish with its stopped containers in 0.3 seconds" in row["stopped_error"]


def test_nothing_is_removed_after_the_stopped_step_deadline(monkeypatch, real_sweep, real_drop_all):
    # The stopped step starts no removal once its deadline has passed; a leftover it did not reach is
    # reported left, never removed after the sweep's own limit (and so never after the halt entry is written).
    engine, docker = _sweep_one(monkeypatch)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    monkeypatch.setattr(audit, "STOPPED_MARGIN", audit.SWEEP_SECONDS)  # stopped_deadline == the sweep's start, already past
    (row,) = _halt_rows()
    assert engine.removed == [] and list(engine.exited) == [holder]
    assert row["left"] == [holder] and "time for the stopped step ran out" in row["left_why"]


# --- The removal is no wider than the listing ---------------------------------------------------

def test_a_halt_removes_the_free_lease_call_in_its_own_engagement_not_another_sharing_the_call_id(monkeypatch, real_sweep, real_drop_all):
    # kill_call is narrowed to the swept engagement's label, so the same call id on two engagements' containers
    # (a forged label, or an id handed to two engagements) is removed only for the engagement being halted; the other's
    # container of that id is never touched.
    engine, docker = _sweep_one(monkeypatch)
    call_id = secrets.token_hex(16)
    mine = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    theirs = engine.leave(engagement="lab-002", lane="scout", role="holder", call=call_id, run="r1")  # same call id, other engagement
    (row,) = _halt_rows()
    assert row["swept"] == [mine] and engine.removed == [mine] and list(engine.exited) == [theirs]
    assert not any(theirs in cmd for cmd in docker.argvs)


# --- Removal follows the halt file, not `twice`; the deadline bounds kill_call; fail-closed --------

def test_the_stopped_pass_removes_only_while_the_halt_file_is_there(monkeypatch, real_sweep, real_drop_all):
    # The lease-taking is not left behind a flag a caller could turn on. The
    # pass treats the removal as off unless the engagement's halt file is there, whatever the caller passes: with no halt
    # file new calls are not refused, so taking a dead call's lease could let a knight-net call in another lane read it
    # as live. So a pass told to remove, with no halt file, takes no lease, removes nothing and reports the leftover
    # left; the same call with the halt file there removes it. (This test once pinned the opposite: that the
    # flag alone removed.)
    engine, docker = _sweep_one(monkeypatch)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    taken: list[str] = []
    real_try = reconcile.try_lease
    monkeypatch.setattr(reconcile, "try_lease", lambda e, c: taken.append(c) or real_try(e, c))
    (row,) = audit._sweep_stopped(ENGAGEMENT, None, audit.sweep(ENGAGEMENT), halt=True, remove=True)  # told to remove, no halt file
    assert taken == [] and engine.removed == [] and row["swept"] == [] and row["left"] == [holder]
    assert "did not remove this stopped leftover" in row["left_why"]
    _halt_file()
    (row,) = audit._sweep_stopped(ENGAGEMENT, None, audit.sweep(ENGAGEMENT), halt=True, remove=True)  # the halt file is there
    assert len(taken) == 1 and row["swept"] == [holder] and engine.removed == [holder] and row["reached"] is True and "left" not in row
    # Told not to remove (a lane stop), it removes nothing even with the halt file there, and the leftover it reports
    # does not keep the stop from reached.
    holder2 = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    (bare_row,) = audit._sweep_stopped(ENGAGEMENT, None, audit.sweep(ENGAGEMENT), halt=False)
    assert len(taken) == 1 and bare_row["swept"] == [] and bare_row["left"] == [holder2] and engine.removed == [holder] and bare_row["reached"] is True


@pytest.mark.parametrize("look", ["link", "unlookable", "raises"])
def test_the_stopped_pass_removes_nothing_when_the_halt_file_cannot_be_seen_as_a_file(monkeypatch, real_sweep, real_drop_all, look):
    # The removal needs a plain look that finds the halt file. A halt file name that cannot be looked at reads as halted
    # to the gate (fail closed there), but here doubt means the removal stays off: a look that fails, or a halt folder
    # that cannot be resolved, never turns the lease-taking on. A link at the name is there by lstat, as the gate reads it.
    engine, docker = _sweep_one(monkeypatch)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    _halt_file()
    if look == "link":
        path = audit.halt_path(ENGAGEMENT)
        path.unlink()
        path.symlink_to("nowhere")
    elif look == "unlookable":
        monkeypatch.setattr(audit, "_there", lambda path: (True, "Permission denied"))
    else:
        monkeypatch.setattr(audit, "halt_path", lambda engagement, strict=True: (_ for _ in ()).throw(OSError("the halt folder cannot be listed")))
    # The look answers yes or no, never nothing: a look that raises is a plain no.
    assert audit._halt_file_seen(ENGAGEMENT) is (look == "link")
    (row,) = audit._sweep_stopped(ENGAGEMENT, None, audit.sweep(ENGAGEMENT), halt=True, remove=True)
    if look == "link":
        assert row["swept"] == [holder] and engine.removed == [holder]
    else:
        assert row["swept"] == [] and row["left"] == [holder] and engine.removed == []


def test_the_look_reads_the_halt_file_where_the_halt_wrote_it(monkeypatch):
    # The halt writes its file in the home it resolves without the anchor (strict=False), since a halt never waits on
    # the anchor. The look must read that same path: under a home whose strict reading is refused, a look made the
    # strict way would never find the file the halt just wrote.
    _halt_file()
    real_home = audit._home

    def home(strict=True):
        if strict:
            raise AnchorError("the anchor pins another home")
        return real_home(False)

    monkeypatch.setattr(audit, "_home", home)
    assert audit._halt_file_seen(ENGAGEMENT) is True



def test_a_halt_whose_file_cannot_be_written_sweeps_without_removing_leftovers(monkeypatch, real_sweep, real_drop_all):
    # A halt that could not write its halt file does not refuse new calls, so it must not take a
    # dead call's lease either; its stopped pass lists the leftovers and removes none. It is incomplete for the file and
    # for the leftover, and, as a lane stop's, its row still reads reached: the leftover was never its to remove.
    engine, docker = _sweep_one(monkeypatch)
    call_id = secrets.token_hex(16)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    monkeypatch.setattr(audit.paths, "replace_private", lambda *a, **k: (_ for _ in ()).throw(OSError("ENOSPC: no space left on device")))
    taken: list[str] = []
    real_try = reconcile.try_lease
    monkeypatch.setattr(reconcile, "try_lease", lambda e, c: taken.append(c) or real_try(e, c))
    doc = audit.halt(ENGAGEMENT, "drill", "op")
    (row,) = doc["daemons"]
    assert doc["halt_file"] is False and taken == [] and engine.removed == [] and list(engine.exited) == [holder]
    assert row["left"] == [holder] and row["swept"] == [] and row["reached"] is True
    assert len(doc["incomplete"]) == 2 and "could not be written" in doc["incomplete"][0] and holder in doc["incomplete"][1]


def test_a_halt_on_a_slow_daemon_still_sweeps_its_stopped_leftovers(monkeypatch, real_sweep, real_drop_all):
    # The slow-daemon path: when a daemon's identity times out its second sweep is skipped, so its first pass is its
    # only kill pass; the stopped pass still comes to it afterwards and removes a free-lease leftover.
    engine, docker = _sweep_one(monkeypatch)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")

    def slow_identity(self):
        raise daemons.DaemonTimeout(f"the Docker daemon test at {self.daemon.host} did not answer in time")

    monkeypatch.setattr(container.Docker, "identity", slow_identity)
    (row,) = _halt_rows()
    assert row.get("second_sweep_skipped") is True and row["swept"] == [holder] and engine.removed == [holder]


def test_a_swept_leftover_whose_kill_was_unconfirmed_is_not_also_unconfirmed(monkeypatch, real_sweep, real_drop_all):
    # A tool whose docker kill was not confirmed is unconfirmed from the kill; it had exited all the same, and
    # its remains are then swept under a free lease. The row drops the swept id from unconfirmed, so it never reads as
    # both swept and 'may still run', while an id the step did not remove stays unconfirmed.
    engine, docker = _sweep_one(monkeypatch)
    tool = engine.leave(engagement=ENGAGEMENT, lane="scout", role="tool", call=secrets.token_hex(16), run="r1")
    killed = _clean_row(host=DAEMON["host"], name="test", reached=False, error="docker kill: permission denied", unconfirmed=[tool, "stillrunning"])
    _halt_file()
    (row,) = audit._sweep_stopped(ENGAGEMENT, None, [killed], halt=True, remove=True)
    assert row["swept"] == [tool] and row["unconfirmed"] == ["stillrunning"] and row["reached"] is False


def test_a_daemon_with_no_id_whose_stopped_listing_fails_still_answered_its_kill(monkeypatch, real_sweep, real_drop_all):
    # `answered` reads only the kill. A daemon whose identity could not be read (id None) but whose
    # kill was clean answered; a stopped listing that then fails is the step's own failure and does not take that back,
    # so the halt never reads "reached no Docker daemon" for it. It is incomplete by the stopped step's own line.
    engine, docker = _sweep_one(monkeypatch)
    monkeypatch.setattr(container.Docker, "identity", lambda self: (_ for _ in ()).throw(daemons.DaemonError("no id")))
    engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    monkeypatch.setattr(container.Docker, "labelled_stopped", lambda self, e, lane=None: (_ for _ in ()).throw(daemons.DaemonError("cannot list stopped")))
    doc = audit.halt(ENGAGEMENT, "drill", "op")
    (row,) = doc["daemons"]
    assert row["id"] is None and row["reached"] is False and audit.answered(row) is True and row["stopped_error"] == "cannot list stopped"
    assert len(doc["incomplete"]) == 1 and "cannot list stopped" in doc["incomplete"][0] and "reached no Docker daemon" not in doc["incomplete"][0]


def test_a_daemon_that_did_not_answer_its_kill_gets_no_stopped_line_of_its_own(monkeypatch, real_stop_containers, real_drop_all):
    # A daemon that is down fails its kill and its stopped listing alike. It is already not reached, and a daemon that
    # did not answer and holds no recorded work never made a halt incomplete by itself; the stopped step's failure there
    # adds no line of its own, and a lane stop names it once, as a kill error, not also as a stopped error.
    engine, docker = _sweep_one(monkeypatch)
    engine.up = False
    # A daemon that is down does not say who it is either (conftest stands the identity in, so it is made to fail here).
    monkeypatch.setattr(container.Docker, "identity", lambda self: (_ for _ in ()).throw(daemons.DaemonError(f"Cannot connect to the Docker daemon at {self.daemon.host}")))
    gap = audit._gaps([], _halt_rows(), None)
    assert gap is not None and len(gap["reason"].split("; ")) == 1 and "halt reached no Docker daemon" in gap["reason"]
    killed = audit.stop_containers(ENGAGEMENT)
    assert len(killed.errors) == 1 and killed.stopped_errors == []


def test_a_lane_stop_abandoned_mid_stopped_step_still_names_its_killed(monkeypatch, real_stop_containers, real_drop_all):
    # One pass: the kill rows are whole before the stopped pass starts, so a lane stop whose stopped
    # listing stalls past the pass's limit still returns what it killed, with no kill error, and reports the step.
    engine, docker = _sweep_one(monkeypatch)
    guard_id = engine.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
    engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    _short_stopped_pass(monkeypatch)
    gate = threading.Event()
    real_listed = container.Docker.labelled_stopped

    def slow(self, e, lane=None):
        gate.wait(5.0)
        return real_listed(self, e, lane)

    monkeypatch.setattr(container.Docker, "labelled_stopped", slow)
    # Every thread the stop starts, the kill sweep's and the stopped pass's, is a daemon thread: a daemon that stalls
    # keeps its thread, never the stop, the halt or the process's exit.
    made: dict[str, bool] = {}

    class Recorded(threading.Thread):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            target = kwargs.get("target")
            # The work of audit._on_threads is a functools.partial of the function it runs.
            made[getattr(getattr(target, "func", target), "__qualname__", "")] = self.daemon

    monkeypatch.setattr(threading, "Thread", Recorded)
    try:
        killed = audit.stop_containers(ENGAGEMENT)
    finally:
        gate.set()
    assert made["sweep.<locals>.both"] is True and made["_sweep_stopped.<locals>.one"] is True
    assert list(killed) == [guard_id] and killed.errors == [] and killed.left == []
    assert len(killed.stopped_errors) == 1 and "did not finish with its stopped containers" in killed.stopped_errors[0]


# --- The stopped step is a pass of its own, with its own errors ----------------

def _stopped_listing_fails(monkeypatch, why="docker ps did not finish in 10 seconds"):
    """Make every stopped listing fail as a daemon that stalls it does, leaving the kill's own listings alone."""
    monkeypatch.setattr(container.Docker, "labelled_stopped", lambda self, engagement, lane=None: (_ for _ in ()).throw(daemons.DaemonError(why)))


def test_a_halt_whose_stopped_listing_fails_reads_incomplete(monkeypatch, real_sweep, real_drop_all):
    # A crashed process left an exited holder and no open start. The halt's kill answers in full,
    # then the stopped listing times out, so the holder is still there and nothing looked for it. The halt must read
    # incomplete with a line of its own; before the fix the merged row restored `answered` from the first pass, no gap
    # was found, and the command exited 0 with the holder standing.
    engine, docker = _sweep_one(monkeypatch)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    _stopped_listing_fails(monkeypatch)
    doc = audit.halt(ENGAGEMENT, "drill", "op")
    assert len(doc["incomplete"]) == 1 and "stopped containers" in doc["incomplete"][0] and "did not finish in 10 seconds" in doc["incomplete"][0]
    assert _entries()[-1]["kind"] == audit.HALT_INCOMPLETE and list(engine.exited) == [holder]
    (row,) = doc["daemons"]
    # The kill answered, so the row keeps `answered` and no kill error; the stopped step's failure is its own field.
    assert row["reached"] is False and audit.answered(row) is True and row["error"] is None
    assert "did not finish in 10 seconds" in row["stopped_error"]


def test_a_lane_stop_whose_stopped_listing_fails_records_no_kill_error(monkeypatch, real_stop_containers, real_drop_all):
    # The one-pass paths: the kill was confirmed and only the extra stopped listing failed, so a
    # lane stop and a revoked proof record no kill error for it (the stop's reached status does not change).
    # The failure is still reported, in a field of its own.
    engine, docker = _sweep_one(monkeypatch)
    guard_id = engine.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
    _stopped_listing_fails(monkeypatch)
    killed = audit.stop_containers(ENGAGEMENT, "scout")
    assert list(killed) == [guard_id] and killed.errors == []
    assert len(killed.stopped_errors) == 1 and "did not finish in 10 seconds" in killed.stopped_errors[0]


def test_a_stopped_step_error_never_carries_ids_the_second_kill_pass_dealt_with(monkeypatch, real_sweep, real_drop_all):
    # Third effect: the first pass could not kill the tool (unconfirmed), the second listed and
    # killed in full, so nothing may still run. A stopped listing that then fails is no reason to carry the first pass's
    # unconfirmed id into the record as "may still run".
    engine, docker = _sweep_one(monkeypatch)
    engine.kill_fails = "Error response from daemon: permission denied"
    call_id = secrets.token_hex(16)
    tool = engine.start(engagement=ENGAGEMENT, lane="scout", role="tool", call=call_id, run="r1")
    # Between the two passes the daemon starts honouring docker kill.
    _from_the_second_kill_pass(monkeypatch, lambda: setattr(engine, "kill_fails", None))
    _stopped_listing_fails(monkeypatch)
    with reconcile.lease(ENGAGEMENT, call_id):
        (row,) = audit.halt(ENGAGEMENT, "drill", "op")["daemons"]
    assert row["killed"] == [tool] and "unconfirmed" not in row
    assert "did not finish in 10 seconds" in row["stopped_error"]
    # The first pass really failed its kill: the merged row still carries that pass's error.
    assert "permission denied" in row["error"]


def test_the_catch_up_kill_does_not_wait_on_the_first_daemons_leftovers(monkeypatch, real_sweep, real_drop_all):
    # A call allowed just before the halt file wrote its start on a daemon only the second chain
    # read names. Its kill is the catch-up sweep's only kill pass, and it must not wait on the first daemon's stopped
    # leftovers: every kill pass, the catch-up too, comes before any stopped listing, and the number of docker commands
    # ahead of the catch-up kill does not move with the number of leftovers on the first daemon.
    late_host = "unix:///knight-test/late.sock"

    def halted_with(leftovers):
        first, late = dockercli.Engine(DAEMON["host"], DAEMON["id"]), dockercli.Engine(late_host, DAEMON["id"])
        docker = dockercli.DockerCLI(first, late).install(monkeypatch)
        monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
        holders = [first.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1") for _ in range(leftovers)]
        guard_id = late.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
        start = {"seq": 7, "kind": audit.CALL_STARTED, "data": {"call_id": secrets.token_hex(16), "daemon": {"name": "late", "host": late_host, "id": DAEMON["id"]}}}
        reads = iter([([], None), ([start], None)])
        monkeypatch.setattr(audit, "_sweep_entries", lambda engagement: next(reads))
        doc = audit.halt(ENGAGEMENT, "drill", "op")
        assert doc["incomplete"] == [] and late.killed == [guard_id] and sorted(first.removed) == sorted(holders)
        # The catch-up sweep only kills: it sends its daemon's guard no drop, as it never did.
        assert late.dropped == [] and doc["guards_dropped"] == []
        hosts = [cmd[cmd.index("--host") + 1] for cmd in docker.argvs]
        stopped_listings = [i for i, cmd in enumerate(docker.argvs) if "status=exited" in cmd]
        kills = [i for i, cmd in enumerate(docker.argvs) if dockerargv.sub(cmd) == "kill"]
        return hosts.index(late_host), stopped_listings, kills

    catch_up, stopped_listings, kills = halted_with(0)
    # The catch-up daemon's first command comes before any stopped listing, and every kill does too: one stopped
    # listing a daemon, each after the last kill.
    assert catch_up < min(stopped_listings) and len(stopped_listings) == 2 and min(stopped_listings) > max(kills)
    busy_catch_up, busy_listings, busy_kills = halted_with(5)
    assert busy_catch_up == catch_up and busy_catch_up < min(busy_listings) and min(busy_listings) > max(busy_kills)


# --- A step that finishes late keeps what it had confirmed removed -----------------

def test_a_stopped_step_that_finishes_late_keeps_what_it_confirmed_removed(monkeypatch, real_sweep, real_drop_all):
    # The row's `swept` was attached only after the step returned, so a daemon that stalled the
    # step's last commands past the join lost every id the step had already confirmed removed. The pass reads the
    # step's lists as they stand: call a's removal, confirmed before the stall, stays in `swept`; call b, whose removal
    # was under way and never confirmed, is unconfirmed (it may still be there), not dropped from the record.
    a, b = "a" * 32, "b" * 32
    gate = threading.Event()

    def kill_call(call_id):
        if call_id == b:
            gate.wait(5.0)  # the daemon stalls this removal past the pass's limit
        return ["ida"] if call_id == a else ["idb"]

    box = _StubBox(daemons.Labelled({"ida": a, "idb": b}), kill_call)
    monkeypatch.setattr(container, "backend", lambda daemon=None: box)
    _short_stopped_pass(monkeypatch, 1.0)
    _halt_file()
    try:
        (row,) = audit._sweep_stopped(ENGAGEMENT, None, [_clean_row(host=DAEMON["host"], name="test")], halt=True, remove=True)
    finally:
        gate.set()
    assert row["swept"] == ["ida"] and row["unconfirmed"] == ["idb"] and row["reached"] is False
    assert "did not finish with its stopped containers in 1 seconds" in row["stopped_error"]


# --- A removal outside the stopped listing is recorded, and no stale "listed again" ---

def test_a_removal_outside_the_stopped_listing_is_recorded_in_its_own_field(monkeypatch, real_stop_containers, real_drop_all, capsys):
    # Dead call C has an exited holder H and a running tool T whose docker kill failed. The
    # removal by C's label takes both, and a listing confirms it. H was listed as stopped, so it is swept; T was not, so
    # it goes in its own field, in the row and in the halt entry beside containers_swept, and is no longer called
    # unconfirmed: before the fix the removal of T was recorded nowhere and a halt_incomplete line said T may still run.
    engine, docker = _sweep_one(monkeypatch)
    engine.kill_fails = "Error response from daemon: permission denied"
    call_id = secrets.token_hex(16)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    tool = engine.start(engagement=ENGAGEMENT, lane="scout", role="tool", call=call_id, run="r1")
    assert cli.main(["halt", ENGAGEMENT, "--reason", "drill"]) == 1  # the kill itself was refused, so the halt is not complete
    out = capsys.readouterr().out
    halt = next(e for e in _entries() if e["kind"] == "halt")
    (row,) = halt["data"]["daemons"]
    assert row["swept"] == [holder] and row["also_removed"] == [tool] and "unconfirmed" not in row
    assert halt["data"]["containers_swept"] == [holder] and halt["data"]["containers_also_removed"] == [tool]
    assert sorted(engine.removed) == sorted([holder, tool]) and engine.running == {} and engine.exited == {}
    # The kill's own failure still stands and keeps the row from reached; nothing says the removed tool may still run.
    assert "permission denied" in row["error"] and row["reached"] is False
    gap = _entries()[-1]
    assert gap["kind"] == audit.HALT_INCOMPLETE and "may still run" not in gap["data"]["reason"]
    assert "removed 1 stopped leftovers and 1 other containers of the same calls" in out


def test_a_container_listed_again_and_then_removed_leaves_no_stale_error(monkeypatch, real_sweep, real_drop_all):
    # The stale error: the first pass's docker kill of X exited 0 and X ran on; the second pass
    # lists X again and kills it, and the stopped step then removes X under a free lease, confirmed by a listing. X is
    # gone, so the row says nothing of it being listed again, reads reached, and the halt is complete.
    engine, docker = _sweep_one(monkeypatch)
    engine.kill_lies = True
    x = engine.start(engagement=ENGAGEMENT, lane="scout", role="tool", call=secrets.token_hex(16), run="r1")
    # Between the two passes the daemon starts honouring docker kill.
    _from_the_second_kill_pass(monkeypatch, lambda: setattr(engine, "kill_lies", False))
    doc = audit.halt(ENGAGEMENT, "drill", "op")
    (row,) = doc["daemons"]
    assert row["swept"] == [x] and "unconfirmed" not in row and "again" not in row
    assert row["error"] is None and row["reached"] is True and doc["incomplete"] == []
    # The merged row was answered and not reached; reached now, it no longer carries `answered`.
    assert "answered" not in row
    # The first pass's kill really lied: docker kill named x once in each pass.
    assert len([cmd for cmd in docker.argvs if dockerargv.sub(cmd) == "kill" and x in cmd]) == 2


def test_the_listed_again_text_names_only_the_ids_not_removed(monkeypatch, real_sweep, real_drop_all):
    # Of two ids listed again, the stopped step removes one (free lease) and leaves the other to
    # the process that holds its call's lease. The error names only the one still there, which stays unconfirmed, and
    # the row is not reached. A real kill failure beside a listed-again id is left as it is.
    engine, docker = _sweep_one(monkeypatch)
    gone_call, held_call = secrets.token_hex(16), secrets.token_hex(16)
    x = engine.leave(engagement=ENGAGEMENT, lane="scout", role="tool", call=gone_call, run="r1")
    y = engine.leave(engagement=ENGAGEMENT, lane="scout", role="tool", call=held_call, run="r1")
    row = lambda **over: _clean_row(host=DAEMON["host"], name="test", id=DAEMON["id"], **over)  # noqa: E731
    (merged,) = audit._merge([row(killed=[x, y])], [row(killed=[x, y])])
    assert merged["again"] == [x, y] and x in merged["error"] and y in merged["error"]
    _halt_file()
    with reconcile.lease(ENGAGEMENT, held_call):
        (out,) = audit._sweep_stopped(ENGAGEMENT, None, [merged], halt=True, remove=True)
    assert out["swept"] == [x] and out["held"] == [y] and out["unconfirmed"] == [y] and out["reached"] is False and "again" not in out
    assert out["error"] == f"the Docker daemon test at {DAEMON['host']} listed {y} again a second after docker kill said they were killed"
    # With a real failure in the row, the error is that failure and is not rewritten.
    z = engine.leave(engagement=ENGAGEMENT, lane="scout", role="tool", call=secrets.token_hex(16), run="r1")
    (failed,) = audit._merge([row(killed=[z], reached=False, error="docker kill: permission denied")], [row(killed=[z])])
    (out,) = audit._sweep_stopped(ENGAGEMENT, None, [failed], halt=True, remove=True)
    # (y's lease is free by now, so this pass removes it beside z.)
    assert sorted(out["swept"]) == sorted([y, z]) and out["error"] == "docker kill: permission denied" and out["reached"] is False


# --- A first listing that fails claims no removal, and reconcile writes as before ---

def _call_listing_fails(monkeypatch, call_id):
    """Fail every listing by this call's label, the first docker ps of its kill_call, and leave every other listing alone."""
    real = daemons.labelled

    def flaky(daemon, *filters):
        if f"label=knight.call={call_id}" in filters:
            raise daemons.DaemonError(f"the Docker daemon {daemon.name} at {daemon.host} did not answer: docker ps did not finish in 10 seconds")
        return real(daemon, *filters)

    monkeypatch.setattr(daemons, "labelled", flaky)


def test_an_orphan_whose_first_listing_fails_is_left_and_no_removal_is_claimed(monkeypatch, capsys):
    # When the first docker ps of kill_call failed, the error said it "could not list the
    # containers again after docker rm -f" though no rm ran, and reconcile's orphan pass, which once got a plain
    # daemon error and only reported the call left, now added an unconfirmed row with no containers to the
    # orphan_killed entry another orphan's removal writes. The listing's own error comes through as it was: the orphan
    # is left and reported, and the entry names no unconfirmed removal for it.
    engine = dockercli.Engine(DAEMON["host"], DAEMON["id"])
    dockercli.DockerCLI(engine).install(monkeypatch)
    stuck_call, other_call = secrets.token_hex(16), secrets.token_hex(16)
    stuck = engine.leave(engagement=ENGAGEMENT, lane="scout", role="tool", call=stuck_call, run="r1")
    other = engine.leave(engagement=ENGAGEMENT, lane="scout", role="tool", call=other_call, run="r1")
    _call_listing_fails(monkeypatch, stuck_call)
    code, out, _ = _reconcile(capsys)
    (entry,) = [e["data"] for e in _entries() if e["kind"] == audit.ORPHAN_KILLED]
    assert [c["call_id"] for c in entry["calls"]] == [other_call] and entry["unconfirmed"] == []
    assert engine.removed == [other] and list(engine.exited) == [stuck]
    assert f"call {stuck_call}" in out and "docker ps did not finish in 10 seconds" in out and "docker rm -f" not in out


def test_an_open_start_whose_first_listing_fails_is_abandoned_with_the_listings_own_words(monkeypatch, capsys):
    # The same failure on reconcile's first pass: the abandoned entry's reason is the listing's own error and never
    # names a docker rm -f that did not run.
    engine = dockercli.Engine(DAEMON["host"], DAEMON["id"])
    dockercli.DockerCLI(engine).install(monkeypatch)
    call_id = secrets.token_hex(16)
    _start(call_id)
    left = engine.leave(engagement=ENGAGEMENT, lane="scout", role="tool", call=call_id, run="r1")
    _call_listing_fails(monkeypatch, call_id)
    _reconcile(capsys)
    (abandoned,) = [e["data"] for e in _entries() if e["kind"] == "call"]
    assert abandoned["status"] == "abandoned" and abandoned["unstopped"] is True and abandoned["containers_removed"] == []
    said = " ".join(abandoned["reasons"])
    assert "docker ps did not finish in 10 seconds" in said and "docker rm -f" not in said and list(engine.exited) == [left]


# --- The halt file is looked at again for every call, around the lease -------------

def test_a_halt_file_lifted_during_the_stopped_pass_stops_the_removals(monkeypatch, real_sweep, real_drop_all):
    # The halt file was looked at once, before the first lease. A knight resume that lifts the halt
    # while the pass is at work then left the lease-taking on while new calls were allowed. The
    # look is repeated for every call: with the halt file gone after the listing, no lease is taken, nothing is removed,
    # and the leftover is reported left with that reason.
    engine, docker = _sweep_one(monkeypatch)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    _halt_file()
    taken: list[str] = []
    real_try, real_listed = reconcile.try_lease, container.Docker.labelled_stopped
    monkeypatch.setattr(reconcile, "try_lease", lambda e, c: taken.append(c) or real_try(e, c))

    def listed_then_resumed(self, engagement, lane=None):
        found = real_listed(self, engagement, lane)
        audit.halt_path(ENGAGEMENT).unlink()  # a resume lifts the halt while the pass is at work
        return found

    monkeypatch.setattr(container.Docker, "labelled_stopped", listed_then_resumed)
    (row,) = audit._sweep_stopped(ENGAGEMENT, None, [_clean_row(host=DAEMON["host"], name="test")], halt=True, remove=True)
    assert taken == [] and engine.removed == [] and row["swept"] == [] and row["left"] == [holder] and row["reached"] is False
    assert "the halt file is no longer there" in row["left_why"] and holder in row["left_why"]


def test_stopped_looks_again_once_it_holds_the_lease_and_drops_it_when_the_halt_is_lifted(monkeypatch):
    # The look that matters most is the one made with the lease in hand, just before the removal: a resume that lands
    # between the first look and the lease must not leave the lease held through a removal. The first look says yes, the
    # second no: the lease is taken and dropped at once, no removal runs, and the leftover is left and reported.
    a = "a" * 32
    looks = iter([True, False])
    box = _StubBox(daemons.Labelled({"ida": a}), lambda c: ["ida"])
    got = audit._stopped(box, ENGAGEMENT, None, time.monotonic() + 60, True, allowed=lambda: next(looks))
    assert box.calls == [] and got.swept == [] and got.left == ["ida"] and got.errors == [] and got.held == []
    assert "the halt file is no longer there" in got.notes[0] and _leases() == []
    assert run._lease_held(ENGAGEMENT, a) is False
    # With the halt file there at both looks the removal runs.
    got = audit._stopped(box, ENGAGEMENT, None, time.monotonic() + 60, True, allowed=lambda: True)
    assert [c[0] for c in box.calls] == [a] and got.swept == ["ida"] and got.left == []


def test_a_daemon_that_said_who_it_is_and_failed_its_kill_still_gets_the_stopped_line(monkeypatch, real_sweep, real_drop_all):
    # The stopped step's own halt_incomplete line was given only to a daemon that answered its
    # kill, on the grounds that one that did not is incomplete by other rules. Those rules need recorded work or no
    # daemon answering at all. A daemon that is up (it said who it is), failed a step of its kill, holds no recorded
    # work, and then failed its stopped listing while another daemon answered got no line, and the halt read complete
    # with its leftovers never looked for. A daemon that said who it is gets the line; one that answered nothing (down)
    # still does not make a halt incomplete by itself.
    up = {"host": "h1", "name": "n1", "reached": True, "id": "i1", "guards_dropped": [], "killed": [], "swept": [], "error": None}
    said_who = {"host": "h2", "name": "n2", "reached": False, "id": "i2", "guards_dropped": [], "killed": [], "swept": [], "error": "docker exec failed", "stopped_error": "docker ps did not finish in 10 seconds"}
    gap = audit._gaps([], [up, said_who], None)
    assert gap is not None and gap["reason"].count("; ") == 0 and "n2" in gap["reason"] and "did not finish in 10 seconds" in gap["reason"]
    down = {**said_who, "id": None, "error": "Cannot connect to the Docker daemon", "stopped_error": "Cannot connect to the Docker daemon"}
    assert audit._gaps([], [up, down], None) is None


# --- The late-join copy, what a late join says, and why a removal was off -------------------------

def test_the_late_join_copy_takes_the_listing_first(monkeypatch):
    # The copy a late join reads took `listed` last, after the lists it is checked against. A listing
    # that landed while the copy was under way (here: as `held` is copied, after `left` already was) then showed in
    # `listed` and in none of the others, and its ids read as unconfirmed though the step had just reported them left.
    # Every list only grows, so with `listed` copied first each later copy is at least as current, and an id the copy
    # lists is never missing from a list the step had already put it in.
    live = audit._Leftovers()

    class LandsNow(list):
        def __iter__(self):
            live.listed.append("idx")  # the listing lands, and the step reports the id left at once
            live.left.append("idx")
            return super().__iter__()

    live.held = LandsNow()
    got = live.as_it_stands()
    told = {*got.swept, *got.also_removed, *got.unconfirmed, *got.left, *got.held}
    assert [cid for cid in got.listed if cid not in told] == []
    # The copies are the record's own lists no longer: what the step appends afterwards does not reach them.
    live.swept.append("later")
    assert got.swept == [] and got.listed is not live.listed


def test_a_late_join_after_a_cut_listing_says_the_step_did_not_finish(monkeypatch, real_sweep, real_drop_all):
    # `stopped_error` is the step's first failure, and the "did not finish" text was appended last, so
    # a step whose listing came back cut at the cap and that then stalled past the pass's limit recorded only the cut:
    # nothing said the step was still at work when the entry was written. On a late join that text comes first, with
    # the step's own first failure after it.
    a = "a" * 32
    gate = threading.Event()

    def kill_call(call_id):
        gate.wait(5.0)
        return ["ida"]

    box = _StubBox(daemons.Labelled({"ida": a}, more=True), kill_call)
    monkeypatch.setattr(container, "backend", lambda daemon=None: box)
    _short_stopped_pass(monkeypatch, 1.0)
    _halt_file()
    try:
        (row,) = audit._sweep_stopped(ENGAGEMENT, None, [_clean_row(host=DAEMON["host"], name="test")], halt=True, remove=True)
    finally:
        gate.set()
    assert row["stopped_error"].startswith(f"the Docker daemon test at {DAEMON['host']} did not finish with its stopped containers in 1 seconds")
    assert "listed more stopped containers" in row["stopped_error"] and row["unconfirmed"] == ["ida"]


def test_a_halt_whose_look_finds_no_halt_file_says_why_nothing_was_removed(monkeypatch, real_sweep, real_drop_all):
    # A halt whose file was written passes the removal on; when the look as the pass begins does not
    # find the file, every leftover is left, and the only reason given was the lane stop's ("knight halt, once its halt
    # file is written, clears it"), from a halt that says its file was written. The row now says why: no look found
    # the halt file, so nothing was removed. The halt is incomplete for the leftover, as before.
    engine, docker = _sweep_one(monkeypatch)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    monkeypatch.setattr(audit, "_halt_file_seen", lambda engagement: False)
    doc = audit.halt(ENGAGEMENT, "drill", "op")
    (row,) = doc["daemons"]
    assert doc["halt_file"] is True and engine.removed == [] and row["left"] == [holder]
    assert "no look found the halt file as this pass began, so nothing was removed" in row["left_why"]
    assert len(doc["incomplete"]) == 1 and holder in doc["incomplete"][0] and "no look found the halt file" in doc["incomplete"][0]
    # The leftover was not this pass's to remove once the look said no, so, as for a halt whose file could not be
    # written, the row's reached stands and the halt is incomplete by the leftover's own line.
    assert row["reached"] is True
    # A lane stop was never told to remove, so it gives the lane stop's reason alone.
    killed_rows = audit._sweep_stopped(ENGAGEMENT, None, [_clean_row(host=DAEMON["host"], name="test")], halt=False)
    assert "no look found the halt file" not in killed_rows[0]["left_why"]


# --- What nothing pinned before ------------------------------------------------------------------------

def test_a_halt_that_removed_only_unlisted_containers_still_prints_the_removal(monkeypatch, real_stop_containers, real_drop_all, capsys):
    # The halt's line was tested only with a swept leftover. Here the listed holder's removal is stuck, while
    # the same dead call's running tool (its kill failed) is removed and confirmed: nothing swept, one other container
    # removed, and the line still says so.
    engine, docker = _sweep_one(monkeypatch)
    engine.kill_fails = "Error response from daemon: permission denied"
    call_id = secrets.token_hex(16)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    tool = engine.start(engagement=ENGAGEMENT, lane="scout", role="tool", call=call_id, run="r1")
    engine.rm_stuck[holder] = "Error response from daemon: device or resource busy"
    assert cli.main(["halt", ENGAGEMENT, "--reason", "drill"]) == 1
    assert "removed 0 stopped leftovers and 1 other containers of the same calls" in capsys.readouterr().out
    halt = next(e for e in _entries() if e["kind"] == "halt")
    (row,) = halt["data"]["daemons"]
    assert row["swept"] == [] and row["also_removed"] == [tool] and row["unconfirmed"] == [holder]


def test_open_work_on_a_daemon_whose_stopped_listing_failed_is_reported_with_that_failure(monkeypatch, real_sweep, real_drop_all):
    # The gap report's why for open work falls back to the stopped step's failure when the kill has no
    # error, and nothing read it. Such a daemon answered its kill, so its open work is never said to be on a daemon
    # that "did not answer".
    engine, docker = _sweep_one(monkeypatch)
    start = _start(secrets.token_hex(16))
    _stopped_listing_fails(monkeypatch)
    (row,) = audit.halt(ENGAGEMENT, "drill", "op")["daemons"]
    gap = _entries()[-1]["data"]
    assert gap["daemons"][0]["entries"] == [start["seq"]] and gap["daemons"][0]["why"] == row["stopped_error"]


def test_the_may_still_run_line_for_a_refused_removal_ends_in_the_refusal(monkeypatch, real_sweep, real_drop_all):
    # The "may still run" line gives the kill's error, and falls back to the stopped step's when the kill
    # has none. For a removal the daemon refused, with a clean kill, the line ends in the refusal, never in "None".
    engine, docker = _sweep_one(monkeypatch)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    engine.rm_stuck[holder] = "Error response from daemon: permission denied"
    doc = audit.halt(ENGAGEMENT, "drill", "op")
    (row,) = doc["daemons"]
    (line,) = [why for why in doc["incomplete"] if "may still run" in why]
    assert row["error"] is None and line.endswith(f"so they may still run or still be there: {row['stopped_error']}")


def test_the_callers_own_flags_keep_the_removal_off_when_an_older_halt_file_stands(monkeypatch, real_stop_containers, real_drop_all):
    # With no halt file on disk the halt file check turns the removal off whatever the callers pass, so
    # nothing pinned the callers' own flags. With an earlier halt's file standing: a lane stop still takes no lease and
    # removes nothing, and a halt whose own write failed does not either.
    engine, docker = _sweep_one(monkeypatch)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    _halt_file()
    taken: list[str] = []
    real_try = reconcile.try_lease
    monkeypatch.setattr(reconcile, "try_lease", lambda e, c: taken.append(c) or real_try(e, c))
    killed = audit.stop_containers(ENGAGEMENT)
    assert taken == [] and engine.removed == [] and killed.left == [holder] and killed.swept == []
    monkeypatch.setattr(audit.paths, "replace_private", lambda *a, **k: (_ for _ in ()).throw(OSError("ENOSPC: no space left on device")))
    doc = audit.halt(ENGAGEMENT, "drill", "op")
    assert doc["halt_file"] is False and taken == [] and engine.removed == [] and doc["daemons"][0]["left"] == [holder]


def test_a_late_join_reports_only_the_ids_the_step_had_not_dealt_with(monkeypatch, real_sweep, real_drop_all):
    # The late join's belt was tested only with ids not yet handled. An id the step had already left (no
    # call id) or left to its lease's holder is not also reported unconfirmed; only the one whose removal was under way is.
    a, b = "a" * 32, "b" * 32
    gate = threading.Event()

    def kill_call(call_id):
        gate.wait(5.0)
        return ["idb"]

    box = _StubBox(daemons.Labelled({"idn": "", "ida": a, "idb": b}), kill_call)
    monkeypatch.setattr(container, "backend", lambda daemon=None: box)
    _short_stopped_pass(monkeypatch, 1.0)
    _halt_file()
    try:
        with reconcile.lease(ENGAGEMENT, a):
            (row,) = audit._sweep_stopped(ENGAGEMENT, None, [_clean_row(host=DAEMON["host"], name="test")], halt=True, remove=True)
    finally:
        gate.set()
    assert row["unconfirmed"] == ["idb"] and row["left"] == ["idn"] and row["held"] == ["ida"] and row["swept"] == []


def test_a_daemon_with_no_id_is_not_reached_when_its_listed_again_container_is_removed(monkeypatch, real_sweep, real_drop_all):
    # The listed-again recompute reads reached as "an id and no error", and nothing pinned the id. A daemon
    # that never said who it is, whose relisted container is then removed, answered, but is not reached: no recorded
    # work can be matched to it.
    engine, docker = _sweep_one(monkeypatch)
    x = engine.leave(engagement=ENGAGEMENT, lane="scout", role="tool", call=secrets.token_hex(16), run="r1")
    unnamed = lambda: _clean_row(host=DAEMON["host"], name="test", id=None, reached=False, answered=True, killed=[x])  # noqa: E731
    (merged,) = audit._merge([unnamed()], [unnamed()])
    assert merged["again"] == [x] and merged["id"] is None
    _halt_file()
    (row,) = audit._sweep_stopped(ENGAGEMENT, None, [merged], halt=True, remove=True)
    assert row["swept"] == [x] and row["error"] is None and row["reached"] is False and audit.answered(row) is True


# --- Survivors of the mutation pass on the round's lines ---------------------------------------------------

def test_a_daemon_whose_second_kill_pass_stalls_keeps_what_its_first_pass_killed(monkeypatch, real_sweep, real_drop_all):
    # The sweep banks a daemon's first pass, so a second pass that stalls past the sweep's limit still leaves a row
    # with what the first pass killed and the id it reported, and says the sweep did not finish.
    engine, docker = _sweep_one(monkeypatch)
    guard_id = engine.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
    monkeypatch.setattr(audit, "SWEEP_SECONDS", 1.0)
    gate = threading.Event()
    real_kill = container.Docker.kill
    passes = {"n": 0}

    def kill(self, engagement, lane=None):
        passes["n"] += 1
        if passes["n"] == 2:
            gate.wait(5.0)  # the daemon stalls its second pass
        return real_kill(self, engagement, lane)

    monkeypatch.setattr(container.Docker, "kill", kill)
    try:
        (row,) = audit.sweep(ENGAGEMENT, twice=True)
    finally:
        gate.set()
    assert row["killed"] == [guard_id] and row["id"] == DAEMON["id"] and row["reached"] is False
    assert row["error"] == f"the Docker daemon test at {DAEMON['host']} did not finish its sweep in 1 seconds"


def test_the_stopped_pass_leaves_the_kill_rows_it_was_handed_as_they_were(monkeypatch, real_sweep, real_drop_all):
    # The pass returns new rows with what it found; the kill sweep's own rows are not written to, so whoever still
    # holds them reads what the kill did and nothing else.
    engine, docker = _sweep_one(monkeypatch)
    bare = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", run="r1")  # no call id: left
    kill_row = _clean_row(host=DAEMON["host"], name="test")
    before = dict(kill_row)
    _halt_file()
    (row,) = audit._sweep_stopped(ENGAGEMENT, None, [kill_row], halt=True, remove=True)
    assert row["left"] == [bare] and row["reached"] is False
    assert kill_row == before and row is not kill_row


def test_a_merged_row_is_reached_only_when_neither_pass_failed_and_nothing_was_listed_again():
    # `_merge` computes `reached` again from the id and the first failure of either pass. Without that line the merged
    # row kept the first pass's `reached`, so a daemon whose second pass failed read as reached and closed its open work.
    row = lambda **over: _clean_row(host=DAEMON["host"], name="test", id=DAEMON["id"], **over)  # noqa: E731
    (second_failed,) = audit._merge([row()], [row(reached=False, error="docker ps did not finish in 10 seconds")])
    assert second_failed["reached"] is False and second_failed["error"] == "docker ps did not finish in 10 seconds"
    (first_failed,) = audit._merge([row(reached=False, error="docker kill: permission denied")], [row()])
    assert first_failed["reached"] is False and first_failed["error"] == "docker kill: permission denied"
    (relisted,) = audit._merge([row(killed=["x"])], [row(killed=["x"])])
    assert relisted["reached"] is False and relisted["again"] == ["x"] and relisted["unconfirmed"] == ["x"]
    (clean,) = audit._merge([row(killed=["x"])], [row(killed=["y"])])
    assert clean["reached"] is True and clean["error"] is None and clean["killed"] == ["x", "y"] and "again" not in clean
    # The ids listed again are this merge's own: a row that carried some from an earlier merge does not keep them when
    # this one lists none again.
    (later,) = audit._merge([relisted], [row(killed=["z"])])
    assert "again" not in later


def test_a_lane_stop_sends_no_guard_drop(monkeypatch, real_stop_containers, real_drop_all):
    # A lane stop and a revoked proof kill; only a halt tells guards to drop all traffic. A guard drop is by engagement,
    # so one sent from a lane stop would cut the traffic of every other lane's running call.
    engine, docker = _sweep_one(monkeypatch)
    scout_guard = engine.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
    web_guard = engine.start(engagement=ENGAGEMENT, lane="web", role="guard", run="r2")
    killed = audit.stop_containers(ENGAGEMENT, "scout")
    assert list(killed) == [scout_guard] and engine.dropped == [] and list(engine.running) == [web_guard]
    assert not any(dockerargv.sub(cmd) == "exec" for cmd in docker.argvs)


def test_killed_declares_every_field_a_stop_reports():
    # The entries read these by name (dispatch.py, authorize.py); the class says what a stop reports, each a list of text.
    assert typing.get_type_hints(audit.Killed) == {"errors": list[str], "swept": list[str], "left": list[str], "stopped_errors": list[str]}


# --- audit._stopped's branches (the lease-aware stopped step), unit-tested with a stub backend ------------

def _stop(box, lane=None, deadline=None, remove=True):
    """Call audit._stopped with a far-off deadline and the halt's removing mode by default; return its six lists."""
    got = audit._stopped(box, ENGAGEMENT, lane, time.monotonic() + 60 if deadline is None else deadline, remove)
    return got.swept, got.unconfirmed, got.left, got.errors, got.notes, got.held


class _StubBox:
    """A minimal backend for audit._stopped: one labelled_stopped result and a per-call kill_call outcome."""

    def __init__(self, stopped, kill_call=None):
        self._stopped = stopped
        self._kill_call = kill_call or (lambda call_id: [])
        self.calls = []
        self.deadlines = []

    def labelled_stopped(self, engagement, lane=None):
        if isinstance(self._stopped, Exception):
            raise self._stopped
        return self._stopped

    def kill_call(self, call_id, engagement=None, lane=None, deadline=None):
        self.calls.append((call_id, engagement, lane))
        self.deadlines.append(deadline)
        out = self._kill_call(call_id)
        if isinstance(out, Exception):
            raise out
        return out


def test_stopped_hands_its_deadline_and_its_narrowing_to_the_removal():
    # Nothing saw the deadline `_stopped` hands to kill_call. Without it, a removal that has started
    # runs every round of its listings and removals with no limit, past the stopped step's deadline and so after the
    # halt entry is written, and kill_call's own deadline checks are dead in production. The removal is given the step's
    # deadline, and the engagement and lane it is narrowed to.
    a = "a" * 32
    until = time.monotonic() + 60
    box = _StubBox(daemons.Labelled({"ida": a}), lambda c: ["ida"])
    got = audit._stopped(box, ENGAGEMENT, "scout", until, True)
    assert got.swept == ["ida"] and box.calls == [(a, ENGAGEMENT, "scout")] and box.deadlines == [until]


def test_stopped_reports_a_daemon_that_cannot_list_the_stopped():
    swept, unconfirmed, left, errs, notes, held = _stop(_StubBox(daemons.DaemonError("knight-test down")))
    assert swept == [] and unconfirmed == [] and left == [] and errs == ["knight-test down"] and notes == [] and held == []


@pytest.mark.parametrize("remove", [True, False], ids=["halt", "lane-stop"])
def test_stopped_reports_a_cut_stopped_listing(remove):
    # A listing cut at the cap is an error on both the halt and the one-pass paths, so a lane stop whose listing hit the
    # cap never reads clean while leftovers past it were never seen (the one-pass branch needs it too).
    swept, unconfirmed, left, errs, notes, held = _stop(_StubBox(daemons.Labelled({}, more=True)), remove=remove)
    assert swept == [] and left == [] and held == [] and len(errs) == 1 and "more stopped containers" in errs[0]


def test_stopped_reports_a_listed_cid_unconfirmed_when_a_removal_cannot_be_confirmed():
    # A kill_call that raises UnconfirmedError with empty done and left (its deadline had
    # passed before its first listing, so nothing was confirmed gone or still there) still leaves the call's listed id
    # in unconfirmed, never dropped from every field; the belt adds the listed cids the removal did not confirm.
    a = "a" * 32
    box = _StubBox(daemons.Labelled({"ida": a}), lambda c: daemons.UnconfirmedError("did not finish removing the containers before the sweep's deadline", [], []))
    swept, unconfirmed, left, errs, notes, held = _stop(box)
    assert swept == [] and unconfirmed == ["ida"] and left == [] and len(errs) == 1


def test_stopped_keeps_an_unlisted_removed_id_out_of_swept():
    # `swept` holds only what was listed as stopped. A kill_call that removes an id the stopped listing did not
    # name (a running container of the same free-lease call that appeared, say) never counts it among the swept leftovers.
    a = "a" * 32
    box = _StubBox(daemons.Labelled({"ida": a}), lambda c: ["ida", "idextra"])  # idextra was not listed as stopped
    swept, unconfirmed, left, errs, notes, held = _stop(box)
    assert swept == ["ida"] and "idextra" not in swept and unconfirmed == [] and left == []
    # It is not lost either: the removal confirmed it gone, so it is recorded apart, and the same
    # holds for what a removal that then failed had already confirmed gone.
    got = audit._stopped(box, ENGAGEMENT, None, time.monotonic() + 60, True)
    assert got.swept == ["ida"] and got.also_removed == ["idextra"]
    partly = _StubBox(daemons.Labelled({"ida": a}), lambda c: daemons.UnconfirmedError("a later listing failed", ["idextra"], ["ida"]))
    got = audit._stopped(partly, ENGAGEMENT, None, time.monotonic() + 60, True)
    assert got.swept == [] and got.also_removed == ["idextra"] and got.unconfirmed == ["ida"]


def test_stopped_removes_a_free_lease_call_and_routes_an_unconfirmed_removal_to_unconfirmed():
    a, b = "a" * 32, "b" * 32
    listing = daemons.Labelled({"ida": a, "idb": b})

    def kc(call_id):
        # Call b's listed container idb is removed, but the daemon still lists idb-left: a removal it did not confirm.
        return ["ida"] if call_id == a else daemons.UnconfirmedError("rm refused", ["idb"], ["idb-left"])

    swept, unconfirmed, left, errs, notes, held = _stop(_StubBox(listing, kc))
    # A removal the daemon did not confirm is `unconfirmed` (may still be there), not `left` (never on a guess); `swept`
    # holds only the ids that were listed as stopped.
    assert sorted(swept) == ["ida", "idb"] and unconfirmed == ["idb-left"] and left == [] and errs == ["rm refused"] and notes == [] and held == []


def test_stopped_routes_a_kill_call_daemon_error_to_unconfirmed():
    a = "a" * 32
    swept, unconfirmed, left, errs, notes, held = _stop(_StubBox(daemons.Labelled({"ida": a}), lambda call_id: daemons.DaemonError("boom")))
    assert swept == [] and unconfirmed == ["ida"] and left == [] and errs == ["boom"] and notes == [] and held == []


def test_stopped_leaves_a_call_whose_lease_cannot_be_read(monkeypatch):
    a = "a" * 32

    @contextlib.contextmanager
    def unreadable(engagement, call_id):
        raise OSError("ELOOP: too many levels of symbolic links")
        yield  # pragma: no cover - never reached

    monkeypatch.setattr(reconcile, "try_lease", unreadable)
    swept, unconfirmed, left, errs, notes, held = _stop(_StubBox(daemons.Labelled({"ida": a})))
    assert swept == [] and unconfirmed == [] and left == ["ida"] and errs == [] and held == [] and "lease could not be read" in notes[0] and "ida" in notes[0]


def test_stopped_leaves_a_call_whose_home_cannot_be_anchored(monkeypatch):
    # reconcile.try_lease resolves the lease path from a strict home, which raises AnchorError/HomeError under a relative
    # or unanchored KNIGHT_HOME the halt is built to run under. The stopped step catches it, leaves the leftover and
    # reports it, so the daemon's whole sweep thread does not die and lose its kill record.
    a = "a" * 32

    @contextlib.contextmanager
    def unanchored(engagement, call_id):
        raise AnchorError("the anchor pins another home")
        yield  # pragma: no cover - never reached

    monkeypatch.setattr(reconcile, "try_lease", unanchored)
    swept, unconfirmed, left, errs, notes, held = _stop(_StubBox(daemons.Labelled({"ida": a})))
    assert swept == [] and unconfirmed == [] and left == ["ida"] and errs == [] and held == [] and "lease could not be read" in notes[0]


def test_stopped_reports_a_held_lease_container_in_held_not_silent(monkeypatch):
    # A held lease means a process holds that lease now; the container is left to it, but its id is reported in `held`,
    # never swept, left or dropped silently, since a held lease no longer always means a live call owns the cleanup.
    a = "a" * 32
    with reconcile.lease(ENGAGEMENT, a):
        swept, unconfirmed, left, errs, notes, held = _stop(_StubBox(daemons.Labelled({"ida": a})))
    assert swept == [] and unconfirmed == [] and left == [] and errs == [] and notes == [] and held == ["ida"]


def test_a_halt_records_swept_apart_from_killed_and_names_a_left_leftover_incomplete(monkeypatch, real_stop_containers, real_drop_all, capsys):
    # End to end through cli.main: a free-lease exited holder is removed (containers_swept, not containers_killed), a
    # stopped leftover with no call id is left and makes the halt incomplete, and the CLI prints the swept count.
    engine = dockercli.Engine(DAEMON["host"], DAEMON["id"])
    dockercli.DockerCLI(engine).install(monkeypatch)
    monkeypatch.setattr(audit, "SECOND_SWEEP_SECONDS", 0)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=secrets.token_hex(16), run="r1")
    bare = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", run="r1")
    assert cli.main(["halt", ENGAGEMENT, "--reason", "drill"]) == 1
    out = capsys.readouterr().out
    assert "removed 1 stopped leftovers" in out
    halt, gap = audit.read(ENGAGEMENT)[-2:]
    assert halt["kind"] == "halt" and halt["data"]["containers_swept"] == [holder] and holder not in halt["data"]["containers_killed"]
    assert gap["kind"] == audit.HALT_INCOMPLETE and bare in gap["data"]["reason"] and "no call id" in gap["data"]["reason"]
    assert engine.removed == [holder] and list(engine.exited) == [bare]


def _clean_row(**over):
    # A kill sweep row as one() produces a clean one, with the fields a test overrides.
    return {"host": "h", "name": "n", "reached": True, "id": "i", "guards_dropped": [], "killed": [], "swept": [], "error": None, **over}


def test_the_stopped_pass_drops_a_swept_id_from_unconfirmed(monkeypatch, real_sweep, real_drop_all):
    # Across the kill passes: pass one's docker kill of X exited 0 but X kept running; pass two
    # lists X again (so the merge puts X in unconfirmed) and kills it, then the stopped step removes X under a free
    # lease. The row must not read X as both swept and "may still run".
    engine, docker = _sweep_one(monkeypatch)
    x = engine.leave(engagement=ENGAGEMENT, lane="scout", role="tool", call=secrets.token_hex(16), run="r1")
    (merged,) = audit._merge([_clean_row(host=DAEMON["host"], name="test", killed=[x])], [_clean_row(host=DAEMON["host"], name="test", killed=[x])])
    assert merged["unconfirmed"] == [x]
    _halt_file()
    (row,) = audit._sweep_stopped(ENGAGEMENT, None, [merged], halt=True, remove=True)
    assert row["swept"] == [x] and "unconfirmed" not in row


def test_gaps_names_a_left_container_when_another_daemon_answered():
    # With one daemon answered (so the halt did not read as none-reached), a left stopped container on another daemon is
    # still named in the incomplete reasons, by the per-daemon `left` line.
    answered_row = {"host": "h1", "name": "n1", "reached": True, "id": "i1", "guards_dropped": [], "killed": [], "swept": [], "error": None}
    with_left = {"host": "h2", "name": "n2", "reached": False, "id": "i2", "guards_dropped": [], "killed": [], "swept": [], "left": ["cx"], "left_why": "left cx: no call id", "error": None, "answered": True}
    gap = audit._gaps([], [answered_row, with_left], None)
    assert gap is not None and "cx" in gap["reason"] and "no call id" in gap["reason"]


def test_a_sweep_survives_an_unexpected_error_in_the_stopped_step(monkeypatch, real_sweep, real_drop_all):
    # The stopped step is wrapped so no error it does not expect crashes the kill switch: the guard is still killed, the
    # id is still read, and the failure is reported, never a dead sweep thread and a lost row.
    engine, docker = _sweep_one(monkeypatch)
    guard_id = engine.start(engagement=ENGAGEMENT, lane="scout", role="guard", run="r1")
    monkeypatch.setattr(container.Docker, "labelled_stopped", lambda self, engagement, lane=None: (_ for _ in ()).throw(RuntimeError("boom")))
    (row,) = _halt_rows()
    assert row["killed"] == [guard_id] and row["id"] == DAEMON["id"] and row["reached"] is False
    assert "boom" in row["stopped_error"] and row["error"] is None and row["swept"] == []


def test_stopped_keeps_a_removed_id_out_of_left_when_the_lease_drop_fails(monkeypatch):
    # Taking the lease is kept apart from dropping it: a lease-file unlink that fails after the container is already
    # removed is not a leftover, so the removed id stays in `swept` and never also lands in `left` (review finding).
    class BadDrop:
        def __enter__(self):
            return True

        def __exit__(self, *exc):
            raise OSError("EROFS: read-only file system")

    monkeypatch.setattr(reconcile, "try_lease", lambda engagement, call_id: BadDrop())
    swept, unconfirmed, left, errs, notes, held = _stop(_StubBox(daemons.Labelled({"ida": "a" * 32}), lambda c: ["ida"]))
    assert swept == ["ida"] and unconfirmed == [] and left == [] and errs == [] and notes == []


def test_stopped_without_remove_lists_and_leaves_every_leftover_and_takes_no_lease(monkeypatch):
    # A lane stop and a revoked proof (remove=False) take no lease and remove nothing; every stopped leftover,
    # with a call id or not, is listed and reported in `left`, for a halt or reconcile to clear.
    a = "a" * 32
    taken: list[str] = []
    monkeypatch.setattr(reconcile, "try_lease", lambda engagement, cid: taken.append(cid))
    box = _StubBox(daemons.Labelled({"ida": a, "idbare": ""}), lambda c: ["ida"])
    swept, unconfirmed, left, errs, notes, held = _stop(box, remove=False)
    assert swept == [] and unconfirmed == [] and held == [] and sorted(left) == ["ida", "idbare"] and errs == []
    assert len(notes) == 1 and "did not remove this stopped leftover in this sweep" in notes[0]
    # No lease was taken and kill_call was never called.
    assert taken == [] and box.calls == []


def test_stopped_keeps_the_earlier_removals_when_a_later_call_raises(monkeypatch):
    # The per-call body is wrapped so an unexpected error on a later call id records the error and goes on,
    # keeping the ids already removed for the earlier calls (a ReconcileError from lease_path is one such exception).
    a, b = "a" * 32, "b" * 32
    real_try = reconcile.try_lease

    def try_lease(engagement, call_id):
        if call_id == b:
            raise reconcile.ReconcileError("the lease path could not be resolved")
        return real_try(engagement, call_id)

    monkeypatch.setattr(reconcile, "try_lease", try_lease)
    box = _StubBox(daemons.Labelled({"ida": a, "idb": b}), lambda c: ["ida"])
    swept, unconfirmed, left, errs, notes, held = _stop(box)
    # Call a was removed and kept; call b's unexpected failure is one error and its leftover is reported unconfirmed,
    # never silently dropped (the per-call belt).
    assert swept == ["ida"] and unconfirmed == ["idb"] and left == [] and len(errs) == 1 and "could not be resolved" in errs[0]


def test_stopped_caps_the_call_ids_it_drives_and_leaves_the_rest(monkeypatch):
    # At most MAX_STOPPED_CALLS call ids are driven from one listing; the rest are left and reported, so a
    # daemon's reply (knight-re's is the guest's word) cannot drive unbounded lease and docker work.
    monkeypatch.setattr(audit, "MAX_STOPPED_CALLS", 2)
    calls = {f"id{i}": f"{i:032x}" for i in range(5)}  # call values sort in id order, so calls 0 and 1 are the first two
    box = _StubBox(daemons.Labelled(calls), lambda c: [cid for cid, call in calls.items() if call == c])
    swept, unconfirmed, left, errs, notes, held = _stop(box)
    # Exactly calls 0 and 1 are driven and removed; calls 2, 3 and 4 are left, not merely counted.
    assert swept == ["id0", "id1"] and sorted(left) == ["id2", "id3", "id4"]
    assert [c[0] for c in box.calls] == [calls["id0"], calls["id1"]]
    assert any("past the 2" in n for n in notes)


# --- A lease file a killed process left is taken over once its lock is free ----------------------
# A process killed after it took its call's lease, before the call's start and before any container of the call,
# leaves the lease file with no lock, no start and no container, so no pass of reconcile visits it, and knightd hands
# the same call id to the next attempt. (One that left a container is visited by the orphan pass, which removes both.)
# reconcile.lease made the file with an exclusive create, so that attempt raised FileExistsError and was refused for
# good. Each test below failed before the change. Those marked as pins failed only for the new LeaseHeld name or the
# new error number: what they hold, the old exclusive create held too, and the change must not lose it.


def _killed_holding(call_id):
    """The lease file of `call_id` as a process killed while it held the lease leaves it: there, its lock free."""

    def hold():
        with reconcile.lease(ENGAGEMENT, call_id):
            os._exit(9)

    _dies(hold, 9)
    path = reconcile.lease_path(ENGAGEMENT, call_id)
    assert path.is_file() and not path.is_symlink()
    return path


@contextlib.contextmanager
def _held_by_a_live_process(call_id):
    """The lease of `call_id` held by another process for the length of the block, as a call still running holds it."""
    held_r, held_w = os.pipe()
    done_r, done_w = os.pipe()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        pid = os.fork()
    if pid == 0:
        try:
            os.close(held_r)
            os.close(done_w)
            with reconcile.lease(ENGAGEMENT, call_id):
                os.write(held_w, b"1")
                os.read(done_r, 1)
            os._exit(0)
        finally:
            os._exit(3)
    # The parent keeps no writing end of the first pipe, so a child that ends before it holds the lease reads as an
    # end of file here, never as a wait.
    os.close(held_w)
    os.close(done_r)
    try:
        assert os.read(held_r, 1) == b"1", "the child ended before it held the lease"
        yield
    finally:
        os.close(done_w)
        os.close(held_r)
        assert os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) == 0


def _once_between_the_open_and_the_lock(monkeypatch, step):
    """Run `step` once, at the first lock a lease attempt asks for: after it opened the file and before it locks it."""
    real = fcntl.flock
    waiting = [step]

    def flock(fd, operation):
        if waiting:
            waiting.pop()()
        return real(fd, operation)

    monkeypatch.setattr(reconcile.fcntl, "flock", flock)


def _open_files():
    """The descriptors this process holds open. The listing's own descriptor is closed by the time each is asked."""
    found = set()
    for name in fdlist.names():
        try:
            os.fstat(int(name))
        except OSError:
            continue
        found.add(int(name))
    return found


def _counted_locks(monkeypatch):
    """Every lock asked for through reconcile from here on, as the operation it named."""
    real = fcntl.flock
    asked = []

    def flock(fd, operation):
        asked.append(operation)
        return real(fd, operation)

    monkeypatch.setattr(reconcile.fcntl, "flock", flock)
    return asked


def test_a_lease_file_a_killed_process_left_is_taken_over_by_the_calls_next_attempt(fake, capsys):
    call_id = secrets.token_hex(16)
    path = _killed_holding(call_id)
    # No start and no container names the call, so reconcile passes the file by, as before (the trace).
    before = _entries()
    code, out, _ = _reconcile(capsys)
    assert code == 0, out
    assert _entries() == before and _leases() == [call_id] and _kill_calls(fake) == []
    opened = _open_files()
    with reconcile.lease(ENGAGEMENT, call_id):
        # The attempt holds the lease as any call does: the file is at its path and a reconcile finds it held.
        assert path.is_file()
        with reconcile.try_lease(ENGAGEMENT, call_id) as free:
            assert free is False
        assert path.is_file()
    assert _leases() == [] and _open_files() <= opened


def test_a_lease_a_live_process_holds_refuses_a_second_holder_and_keeps_its_file(monkeypatch):
    # A pin, but for the error's name: the exclusive create refused a second holder too, with FileExistsError.
    call_id = secrets.token_hex(16)
    with _held_by_a_live_process(call_id):
        path = reconcile.lease_path(ENGAGEMENT, call_id)
        theirs = path.stat()
        opened = _open_files()
        asked = _counted_locks(monkeypatch)
        with pytest.raises(reconcile.LeaseHeld, match=f"the lease of call {call_id} of engagement {ENGAGEMENT} is held, by the process that runs the call or, at this moment, by a reconcile, a close, a halt's stopped step or a knight-net check of an unanswered start; a call has one holder"):
            with reconcile.lease(ENGAGEMENT, call_id):
                pytest.fail("a second holder took a lease a live process holds")
        # The refused attempt asked once, removed nothing and kept no file open: the holder's file is at the path still.
        assert asked == [fcntl.LOCK_EX | fcntl.LOCK_NB]
        assert os.path.samestat(path.stat(), theirs) and _open_files() <= opened
        with reconcile.try_lease(ENGAGEMENT, call_id) as free:
            assert free is False
        assert asked == [fcntl.LOCK_EX | fcntl.LOCK_NB] * 2
        assert os.path.samestat(path.stat(), theirs) and _open_files() <= opened
    assert _leases() == []


def test_a_held_lease_is_a_reconcile_error_so_the_command_line_names_it():
    # A pin on the new name. dispatch.raised records the type's name as the refusal's reason, and cli.main catches ReconcileError.
    assert issubclass(reconcile.LeaseHeld, reconcile.ReconcileError)
    assert not hasattr(reconcile.LeaseHeld, "failure_class")


def test_of_the_attempts_racing_for_a_left_lease_file_exactly_one_wins():
    attempts = 8
    for _ in range(10):
        call_id = secrets.token_hex(16)
        path = reconcile.lease_path(ENGAGEMENT, call_id)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
        together, tried, over = threading.Barrier(attempts), threading.Semaphore(0), threading.Event()
        won, refused, raised = [], [], []

        def attempt(number, call_id=call_id, together=together, tried=tried, over=over, won=won, refused=refused, raised=raised):
            try:
                together.wait(30)
                with reconcile.lease(ENGAGEMENT, call_id):
                    won.append(number)
                    tried.release()
                    # The winner holds its lease until every other attempt has made its try.
                    assert over.wait(30)
            except reconcile.LeaseHeld:
                refused.append(number)
                tried.release()
            except BaseException as exc:  # noqa: BLE001 - every other ending fails the test below
                raised.append(exc)
                tried.release()

        threads = [threading.Thread(target=attempt, args=(n,)) for n in range(attempts)]
        for thread in threads:
            thread.start()
        try:
            for _ in threads:
                assert tried.acquire(timeout=30)
            held = path.is_file()
        finally:
            # Whatever the asserts above found, the winner is let go, so no thread outlives its round with a lease.
            over.set()
            for thread in threads:
                thread.join(30)
        assert not any(thread.is_alive() for thread in threads)
        assert raised == []
        assert len(won) == 1 and sorted(won + refused) == list(range(attempts)) and held
        assert _leases() == []


@pytest.mark.parametrize("target_there", [True, False])
def test_a_left_lease_file_that_is_a_link_is_refused_and_never_followed(tmp_path, target_there):
    # A pin, but for the error number: the exclusive create refused a link too, as a file that exists.
    call_id = secrets.token_hex(16)
    path = reconcile.lease_path(ENGAGEMENT, call_id)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    target = tmp_path / "elsewhere"
    if target_there:
        target.write_bytes(b"kept")
    path.symlink_to(target)
    opened = _open_files()
    with pytest.raises(OSError) as refused:
        with reconcile.lease(ENGAGEMENT, call_id):
            pytest.fail("a lease was taken through a link")
    assert refused.value.errno == errno.ELOOP
    with pytest.raises(OSError) as refused:
        with reconcile.try_lease(ENGAGEMENT, call_id):
            pytest.fail("a lease was taken through a link")
    assert refused.value.errno == errno.ELOOP
    # Neither attempt made, wrote, locked or removed what the link names, and the link is left as it was found.
    assert path.is_symlink() and os.readlink(path) == str(target) and _open_files() <= opened
    assert target.exists() is target_there
    if target_there:
        assert target.read_bytes() == b"kept"
        fd = os.open(target, os.O_RDWR)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)


def test_an_attempt_whose_file_was_removed_between_its_open_and_its_lock_holds_a_file_at_the_path(monkeypatch):
    # A holder that returns removes its file, then drops its lock. An attempt that opened that file a moment before
    # locks a file no path names, and such a lock keeps no later attempt out. So the attempt opens again.
    call_id = secrets.token_hex(16)
    path = reconcile.lease_path(ENGAGEMENT, call_id)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
    _once_between_the_open_and_the_lock(monkeypatch, path.unlink)
    opened = _open_files()
    with reconcile.lease(ENGAGEMENT, call_id):
        assert path.is_file()
        with reconcile.try_lease(ENGAGEMENT, call_id) as free:
            assert free is False
        with pytest.raises(reconcile.LeaseHeld):
            with reconcile.lease(ENGAGEMENT, call_id):
                pytest.fail("two holders of one lease")
        assert path.is_file()
    assert _leases() == [] and _open_files() <= opened


@pytest.mark.parametrize("how", ["lease", "try_lease"])
def test_an_attempt_that_locked_a_removed_file_never_takes_or_removes_the_lease_of_the_next_holder(monkeypatch, how):
    # As above, and a new holder made its file at the path before the attempt locked the old one. The attempt holds
    # nothing: it is refused, and it does not remove the new holder's file on its way out, which would let a third in.
    # try_lease had this gap before the change: it answered True and its drop removed the live holder's file.
    call_id = secrets.token_hex(16)
    path = reconcile.lease_path(ENGAGEMENT, call_id)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
    old = path.stat()
    next_holder = contextlib.ExitStack()

    def the_holder_returns_and_the_next_one_starts():
        path.unlink()
        next_holder.enter_context(reconcile.lease(ENGAGEMENT, call_id))

    _once_between_the_open_and_the_lock(monkeypatch, the_holder_returns_and_the_next_one_starts)
    opened = _open_files()
    with next_holder:
        if how == "lease":
            with pytest.raises(reconcile.LeaseHeld):
                with reconcile.lease(ENGAGEMENT, call_id):
                    pytest.fail("two holders of one lease")
        else:
            with reconcile.try_lease(ENGAGEMENT, call_id) as free:
                assert free is False
        theirs = path.stat()
        # One descriptor more than before, the next holder's own: the refused attempt kept none.
        assert not os.path.samestat(theirs, old) and len(_open_files() - opened) == 1
        with reconcile.try_lease(ENGAGEMENT, call_id) as free:
            assert free is False
        assert os.path.samestat(path.stat(), theirs)
    assert _leases() == []


@pytest.mark.parametrize("how", ["lease", "try_lease"])
def test_an_attempt_whose_file_is_removed_at_every_try_gives_up_as_held(monkeypatch, how):
    # The bound: an attempt that never finds its locked file at the path stops after LEASE_TRIES opens, four, and
    # reads the lease as held, the answer that touches nothing, with no file and no open descriptor left behind.
    call_id = secrets.token_hex(16)
    path = reconcile.lease_path(ENGAGEMENT, call_id)
    real = fcntl.flock
    locks = []

    def flock(fd, operation):
        locks.append(operation)
        path.unlink()
        return real(fd, operation)

    monkeypatch.setattr(reconcile.fcntl, "flock", flock)
    opened = _open_files()
    if how == "lease":
        with pytest.raises(reconcile.LeaseHeld):
            with reconcile.lease(ENGAGEMENT, call_id):
                pytest.fail("a lease on a file no path names")
    else:
        with reconcile.try_lease(ENGAGEMENT, call_id) as free:
            assert free is False
    assert reconcile.LEASE_TRIES == 4 and locks == [fcntl.LOCK_EX | fcntl.LOCK_NB] * 4
    assert _leases() == [] and _open_files() <= opened


@pytest.mark.parametrize("how", ["lease", "try_lease"])
def test_a_link_put_at_the_path_between_an_attempts_open_and_its_lock_is_never_held_through(monkeypatch, tmp_path, how):
    # The file the attempt opened is moved away and a link to it is put at the path before the attempt locks it. The
    # path now names the link, so the locked file is not the one at the path, though the link leads to it: the check
    # follows no link, the attempt opens again and that open refuses the link.
    call_id = secrets.token_hex(16)
    path = reconcile.lease_path(ENGAGEMENT, call_id)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    os.close(os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600))
    moved = tmp_path / "moved"

    def a_link_takes_its_place():
        path.rename(moved)
        path.symlink_to(moved)

    _once_between_the_open_and_the_lock(monkeypatch, a_link_takes_its_place)
    opened = _open_files()
    with pytest.raises(OSError) as refused:
        with getattr(reconcile, how)(ENGAGEMENT, call_id):
            pytest.fail("a lease was held through a link")
    assert refused.value.errno == errno.ELOOP
    assert path.is_symlink() and os.readlink(path) == str(moved) and moved.is_file() and _open_files() <= opened


@pytest.mark.parametrize("how", ["lease", "try_lease"])
@pytest.mark.parametrize("step", ["lock", "look"])
def test_an_attempt_whose_lock_or_look_fails_raises_that_error_and_keeps_no_file_open(monkeypatch, how, step):
    # Only a lock another holds reads as held, and only a file that is gone reads as not at the path. Any other error
    # of the lock, or of the look at the path, is raised as it is, with the attempt's descriptor closed.
    call_id = secrets.token_hex(16)
    path = reconcile.lease_path(ENGAGEMENT, call_id)

    def fails(*args, **kwargs):
        raise OSError(errno.EIO, "the drive said no")

    with monkeypatch.context() as patched:
        if step == "lock":
            patched.setattr(reconcile.fcntl, "flock", fails)
        else:
            real = os.lstat
            patched.setattr(reconcile.os, "lstat", lambda name, *a, **k: fails() if os.fspath(name) == str(path) else real(name, *a, **k))
        opened = _open_files()
        with pytest.raises(OSError) as raised:
            with getattr(reconcile, how)(ENGAGEMENT, call_id):
                pytest.fail("a lease whose lock or look failed")
    assert raised.value.errno == errno.EIO and not isinstance(raised.value, reconcile.ReconcileError)
    assert _open_files() <= opened
    # The file the attempt made stays, its lock free, and the next attempt takes it over.
    assert _leases() == [call_id]
    with reconcile.lease(ENGAGEMENT, call_id):
        pass
    assert _leases() == []


# What stands at the lease path, and what refuses it: the ordinary-file check for what opens (a named pipe, a device),
# the open itself for what does not (a folder, a socket). The open of a socket fails with a number that differs by
# platform, named here by its name: ENXIO on Linux, EOPNOTSUPP on macOS (the macOS check of e5f6d5d54). The refusal
# is the same, and reconcile reads no number to decide it.
SOCKET_OPEN_ERRNO = errno.ENXIO if sys.platform == "linux" else errno.EOPNOTSUPP
NOT_A_FILE = {"pipe": (reconcile.ReconcileError, None), "device": (reconcile.ReconcileError, None), "folder": (IsADirectoryError, errno.EISDIR), "socket": (OSError, SOCKET_OPEN_ERRNO)}


@pytest.mark.parametrize("how", ["lease", "try_lease"])
@pytest.mark.parametrize("kind", sorted(NOT_A_FILE))
def test_a_lease_path_that_holds_no_ordinary_file_is_refused_and_left_as_it_is(monkeypatch, how, kind):
    # Without the exclusive create an attempt opens whatever stands at the path, so one
    # that is not an ordinary file is refused: never locked, never held and never removed. The open waits on nothing
    # and takes no terminal, whatever it meets.
    call_id = secrets.token_hex(16)
    path = reconcile.lease_path(ENGAGEMENT, call_id)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    flags, keep = [], contextlib.ExitStack()
    real = os.open

    def watched(name, how_opened, *a, **k):
        if os.fspath(name) != str(path):
            return real(name, how_opened, *a, **k)
        flags.append(how_opened)
        # The device case: no test can make a device node, so the attempt's own open is given the null device.
        return real("/dev/null" if kind == "device" else name, how_opened & ~os.O_CREAT if kind == "device" else how_opened, *a, **k)

    with keep:
        if kind == "pipe":
            os.mkfifo(path, 0o600)
        elif kind == "folder":
            path.mkdir(mode=0o700)
        elif kind == "socket":
            # A socket's name is bound from its folder, since the whole path is longer than a socket address holds.
            listener = keep.enter_context(socket.socket(socket.AF_UNIX))
            with contextlib.chdir(path.parent):
                listener.bind(call_id)
        was = None if kind == "device" else stat.S_IFMT(path.lstat().st_mode)
        monkeypatch.setattr(reconcile.os, "open", watched)
        asked = _counted_locks(monkeypatch)
        opened = _open_files()
        error, number = NOT_A_FILE[kind]
        with pytest.raises(error) as refused:
            with getattr(reconcile, how)(ENGAGEMENT, call_id):
                pytest.fail("a lease on what is no ordinary file")
        assert type(refused.value) is error and getattr(refused.value, "errno", None) == number
        if error is reconcile.ReconcileError:
            assert str(refused.value) == f"the lease of call {call_id} of engagement {ENGAGEMENT} is not an ordinary file, so it is neither locked nor removed"
        (how_opened,) = flags
        assert how_opened & os.O_NONBLOCK and how_opened & os.O_NOCTTY and how_opened & os.O_NOFOLLOW and not how_opened & os.O_EXCL
        assert asked == [] and _open_files() <= opened
        assert (not path.exists()) if kind == "device" else stat.S_IFMT(path.lstat().st_mode) == was


# The lease's open against a real device. A pipe opened read and
# write never blocks, so the pipe test above passes with or without the open's own flags, and the device case there
# opens the null device, which nothing turns into a terminal. A terminal device does: a session leader with no
# controlling terminal that opens one without O_NOCTTY takes it as its own. Each child below is such a leader.
_LEASE_ON_A_TERMINAL = """
import errno, os, pathlib, sys
from knight import reconcile
where = pathlib.Path(sys.argv[1])
if sys.argv[2] == "lease":
    try:
        reconcile._take(where)
        said = "taken"
    except reconcile.ReconcileError as exc:
        said = str(exc)
else:
    os.close(os.open(where, os.O_RDWR | os.O_NONBLOCK))
    said = "opened with no O_NOCTTY"
try:
    os.close(os.open("/dev/tty", os.O_RDWR))
    print(said, "and holds a controlling terminal", sep="\\n")
except OSError as exc:
    print(said, errno.errorcode.get(exc.errno, exc.errno), sep="\\n")
"""


def test_a_lease_open_meeting_a_terminal_refuses_it_and_never_takes_it_as_the_controlling_terminal(tmp_path):
    # _take opens what stands at a lease path, which lease and try_lease both call: on a terminal it raises ReconcileError,
    # leaves the device as it is and gives the process no controlling terminal. The second child is the control: the
    # same open without O_NOCTTY does take it, so the first child's answer comes from the flag. No device an ordinary
    # user can make blocks its open, so O_NONBLOCK on a device is held by the flags the test above reads.
    controller, terminal = os.openpty()
    try:
        device = Path(os.ttyname(terminal))
        assert stat.S_ISCHR(device.stat().st_mode)
        said = {}
        for how in ("lease", "control"):
            proc = subprocess.run([sys.executable, "-c", _LEASE_ON_A_TERMINAL, str(device), how], env=childenv.child_env(tmp_path / "home"),
                                  capture_output=True, timeout=120, start_new_session=True, check=False)
            assert proc.returncode == 0, proc.stderr.decode()
            said[how] = proc.stdout.decode().splitlines()
        assert said["lease"] == [f"the lease of call {device.name} of engagement {device.parent.name} is not an ordinary file, so it is neither locked nor removed", "ENXIO"]
        assert said["control"] == ["opened with no O_NOCTTY", "and holds a controlling terminal"]
        assert stat.S_ISCHR(device.stat().st_mode)
    finally:
        os.close(terminal)
        os.close(controller)


# --- One lease path that cannot be taken stops neither pass --------------------------------------
# Taking one call's lease can raise (what stands at its path is no ordinary file, or
# the open fails), and nothing caught it, so the pass stopped there: the entry for containers it had already removed
# was never written, and no later call or start was looked at. Each test below failed before the change.


def _no_lease_can_be_taken_at(call_id, kind, tmp_path):
    """What stands at the lease path of `call_id`: a named pipe, which the ordinary-file check refuses, or a link, which the open refuses."""
    path = reconcile.lease_path(ENGAGEMENT, call_id)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    if kind == "pipe":
        os.mkfifo(path, 0o600)
    else:
        path.symlink_to(tmp_path / "elsewhere")
    return path


def _still_there(path, kind):
    return stat.S_ISFIFO(path.lstat().st_mode) if kind == "pipe" else path.is_symlink()


def _left_lines(out):
    return [line.removeprefix("LEFT: ") for line in out.splitlines() if line.startswith("LEFT: ")]


@pytest.mark.parametrize("kind", ["pipe", "link"])
def test_a_halt_sweep_leaves_a_stopped_container_whose_lease_path_is_no_ordinary_file(monkeypatch, real_sweep, real_drop_all, tmp_path, kind):
    # The real try_lease refuses a named pipe at
    # the lease path with ReconcileError, which is no OSError, and a link with the open's own OSError. The halt's stopped
    # step reads both as a lease it could not read: the container is left and reported, never removed on a guess and
    # never counted unconfirmed, and what stands at the path is neither removed nor unlinked. No stand-in try_lease here:
    # main's two stand-in tests above raise only OSError and AnchorError, so they never met the pipe's refusal.
    engine, docker = _sweep_one(monkeypatch)
    call_id = secrets.token_hex(16)
    holder = engine.leave(engagement=ENGAGEMENT, lane="scout", role="holder", call=call_id, run="r1")
    path = _no_lease_can_be_taken_at(call_id, kind, tmp_path)
    (row,) = _halt_rows()
    assert row["left"] == [holder] and row["swept"] == [] and "unconfirmed" not in row and row.get("error") is None
    assert "its lease could not be read" in row["left_why"] and call_id in row["left_why"] and holder in row["left_why"]
    assert engine.removed == [] and list(engine.exited) == [holder]
    assert _still_there(path, kind)


# The error each kind raises from try_lease, as the pass names it in its line.
NOT_TAKEN = {"pipe": "ReconcileError: the lease of call {call_id} of engagement lab-001 is not an ordinary file, so it is neither locked nor removed",
             "link": f"OSError: [Errno {errno.ELOOP}] "}
# The step each line ends with. It never says to remove an ordinary file, which may be the lease of a live call.
CLEARS = ("; see what stands at leases/{engagement}/{call_id} under the Knight home and remove it only if it is not an ordinary file, "
          "since an ordinary file there may be the lease of a call that still runs, then run knight reconcile {engagement} again")


@pytest.mark.parametrize("kind", sorted(NOT_TAKEN))
@pytest.mark.parametrize("comes", ["first", "last"])
def test_the_orphan_pass_leaves_a_call_whose_lease_cannot_be_taken_and_records_what_it_removed(fake, capsys, tmp_path, kind, comes):
    # last: the read's case, the pass removed one call's containers and then met the lease it cannot take. first: the
    # pass goes on past that lease to the next call. Either way the one orphan_killed entry is written for what was
    # removed, and the call it could not look at is named as left, with the step that clears it.
    bad, good = ("a" * 32, "b" * 32) if comes == "first" else ("b" * 32, "a" * 32)
    path = _no_lease_can_be_taken_at(bad, kind, tmp_path)
    removed = fake.place(ENGAGEMENT, "scout", role="guard", call_id=good)
    kept = fake.place(ENGAGEMENT, "scout", role="guard", call_id=bad)
    code, out, _ = _reconcile(capsys)
    assert code == 1, out
    last = _entries()[-1]
    assert last["kind"] == "orphan_killed" and _kinds().count("orphan_killed") == 1
    assert [(c["call_id"], c["containers"]) for c in last["data"]["calls"]] == [(good, [removed.id])] and last["data"]["unconfirmed"] == []
    assert removed.state == "removed" and kept.state == "running"
    assert [(e[1], e[2]) for e in _kill_calls(fake)] == [(good, [removed.id])]
    (left,) = _left_lines(out)
    assert left.startswith(f"call {bad} on the Docker daemon ") and "its lease could not be taken, so the call is left as it is: " in left
    assert NOT_TAKEN[kind].format(call_id=bad) in left
    assert left.endswith(CLEARS.format(engagement=ENGAGEMENT, call_id=bad))
    # What stood at the path stands there still, and the call whose containers went left no lease file.
    assert _still_there(path, kind) and _leases() == [bad]


@pytest.mark.parametrize("kind", sorted(NOT_TAKEN))
@pytest.mark.parametrize("comes", ["first", "last"])
def test_a_settle_leaves_a_start_whose_lease_cannot_be_taken_and_settles_the_others(fake, capsys, tmp_path, kind, comes):
    # The same for the pass over open starts: the start whose lease cannot be taken stays open and is named as left,
    # and the other start, before it or after it in the chain, is settled as it would be alone.
    bad, good = secrets.token_hex(16), secrets.token_hex(16)
    started = {call_id: _start(call_id, run_id=f"r-{call_id[:4]}") for call_id in ((bad, good) if comes == "first" else (good, bad))}
    path = _no_lease_can_be_taken_at(bad, kind, tmp_path)
    removed = fake.place(ENGAGEMENT, "scout", role="guard", call_id=good)
    kept = fake.place(ENGAGEMENT, "scout", role="guard", call_id=bad)
    code, out, _ = _reconcile(capsys)
    assert code == 1, out
    abandoned = [e["data"] for e in _entries() if e["kind"] == "call" and e["data"].get("status") == "abandoned"]
    assert [(d["call_id"], d["start_entry"], d["containers_removed"]) for d in abandoned] == [(good, started[good]["seq"], [removed.id])]
    assert [w["seq"] for w in audit.open_starts(_entries())] == [started[bad]["seq"]]
    assert removed.state == "removed" and kept.state == "running" and "orphan_killed" not in _kinds()
    assert [(e[1], e[2]) for e in _kill_calls(fake)] == [(good, [removed.id])]
    (left,) = _left_lines(out)
    assert left.startswith(f"entry {started[bad]['seq']} (scout/naabu run r-{bad[:4]}): its lease could not be taken, so the start is left as it is: ")
    assert NOT_TAKEN[kind].format(call_id=bad) in left
    assert left.endswith(CLEARS.format(engagement=ENGAGEMENT, call_id=bad))
    assert _still_there(path, kind) and _leases() == [bad]


@pytest.mark.parametrize("kind", sorted(NOT_TAKEN))
def test_a_start_a_halt_closed_whose_lease_cannot_be_taken_is_left_with_no_outcome_and_named(verified, fake, monkeypatch, capsys, tmp_path, kind):
    # The pass over starts a halt closed, as the open pass above: the start is named as left with the step that clears
    # it, nothing is written for it, and what stands at its lease path stays.
    call_id = secrets.token_hex(16)
    start = _start(call_id)
    _halt_reaching_the_daemon(monkeypatch)
    _resumed(verified)
    path = _no_lease_can_be_taken_at(call_id, kind, tmp_path)
    before = _entries()
    code, out, _ = _reconcile(capsys)
    assert code == 1, out
    assert _entries() == before and _kill_calls(fake) == []
    (left,) = _left_lines(out)
    assert left.startswith(f"entry {start['seq']} (scout/naabu run r1): its lease could not be taken, so the start a halt closed is left with no outcome: ")
    assert NOT_TAKEN[kind].format(call_id=call_id) in left
    assert left.endswith(CLEARS.format(engagement=ENGAGEMENT, call_id=call_id))
    assert [e["seq"] for e in audit.no_outcome_starts(_entries())] == [start["seq"]]
    assert _still_there(path, kind)


@pytest.mark.parametrize("which", ["settle", "orphans"])
def test_an_error_under_a_lease_that_was_taken_is_raised_as_before_and_the_lease_is_dropped(fake, monkeypatch, which):
    # The catch covers the taking of the lease alone. An error of the work done under a
    # lease that was taken is no lease that could not be taken: it is raised out of reconcile as it was before, never
    # turned into a line of what was left, and the lease is dropped on the way out.
    call_id = secrets.token_hex(16)
    box = fake.place(ENGAGEMENT, "scout", role="guard", call_id=call_id)

    def fails(*args, **kwargs):
        raise OSError(errno.EIO, "the drive said no")

    if which == "settle":
        _start(call_id)
        monkeypatch.setattr(reconcile, "_remove", fails)
    else:
        monkeypatch.setattr(fakebackend.FakeBackend, "kill_call", fails)
    before = _entries()
    with pytest.raises(OSError) as raised:
        reconcile.reconcile(ENGAGEMENT)
    assert raised.value.errno == errno.EIO and str(raised.value).endswith("the drive said no")
    assert _entries() == before and box.state == "running" and _leases() == []


@pytest.mark.parametrize("which", ["settle", "orphans"])
def test_a_lease_file_the_pass_cannot_open_is_left_where_it_is_and_never_called_removable(fake, capsys, monkeypatch, which):
    # The open of an ordinary lease file can fail for reasons of its own (its owner, its
    # mode, no descriptor left) while a live call holds it. The pass leaves that call, and the step it names keeps an
    # ordinary file where it is: removed under its holder, the lease would read as free to the next reconcile.
    call_id = secrets.token_hex(16)
    with _held_by_a_live_process(call_id):
        path = reconcile.lease_path(ENGAGEMENT, call_id)
        theirs = path.stat()
        if which == "settle":
            _start(call_id)
        box = fake.place(ENGAGEMENT, "scout", role="guard", call_id=call_id)
        real = os.open

        def refused(name, *a, **k):
            if os.fspath(name) == str(path):
                raise PermissionError(errno.EACCES, "Permission denied", str(path))
            return real(name, *a, **k)

        before = _entries()
        with monkeypatch.context() as patched:
            patched.setattr(reconcile.os, "open", refused)
            code, out, _ = _reconcile(capsys)
        assert code == 1, out
        (left,) = _left_lines(out)
        assert "its lease could not be taken" in left and f"PermissionError: [Errno {errno.EACCES}] Permission denied" in left
        assert left.endswith(CLEARS.format(engagement=ENGAGEMENT, call_id=call_id)) and "remove it only if it is not an ordinary file" in left
        assert _entries() == before and box.state == "running" and _kill_calls(fake) == []
        assert os.path.samestat(path.stat(), theirs)
    assert _leases() == []


def test_the_report_names_each_start_whose_lease_could_not_be_taken_and_no_call_the_orphan_pass_left(fake, tmp_path):
    # knightd's restart reads `unreached` to keep its engagement paused as a failed reconcile, and only a
    # start counts there. A start whose call is live and a start with no call id, written before calls had one, are in
    # `left` alone. A call with no start that the orphan pass could not lease is in `unswept` too, which
    # the restart reads as it reads `unreached`, since its next attempt would meet its containers by name.
    bad, live, orphan = secrets.token_hex(16), secrets.token_hex(16), secrets.token_hex(16)
    first, second, third = _start(bad, run_id="r-bad"), _start(live, run_id="r-live"), _start(None, run_id="r-old")
    _no_lease_can_be_taken_at(bad, "pipe", tmp_path)
    _no_lease_can_be_taken_at(orphan, "link", tmp_path)
    fake.place(ENGAGEMENT, "scout", role="guard", call_id=orphan)
    with _held_by_a_live_process(live):
        report = reconcile.reconcile(ENGAGEMENT)
    assert report["unreached"] == [first["seq"]] and len(report["left"]) == 4 and report["done"] == [] and report["entries"] == []
    assert sum("its lease could not be taken" in line for line in report["left"]) == 2
    assert sum("is live, its process holds its lease" in line for line in report["left"]) == 1
    assert sum("a start with no call id" in line for line in report["left"]) == 1
    assert sorted(report) == ["done", "engagement", "entries", "left", "unreached", "unswept"]
    (unswept,) = report["unswept"]
    assert unswept.startswith(f"call {orphan} on the Docker daemon ")
    assert [line for line in report["left"] if line.startswith(unswept)] != []
    assert [w["seq"] for w in audit.open_starts(_entries())] == [first["seq"], second["seq"], third["seq"]]
    # With nothing it could not take, the fields are there and empty.
    quiet = reconcile.reconcile("lab-002")
    assert quiet["unreached"] == [] and quiet["unswept"] == []
