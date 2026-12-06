"""knightd's control socket: pause and continue an engagement through flag files.

A pause is a flag file, `$KNIGHT_HOME/pause/<engagement>.json`, written whole and owner-only, so it holds with knightd
down. On `run/control.sock` an operator's pause writes the flag (or keeps the one already there), holds the
engagement in knightd's memory and answers, and only then hands its `sched` pause entry to the commit service. knightd
polls the pause folder, so a flag written while it was down, or beside it, holds its engagement and is recorded once,
by its nonce. Continue takes the operator's token and presence at the terminal, refuses while the engagement's chain
does not verify or while it is halted, and then records the continue, clears the flag and lets the engagement go.

The exit clause "the loop's token cannot escalate, continue or retry" goes over the real control socket. Every knightd
here runs in this process under a short home and is stopped in its test; every client socket is closed before its
test returns.
"""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import struct
import threading
import time
from collections.abc import Callable
from typing import Any

import pytest

import fakebackend
import knightd_fixtures as kf
import pairfix
from knight import audit, commitsvc, control, intake, knightd, passkey, paths, run, scope
from knightd_fixtures import short_home  # noqa: F401 - a fixture

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test", "short_home")

ENG = kf.ENGAGEMENT


def ask(request: dict[str, Any], timeout: float = 10) -> dict[str, Any]:
    return kf.ask(request, kf.control_path(), timeout)


def operator(verb: str, **more: Any) -> dict[str, Any]:
    return {"verb": verb, "token": kf.operator_token(), **more}


def codes(answer: dict[str, Any]) -> list[str]:
    return [r["reason_code"] for r in answer["refused"]]


def scheds(engagement: str = ENG) -> list[dict[str, Any]]:
    return [e["data"] for e in audit.entries(engagement) if e["kind"] == "sched"]


def wait_for(done: Callable[[], bool], seconds: float = 10) -> None:
    deadline = time.monotonic() + seconds
    while not done():
        assert time.monotonic() < deadline, "waited too long"
        time.sleep(0.01)


def paused_by_operator() -> dict[str, Any]:
    """Pause ENG over the control socket and wait for its entry; return the flag."""
    found = ask(operator("pause", engagement=ENG))
    assert codes(found) == [] and found["paused"] is True
    wait_for(lambda: len(scheds()) == 1)
    flag = control.read_pause(ENG)
    assert flag is not None
    return flag


def test_the_loop_token_cannot_escalate_continue_or_retry():
    with kf.running() as daemon:
        paused_by_operator()
        flag = control.pause_path(ENG).read_bytes()
        chain = audit.read(ENG)
        loop = daemon.tokens.issue("loop")
        for verb in ("continue", "escalate", "dlq_retry"):
            # Presence given, so the refusal is the verb's alone.
            found = ask({"verb": verb, "token": loop, "engagement": ENG, "presence": "terminal"})
            assert codes(found) == ["verb_not_allowed"], verb
            assert found["refused"][0]["index"] is None
        assert control.pause_path(ENG).read_bytes() == flag
        assert daemon.holds.held(ENG)
        # The loop may read status; nothing it asks writes.
        assert codes(ask({"verb": "status", "token": loop})) == []
        assert audit.read(ENG) == chain
    # Once knightd and every connection of it have ended, still nothing was cleared or written.
    assert control.pause_path(ENG).read_bytes() == flag
    assert audit.read(ENG) == chain


def test_pause_answers_within_one_second_while_a_5000_call_request_is_being_read(tmp_path):
    signed = kf.signed_scope(tmp_path)
    with kf.running() as daemon:
        body = json.dumps(kf.submit(signed, kf.calls(5000), kf.operator_token())).encode("utf-8")
        with kf.connected() as held:
            # Half the frame: the intake waits for the rest while the pause is asked.
            held.sendall(struct.pack(">I", len(body)) + body[: len(body) // 2])
            wait_for(lambda: daemon.intake.active == 1)
            began = time.monotonic()
            found = ask(operator("pause", engagement=ENG), timeout=5)
            took = time.monotonic() - began
            assert daemon.intake.active == 1
        assert codes(found) == [] and found["paused"] is True and found["engagement"] == ENG
        assert took < 1, f"the pause took {took:.3f} seconds to answer"
        assert control.paused(ENG) and daemon.holds.held(ENG)
        wait_for(lambda: len(scheds()) == 1)
    flag = control.read_pause(ENG)
    assert flag is not None
    assert scheds() == [{"op": "pause", "client": {"kind": "operator", "pid": os.getpid()}, "reason": "operator",
                         "nonce": flag["nonce"]}]


def test_pause_writes_its_flag_with_knightd_down():
    assert not (paths.home() / "run" / "knightd.pid").exists()
    doc = control.write_pause(ENG, "operator", "operator", os.getpid())
    path = control.pause_path(ENG)
    assert path == paths.home() / "pause" / f"{ENG}.json"
    assert json.loads(path.read_text(encoding="utf-8")) == doc == control.read_pause(ENG)
    assert set(doc) == {"reason", "client", "pid", "time", "nonce"}
    assert (doc["reason"], doc["client"], doc["pid"]) == ("operator", "operator", os.getpid())
    assert re.fullmatch(r"[0-9a-f]{32}", doc["nonce"])
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert control.paused(ENG)
    # With knightd down nothing is recorded yet: knightd records the flag when it next starts.
    assert not audit.chain_path(ENG).exists()
    # The id is checked as a chain's is: a name that cannot be a file, or one that differs only by case.
    for bad in ("../lab-001", "lab 001", ""):
        with pytest.raises(control.ControlError):
            control.pause_path(bad)
    with pytest.raises(control.ControlError, match="case"):
        control.write_pause(ENG.upper(), "operator", "operator", os.getpid())
    with pytest.raises(control.ControlError, match="reason"):
        control.write_pause("lab-002", "Not A Code", "operator", os.getpid())
    assert control.clear_pause(ENG) is True and not control.paused(ENG) and control.read_pause(ENG) is None
    assert control.clear_pause(ENG) is False


def test_a_flag_written_while_knightd_was_down_is_recorded_once():
    doc = control.write_pause(ENG, "operator", "operator", 4242)
    with kf.running() as daemon:
        # Held from the start, before any poll of the running daemon.
        assert daemon.holds.held(ENG) and daemon.holds.reason(ENG) == "operator"
        for _ in range(3):
            daemon.poll()
        # A pause asked while the flag is there keeps that flag and records nothing new.
        assert codes(ask(operator("pause", engagement=ENG))) == []
    assert control.read_pause(ENG) == doc
    entries = audit.entries(ENG)
    assert [e["kind"] for e in entries] == ["knightd_start", "sched"]
    first = scheds()
    assert first == [{"op": "pause", "client": {"kind": "operator", "pid": 4242}, "reason": "operator",
                      "nonce": doc["nonce"]}]
    # A knightd started again holds the engagement and finds the nonce already in the chain.
    with kf.running() as again:
        assert again.holds.held(ENG)
        again.poll()
    assert audit.entries(ENG) == entries


def test_a_flag_written_beside_a_running_knightd_holds_its_engagement_at_the_next_poll(monkeypatch):
    monkeypatch.setattr(knightd, "POLL_SECONDS", 0.05)
    with kf.running() as daemon:
        serving = threading.Thread(target=daemon.serve, name="knightd-serve-test")
        serving.start()
        try:
            assert not daemon.holds.held(ENG)
            doc = control.write_pause(ENG, "operator", "operator", 4242)
            wait_for(lambda: daemon.holds.held(ENG), seconds=2)
            wait_for(lambda: len(scheds()) == 1)
        finally:
            daemon.stopping.set()
            serving.join(10)
    assert scheds()[0]["nonce"] == doc["nonce"]


def test_a_flag_that_cannot_be_read_still_holds_its_engagement(capsys):
    path = control.pause_path(ENG)
    paths.private_dir(path.parent)
    path.write_text("{not json", encoding="utf-8")
    with kf.running() as daemon:
        assert daemon.holds.held(ENG)
        daemon.poll()
        # Continue clears it like any flag, once the operator is at the terminal.
        found = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert codes(found) == [] and not daemon.holds.held(ENG) and not path.exists()
    assert "cannot be read" in capsys.readouterr().err
    assert [d["op"] for d in scheds()] == ["continue"]


def test_continue_needs_the_operator_token_and_terminal_presence():
    with kf.running() as daemon:
        paused_by_operator()
        loop = daemon.tokens.issue("loop")
        assert codes(ask({"verb": "continue", "engagement": ENG, "presence": "terminal"})) == ["verb_not_allowed"]
        assert codes(ask({"verb": "continue", "token": loop, "engagement": ENG, "presence": "terminal"})) == ["verb_not_allowed"]
        assert codes(ask(operator("continue", engagement=ENG))) == ["presence_required"]
        assert codes(ask(operator("continue", engagement=ENG, presence="passkey"))) == ["presence_required"]
        assert control.paused(ENG) and daemon.holds.held(ENG) and len(scheds()) == 1
        found = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert codes(found) == [] and found["paused"] is False and found["engagement"] == ENG
        assert not control.paused(ENG) and not daemon.holds.held(ENG)
        assert scheds()[1] == {"op": "continue", "client": {"kind": "operator", "pid": os.getpid()}, "presence": "terminal"}
        # Nothing is left to continue, and nothing more is written.
        assert codes(ask(operator("continue", engagement=ENG, presence="terminal"))) == ["not_paused"]
        assert len(scheds()) == 2
        # A halt stays until knight resume: continue leaves a halted engagement paused and its halt file in place.
        again = ask(operator("pause", engagement=ENG))
        assert codes(again) == []
        wait_for(lambda: len(scheds()) == 3)
        halt = audit.halt_path(ENG)
        paths.private_dir(halt.parent)
        halt.write_text(json.dumps({"engagement": ENG, "halted": True}), encoding="utf-8")
        found = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert codes(found) == ["halted"] and "knight resume" in found["refused"][0]["reason"]
        assert halt.exists() and control.paused(ENG) and daemon.holds.held(ENG) and len(scheds()) == 3


def test_continue_refuses_while_the_chain_does_not_verify():
    with kf.running() as daemon:
        paused_by_operator()
        path = audit.chain_path(ENG)
        lines = path.read_text(encoding="utf-8").splitlines()
        first = json.loads(lines[0])
        first["data"]["pid"] = first["data"]["pid"] + 1
        lines[0] = json.dumps(first)
        broken = "\n".join(lines) + "\n"
        path.write_text(broken, encoding="utf-8")
        found = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert codes(found) == ["chain_broken"] and "knight audit repair" in found["refused"][0]["reason"]
        assert control.paused(ENG) and daemon.holds.held(ENG)
        assert path.read_text(encoding="utf-8") == broken


def closed(layers: tuple[str, ...] = ("marker", "entry")) -> bytes:
    """Close ENG as knight close leaves it, its `engagement_closed` entry and its marker, or with only one of the two in
    `layers`; return the chain's bytes."""
    if "entry" in layers:
        audit.append(ENG, audit.CLOSED, {"shred": {"status": "complete"}})
    else:
        audit.append(ENG, "note", {"text": "the chain before its close"})
    if "marker" in layers:
        marker = audit.closed_path(ENG)
        paths.private_dir(marker.parent)
        marker.write_text("", encoding="utf-8")
    return audit.chain_path(ENG).read_bytes()


# Each layer that tells a closed engagement alone, then both: record_pause asks the commit service for nothing.
@pytest.mark.parametrize("layers", [("marker", "entry"), ("marker",), ("entry",)])
def test_a_pause_of_a_closed_engagement_holds_it_and_records_nothing(monkeypatch, layers):
    chain = closed(layers)
    with kf.running() as daemon:
        handed: list[str] = []
        real = daemon.commit.record
        monkeypatch.setattr(daemon.commit, "record",
                            lambda engagement, data: handed.append(engagement) or real(engagement, data))
        found = ask(operator("pause", engagement=ENG))
        assert codes(found) == [] and found["paused"] is True
        assert daemon.holds.held(ENG) and control.paused(ENG)
        # Two polls of the pause folder and the pause's own hand-off have had their chance to write.
        time.sleep(4 * knightd.POLL_SECONDS)
        daemon.poll()
        assert audit.chain_path(ENG).read_bytes() == chain and handed == []
    assert audit.chain_path(ENG).read_bytes() == chain


def test_escalate_and_dlq_retry_answer_not_built_to_the_operator():
    with kf.running() as daemon:
        paused_by_operator()
        chain = audit.read(ENG)
        for verb in ("escalate", "dlq_retry"):
            assert codes(ask(operator(verb, engagement=ENG, presence="terminal"))) == ["not_built"], verb
            assert codes(ask(operator(verb, engagement=ENG))) == ["presence_required"], verb
        assert codes(ask(operator("cancel", engagement=ENG))) == ["not_built"]
        assert control.paused(ENG) and daemon.holds.held(ENG)
        assert audit.read(ENG) == chain


def test_a_viewer_reads_status_and_nothing_else():
    with kf.running() as daemon:
        paused_by_operator()
        chain = audit.read(ENG)
        found = ask({"verb": "status"})
        assert codes(found) == []
        assert found["paused"] == {ENG: "operator"} and found["pid"] == os.getpid() and found["epoch"] == daemon.epoch
        for verb in ("pause", "continue", "submit", "escalate", "dlq_retry", "cancel", "plan"):
            asked = ask({"verb": verb, "engagement": "lab-002", "presence": "terminal"})
            assert codes(asked) == ["verb_not_allowed"], verb
        assert not control.paused("lab-002") and not daemon.holds.held("lab-002")
        assert control.paused(ENG) and daemon.holds.held(ENG)
        assert audit.read(ENG) == chain and not audit.chain_path("lab-002").exists()


def test_each_socket_takes_only_its_own_verbs(tmp_path):
    signed = kf.signed_scope(tmp_path)
    with kf.running():
        found = ask(kf.submit(signed, kf.calls(2), kf.operator_token()))
        assert codes(found) == ["wrong_socket"]
        assert codes(kf.ask(operator("pause", engagement=ENG))) == ["wrong_socket"]
        assert not control.paused(ENG)
        assert codes(ask({"verb": "pause", "token": kf.operator_token(), "engagement": "../x"})) == ["bad_request"]
        assert codes(ask(operator("pause", engagement=ENG, reason="Not A Code"))) == ["bad_request"]
        assert not control.paused(ENG)


def test_a_loop_client_reads_the_fixed_text_of_its_refusal_on_the_control_socket():
    with kf.running() as daemon:
        loop = daemon.tokens.issue("loop")
        found = ask({"verb": "submit", "token": loop, "calls": []})
        assert codes(found) == ["wrong_socket"]
        assert found["refused"][0]["reason"] == intake.FIXED_TEXT["wrong_socket"] + intake.LOG_NOTE
        # The operator reads which socket takes what.
        found = ask(operator("submit", calls=[]))
        assert codes(found) == ["wrong_socket"] and "knightd.sock" in found["refused"][0]["reason"]


# --- Each refusal that keeps an engagement held, and the inner checks alone -------------------


def test_a_continue_whose_entry_cannot_be_written_is_refused_and_keeps_its_flag_and_hold(monkeypatch):
    with kf.running() as daemon:
        paused_by_operator()
        flag = control.pause_path(ENG).read_bytes()

        def unwritten(engagement: str, data: dict[str, Any]) -> dict[str, Any]:
            raise commitsvc.CommitError("the drill's chain write fails")

        monkeypatch.setattr(daemon.commit, "record", unwritten)
        found = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert codes(found) == ["chain_unwritten"] and "the drill's chain write fails" in found["refused"][0]["reason"]
        assert control.pause_path(ENG).read_bytes() == flag
        assert daemon.holds.held(ENG) and daemon.holds.reason(ENG) == "operator"
        assert [d["op"] for d in scheds()] == ["pause"]


def test_a_pause_that_lands_while_the_continue_is_recorded_keeps_the_engagement_held(monkeypatch):
    with kf.running() as daemon:
        paused_by_operator()
        real = daemon.commit.record
        landed: list[dict[str, Any]] = []

        def record(engagement: str, data: dict[str, Any]) -> dict[str, Any]:
            if data.get("op") == "continue":
                # Another pause writes its own flag between the continue's entry and the flag's clearing.
                landed.append(control.write_pause(ENG, "second_look", "operator", 4242))
            return real(engagement, data)

        monkeypatch.setattr(daemon.commit, "record", record)
        found = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert codes(found) == ["paused_again"]
        assert len(landed) == 1 and control.read_pause(ENG) == landed[0]
        assert daemon.holds.held(ENG)
        assert [d["op"] for d in scheds()] == ["pause", "continue"]


def test_a_pause_whose_flag_cannot_be_written_still_holds_the_engagement(monkeypatch):
    with kf.running() as daemon:

        def unwritable(*args: Any, **kwargs: Any) -> dict[str, Any]:
            raise OSError("the drill's disk is full")

        monkeypatch.setattr(control, "write_pause", unwritable)
        found = ask(operator("pause", engagement=ENG, reason="drill"))
        assert codes(found) == ["flag_unwritten"] and "the drill's disk is full" in found["refused"][0]["reason"]
        assert not control.paused(ENG)
        assert daemon.holds.held(ENG) and daemon.holds.reason(ENG) == "drill"


def test_a_pause_whose_flag_cannot_be_written_is_named_in_knightds_log(monkeypatch, capsys):
    """knight status reads only files, so a hold with no flag is seen in run/knightd.log alone: knightd writes a line
    there naming the engagement, the reason it is held and why the flag could not be written."""
    with kf.running():

        def unwritable(*args: Any, **kwargs: Any) -> dict[str, Any]:
            raise OSError("the drill's disk is full")

        monkeypatch.setattr(control, "write_pause", unwritable)
        capsys.readouterr()
        found = ask(operator("pause", engagement=ENG, reason="drill"))
        assert codes(found) == ["flag_unwritten"]
        logged = [line for line in capsys.readouterr().err.splitlines() if "the drill's disk is full" in line]
    assert len(logged) == 1, logged
    assert logged[0].startswith("knightd: warning: ") and ENG in logged[0] and "drill" in logged[0]
    assert "knight continue" in logged[0]


class Permissive:
    """A Tokens that lets every request through as the kind it is told, so only Control's own checks are left."""

    def __init__(self, kind: str, epoch: int) -> None:
        self.given = kind
        self.epoch = epoch

    def check(self, token: object, verb: object, presence: object = None) -> str:
        return self.given


@pytest.mark.parametrize("kind", ["loop", "viewer"])
def test_control_refuses_pause_and_continue_to_a_client_that_is_not_the_operator_on_its_own(monkeypatch, kind):
    with kf.running() as daemon:
        paused_by_operator()
        flag = control.pause_path(ENG).read_bytes()
        monkeypatch.setattr(daemon.control, "tokens", Permissive(kind, daemon.epoch))
        for verb in ("pause", "continue"):
            found = ask({"verb": verb, "engagement": ENG, "presence": "terminal"})
            assert codes(found) == ["verb_not_allowed"], verb
        found = ask({"verb": "pause", "engagement": "lab-002", "presence": "terminal"})
        assert codes(found) == ["verb_not_allowed"]
        assert not control.paused("lab-002") and not daemon.holds.held("lab-002")
        assert control.pause_path(ENG).read_bytes() == flag and daemon.holds.held(ENG)
        assert [d["op"] for d in scheds()] == ["pause"]


def test_control_asks_for_terminal_presence_on_its_own(monkeypatch):
    with kf.running() as daemon:
        paused_by_operator()
        monkeypatch.setattr(daemon.control, "tokens", Permissive("operator", daemon.epoch))
        for presence in (None, "passkey"):
            found = ask({"verb": "continue", "engagement": ENG, "presence": presence})
            assert codes(found) == ["presence_required"], presence
        assert control.paused(ENG) and daemon.holds.held(ENG)
        assert [d["op"] for d in scheds()] == ["pause"]


# --- A chain holding a byte that is not UTF-8 --------------------------------------------------------
# Each failed before its change: the byte raised out of the chain's read, so knightd did not start, a pause's entry
# raised on its control thread, and a continue got no answer.

BAD = "lab-009"


def bad_chain(engagement: str = BAD) -> bytes:
    audit.append(engagement, "note", {"text": "first"})
    with open(audit.chain_path(engagement), "ab") as fh:
        fh.write(b'{"kind": "\xff"}\n')
    return audit.chain_path(engagement).read_bytes()


def test_knightd_starts_beside_a_chain_that_is_not_utf8_and_holds_its_flag(capsys):
    chain = bad_chain()
    control.write_pause(BAD, "operator", "operator", 1)
    with kf.running() as daemon:
        assert daemon.holds.held(BAD)
        assert ask(operator("status"))["refused"] == []
    assert audit.chain_path(BAD).read_bytes() == chain
    assert f"the pause of {BAD}" in capsys.readouterr().err


def test_a_pause_and_a_continue_on_a_chain_that_is_not_utf8_are_answered(capsys):
    with kf.running() as daemon:
        chain = bad_chain()
        found = ask(operator("pause", engagement=BAD))
        assert codes(found) == [] and daemon.holds.held(BAD)
        wait_for(lambda: f"the pause of {BAD}" in capsys.readouterr().err)
        found = ask(operator("continue", engagement=BAD, presence="terminal"))
        assert codes(found) == ["chain_broken"] and "knight audit repair" in found["refused"][0]["reason"]
        assert control.paused(BAD) and daemon.holds.held(BAD)
        assert audit.chain_path(BAD).read_bytes() == chain


# --- The pause flag is read only when it is a regular file of this user ---------------------------
# Failed before its change: the flag was opened without O_NONBLOCK, so a FIFO in its place kept the poll, and the
# continue's read of it, waiting for a writer that never came.


def _unblock(fifo) -> None:
    """Let a read waiting on `fifo` go: a writer that opens and closes ends it."""
    for _ in range(50):
        try:
            os.close(os.open(fifo, os.O_WRONLY | os.O_NONBLOCK))
        except OSError:
            time.sleep(0.02)


def _prompt(fn: Callable[[], Any], fifo, seconds: float = 3) -> Any:
    out: list[Any] = []
    worker = threading.Thread(target=lambda: out.append(fn()), daemon=True)
    worker.start()
    worker.join(seconds)
    if worker.is_alive():
        _unblock(fifo)
        worker.join(5)
        pytest.fail(f"still waiting on the FIFO after {seconds} seconds")
    return out[0] if out else None


def test_a_flag_that_is_a_fifo_holds_its_engagement_and_poll_continue_and_pause_answer_promptly():
    with kf.running() as daemon:
        fifo = control.pause_path(ENG)
        paths.private_dir(fifo.parent)
        os.mkfifo(fifo, 0o600)
        try:
            _prompt(daemon.poll, fifo)
            assert daemon.holds.reason(ENG) == control.UNREADABLE
            found = _prompt(lambda: ask(operator("continue", engagement=ENG, presence="terminal"), timeout=5), fifo)
            assert codes(found) == ["flag_unreadable"] and daemon.holds.held(ENG)
            # A pause writes a readable flag in its place, which continue then clears.
            found = _prompt(lambda: ask(operator("pause", engagement=ENG), timeout=5), fifo)
            assert codes(found) == [] and stat.S_ISREG(os.lstat(fifo).st_mode)
            found = ask(operator("continue", engagement=ENG, presence="terminal"))
            assert codes(found) == [] and not daemon.holds.held(ENG) and not control.paused(ENG)
        finally:
            if os.path.lexists(fifo) and stat.S_ISFIFO(os.lstat(fifo).st_mode):
                _unblock(fifo)


# --- The operator purges a closed engagement's queue rows -----------------------


def queued_then_closed(daemon: knightd.Daemon, tmp_path, count: int = 3) -> tuple[list[str], bytes]:
    """Pause ENG, admit `count` calls of it, lease the first through the commit service as a worker would, then close
    ENG as knight close leaves it; return the call ids and the chain's bytes."""
    paused_by_operator()
    found = kf.ask(kf.submit(kf.signed_scope(tmp_path), kf.calls(count), kf.operator_token()))
    assert found["refused"] == [] and len(found["admitted"]) == count
    ids = list(found["admitted"])
    assert daemon.commit.lease(ids[0])
    return ids, closed()


def test_the_operator_purges_a_closed_engagements_rows_over_the_control_socket(tmp_path):
    """Failed before its change: purge was no verb of the operator's. The queued rows go and the leased one is named,
    the chain takes nothing, the engagement stays held, and knightd's own client (purge_closed_engagement) asks the
    socket while knightd holds the lock. A loop and a viewer may not purge."""
    with kf.running() as daemon:
        ids, chain = queued_then_closed(daemon, tmp_path)
        loop = daemon.tokens.issue("loop")
        for token in (loop, None):
            found = ask({"verb": "purge", "engagement": ENG, **({"token": token} if token else {})})
            assert codes(found) == ["verb_not_allowed"]
        assert len(daemon.commit.rows(ENG)) == 3
        found = ask(operator("purge", engagement=ENG))
        assert found == {"verb": "purge", "engagement": ENG, "purged": 2, "kept": [ids[0]], "refused": []}
        assert [(r.call_id, r.state) for r in daemon.commit.rows(ENG)] == [(ids[0], "leased")]
        assert daemon.holds.held(ENG) and control.paused(ENG)
        step = knightd.purge_closed_engagement(ENG)
        assert step is not None and ids[0] in step and "knight engagement close again" in step
        assert daemon.commit.finish(ids[0], type("Halted", (), {"status": "halted"})())
        assert knightd.purge_closed_engagement(ENG) is None
        assert daemon.commit.rows(ENG) == [] and daemon.holds.held(ENG)
        assert audit.chain_path(ENG).read_bytes() == chain


def test_purge_of_an_open_engagement_is_refused_not_closed(tmp_path):
    with kf.running() as daemon:
        paused_by_operator()
        found = kf.ask(kf.submit(kf.signed_scope(tmp_path), kf.calls(2), kf.operator_token()))
        assert found["refused"] == []
        chain = audit.chain_path(ENG).read_bytes()
        found = ask(operator("purge", engagement=ENG))
        assert codes(found) == ["not_closed"] and found["verb"] == "purge"
        with pytest.raises(knightd.KnightdError, match="not_closed"):
            knightd.purge_closed_engagement(ENG)
        # The marker alone is not a close the chain holds.
        marker = audit.closed_path(ENG)
        paths.private_dir(marker.parent)
        marker.write_text("", encoding="utf-8")
        assert codes(ask(operator("purge", engagement=ENG))) == ["not_closed"]
        assert codes(ask(operator("purge", engagement="../x"))) == ["bad_request"]
        assert [r.state for r in daemon.commit.rows(ENG)] == ["queued", "queued"]
        assert audit.chain_path(ENG).read_bytes() == chain
        # A closed chain that does not verify is refused chain_broken, its rows kept.
        audit.append(ENG, audit.CLOSED, {"shred": {"status": "complete"}})
        path = audit.chain_path(ENG)
        lines = path.read_text(encoding="utf-8").splitlines()
        first = json.loads(lines[0])
        first["data"]["tampered"] = True
        path.write_text("\n".join([json.dumps(first), *lines[1:]]) + "\n", encoding="utf-8")
        found = ask(operator("purge", engagement=ENG))
        assert codes(found) == ["chain_broken"] and "knight audit repair" in found["refused"][0]["reason"]
        assert [r.state for r in daemon.commit.rows(ENG)] == ["queued", "queued"]


# --- A continue after a crash takes a signed statement ----------------------------
# Each failed before its change: knightd wrote no crash entry and took the continue at the terminal.


def crashes(engagement: str = ENG) -> list[dict[str, Any]]:
    return [e for e in audit.entries(engagement) if e["kind"] == "sched" and e["data"]["op"] == "crash"]


def nothing_runs(monkeypatch) -> None:
    """The fake container backend for the reconcile a crash restart runs, and a run.execute that answers done."""
    fakebackend.install(monkeypatch, fakebackend.FakeBackend())
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: run.Result("done", dict(c)))


def still_held(daemon: knightd.Daemon) -> bool:
    return control.paused(ENG) and daemon.holds.held(ENG) and [d for d in scheds() if d["op"] == "continue"] == []


def test_a_signed_continue_for_another_engagement_crash_entry_or_epoch_is_refused(monkeypatch, tmp_path):
    nothing_runs(monkeypatch)
    signed = kf.signed_scope(tmp_path)
    kf.died_holding(signed)
    other = tmp_path / "other"
    other.mkdir()
    scope.generate_key(other / "op.key", other / "op.pub")
    with kf.running() as daemon:
        asked = ask(operator("continue", engagement=ENG, presence="terminal"))
        (crash,) = crashes()
        assert crash["data"] == {"op": "crash", "taken": 1, "client": {"kind": "knightd", "pid": os.getpid()}}
        assert codes(asked) == ["passkey_required"]
        assert asked["crash_entry"] == {"seq": crash["seq"], "hash": crash["hash"]} and asked["epoch"] == daemon.epoch == 2
        named, now = asked["crash_entry"], kf.now_stamp()
        who = scope.verify(signed[0], signed[1], read_only=True)["operator"]

        def refused(request: dict[str, Any], why: str) -> None:
            found = ask(request)
            assert codes(found) == ["signature_refused"], (why, found)
            assert still_held(daemon), why

        for why, statement in [
            ("another engagement", control.continue_statement("lab-002", who, named, 2, now)),
            ("an older crash entry", control.continue_statement(ENG, who, {"seq": named["seq"] - 1, "hash": named["hash"]},
                                                                2, now)),
            ("another hash", control.continue_statement(ENG, who, {"seq": named["seq"], "hash": "0" * 64}, 2, now)),
            ("another epoch", control.continue_statement(ENG, who, named, 1, now)),
            ("another operator", control.continue_statement(ENG, "operator-2", named, 2, now)),
            ("JSON that is not canonical", json.dumps(json.loads(control.continue_statement(ENG, who, named, 2, now)),
                                                       indent=1).encode()),
            ("a key too many", json.dumps({**json.loads(control.continue_statement(ENG, who, named, 2, now)),
                                           "also": 1}, sort_keys=True, separators=(",", ":")).encode()),
        ]:
            refused(kf.continue_request(signed, statement), why)
        good = control.continue_statement(ENG, who, named, 2, now)
        refused(kf.continue_request(signed, good, key=other / "op.key"), "another key")
        refused({**kf.continue_request(signed, good), "signature": "not base64!"}, "a signature that is not a document")
        refused({**kf.continue_request(signed, good), "scope": "lab.yaml"}, "a relative scope path")
        refused({**kf.continue_request(signed, good, key=other / "op.key"), "pub": str(other / "op.pub")},
                "a public key the scope is not signed with")
        refused({k: v for k, v in kf.continue_request(signed, good).items() if k != "statement"}, "no statement")
        assert codes(ask(operator("continue", engagement=ENG, presence="terminal"))) == ["passkey_required"]
        # The statement naming this crash entry and this epoch lets it go, and the entry names who signed.
        found = ask(kf.continue_request(signed, good))
        assert codes(found) == [] and found["paused"] is False
        (entry,) = [d for d in scheds() if d["op"] == "continue"]
        assert {k: entry[k] for k in ("presence", "signer", "crash_seq")} == {
            "presence": "signed", "signer": "pair", "crash_seq": crash["seq"]}
        assert "signer_name" not in entry and len(entry["signature_sha256"]) == 64
        # Answered, the crash asks no more: the same statement cannot let a later pause go, and the terminal can.
        assert codes(ask(operator("pause", engagement=ENG))) == []
        wait_for(lambda: daemon.holds.held(ENG) and scheds()[-1]["op"] == "pause")
        assert codes(ask(kf.continue_request(signed, good))) == ["signature_refused"]
        assert codes(ask(operator("continue", engagement=ENG, presence="terminal"))) == []


def test_a_signed_continue_takes_the_pairs_continue_document_alone_and_checks_it_before_the_passkey(monkeypatch, tmp_path):
    # Failing before W2: knightd read the signature as base64 Ed25519 and
    # took it, and refused the pair's document. Now a continue carries the format 2 document of the operator's pair,
    # signed as a continue; the old base64 Ed25519 text, a format 1 document, a document with its module lattice
    # digital signature algorithm (ML-DSA) half stripped, one whose ML-DSA half is another pair's and one signed as
    # another kind are each refused, and the signer policy is never reached for them.
    nothing_runs(monkeypatch)
    signed = kf.signed_scope(tmp_path)
    kf.died_holding(signed)
    private = signed[1].with_name("op.key")
    checked: list[Any] = []
    check = passkey.check_document
    monkeypatch.setattr(passkey, "check_document", lambda *a, **k: checked.append(a) or check(*a, **k))
    with kf.running() as daemon:
        asked = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert codes(asked) == ["passkey_required"]
        who = scope.verify(signed[0], signed[1], read_only=True)["operator"]
        good = control.continue_statement(ENG, who, asked["crash_entry"], asked["epoch"], kf.now_stamp())
        ed25519 = scope.private_pair(private).ed25519.sign(good)
        forged = {
            "the old Ed25519 signature in base64": base64.b64encode(ed25519).decode("ascii"),
            "a format 1 document": {"format": 1, "ed25519": base64.b64encode(ed25519).decode("ascii")},
            "a document signed as a callback": pairfix.pair_signed("callback", good, private),
            **{why: make("continue", good, private) for why, make in pairfix.FORGED.items()},
        }
        for why, signature in forged.items():
            found = ask({**kf.continue_request(signed, good), "signature": signature})
            assert codes(found) == ["signature_refused"], (why, found)
            assert "the signature does not check with the operator's signer pair" in found["refused"][0]["reason"], why
            assert still_held(daemon) and checked == [], why
        found = ask(kf.continue_request(signed, good))
        assert codes(found) == [] and found["paused"] is False and len(checked) == 1
        (entry,) = [d for d in scheds() if d["op"] == "continue"]
        # The sched entry names the signer and the digest of what it signed, never the document.
        assert entry["signer"] == "pair" and len(entry["signature_sha256"]) == 64
        assert "mldsa65" not in json.dumps(entry) and "signature" not in entry


def test_a_scope_whose_signers_leave_out_the_key_file_refuses_a_key_file_continue_after_a_crash(monkeypatch, tmp_path):
    from softauth import SoftAuthenticator

    nothing_runs(monkeypatch)
    auth = SoftAuthenticator()
    signed = kf.passkey_scope(tmp_path, auth)
    kf.died_holding(signed)
    # knightd writes no passkey state when it checks the continue's passkey signature.
    wrote: list[str] = []

    def never(name: str) -> Callable[..., Any]:
        def write(*args: Any, **kwargs: Any) -> Any:
            wrote.append(name)
            pytest.fail(f"knightd called passkey.{name} on a continue")
        return write

    monkeypatch.setattr(passkey, "note_counter", never("note_counter"))
    monkeypatch.setattr(passkey, "record_policy", never("record_policy"))

    def passkey_state() -> dict[str, bytes]:
        home = passkey.home()
        return {str(p.relative_to(home)): p.read_bytes() for p in sorted(home.iterdir()) if p.is_file()} | {
            str(p.relative_to(home)): p.read_bytes() for p in sorted((home / "attestation-roots").rglob("*"))
            if p.is_file()}

    with kf.running() as daemon:
        found = kf.signed_continue(signed)
        assert codes(found) == ["signature_refused"]
        assert "needs a passkey signature from a listed approver to continue after a crash" in found["refused"][0]["reason"]
        assert still_held(daemon)
        before = passkey_state()
        found = kf.signed_continue(signed, passkey_signer=auth.signer())
        assert codes(found) == []
        assert passkey_state() == before and wrote == []
        (entry,) = [d for d in scheds() if d["op"] == "continue"]
        assert (entry["presence"], entry["signer"], entry["signer_name"]) == ("signed", "webauthn", "laptop")
        assert entry["crash_seq"] == crashes()[0]["seq"]


def test_a_scope_with_no_approver_continues_after_a_crash_on_the_key_file_signature(monkeypatch, tmp_path):
    nothing_runs(monkeypatch)
    signed = kf.signed_scope(tmp_path)
    ids = kf.died_holding(signed, count=3, taken=2)
    with kf.running() as daemon:
        (crash,) = crashes()
        assert crash["data"]["taken"] == 2
        assert codes(ask(operator("continue", engagement=ENG, presence="terminal"))) == ["passkey_required"]
        assert codes(kf.signed_continue(signed)) == []
        (entry,) = [d for d in scheds() if d["op"] == "continue"]
        assert (entry["presence"], entry["signer"], entry["crash_seq"]) == ("signed", "pair", crash["seq"])
        assert not control.paused(ENG) and not daemon.holds.held(ENG)
        wait_for(lambda: all(r.state == "done" for r in daemon.commit.rows(ENG)), seconds=60)
        assert sorted(r.call_id for r in daemon.commit.rows(ENG)) == sorted(ids)


# --- A signature document's hash is never an identity or a replay key ----------


def test_a_second_pair_document_over_the_same_continue_statement_is_the_same_replay(monkeypatch, tmp_path):
    # ML-DSA-65 signs at random, so the pair signs one continue statement as two documents with two digests. The replay
    # check keys on what the statement names, its crash entry and epoch, never on the digest: once the first is
    # recorded, the second is refused as a continue whose crash is answered. Failing before W3 only on the record's
    # words: the sched entry named the key file ed25519 and keyed its digest of the document by that word.
    nothing_runs(monkeypatch)
    signed = kf.signed_scope(tmp_path)
    kf.died_holding(signed)
    private = signed[1].with_name("op.key")
    with kf.running() as daemon:
        asked = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert codes(asked) == ["passkey_required"]
        who = scope.verify(signed[0], signed[1], read_only=True)["operator"]
        statement = control.continue_statement(ENG, who, asked["crash_entry"], asked["epoch"], kf.now_stamp())
        first, second = (pairfix.pair_signed("continue", statement, private) for _ in range(2))
        assert first["ed25519"] == second["ed25519"] and first["mldsa65"] != second["mldsa65"]
        digests = [passkey.digest_json({"pair": d}) for d in (first, second)]
        assert digests[0] != digests[1]
        found = ask({**kf.continue_request(signed, statement), "signature": first})
        assert codes(found) == [] and found["paused"] is False
        (entry,) = [d for d in scheds() if d["op"] == "continue"]
        assert entry["signer"] == "pair" and entry["signature_sha256"] == digests[0]
        # Paused again, the second document over the same statement is refused: the crash it names is answered.
        assert codes(ask(operator("pause", engagement=ENG))) == []
        wait_for(lambda: daemon.holds.held(ENG) and scheds()[-1]["op"] == "pause")
        found = ask({**kf.continue_request(signed, statement), "signature": second})
        assert codes(found) == ["signature_refused"]
        assert "has no crash a signed statement could answer" in found["refused"][0]["reason"]
        assert [d for d in scheds() if d["op"] == "continue"] == [entry]
        assert daemon.holds.held(ENG) and control.paused(ENG)


# --- A5: a closed marker that is a link to nowhere ------------------------------------------------------------------
# T4 of the plan. Failed first: record_pause asked closed_path(...).exists(), which follows a link, so with the marker
# a link to nowhere it handed the pause to the commit service.


def test_a_pause_of_an_engagement_whose_closed_marker_is_a_link_to_nowhere_records_nothing(monkeypatch):
    audit.append(ENG, "note", {"text": "the chain before its close"})
    marker = audit.closed_path(ENG)
    paths.private_dir(marker.parent)
    os.symlink(marker.parent / "nowhere", marker)
    chain = audit.chain_path(ENG).read_bytes()
    with kf.running() as daemon:
        handed: list[str] = []
        real = daemon.commit.record
        monkeypatch.setattr(daemon.commit, "record",
                            lambda engagement, data: handed.append(engagement) or real(engagement, data))
        found = ask(operator("pause", engagement=ENG))
        assert codes(found) == [] and found["paused"] is True
        assert daemon.holds.held(ENG) and control.paused(ENG)
        time.sleep(4 * knightd.POLL_SECONDS)
        daemon.poll()
        assert handed == [] and audit.chain_path(ENG).read_bytes() == chain
    assert audit.chain_path(ENG).read_bytes() == chain and marker.is_symlink()
