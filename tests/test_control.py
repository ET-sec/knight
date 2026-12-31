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
from knight import audit, commitsvc, control, intake, knightd, loot, passkey, paths, pump, run, scope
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


def wait_for(done: Callable[[], bool], seconds: float = 60) -> None:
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


def test_pause_answers_while_a_5000_call_request_is_being_read(tmp_path):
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
        # A pause that waited for the held request would outlast its own 5 second ask. One that took 3 passes here, though
        # `knight pause` itself says knightd hung after 2 (intake.HUNG_SECONDS): the command writes the flag, so the hold stands.
        assert took < 4, f"the pause took {took:.3f} seconds to answer"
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
        # No lane was held, so the entry names none.
        assert scheds()[1] == {"op": "continue", "client": {"kind": "operator", "pid": os.getpid()}, "presence": "terminal",
                               "lanes": ""}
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


def test_a_hold_that_lands_while_the_continue_is_recorded_stays(monkeypatch):
    # The pump holds an engagement in memory alone, with no flag, when one of its batches pauses as a likely injection.
    with kf.running() as daemon:
        paused_by_operator()
        real = daemon.commit.record

        def record(engagement: str, data: dict[str, Any]) -> dict[str, Any]:
            if data.get("op") == "continue":
                daemon.holds.hold(ENG, pump.INJECTION_SUSPECTED)
            return real(engagement, data)

        monkeypatch.setattr(daemon.commit, "record", record)
        found = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert daemon.holds.reason(ENG) == pump.INJECTION_SUSPECTED
        assert codes(found) == ["paused_again"] and pump.INJECTION_SUSPECTED in found["refused"][0]["reason"]
        assert control.paused(ENG)


def while_continuing(monkeypatch, daemon: knightd.Daemon, step: Callable[[], object]) -> dict[str, Any]:
    """The answer to a continue of ENG during which `step` runs, just before the continue's entry is written."""
    real = daemon.commit.record

    def record(engagement: str, data: dict[str, Any]) -> dict[str, Any]:
        if data.get("op") == "continue":
            step()
        return real(engagement, data)

    with monkeypatch.context() as patched:
        patched.setattr(daemon.commit, "record", record)
        return ask(operator("continue", engagement=ENG, presence="terminal"))


def test_a_second_hold_for_the_same_reason_during_a_continue_stays_until_the_next_one(monkeypatch):
    with kf.running() as daemon:
        daemon.holds.hold(ENG, pump.INJECTION_SUSPECTED)
        found = while_continuing(monkeypatch, daemon, lambda: daemon.holds.hold(ENG, pump.INJECTION_SUSPECTED))
        assert codes(found) == ["paused_again"] and daemon.holds.reason(ENG) == pump.INJECTION_SUSPECTED
        # The next continue began after that hold, so it lifts it.
        assert codes(ask(operator("continue", engagement=ENG, presence="terminal"))) == []
        assert not daemon.holds.held(ENG)


def test_a_second_pause_by_the_operator_during_a_continue_stays(monkeypatch):
    # The flag already there is kept, so its bytes do not tell the second pause.
    with kf.running() as daemon:
        flag = paused_by_operator()
        again = {"kind": "operator", "pid": os.getpid()}
        found = while_continuing(monkeypatch, daemon, lambda: daemon.control.pause({"engagement": ENG}, again))
        assert codes(found) == ["paused_again"]
        assert daemon.holds.held(ENG) and control.read_pause(ENG) == flag


def test_polls_during_a_continue_do_not_make_it_fail(monkeypatch):
    with kf.running() as daemon:
        # A flag alone, so a poll during the continue may be the first to place its hold, and the next one sets it again.
        control.write_pause(ENG, "operator", "operator", 4242)
        held: list[bool] = []

        def polls() -> None:
            for _ in range(2):
                daemon.control.poll()
                held.append(daemon.holds.held(ENG))

        assert codes(while_continuing(monkeypatch, daemon, polls)) == []
        assert held == [True, True]
        assert not daemon.holds.held(ENG) and not control.paused(ENG)


def test_a_hold_that_lands_while_the_continue_clears_the_flag_stays(monkeypatch):
    with kf.running() as daemon:
        paused_by_operator()
        real = control.clear_pause

        def clear(engagement: str) -> bool:
            daemon.holds.hold(ENG, pump.DISPATCH_FAILED)
            return real(engagement)

        monkeypatch.setattr(control, "clear_pause", clear)
        found = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert codes(found) == ["paused_again"] and daemon.holds.reason(ENG) == pump.DISPATCH_FAILED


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
        # Answered, the crash asks no more: the same statement cannot let a later pause go, and the terminal can, given
        # the operator's signed scope and public key to check the answer with.
        assert codes(ask(operator("pause", engagement=ENG))) == []
        wait_for(lambda: daemon.holds.held(ENG) and scheds()[-1]["op"] == "pause")
        assert codes(ask(kf.continue_request(signed, good))) == ["signature_refused"]
        assert codes(ask(operator("continue", engagement=ENG, presence="terminal", scope=str(signed[0]),
                                       pub=str(signed[1])))) == []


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
        request = kf.continue_request(signed, good)
        found = ask(request)
        assert codes(found) == [] and found["paused"] is False and len(checked) == 1
        (entry,) = [d for d in scheds() if d["op"] == "continue"]
        # The sched entry names the signer and the digest of what it signed, and since B-L6 it keeps the statement and
        # the pair's document exactly as they were checked, so a reader of the chain can check them again.
        assert entry["signer"] == "pair" and len(entry["signature_sha256"]) == 64
        assert entry["statement"] == good.decode("utf-8") and entry["signature"] == request["signature"]
        assert set(entry["signature"]) == {"format", "ed25519", "mldsa65"} and entry["signature"]["format"] == 2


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
        # The entry keeps the pair's document and never the passkey's assertion (B-L6).
        assert set(entry["signature"]) == {"format", "ed25519", "mldsa65"} and "passkey" not in entry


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


# --- A signed continue keeps its statement and signature, and the crash reader checks them -------
# Each failed before its change: the continue entry held neither, and unanswered_crash took any later sched continue
# with presence signed and the crash's seq as the answer, checking nothing, and took no key to check with.


def crash_chain(folder: Any) -> tuple[dict[str, Any], Any, Any]:
    """ENG's chain holding a note and then a sched crash entry, and the operator's pair made in `folder`; return the
    crash entry and the private and public key files."""
    private, public = folder / "op.key", folder / "op.pub"
    scope.generate_key(private, public)
    audit.append(ENG, "note", {"text": "before the crash"})
    crash = audit.append(ENG, "sched", {"op": "crash", "taken": 1, "client": {"kind": "knightd", "pid": 1}})
    return crash, private, public


def continue_entry(crash: dict[str, Any], statement: bytes, signature: Any, **more: Any) -> dict[str, Any]:
    """The entry a signed continue of `crash` is, as proceed writes it, standing just after the crash."""
    data = {"op": "continue", "client": {"kind": "operator", "pid": 1}, "presence": "signed", "signer": "pair",
            "crash_seq": crash["seq"], "signature_sha256": "ab" * 32, "statement": statement.decode("utf-8"),
            "signature": signature, **more}
    return {**crash, "seq": crash["seq"] + 1, "prev": crash["hash"], "hash": "cd" * 32, "data": data}


def test_the_crash_reader_counts_a_continue_only_when_its_statement_verifies_with_the_operators_pair_and_names_the_crash(
        tmp_path):
    crash, private, public = crash_chain(tmp_path)
    before = audit.entries(ENG)
    named, now = {"seq": crash["seq"], "hash": crash["hash"]}, kf.now_stamp()
    good = control.continue_statement(ENG, "operator-1", named, 2, now)
    other = tmp_path / "other"
    other.mkdir()
    scope.generate_key(other / "op.key", other / "op.pub")

    def answers(entry: dict[str, Any], key: Any = public) -> bool:
        return control.unanswered_crash([*before, entry], key) is None

    right = continue_entry(crash, good, pairfix.pair_signed("continue", good, private))
    assert control.unanswered_crash(before, public) == named
    assert answers(right)
    # With no key, a key file that cannot be read, or another pair's, nothing answers the crash.
    assert not answers(right, None)
    assert not answers(right, tmp_path / "missing.pub")
    assert not answers(right, other / "op.pub")
    # An entry as written before B-L6, with neither the statement nor the signature, answers nothing.
    assert not answers({**right, "data": {k: v for k, v in right["data"].items() if k not in ("statement", "signature")}})
    # A statement the operator really signed that names another crash, another engagement or another purpose, or that
    # is no statement at all, answers nothing.
    body = json.loads(good)
    wrong = {
        "an older crash entry": control.continue_statement(ENG, "operator-1", {**named, "seq": crash["seq"] - 1}, 2, now),
        "another hash": control.continue_statement(ENG, "operator-1", {**named, "hash": "0" * 64}, 2, now),
        "the seq as text": control.continue_statement(ENG, "operator-1", {**named, "seq": str(crash["seq"])}, 2, now),
        "a crash entry with a key too many": control.continue_statement(ENG, "operator-1", {**named, "also": 1}, 2, now),
        "another engagement": control.continue_statement("lab-002", "operator-1", named, 2, now),
        "another purpose": json.dumps({**body, "continue": "after_pause"}, sort_keys=True, separators=(",", ":")).encode(),
        "no purpose": json.dumps({k: v for k, v in body.items() if k != "continue"}, sort_keys=True,
                                 separators=(",", ":")).encode(),
        "a list": b"[]",
        "no JSON": b"continue",
    }
    for why, statement in wrong.items():
        assert not answers(continue_entry(crash, statement, pairfix.pair_signed("continue", statement, private))), why
    # A signature of another kind, over other bytes, of another pair, with a half stripped, or none, answers nothing.
    signatures = {
        "signed as a resume": pairfix.pair_signed("resume", good, private),
        "over other bytes": pairfix.pair_signed("continue", good.replace(b"operator-1", b"operator-2"), private),
        "of another pair": pairfix.pair_signed("continue", good, other / "op.key"),
        "the ML-DSA half stripped": pairfix.stripped("continue", good, private),
        "the Ed25519 half in hexadecimal": pairfix.ed25519_hex(good, private),
        "none": None,
    }
    for why, signature in signatures.items():
        assert not answers(continue_entry(crash, good, signature)), why
    # The entry itself must be the signed continue of that crash.
    for why, more in {"presence terminal": {"presence": "terminal"}, "another crash_seq": {"crash_seq": crash["seq"] - 1},
                      "a pause": {"op": "pause"}}.items():
        assert not answers(continue_entry(crash, good, pairfix.pair_signed("continue", good, private), **more)), why
    # A crash written after the answer is a new crash: the answer names the old one.
    later = {**crash, "seq": crash["seq"] + 2, "prev": "cd" * 32, "hash": "ef" * 32}
    assert control.unanswered_crash([*before, right, later], public) == {"seq": later["seq"], "hash": later["hash"]}


def test_a_continue_entry_that_holds_no_statement_answers_no_crash(monkeypatch, tmp_path):
    nothing_runs(monkeypatch)
    signed = kf.signed_scope(tmp_path)
    kf.died_holding(signed)
    with kf.running() as daemon:
        (crash,) = crashes()

        def refused_words() -> str:
            found = ask(operator("continue", engagement=ENG, presence="terminal", scope=str(signed[0]),
                                 pub=str(signed[1])))
            assert codes(found) == ["passkey_required"], found
            assert found["crash_entry"] == {"seq": crash["seq"], "hash": crash["hash"]}
            assert control.paused(ENG) and daemon.holds.held(ENG)
            return str(found["refused"][0]["reason"])

        # Failing before it, the refusal said nothing of an older signed continue. Now it names the one
        # that names this crash, and only that one.
        older = "was written before Knight kept a signed continue's statement in the chain"
        assert older not in refused_words()
        old_shape = {"op": "continue", "client": {"kind": "operator", "pid": os.getpid()}, "presence": "signed",
                     "signer": "pair", "signature_sha256": "ab" * 32}
        audit.append(ENG, "sched", {**old_shape, "crash_seq": crash["seq"] - 1})
        assert older not in refused_words()
        # A continue entry as knightd wrote one before B-L6, or as anyone who can append to the chain can write one: it
        # names the crash and says signed, and holds nothing to check.
        entry = audit.append(ENG, "sched", {**old_shape, "crash_seq": crash["seq"]})
        assert (f"the signed continue at audit chain entry {entry['seq']} {older}, so it answers nothing, and a new "
                "signed continue is needed") in refused_words()
        # The signed continue answers it, and the chain holds what it signed.
        assert codes(kf.signed_continue(signed)) == []
        assert not control.paused(ENG) and not daemon.holds.held(ENG)
        entry = [e for e in audit.entries(ENG) if e["kind"] == "sched" and e["data"]["op"] == "continue"][-1]
        assert json.loads(entry["data"]["statement"])["crash_entry"] == {"seq": crash["seq"], "hash": crash["hash"]}
        assert audit.statement_signed("continue", entry, scope.public_pair(signed[1]), 0)


def test_after_an_answered_crash_the_terminal_continues_with_the_operators_pub_and_without_it_is_asked_to_sign(
        monkeypatch, tmp_path):
    nothing_runs(monkeypatch)
    signed = kf.signed_scope(tmp_path)
    kf.died_holding(signed)
    with kf.running() as daemon:
        assert codes(kf.signed_continue(signed)) == []
        assert codes(ask(operator("pause", engagement=ENG))) == []
        wait_for(lambda: daemon.holds.held(ENG) and scheds()[-1]["op"] == "pause")
        # Without the operator's public key no answer can be checked, so the crash still asks, and the words say how.
        for why, more in {"no pub": {}, "a relative pub": {"pub": "op.pub"}, "a pub that is no text": {"pub": 7}}.items():
            found = ask(operator("continue", engagement=ENG, presence="terminal", **more))
            assert codes(found) == ["passkey_required"], why
            reason = found["refused"][0]["reason"]
            assert f"knight continue {ENG} with --scope, --pub and --key" in reason, why
            assert "names the operator's signed scope and public key with --scope and --pub" in reason, why
            assert daemon.holds.held(ENG) and control.paused(ENG), why
        # A signed continue carries the scope and pub, finds the crash answered, and is told to continue at the terminal
        # with both.
        found = kf.signed_continue(signed)
        assert codes(found) == ["signature_refused"]
        assert f"continue it at the terminal with knight continue {ENG} --scope" in found["refused"][0]["reason"]
        assert daemon.holds.held(ENG) and control.paused(ENG)
        found = ask(operator("continue", engagement=ENG, presence="terminal", scope=str(signed[0]), pub=str(signed[1])))
        assert codes(found) == [] and found["paused"] is False
        assert scheds()[-1]["op"] == "continue" and scheds()[-1]["presence"] == "terminal"


# --- The pair that answers a crash is the one the signed scope verifies with --------
# Failing before it: proceed took the request's pub alone as the operator's pair, so on a chain with no signer_pair
# entry a continue entry signed by any pair, asked for at the terminal with that pair's public file, answered the crash.


def test_a_continue_signed_by_another_pair_answers_no_crash_on_a_chain_with_no_signer_pair_entry(monkeypatch, tmp_path):
    nothing_runs(monkeypatch)
    signed = kf.signed_scope(tmp_path)
    kf.died_holding(signed)
    other = tmp_path / "other"
    other.mkdir()
    scope.generate_key(other / "op.key", other / "op.pub")
    with kf.running() as daemon:
        (crash,) = crashes()
        assert not [e for e in audit.entries(ENG) if e["kind"] == audit.SIGNER_PAIR]
        named = {"seq": crash["seq"], "hash": crash["hash"]}
        who = scope.verify(signed[0], signed[1], read_only=True)["operator"]
        statement = control.continue_statement(ENG, who, named, daemon.epoch, kf.now_stamp())

        def planted(private: Any) -> None:
            # A continue entry of the signed shape, as anyone who can append to the chain can write one.
            audit.append(ENG, "sched", {"op": "continue", "client": {"kind": "operator", "pid": os.getpid()},
                                        "presence": "signed", "signer": "pair", "crash_seq": crash["seq"],
                                        "signature_sha256": "ab" * 32, "statement": statement.decode("utf-8"),
                                        "signature": pairfix.pair_signed("continue", statement, private)})

        def still_asks(more: dict[str, Any], why: str) -> None:
            found = ask(operator("continue", engagement=ENG, presence="terminal", **more))
            assert codes(found) == ["passkey_required"], (why, found)
            assert found["crash_entry"] == named, why
            assert daemon.holds.held(ENG) and control.paused(ENG), why

        planted(other / "op.key")
        foreign = str(other / "op.pub")
        for why, more in {
            "the other pair's pub and no scope": {"pub": foreign},
            "the other pair's pub and a scope that does not verify with it": {"scope": str(signed[0]), "pub": foreign},
            "the operator's scope and pub, the entry signed by another pair": {"scope": str(signed[0]),
                                                                               "pub": str(signed[1])},
        }.items():
            still_asks(more, why)
        # The same entry signed by the operator's pair answers the crash only once the signed scope verifies with the
        # pub and names this engagement.
        planted(signed[1].with_name("op.key"))
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        another = elsewhere / "lab.yaml"
        another.write_text(signed[0].read_text(encoding="utf-8").replace("engagement: lab-001", "engagement: lab-002"),
                           encoding="utf-8")
        scope.sign(another, signed[1].with_name("op.key"))
        assert scope.verify(another, signed[1], read_only=True)["engagement"] == "lab-002"
        for why, more in {
            "a scope for another engagement": {"scope": str(another), "pub": str(signed[1])},
            "the operator's pub and no scope": {"pub": str(signed[1])},
            "a relative scope": {"scope": "lab.yaml", "pub": str(signed[1])},
            "a scope that is no text": {"scope": 7, "pub": str(signed[1])},
            "a scope that is not there": {"scope": str(tmp_path / "missing.yaml"), "pub": str(signed[1])},
        }.items():
            still_asks(more, why)
        found = ask(operator("continue", engagement=ENG, presence="terminal", scope=str(signed[0]), pub=str(signed[1])))
        assert codes(found) == [] and found["paused"] is False
        assert scheds()[-1]["op"] == "continue" and scheds()[-1]["presence"] == "terminal"


# --- A pause whose chain entry could not be written is tried again -------------------
# Failing before it: record_pause took the nonce into _handled before the write and never took it out, so a commit
# service that failed once was never asked again, and the chain could later hold a continue with no pause before it.


def test_a_pause_whose_entry_could_not_be_written_is_written_at_the_next_poll(monkeypatch, capsys):
    with kf.running() as daemon:
        real = daemon.commit.record
        asked: list[dict[str, Any]] = []

        def busy_once(engagement: str, data: dict[str, Any]) -> dict[str, Any]:
            asked.append(data)
            if len(asked) == 1:
                raise commitsvc.CommitError("the drill's commit service is busy")
            return real(engagement, data)

        monkeypatch.setattr(daemon.commit, "record", busy_once)
        doc = control.write_pause(ENG, "operator", "operator", 4242)
        daemon.poll()
        assert len(asked) == 1 and scheds() == [] and daemon.holds.held(ENG)
        assert "the drill's commit service is busy" in capsys.readouterr().err
        daemon.poll()
        assert len(asked) == 2
        assert scheds() == [{"op": "pause", "client": {"kind": "operator", "pid": 4242}, "reason": "operator",
                             "nonce": doc["nonce"]}]
        # Written once, the pause is not asked for again.
        daemon.poll()
        assert len(asked) == 2 and len(scheds()) == 1


# --- The chain's rebuild of held lanes opens only the lanes a continue names ----------
# Failing before it: chain_lanes cleared every held lane at any operator continue and never read the entry's `lanes`,
# which proceed writes, so a continue that named lane osint alone reopened lane web in the rebuild too.


def test_the_chain_reopens_only_the_lanes_an_operator_continue_names():
    def entry(seq: int, kind: str, data: dict[str, Any]) -> dict[str, Any]:
        return {"seq": seq, "kind": kind, "data": data}

    decoy = entry(1, "call", {"lane": "web", "target": "decoy.lab.test", "decoy": True, "status": "halted"})
    after = {"op": "continue", "client": {"kind": "operator", "pid": 1}, "presence": "terminal"}
    assert control.chain_lanes([decoy]).keys() == {"web"}
    for lanes, held in (("osint", {"web"}), ("osint,scout", {"web"}), ("web", set()), ("osint,web", set())):
        found = control.chain_lanes([decoy, entry(2, commitsvc.SCHED, {**after, "lanes": lanes})])
        assert found.keys() == held, lanes
    # A `lanes` field that names no lane, or is not text, reopens nothing: the hold fails closed.
    for lanes in ("", ["web"], 7, None):
        assert control.chain_lanes([decoy, entry(2, commitsvc.SCHED, {**after, "lanes": lanes})]).keys() == {"web"}, lanes
    # A continue with no `lanes` field, as one written before every continue named its lanes, still reopens every lane
    # the chain holds.
    assert control.chain_lanes([decoy, entry(2, commitsvc.SCHED, after)]) == {}
    # A lane stopped again after a continue that reopened it is held again.
    again = entry(3, "lane_stopped", {"lane": "web", "target": "decoy.lab.test"})
    assert control.chain_lanes([decoy, entry(2, commitsvc.SCHED, {**after, "lanes": "web"}), again]).keys() == {"web"}


# A chain written before a typed secret was withheld names a stop's target whole, and so does the lane flag of that time.
# Every later call of the lane is refused in these words, so each wrote the secret into the chain anew until knight continue.
OLD_STOP = "https://decoy.lab.test/?token=" + "KNIGHTCANARYOLD" + "0001"


@pytest.mark.parametrize("seen", [("lane_stopped", {"lane": "web", "target": OLD_STOP}),
                                  ("call", {"lane": "web", "target": OLD_STOP, "decoy": True, "status": "halted"}),
                                  ("osint_query", {"subject": OLD_STOP, "decoy": True, "status": "refused"})], ids=["stop", "call", "lookup"])
def test_a_held_lane_rebuilt_from_an_older_chain_never_says_a_secret_its_target_held(seen):
    kind, data = seen
    ((lane, why),) = control.chain_lanes([{"seq": 1, "kind": kind, "data": data}]).items()
    assert "KNIGHTCANARY" not in why and why.startswith(f"lane {lane} stopped: a decoy was reached ({loot.TYPED})")
    plain = {**data, ("subject" if "subject" in data else "target"): "decoy.lab.test"}
    assert "(decoy.lab.test)" in control.chain_lanes([{"seq": 1, "kind": kind, "data": plain}])[lane]


def test_an_older_lane_flag_that_says_a_secret_is_written_anew_from_the_chain():
    old = f"lane web stopped: call 0 reached a flagged decoy ({OLD_STOP})"
    kept = "lane scout stopped: call 3 reached a flagged decoy (decoy.lab.test)"
    audit.append(ENG, "lane_stopped", {"lane": "web", "target": OLD_STOP})
    audit.append(ENG, "lane_stopped", {"lane": "scout", "target": "decoy.lab.test"})
    control.write_lanes(ENG, {"web": old, "scout": kept})
    holds = control.LaneHolds()
    holds.ensure(ENG)
    for lanes in (holds.lanes(ENG), control.read_lanes(ENG)):
        assert lanes.keys() == {"web", "scout"} and "KNIGHTCANARY" not in lanes["web"] and loot.TYPED in lanes["web"]
        # A sentence with nothing to hide stays the flag's own, which names the call.
        assert lanes["scout"] == kept


def test_a_second_decoy_with_a_plain_address_does_not_bring_the_old_sentence_back():
    # Two calls of one lane reach a decoy side by side, and the first typed a secret. The chain
    # gave the last stop's plain sentence, nothing in it was withheld, and the flag's old one stood again.
    audit.append(ENG, "call", {"lane": "web", "target": OLD_STOP, "decoy": True, "status": "refused"})
    audit.append(ENG, "lane_stopped", {"lane": "web", "target": OLD_STOP})
    audit.append(ENG, "call", {"lane": "web", "target": "decoy.lab.test", "decoy": True, "status": "refused"})
    control.write_lanes(ENG, {"web": f"lane web stopped: call 0 reached a flagged decoy ({OLD_STOP})"})
    holds = control.LaneHolds()
    holds.ensure(ENG)
    for lanes in (holds.lanes(ENG), control.read_lanes(ENG)):
        assert lanes.keys() == {"web"} and "KNIGHTCANARY" not in lanes["web"], lanes


def test_no_lane_is_lost_or_opened_whatever_the_flag_and_the_chain_hold():
    audit.append(ENG, "lane_stopped", {"lane": "web", "target": OLD_STOP})
    audit.append(ENG, "lane_stopped", {"lane": "ai", "target": loot.TYPED})
    audit.append(ENG, "lane_stopped", {"lane": "osint", "target": None})
    control.write_lanes(ENG, {"web": f"lane web stopped: call 0 reached a flagged decoy ({OLD_STOP})", "scout": loot.TYPED, "cloud": "why"})
    holds = control.LaneHolds()
    holds.ensure(ENG)
    assert holds.lanes(ENG).keys() == control.read_lanes(ENG).keys() == {"web", "ai", "osint", "scout", "cloud"}


# --- Every operator continue names the lanes it reopens, none when it reopens none ---------
# Failing before it: proceed wrote `lanes` only when this knightd held a lane in memory, so a continue that came while a
# decoy outcome was in the chain and its hold had not landed wrote no `lanes`, and the rebuild read that as a continue
# that reopened every lane.


def test_a_continue_that_reopens_no_lane_in_memory_leaves_the_chains_decoy_lane_held():
    with kf.running() as daemon:
        paused_by_operator()
        # This knightd has read the engagement's lanes already, so it reads the chain for them no more.
        daemon.control.lanes.ensure(ENG)
        assert daemon.control.lanes.lanes(ENG) == {}
        # The decoy call's outcome is written; its hold has reached neither memory nor the lane flag.
        audit.append(ENG, "call", {"lane": "web", "target": "decoy.lab.test", "decoy": True, "status": "halted"})
        assert control.chain_lanes(audit.entries(ENG)).keys() == {"web"}
        found = ask(operator("continue", engagement=ENG, presence="terminal"))
        assert codes(found) == [] and found["paused"] is False and "lanes" not in found
        assert control.chain_lanes(audit.entries(ENG)).keys() == {"web"}
        assert scheds()[-1] == {"op": "continue", "client": {"kind": "operator", "pid": os.getpid()},
                                "presence": "terminal", "lanes": ""}
