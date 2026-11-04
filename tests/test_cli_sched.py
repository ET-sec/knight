"""knight sched explain and knight sched replay: explain lists every scheduler entry about one
call in plain words, and replay rebuilds the snapshot behind each recorded dispatch from the journal and runs
decide() on it again.

Each test records a real run: a commit service over the test's own Knight home and a scheduler whose clock is a
number the test holds. Nothing here runs a call: a call "starts" when `pick_for` hands it to a worker. The service
is stopped before the command runs, as knightd may be down when an operator asks. The queue's writer and the journal
ask Time Machine to leave them out of backups, so every test points `queuestore.TMUTIL` at None.
"""

from __future__ import annotations

import dataclasses
import json
import secrets
import shutil
import sys
import types
import zlib
from pathlib import Path
from typing import Any

import pytest

import queue_rows
from knight import audit, cli, commitsvc, decide, queuestore, sched, schedjournal
from knight.commitsvc import CommitService
from knight.queuestore import Row, Submission

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ENG = "eng-explain"
CLIENT = {"kind": "operator", "pid": 4242}
TARGETS = ("198.51.100.23", "web.example.test", "203.0.113.9")


@pytest.fixture(autouse=True)
def _no_time_machine(monkeypatch):
    monkeypatch.setattr(queuestore, "TMUTIL", None)


class Clock:
    def __call__(self) -> float:
        return 1_000.0


def submission() -> Submission:
    return Submission(sub_id=secrets.token_hex(8), engagement=ENG, run_ids=("r1",), scope_path="/scope.yaml",
                      pub_path="/scope.pub", batch_path=None, workers=4, per_target=1, client_kind="operator",
                      payload_sha256=secrets.token_hex(32), admitted_at="")


def admitted(svc: CommitService, count: int, priority_class: str) -> tuple[Submission, list[Row]]:
    sub = submission()
    new = []
    for i in range(count):
        call = {"engagement": ENG, "run_id": "r1", "lane": "recon", "tool": "nmap", "target": TARGETS[i % len(TARGETS)]}
        call_id = secrets.token_hex(16)
        new.append(Row(call_id=call_id, sub_id=sub.sub_id, idx=i, engagement=ENG, run_id="r1", lane="recon",
                       tool="nmap", rank=None, payload=queue_rows.document(ENG, call_id, call),
                       priority_class=priority_class))
    assert svc.admit(sub, new, cap=10_000, client=CLIENT).admitted
    # The scheduler is handed each document opened, in memory, as the pump hands it (pump.Pump._open).
    return sub, queue_rows.in_memory(svc.queued(sub.sub_id, 10_000))


@dataclasses.dataclass
class Run:
    p2: str
    p3: list[str]
    p3_sub: str
    p2_sub: str


def start(scheduler: sched.Scheduler, sub: Submission, call_id: str) -> None:
    n = scheduler.pick_for(sub.sub_id, lambda: True)
    assert n is not None
    scheduler.took(call_id)
    scheduler.finished(call_id)


def recorded_run(ticks: int = 3) -> Run:
    """One slot, two P3 calls and then one P2 call, deferred as held while the engagement is held. The tick that frees
    it starts the P2 call by its class, with the first P3 call as runner-up, and defers both P3 calls for capacity;
    the operator pauses and continues the engagement; the next two ticks start the P3 calls by the share. `ticks`
    cuts the run short after that many starts."""
    svc = CommitService()
    svc.start()
    try:
        sub3, rows3 = admitted(svc, 2, "P3")
        sub2, rows2 = admitted(svc, 1, "P2")
        scheduler = sched.Scheduler(1, Clock())
        scheduler.record(svc, lambda engagement, why: pytest.fail(f"{engagement}: {why}"))
        # Each add ticks, so the engagement is held until both submissions are in.
        scheduler.set_held([ENG])
        scheduler.add(sub3, rows3)
        scheduler.add(sub2, rows2)
        scheduler.set_held([])
        run = Run(p2=rows2[0].call_id, p3=[r.call_id for r in rows3], p3_sub=sub3.sub_id, p2_sub=sub2.sub_id)
        start(scheduler, sub2, run.p2)
        svc.record(ENG, {"op": "pause", "client": {"kind": "operator", "pid": 7}, "reason": "operator",
                         "nonce": secrets.token_hex(16)})
        svc.record(ENG, {"op": "continue", "client": {"kind": "operator", "pid": 7}, "presence": "terminal"})
        for call_id in run.p3[:ticks - 1]:
            start(scheduler, sub3, call_id)
        return run
    finally:
        svc.stop()


def scheds(op: str) -> list[dict[str, Any]]:
    return [e for e in audit.entries(ENG) if e["kind"] == commitsvc.SCHED and e["data"]["op"] == op]


def dispatch_of(call_id: str) -> dict[str, Any]:
    (entry,) = [e for e in scheds("dispatch") if e["data"]["call_id"] == call_id]
    return entry


def everything() -> dict[str, bytes | None]:
    """Every file of the Knight home the commands could touch, by path: the chain, the journal and the queue folder,
    with the folders themselves listed so a new one shows."""
    found: dict[str, bytes | None] = {}
    for root in (audit.chain_path(ENG).parent, queuestore.queue_path().parent):
        for path in sorted(root.rglob("*")):
            found[str(path)] = None if path.is_dir() else path.read_bytes()
    return found


def test_explain_lists_every_decision_about_a_call_with_its_reason_in_plain_words(capsys):
    run = recorded_run()
    last = run.p3[1]
    assert cli.main(["sched", "explain", ENG, last]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0] == f"call {last} of engagement {ENG}"
    lines = out[1:]
    expected = [
        f"admitted in submission {run.p3_sub} with 2 calls, sent by operator",
        "waited: its engagement was held (knight status and run/knightd.log name the hold) (held)",
        "waited: every slot was taken (capacity)",
        "the engagement was paused by operator: operator",
        "the engagement was taken up again by operator",
        "was given a slot as class P3 by the share of the free slots that P3 and P4 split (share); no call of its engagement "
        "waited behind it",
    ]
    assert len(lines) == len(expected)
    for line, words in zip(lines, expected, strict=True):
        assert line.endswith(words), (line, words)
    # Each line leads with the entry's sequence number, in chain order.
    seqs = [int(line.split()[0]) for line in lines]
    assert seqs == sorted(seqs)
    by_seq = {e["seq"]: e for e in audit.entries(ENG)}
    assert by_seq[seqs[1]]["data"] == {**by_seq[seqs[1]]["data"], "op": "defer", "call_id": last, "reason": "held"}
    assert by_seq[seqs[-1]]["data"]["op"] == "dispatch" and by_seq[seqs[-1]]["data"]["call_id"] == last

    # The P2 call started by its class, and names the first P3 call as the one that waited behind it.
    assert cli.main(["sched", "explain", ENG, run.p2]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[1].endswith(f"admitted in submission {run.p2_sub} with 1 calls, sent by operator")
    assert out[-1].endswith(f"was given a slot as class P2 by its class, plan rank and enqueue order, as P1 and P2 calls go "
                            f"first (class_rank); the next call of its engagement in line, {run.p3[0]}, waited")


def test_replay_gives_the_same_answer_for_a_recorded_dispatch(capsys):
    run = recorded_run()
    for call_id in (run.p2, *run.p3):
        assert cli.main(["sched", "replay", ENG, call_id]) == 0
        captured = capsys.readouterr()
        entry = dispatch_of(call_id)
        (line,) = captured.out.splitlines()
        assert line.startswith(f"{entry['seq']:>4}  tick {entry['data']['tick']}  frame {entry['data']['frame'][:12]}")
        assert line.endswith(": same")
        assert captured.err == ""


def _decide_copy(monkeypatch) -> types.ModuleType:
    """A copy of decide.py with P3 put before P2 in the class order: the walk still starts P2 calls first, but now
    lists them after the P3 calls, so a start's runner-up changes."""
    source = Path(decide.__file__).read_text(encoding="utf-8")
    swapped = source.replace('CLASSES = ("P1", "P2", "P3", "P4")', 'CLASSES = ("P1", "P3", "P2", "P4")')
    assert swapped != source
    copy = types.ModuleType("knight_decide_copy")
    monkeypatch.setitem(sys.modules, copy.__name__, copy)
    exec(compile(swapped, "decide_copy.py", "exec"), copy.__dict__)  # noqa: S102 - the test's own copy of decide.py
    return copy


def test_a_changed_decision_rule_fails_replay(monkeypatch, capsys):
    run = recorded_run()
    monkeypatch.setattr(cli, "decide", _decide_copy(monkeypatch))
    assert cli.main(["sched", "replay", ENG, run.p2]) == 1
    (line,) = capsys.readouterr().out.splitlines()
    assert "different" in line
    assert f"recorded class P2 by class_rank with runner-up {run.p3[0]}" in line
    assert "decide() now gives class P2 by class_rank with no runner-up" in line


def test_replay_names_a_missing_frame_and_exits_2(capsys):
    run = recorded_run()
    sha = dispatch_of(run.p3[1])["data"]["frame"]
    (schedjournal.folder() / f"{sha}.frame").unlink()
    assert cli.main(["sched", "replay", ENG, run.p3[1]]) == 2
    err = capsys.readouterr().err
    assert f"the frame {sha}" in err and "is not in the scheduler journal" in err

    # A block the frame names is looked for the same way.
    frame = dispatch_of(run.p2)["data"]["frame"]
    body = json.loads(zlib.decompress((schedjournal.folder() / f"{frame}.frame").read_bytes()))
    block = body["waiting"][0][0]
    (schedjournal.folder() / f"{block}.block").unlink()
    assert cli.main(["sched", "replay", ENG, run.p2]) == 2
    err = capsys.readouterr().err
    assert f"the block {block}" in err and "is not in the scheduler journal" in err


def test_a_frame_that_does_not_match_its_recorded_hash_is_refused(capsys):
    run = recorded_run()
    sha = dispatch_of(run.p2)["data"]["frame"]
    path = schedjournal.folder() / f"{sha}.frame"
    body = json.loads(zlib.decompress(path.read_bytes()))
    # One more slot: decide() would start a P3 call beside the P2 call, but the frame is refused before it is asked.
    path.write_bytes(zlib.compress(schedjournal.canonical({**body, "slots": body["slots"] + 1})))
    assert cli.main(["sched", "replay", ENG, run.p2]) == 2
    captured = capsys.readouterr()
    assert f"the frame {sha}" in captured.err and "does not match its recorded hash" in captured.err
    assert "same" not in captured.out

    # So is a block whose bytes changed under the name the frame gives it.
    path.write_bytes(zlib.compress(schedjournal.canonical(body)))
    block = schedjournal.folder() / f"{body['waiting'][0][0]}.block"
    items = json.loads(zlib.decompress(block.read_bytes()))
    items["items"][0][3] = "P4"
    block.write_bytes(zlib.compress(schedjournal.canonical(items)))
    assert cli.main(["sched", "replay", ENG, run.p2]) == 2
    err = capsys.readouterr().err
    assert f"the block {body['waiting'][0][0]}" in err and "does not match its recorded hash" in err


@pytest.mark.parametrize("rules", ["1", "2", "4"], ids=["the_version_before_submission_order",
                                                        "the_version_before_runner_ups_of_one_engagement",
                                                        "a_later_version"])
def test_an_unknown_rules_version_is_refused(capsys, rules):
    # Rules 1 ordered a class by rank before submission, and rules 2 named a runner-up of any engagement; this knight
    # replays rules 3 alone.
    run = recorded_run()
    entry = dispatch_of(run.p2)
    audit.append(ENG, commitsvc.SCHED, {**entry["data"], "rules": rules})
    assert cli.main(["sched", "replay", ENG, run.p2]) == 2
    err = capsys.readouterr().err
    assert f"rules version {rules!r}" in err and "this knight replays 3" in err


def test_explain_and_replay_write_nothing(capsys):
    run = recorded_run()
    before = everything()
    head = audit.entries(ENG)[-1]["hash"]
    for verb in ("explain", "replay"):
        for call_id in (run.p2, *run.p3, secrets.token_hex(16)):
            cli.main(["sched", verb, ENG, call_id])
    after = everything()
    # Opening queue.db read only, as knight status does, leaves SQLite's shared-memory index and an empty log beside
    # it once the writer has closed; queue.db itself, the chain and the journal keep every byte.
    db = str(queuestore.queue_path())
    sidecars = {name: after.pop(name) for name in (db + "-shm", db + "-wal") if name in after and name not in before}
    assert sidecars.get(db + "-wal", b"") == b""
    assert after == before
    assert before[db] is not None and audit.entries(ENG)[-1]["hash"] == head

    # With no journal, replay finds no frame and makes no folder for one.
    shutil.rmtree(schedjournal.folder())
    assert cli.main(["sched", "replay", ENG, run.p2]) == 2
    assert cli.main(["sched", "explain", ENG, run.p2]) == 0
    assert not schedjournal.folder().exists()
    capsys.readouterr()


def test_replay_of_a_call_that_was_never_dispatched_says_so(capsys):
    run = recorded_run(ticks=1)
    # The second P3 call was deferred and never started.
    assert run.p3[1] in [e["data"]["call_id"] for e in scheds("defer")]
    assert cli.main(["sched", "replay", ENG, run.p3[1]]) == 1
    out = capsys.readouterr().out
    assert out.strip() == (f"call {run.p3[1]} was never dispatched: the chain of engagement {ENG} holds no dispatch "
                           "entry for it")
    # A call id the chain never names says the same.
    unknown = secrets.token_hex(16)
    assert cli.main(["sched", "replay", ENG, unknown]) == 1
    assert f"call {unknown} was never dispatched" in capsys.readouterr().out
    # A call id that is not one is refused.
    assert cli.main(["sched", "replay", ENG, "../x"]) == 2
    assert "32 lowercase hexadecimal" in capsys.readouterr().err


def test_explain_says_how_many_ranks_an_admit_entry_ignored():
    # A rank a client other than the operator sent is ignored and counted.
    client = {"kind": "loop", "pid": 4243}
    words = cli._sched_words({"op": "admit", "sub_id": "s1", "count": 3, "client": client, "ranks_ignored": 2})
    assert words == ("admitted in submission s1 with 3 calls, sent by loop; the 2 ranks it sent were ignored, as only "
                     "the operator orders calls")
    assert cli._sched_words({"op": "admit", "sub_id": "s1", "count": 3, "client": client}).endswith("sent by loop")
