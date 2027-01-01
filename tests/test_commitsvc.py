"""knightd's commit service: one thread, `knightd-commit`, is the only writer of queue.db and of
every chain entry knightd writes itself (`sched` and `knightd_start`).

Every other knightd thread hands the service a request and waits for its answer. An admission inserts the submission
and its rows, then appends one `sched` admit entry, then records that entry's sequence; when the entry cannot be
written the rows are taken back and the answer is a refusal of class infra_transient. A refusal writes one `sched`
entry and no row. No `sched` entry names a target or lists the calls, so each stays under 16 KiB (kibibytes) however
large the submission.

The queue file lives in each test's own Knight home. Its writer asks Time Machine to leave it out of backups, so
every test here points `queuestore.TMUTIL` at None, as tests/test_queuestore.py does.
"""

from __future__ import annotations

import json
import os
import secrets
import threading
from dataclasses import replace
from typing import Any

import pytest

import memqueue
import queue_rows
from knight import audit, cli, commitsvc, decision, failure, graph, queuestore, report
from knight.commitsvc import CommitService
from knight.queuestore import Row, SqliteQueue, Submission

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ENGAGEMENT = "eng-commit"
CLIENT = {"kind": "operator", "pid": 4242}
TARGETS = ("198.51.100.23", "web.example.test")
STORE_WRITES = ("enqueue", "lease", "transition", "requeue_older", "bump_epoch", "admit_seq", "withdraw")


@pytest.fixture(autouse=True)
def _no_time_machine(monkeypatch):
    monkeypatch.setattr(queuestore, "TMUTIL", None)


@pytest.fixture
def service():
    svc = CommitService()
    svc.start()
    try:
        yield svc
    finally:
        svc.stop()


def submission(engagement: str = ENGAGEMENT) -> Submission:
    return Submission(sub_id=secrets.token_hex(8), engagement=engagement, run_ids=("r1",), scope_path="/scope.yaml",
                      pub_path="/scope.pub", batch_path=None, workers=4, per_target=1, client_kind="operator",
                      payload_sha256=secrets.token_hex(32), admitted_at="")


def rows(sub: Submission, count: int) -> list[Row]:
    """`count` new rows, each call document naming one of TARGETS, as a real batch would."""
    out = []
    for i in range(count):
        call = {"engagement": sub.engagement, "run_id": "r1", "lane": "recon", "tool": "nmap", "target": TARGETS[i % 2]}
        call_id = secrets.token_hex(16)
        out.append(Row(call_id=call_id, sub_id=sub.sub_id, idx=i, engagement=sub.engagement, run_id="r1", lane="recon",
                       tool="nmap", rank=i + 1, payload=queue_rows.document(sub.engagement, call_id, call)))
    return out


def sched(engagement: str = ENGAGEMENT) -> list[dict[str, Any]]:
    return [e for e in audit.entries(engagement) if e["kind"] == commitsvc.SCHED]


class Done:
    status = "done"


def test_only_the_commit_thread_writes(monkeypatch):
    # Each engagement's evidence key is made first, as a foreground run makes it, so no client thread races to make
    # one and its key entry is not a write the watch below sees.
    for engagement in ("eng-0", "eng-1", ENGAGEMENT):
        queue_rows.card(engagement)
    seen: dict[str, set[str]] = {}

    def watch(name, real):
        def wrapper(*args, **kwargs):
            seen.setdefault(name, set()).add(threading.current_thread().name)
            return real(*args, **kwargs)
        return wrapper

    for name in STORE_WRITES:
        monkeypatch.setattr(SqliteQueue, name, watch(name, getattr(SqliteQueue, name)))
    monkeypatch.setattr(SqliteQueue, "__init__", watch("open", SqliteQueue.__init__))
    monkeypatch.setattr(audit, "append", watch("append", audit.append))
    real_append = audit.append

    def admit_fails_once(engagement, kind, data, *args, **kwargs):
        if data.get("op") == "admit" and data["count"] == 3:
            raise audit.AuditError("the disk is full")
        return real_append(engagement, kind, data, *args, **kwargs)

    svc = CommitService()
    svc.start()
    try:
        errors: list[BaseException] = []

        def client(n: int) -> None:
            try:
                sub = submission(f"eng-{n % 2}")
                new = rows(sub, 5)
                assert svc.admit(sub, new, cap=1_000, client=CLIENT).admitted
                assert svc.lease(new[0].call_id)
                assert svc.finish(new[0].call_id, Done())
                assert svc.lease(new[1].call_id)
                svc.record(sub.engagement, {"op": "pause", "client": CLIENT, "reason": f"drill {n}"})
                svc.refuse(sub.engagement, "scope_invalid", 2, sub.payload_sha256, CLIENT)
                svc.requeue_older()
            except BaseException as exc:  # noqa: BLE001 - reported below on the test's thread
                errors.append(exc)

        workers = [threading.Thread(target=client, args=(n,), name=f"client-{n}") for n in range(4)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(30)
        assert errors == []
        # An admission whose entry fails is taken back on the commit thread too.
        monkeypatch.setattr(audit, "append", watch("append", admit_fails_once))
        sub = submission()
        assert not svc.admit(sub, rows(sub, 3), cap=1_000, client=CLIENT).admitted
    finally:
        svc.stop()
    assert set(seen) == {*STORE_WRITES, "open", "append"}
    assert {name: threads for name, threads in seen.items() if threads != {commitsvc.THREAD}} == {}
    # A request to a stopped service is refused, never queued.
    with pytest.raises(commitsvc.CommitError, match="stopped"):
        svc.lease(secrets.token_hex(16))


def test_an_admission_whose_chain_entry_fails_leaves_no_rows(service, monkeypatch):
    real_append = audit.append
    tried: list[dict[str, Any]] = []

    def no_admit_entry(engagement, kind, data, *args, **kwargs):
        if kind == commitsvc.SCHED and data.get("op") == "admit":
            tried.append(data)
            raise audit.AuditError("the chain's lock was held too long")
        return real_append(engagement, kind, data, *args, **kwargs)

    monkeypatch.setattr(audit, "append", no_admit_entry)
    sub = submission()
    answer = service.admit(sub, rows(sub, 4), cap=4, client=CLIENT)
    assert not answer.admitted
    assert answer.failure_class == failure.INFRA_TRANSIENT
    assert answer.reason_code == commitsvc.CHAIN_UNWRITTEN
    assert "lock was held too long" in (answer.reason or "")
    assert len(tried) == 1
    # The rows went in and came out again: nothing is left, and the cap they held is free.
    assert service.rows() == [] and service.submission(sub.sub_id) is None
    assert service.counts(ENGAGEMENT) == dict.fromkeys(queuestore.STATES, 0)
    assert sched() == []
    monkeypatch.setattr(audit, "append", real_append)
    again = submission()
    answer = service.admit(again, rows(again, 4), cap=4, client=CLIENT)
    assert answer.admitted and answer.count == 4
    (entry,) = sched()
    assert answer.seq == entry["seq"]
    assert service.submission(again.sub_id).admit_seq == entry["seq"]  # type: ignore[union-attr]


def test_a_refusal_writes_one_entry_and_no_row(service):
    sub = submission()
    entry = service.refuse(ENGAGEMENT, "scope_invalid", 7, sub.payload_sha256, CLIENT)
    assert entry["data"] == {"op": "refuse", "reason": "scope_invalid", "count": 7, "payload_sha256": sub.payload_sha256,
                             "client": CLIENT}
    assert [e["seq"] for e in sched()] == [entry["seq"]]
    assert service.rows() == []
    # A batch past the cap is refused by the service inside the insert: one refuse entry, no row, no submission.
    big = submission()
    answer = service.admit(big, rows(big, 6), cap=5, client=CLIENT)
    assert (answer.admitted, answer.reason_code, answer.count) == (False, commitsvc.QUEUE_CAP, 6)
    assert answer.failure_class is None
    assert sched()[-1]["data"] == {"op": "refuse", "reason": "queue_cap", "count": 6, "payload_sha256": big.payload_sha256,
                                   "client": CLIENT}
    assert len(sched()) == 2
    assert service.rows() == [] and service.submission(big.sub_id) is None
    # A reason that is not a reason code, or a client the service does not know, writes nothing.
    for reason, client in (("scope did not verify for 198.51.100.23", CLIENT), ("scope_invalid", {"kind": "root", "pid": 1}),
                           ("scope_invalid", {"kind": "operator"})):
        with pytest.raises(commitsvc.CommitError):
            service.refuse(ENGAGEMENT, reason, 1, sub.payload_sha256, client)
    assert len(sched()) == 2


def test_sched_entries_name_no_target_and_stay_under_16_kib(service):
    sub = submission()
    assert service.admit(sub, rows(sub, 1_500), cap=10_000, client=CLIENT).admitted
    other = submission()
    assert service.admit(other, rows(other, 1_500), cap=1_000, client=CLIENT).reason_code == commitsvc.QUEUE_CAP
    service.record(ENGAGEMENT, {"op": "pause", "client": CLIENT, "reason": "operator asked"})
    service.record(ENGAGEMENT, {"op": "continue", "client": CLIENT, "presence": "terminal"})
    entries = [e for e in audit.entries(ENGAGEMENT) if e["kind"] in (commitsvc.SCHED, commitsvc.KNIGHTD_START)]
    assert [e["data"].get("op") for e in entries] == [None, "admit", "refuse", "pause", "continue"]
    for e in entries:
        text = json.dumps(e)
        assert len(text.encode()) < 16 * 1024
        assert not any(t in text for t in TARGETS)
        assert not any(isinstance(v, list) for v in e["data"].values())
    assert entries[1]["data"] == {"op": "admit", "sub_id": sub.sub_id, "count": 1_500, "payload_sha256": sub.payload_sha256,
                                  "client": CLIENT}
    # An entry that would pass 16 KiB is refused before it is written.
    with pytest.raises(commitsvc.CommitError, match="16"):
        service.record(ENGAGEMENT, {"op": "pause", "client": CLIENT, "reason": "x" * (16 * 1024)})
    with pytest.raises(commitsvc.CommitError, match="op"):
        service.record(ENGAGEMENT, {"op": "admit", "client": CLIENT})
    assert len(sched()) == 4


def test_a_signed_continue_keeps_the_pairs_signature_document_and_a_statement_at_its_cap(service):
    # Failing before it: check_sched refused every mapping but the client, so the continue entry
    # could hold the statement but never the document that signs it.
    from knight import control, signer

    pair = signer.generate()
    statement = control.continue_statement(ENGAGEMENT, "operator-1", {"seq": 10**9, "hash": "ab" * 32}, 10**9, "")
    statement = control.continue_statement(ENGAGEMENT, "operator-1", {"seq": 10**9, "hash": "ab" * 32}, 10**9,
                                           "t" * (control.STATEMENT_MAX - len(statement)))
    assert len(statement) == control.STATEMENT_MAX
    document = signer.sign("continue", statement, pair)
    data = {"op": "continue", "client": CLIENT, "presence": "signed", "signer": "webauthn", "signer_name": "n" * 64,
            "crash_seq": 10**9, "signature_sha256": "ab" * 32, "lanes": ",".join(f"{n:02d}" + "l" * 62 for n in range(16)),
            "statement": statement.decode(), "signature": document,
            "passkey": {"credential_id": "c" * 86, "authenticator_data": "a" * 50, "client_data_json": "j" * 400, "signature": "s" * 344}}
    assert commitsvc.check_sched(data) == data
    entry = service.record(ENGAGEMENT, data)
    assert entry["data"] == data and len(json.dumps(entry).encode()) < 16 * 1024
    # Any other mapping, a document of other keys or of another format, and a list stay refused.
    for why, bad in {
        "another field": {**data, "also": {"format": 2}},
        "a key too few": {**data, "signature": {k: v for k, v in document.items() if k != "mldsa65"}},
        "a key too many": {**data, "signature": {**document, "also": "x"}},
        "format 1": {**data, "signature": {**document, "format": 1}},
        "format true": {**data, "signature": {**document, "format": True}},
        "format as text": {**data, "signature": {**document, "format": "2"}},
        "a half that is no text": {**data, "signature": {**document, "ed25519": 7}},
        "a half that is a mapping": {**data, "signature": {**document, "mldsa65": {"a": "b"}}},
        "a list": {**data, "signature": [document]},
        "an answer with a key too few": {**data, "passkey": {"signature": "s"}},
        "an answer with a key too many": {**data, "passkey": {**data["passkey"], "also": "x"}},
        "an answer that is no text": {**data, "passkey": {**data["passkey"], "signature": 7}},
        "an answer that is a word": {**data, "passkey": "yes"},
        "an answer that is a number": {**data, "passkey": 7},
        "an answer that is none": {**data, "passkey": None},
    }.items():
        try:
            commitsvc.check_sched(bad)
        except commitsvc.CommitError:
            continue
        pytest.fail(f"check_sched took {why}")



def test_a_record_on_a_closed_chain_raises_and_appends_neither_its_start_nor_its_entry(service):
    # A chain closed before the service wrote to it: neither this epoch's knightd_start nor the pause is written.
    audit.append(ENGAGEMENT, audit.CLOSED, {"shred": {"status": "complete"}})
    chain = audit.chain_path(ENGAGEMENT).read_bytes()
    with pytest.raises(audit.AuditError, match="closed"):
        service.record(ENGAGEMENT, {"op": "pause", "client": CLIENT, "reason": "operator asked"})
    assert audit.chain_path(ENGAGEMENT).read_bytes() == chain
    # A chain closed after the service announced itself on it: the next sched entry is refused.
    other = "eng-commit-2"
    service.record(other, {"op": "pause", "client": CLIENT, "reason": "operator asked"})
    audit.append(other, audit.CLOSED, {"shred": {"status": "complete"}})
    chain = audit.chain_path(other).read_bytes()
    with pytest.raises(audit.AuditError, match="closed"):
        service.record(other, {"op": "continue", "client": CLIENT, "presence": "terminal"})
    assert audit.chain_path(other).read_bytes() == chain



def test_the_write_ahead_log_holds_no_document_after_a_restart_settles_rows():
    sub = submission()
    new, marks = marked(sub, 3)
    first = CommitService()
    first.start()
    try:
        assert first.admit(sub, new, cap=1_000, client=CLIENT).admitted
        assert first.lease(new[0].call_id) and first.lease(new[1].call_id)
    finally:
        first.stop()
    db = queuestore.queue_path()
    wal = db.with_name(db.name + "-wal")
    # The next epoch settles what the last one left, a leased row and a queued one, with no finish after them.
    second = CommitService()
    assert second.start() == 2
    try:
        assert second.settle(new[0].call_id, "abandoned", None)
        assert on_disk(wal) == b""
        assert second.settle(new[2].call_id, "abandoned", None)
        assert on_disk(wal) == b""
        assert not [m for m in (marks[0], marks[2]) if m in on_disk(db)]
        assert marks[1] in on_disk(db)
    finally:
        second.stop()


def test_the_write_ahead_log_holds_no_document_after_an_admission_whose_entry_fails(service, monkeypatch):
    real_append = audit.append

    def no_admit_entry(engagement, kind, data, *args, **kwargs):
        if kind == commitsvc.SCHED and data.get("op") == "admit":
            raise audit.AuditError("the chain's lock was held too long")
        return real_append(engagement, kind, data, *args, **kwargs)

    monkeypatch.setattr(audit, "append", no_admit_entry)
    sub = submission()
    new, marks = marked(sub, 4)
    assert service.admit(sub, new, cap=1_000, client=CLIENT).reason_code == commitsvc.CHAIN_UNWRITTEN
    db = queuestore.queue_path()
    wal = db.with_name(db.name + "-wal")
    assert on_disk(wal) == b""
    assert not [m for m in marks if m in on_disk(db)]


def test_the_service_runs_on_the_in_memory_reference_too():
    svc = CommitService(memqueue.MemQueue)
    assert svc.start() == 1
    try:
        sub = submission()
        new = rows(sub, 2)
        assert svc.admit(sub, new, cap=2, client=CLIENT).admitted
        assert svc.lease(new[0].call_id) and svc.rows(states=["leased"])[0].epoch == 1
    finally:
        svc.stop()


def test_the_chain_readers_take_knightd_entries(service, capsys):
    """The Unverified point of context.md: knight audit show, the graph and the report's stops read the new kinds."""
    sub = submission()
    assert service.admit(sub, rows(sub, 2), cap=10, client=CLIENT).admitted
    service.record(ENGAGEMENT, {"op": "pause", "client": CLIENT, "reason": "drill"})
    assert {commitsvc.SCHED, commitsvc.KNIGHTD_START} <= set(decision.NO_FACT)
    assert cli.main(["audit", "show", ENGAGEMENT]) == 0
    shown = capsys.readouterr().out
    assert "knightd_start" in shown and shown.count("sched") == 2 and "drill" in shown
    built = graph.build(ENGAGEMENT)
    assert built["done"] == [] and built["failed"] == [] and built["chain_head"]["seq"] == audit.entries(ENGAGEMENT)[-1]["seq"]
    # Neither kind is a stop or an incident in the report.
    (line,) = report._stops(report._Chain(audit.entries(ENGAGEMENT))).lines
    assert line.parts == (f"No stop or incident was recorded as of audit chain entry {audit.entries(ENGAGEMENT)[-1]['seq']}.",)


def marked(sub: Submission, count: int) -> tuple[list[Row], list[bytes]]:
    """`count` new rows and the bytes each stores: its sealed document, which nothing else in the queue holds. The
    plaintext never reaches the queue, so the sealed bytes are what the file and its log must lose."""
    ids = [secrets.token_hex(16) for _ in range(count)]
    out = [Row(call_id=call_id, sub_id=sub.sub_id, idx=i, engagement=sub.engagement, run_id="r1", lane="recon",
               tool="nmap", rank=i + 1,
               payload=queue_rows.document(sub.engagement, call_id, {"engagement": sub.engagement, "tool": "nmap",
                                                                     "target": TARGETS[i % 2],
                                                                     "args": [f"wal-mark-{secrets.token_hex(12)}"]}))
           for i, call_id in enumerate(ids)]
    return out, [r.payload or b"" for r in out]


def on_disk(path) -> bytes:
    return path.read_bytes() if path.exists() else b""


def test_a_finished_call_document_leaves_no_copy_in_the_write_ahead_log(service):
    sub = submission()
    new, marks = marked(sub, 12)
    assert service.admit(sub, new, cap=1_000, client=CLIENT).admitted
    db = queuestore.queue_path()
    wal = db.with_name(db.name + "-wal")
    # Admitted and queued, the documents are in the queue, the log included.
    assert all(m in on_disk(wal) + on_disk(db) for m in marks)
    for n, row in enumerate(new[:10]):
        assert service.lease(row.call_id)
        if n % 2:
            assert service.finish(row.call_id, Done())
        else:
            assert service.settle(row.call_id, "abandoned", None)
    # The writer is still open: the log holds no finished document, being cut to nothing, and the file keeps none.
    assert not [m for m in marks[:10] if m in on_disk(wal)]
    assert on_disk(wal) == b""
    assert not [m for m in marks[:10] if m in on_disk(db)]
    assert all(m in on_disk(db) for m in marks[10:])


# --- The commit service reads no sealed document --------------------------------


def test_a_recovered_admit_entry_counts_ignored_ranks_from_the_submission():
    """Failed before its change, as the count was read from the stored documents, which are sealed now and hold no
    rank the service can read: the submission carries the count admission gave it."""
    store = SqliteQueue(queuestore.queue_path(), writer=True)
    try:
        loop = replace(submission(), client_kind="loop", ranks_ignored=2)
        mine = replace(submission(), client_kind="operator")
        for sub in (loop, mine):
            assert store.enqueue(sub, rows(sub, 3), 1_000) == 3
    finally:
        store.close()
    svc = CommitService()
    svc.start()
    try:
        for sub in (loop, mine):
            assert svc.submission(sub.sub_id).admit_seq is None
            svc.recover_admit(sub.sub_id, None)
    finally:
        svc.stop()
    admits = {d["data"]["sub_id"]: d["data"] for d in sched() if d["data"]["op"] == "admit"}
    assert admits[loop.sub_id]["ranks_ignored"] == 2 and admits[loop.sub_id]["recovered"] is True
    assert "ranks_ignored" not in admits[mine.sub_id]


def test_an_admitted_submission_keeps_the_ranks_admission_ignored(service):
    sub = replace(submission(), client_kind="loop")
    assert service.admit(sub, rows(sub, 2), cap=1_000, client={"kind": "loop", "pid": 4243}, ranks_ignored=2).admitted
    found = service.submission(sub.sub_id)
    assert found is not None and found.ranks_ignored == 2


# --- Calls an older knightd queued in plaintext are withdrawn --------------------


def test_withdraw_writes_one_entry_then_refuses_each_named_queued_row(service, monkeypatch):
    """Failed before its change: the service had no `withdraw`. The entry goes first, so a withdraw whose entry cannot
    be written changes no row; then each named row still queued moves through a lease to refused, dropping its
    document, and the log is cut to nothing."""
    sub = submission()
    new, marks = marked(sub, 4)
    assert service.admit(sub, new, cap=1_000, client=CLIENT).admitted
    assert service.unsealed() == {}
    assert service.lease(new[1].call_id)
    assert service.lease(new[2].call_id) and service.finish(new[2].call_id, Done())
    named = [new[0].call_id, new[1].call_id, new[2].call_id, new[3].call_id, new[0].call_id, "f" * 32]
    real_append = audit.append

    def fails(engagement, kind, data, *args, **kwargs):
        if data.get("op") == "withdraw":
            raise audit.AuditError("the disk is full")
        return real_append(engagement, kind, data, *args, **kwargs)

    with monkeypatch.context() as m:
        m.setattr(audit, "append", fails)
        with pytest.raises(audit.AuditError, match="the disk is full"):
            service.withdraw(ENGAGEMENT, named, "payload_unsealed")
    assert [r.state for r in service.rows(ENGAGEMENT)] == ["queued", "leased", "done", "queued"]
    before = len(sched())
    assert service.withdraw(ENGAGEMENT, named, "payload_unsealed") == [new[0].call_id, new[3].call_id]
    entries = sched()
    assert len(entries) == before + 1
    assert entries[-1]["data"] == {"op": "withdraw", "reason": "payload_unsealed", "count": 2,
                                   "client": {"kind": commitsvc.KNIGHTD, "pid": entries[-1]["data"]["client"]["pid"]}}
    found = {r.call_id: r for r in service.rows(ENGAGEMENT)}
    for row in (new[0], new[3]):
        got = found[row.call_id]
        assert (got.state, got.wait_reason, got.payload, got.outcome_seq, got.epoch) == (
            "refused", "payload_unsealed", None, None, service.epoch)
    assert (found[new[1].call_id].state, found[new[2].call_id].state) == ("leased", "done")
    db = queuestore.queue_path()
    assert on_disk(db.with_name(db.name + "-wal")) == b""
    assert not [m for m in (marks[0], marks[3]) if m in on_disk(db)]
    with pytest.raises(commitsvc.CommitError, match="reason code"):
        service.withdraw(ENGAGEMENT, [new[1].call_id], "Not A Code")
    with pytest.raises(commitsvc.CommitError, match="32 lowercase hexadecimal"):
        service.withdraw(ENGAGEMENT, ["not-a-call-id"], "payload_unsealed")


def test_withdraw_writes_nothing_when_no_named_row_is_queued(service):
    sub, other = submission(), submission("eng-other")
    new, theirs = rows(sub, 2), rows(other, 1)
    assert service.admit(sub, new, cap=1_000, client=CLIENT).admitted
    assert service.admit(other, theirs, cap=1_000, client=CLIENT).admitted
    assert service.lease(new[0].call_id)
    assert service.lease(new[1].call_id) and service.finish(new[1].call_id, Done())
    mine, elsewhere = len(audit.entries(ENGAGEMENT)), len(audit.entries("eng-other"))
    # A leased row, a finished one, another engagement's queued row and no row at all: none is the engagement's queued.
    assert service.withdraw(ENGAGEMENT, [new[0].call_id, new[1].call_id, theirs[0].call_id], "payload_unsealed") == []
    assert service.withdraw(ENGAGEMENT, [], "payload_unsealed") == []
    assert (len(audit.entries(ENGAGEMENT)), len(audit.entries("eng-other"))) == (mine, elsewhere)
    assert [r.state for r in service.rows(ENGAGEMENT)] == ["leased", "done"]
    assert [r.state for r in service.rows("eng-other")] == ["queued"]


# --- A closed engagement's queue rows are purged ---------------------------------


def test_purge_closed_refuses_an_engagement_that_is_not_closed(service):
    """Failed before its change: the service had no `purge_closed`. An engagement whose chain holds no
    `engagement_closed` keeps every row, and so does one whose chain does not verify; neither takes an entry."""
    sub = submission()
    new = rows(sub, 3)
    assert service.admit(sub, new, cap=1_000, client=CLIENT).admitted
    chain = audit.chain_path(ENGAGEMENT).read_bytes()
    with pytest.raises(commitsvc.NotClosed, match="not closed") as refused:
        service.purge_closed(ENGAGEMENT)
    assert refused.value.code == "not_closed"
    with pytest.raises(commitsvc.NotClosed):
        commitsvc.purge_offline(ENGAGEMENT)
    assert [r.state for r in service.rows(ENGAGEMENT)] == ["queued"] * 3
    assert audit.chain_path(ENGAGEMENT).read_bytes() == chain
    # A closed chain that no longer verifies is refused as well, naming why.
    audit.append(ENGAGEMENT, audit.CLOSED, {"shred": {"status": "complete"}})
    path = audit.chain_path(ENGAGEMENT)
    lines = path.read_text(encoding="utf-8").splitlines()
    first = json.loads(lines[0])
    first["data"]["tampered"] = True
    path.write_text("\n".join([json.dumps(first), *lines[1:]]) + "\n", encoding="utf-8")
    with pytest.raises(commitsvc.CommitError, match="does not verify"):
        service.purge_closed(ENGAGEMENT)
    assert [r.state for r in service.rows(ENGAGEMENT)] == ["queued"] * 3


def test_purge_closed_takes_the_rows_and_leaves_no_document_in_the_log(service):
    """The engagement's queued and finished rows go with their submission's last row, its leased one stays and is
    named, another engagement's rows are left alone, no entry is written, and the log is cut to nothing."""
    sub, other = submission(), submission("eng-other")
    new, marks = marked(sub, 4)
    theirs = rows(other, 2)
    assert service.admit(sub, new, cap=1_000, client=CLIENT).admitted
    assert service.admit(other, theirs, cap=1_000, client=CLIENT).admitted
    assert service.lease(new[1].call_id)
    assert service.lease(new[2].call_id) and service.finish(new[2].call_id, Done())
    audit.append(ENGAGEMENT, audit.CLOSED, {"shred": {"status": "complete"}})
    chain = audit.chain_path(ENGAGEMENT).read_bytes()
    assert service.purge_closed(ENGAGEMENT) == (3, [new[1].call_id])
    assert audit.chain_path(ENGAGEMENT).read_bytes() == chain
    assert [(r.call_id, r.state) for r in service.rows(ENGAGEMENT)] == [(new[1].call_id, "leased")]
    assert service.submission(sub.sub_id) is not None
    assert [r.state for r in service.rows("eng-other")] == ["queued", "queued"]
    db = queuestore.queue_path()
    assert on_disk(db.with_name(db.name + "-wal")) == b""
    assert not [m for m in (marks[0], marks[2], marks[3]) if m in on_disk(db)]
    # Purged again, nothing more goes; the leased row is named again.
    assert service.purge_closed(ENGAGEMENT) == (0, [new[1].call_id])


def test_a_crash_entry_names_no_call_and_stays_under_16_kib(service):
    """Failed before its change: the service had no crash request. The entry counts
    the calls the dead knightd took and names none of them, once per engagement in an epoch."""
    sub = submission()
    new = rows(sub, 1_500)
    assert service.admit(sub, new, cap=10_000, client=CLIENT).admitted
    for row in new[:1_000]:
        assert service.lease(row.call_id)
    for taken in (0, -1, True, "3", None):
        with pytest.raises(commitsvc.CommitError, match="at least one call"):
            service.crashed(ENGAGEMENT, taken)  # type: ignore[arg-type]
    assert [e["data"]["op"] for e in sched()] == ["admit"]
    entry = service.crashed(ENGAGEMENT, 1_000)
    assert entry is not None and entry["kind"] == commitsvc.SCHED
    assert entry["data"] == {"op": "crash", "taken": 1_000, "client": {"kind": "knightd", "pid": os.getpid()}}
    text = json.dumps(entry)
    assert len(text.encode()) < 16 * 1024
    assert not any(t in text for t in TARGETS) and not any(r.call_id in text for r in new)
    # Asked again in this epoch, as a continue that runs the restart again asks it, nothing more is written.
    assert service.crashed(ENGAGEMENT, 1_000) is None
    assert [e["data"]["op"] for e in sched()] == ["admit", "crash"]
    # A chain that holds engagement_closed takes no crash entry.
    other = "eng-commit-2"
    audit.append(other, audit.CLOSED, {"shred": {"status": "complete"}})
    chain = audit.chain_path(other).read_bytes()
    with pytest.raises(audit.AuditError, match="closed"):
        service.crashed(other, 1)
    assert audit.chain_path(other).read_bytes() == chain


# --- Admission reads the queue's unfinished costs through the service ----------


def test_unfinished_costs_reads_through_the_commit_thread(service, monkeypatch):
    """Failed before its change: the service had no `unfinished_costs`. It answers the store's read, from the commit
    thread, naming each queued, leased or started row of every engagement once, and no finished one."""
    sub, other = submission(), submission("eng-other")
    new = [replace(r, target_alias=secrets.token_hex(32), cost=100 * (n + 1)) for n, r in enumerate(rows(sub, 3))]
    theirs = [replace(r, cost=7) for r in rows(other, 1)]
    assert service.admit(sub, new, cap=1_000, client=CLIENT).admitted
    assert service.admit(other, theirs, cap=1_000, client=CLIENT).admitted
    assert service.lease(new[0].call_id) and service.finish(new[0].call_id, Done())
    assert service.lease(new[1].call_id)
    seen: list[str] = []
    real = SqliteQueue.unfinished_costs

    def watch(store: SqliteQueue) -> list[tuple[str, str | None, int]]:
        seen.append(threading.current_thread().name)
        return real(store)

    monkeypatch.setattr(SqliteQueue, "unfinished_costs", watch)
    assert service.unfinished_costs() == [(ENGAGEMENT, new[1].target_alias, 200), (ENGAGEMENT, new[2].target_alias, 300),
                                          ("eng-other", None, 7)]
    assert seen == [commitsvc.THREAD]


class _Failed:
    status = "failed"


def test_a_second_finish_on_a_final_row_returns_false_and_cuts_no_log(service, monkeypatch):
    # Settled by reading: finish hands the transition's answer to _dropped, which cuts the log only
    # for a move that happened and returns that answer. A late second finish, as a worker settle gave up on could ask,
    # returns False, cuts no log and leaves the row in the state the dispatcher's answer gave it.
    sub = submission()
    new, _marks = marked(sub, 1)
    assert service.admit(sub, new, cap=1_000, client=CLIENT).admitted
    assert service.lease(new[0].call_id) and service.finish(new[0].call_id, _Failed())
    cuts: list[bool] = []
    real = service._dropped
    monkeypatch.setattr(service, "_dropped", lambda moved: cuts.append(moved) or real(moved))
    assert service.finish(new[0].call_id, Done()) is False
    assert cuts == [False]
