"""The contract every `queuestore.QueueStore` keeps, written once and run against each store.

tests/test_queuestore.py runs this suite against `queuestore.SqliteQueue`, the store knightd uses, and against
tests/memqueue.py `MemQueue`, an in-memory reference with no file under it. A subclass names its store in `make`, which
gives a new, empty store each time a test asks. A test here says what any store must do; what only the file does
(pragmas, modes, a reader, a crash) stays in tests/test_queuestore.py.
"""

from __future__ import annotations

import secrets
from dataclasses import replace
from typing import Any

import pytest

import queue_rows
from knight import queuestore
from knight.queuestore import FINAL, MOVES, STATES, QueueError, Row, Submission

ENGAGEMENT = "eng-a"
OTHER = "eng-b"


def submission(engagement: str = ENGAGEMENT, sub_id: str | None = None) -> Submission:
    """A submission as admission records it, with paths a client sent and a fresh id."""
    return Submission(sub_id=sub_id or secrets.token_hex(8), engagement=engagement, run_ids=("r1",),
                      scope_path="/scope.yaml", pub_path="/scope.pub", batch_path=None, workers=4, per_target=1,
                      client_kind="operator", payload_sha256="0" * 64, admitted_at="2026-11-03T00:00:00+00:00")


def rows(sub: Submission, count: int, **more: Any) -> list[Row]:
    """`count` new rows for `sub`, one per call, each with its own id and its index as its call document."""
    ids = [secrets.token_hex(16) for _ in range(count)]
    return [Row(call_id=call_id, sub_id=sub.sub_id, idx=i, engagement=sub.engagement, run_id="r1", lane="recon",
                tool="nmap", rank=i + 1, payload=queue_rows.document(sub.engagement, call_id, {"idx": i}), **more)
            for i, call_id in enumerate(ids)]


class QueueContract:
    """The shared suite; a subclass defines `make`."""

    def make(self) -> queuestore.QueueStore:
        raise NotImplementedError

    def admitted(self, store: queuestore.QueueStore, count: int, engagement: str = ENGAGEMENT) -> tuple[Submission, list[Row]]:
        sub = submission(engagement)
        new = rows(sub, count)
        assert store.enqueue(sub, new, cap=10_000) == count
        return sub, new

    def state(self, store: queuestore.QueueStore, call_id: str) -> Row:
        (row,) = [r for r in store.rows() if r.call_id == call_id]
        return row

    def to_state(self, store: queuestore.QueueStore, call_id: str, state: str, epoch: int = 1) -> None:
        """Move a queued row to `state` by the moves the store allows."""
        if state == "queued":
            return
        assert store.lease(call_id, epoch)
        if state == "leased":
            return
        if state == "started":
            assert store.transition(call_id, "started")
            return
        assert store.transition(call_id, state)

    def test_enqueue_past_the_cap_refuses_whole_and_stores_nothing(self) -> None:
        store = self.make()
        sub = submission()
        assert store.enqueue(sub, rows(sub, 6), cap=5) is None
        assert store.rows() == [] and store.submission(sub.sub_id) is None
        assert store.counts(ENGAGEMENT) == dict.fromkeys(STATES, 0)
        # The same count that fits is kept whole.
        assert store.enqueue(sub, rows(sub, 5), cap=5) == 5
        assert store.counts(ENGAGEMENT)["queued"] == 5

    def test_enqueue_under_the_cap_keeps_every_row_in_order(self) -> None:
        store = self.make()
        sub = submission()
        # More than two of SqliteQueue's chunks, so the order holds across them.
        new = rows(sub, 1_200)
        assert store.enqueue(sub, new, cap=1_500) == 1_200
        kept = store.rows()
        assert [r.call_id for r in kept] == [r.call_id for r in new]
        assert [r.idx for r in kept] == list(range(1_200))
        assert all(r.state == "queued" and r.payload == n.payload and r.rank == n.rank and r.lease_count == 0
                   and r.epoch is None and r.updated_at for r, n in zip(kept, new, strict=True))
        assert [r.call_id for r in store.next_queued(sub.sub_id, 10)] == [r.call_id for r in new[:10]]
        assert store.submission(sub.sub_id) == sub
        # A second submission comes after the first.
        later, more = self.admitted(store, 3)
        assert [r.call_id for r in store.rows()][-3:] == [r.call_id for r in more]
        assert [r.call_id for r in store.next_queued(later.sub_id, 10)] == [r.call_id for r in more]

    def test_the_cap_counts_every_unfinished_row_of_the_engagement_and_no_other(self) -> None:
        store = self.make()
        sub, first = self.admitted(store, 3 + len(FINAL))
        # One row leased, one started, one queued, and one in each final state: three unfinished.
        self.to_state(store, first[0].call_id, "leased")
        self.to_state(store, first[1].call_id, "started")
        for row, final in zip(first[3:], sorted(FINAL), strict=True):
            self.to_state(store, row.call_id, final)
        # Another engagement's rows never count against this one.
        self.admitted(store, 50, engagement=OTHER)
        two = submission()
        assert store.enqueue(two, rows(two, 3), cap=5) is None
        assert store.enqueue(two, rows(two, 2), cap=5) == 2
        one = submission()
        assert store.enqueue(one, rows(one, 1), cap=5) is None
        assert store.counts(ENGAGEMENT)["queued"] == 3
        # The other engagement is held to its own count.
        three = submission(OTHER)
        assert store.enqueue(three, rows(three, 1), cap=50) is None
        assert store.enqueue(three, rows(three, 1), cap=51) == 1

    def test_one_row_per_call_id(self) -> None:
        store = self.make()
        sub, first = self.admitted(store, 2)
        # A call id another submission holds.
        again = submission()
        taken = rows(again, 2)
        taken[1] = replace(taken[1], call_id=first[0].call_id)
        with pytest.raises(QueueError, match="call id"):
            store.enqueue(again, taken, cap=100)
        # A call id twice in one submission.
        twice = rows(again, 2)
        twice[1] = replace(twice[1], call_id=twice[0].call_id)
        with pytest.raises(QueueError, match="call id"):
            store.enqueue(again, twice, cap=100)
        # A call id that is not 32 lowercase hex characters.
        for bad in ("A" * 32, "a" * 31, "g" * 32):
            odd = rows(again, 1)
            odd[0] = replace(odd[0], call_id=bad)
            with pytest.raises(QueueError, match="call id"):
                store.enqueue(again, odd, cap=100)
        # The same submission twice.
        with pytest.raises(QueueError, match="submission"):
            store.enqueue(sub, rows(sub, 1), cap=100)
        # Nothing of a refused submission was kept, and the first is whole.
        assert store.submission(again.sub_id) is None
        assert [r.call_id for r in store.rows()] == [r.call_id for r in first]

    def test_lease_moves_only_a_queued_row(self) -> None:
        store = self.make()
        _, new = self.admitted(store, 4)
        assert store.lease(new[0].call_id, 7)
        row = self.state(store, new[0].call_id)
        assert (row.state, row.epoch, row.lease_count) == ("leased", 7, 1)
        assert not store.lease(new[0].call_id, 8)
        assert self.state(store, new[0].call_id).epoch == 7
        self.to_state(store, new[1].call_id, "started")
        self.to_state(store, new[2].call_id, "done")
        for call_id in (new[1].call_id, new[2].call_id, secrets.token_hex(16)):
            assert not store.lease(call_id, 9)
        assert self.state(store, new[1].call_id).state == "started"
        assert self.state(store, new[2].call_id).state == "done"

    def test_refuse_queued_leases_and_refuses_only_a_queued_row(self) -> None:
        """The withdraw's one step. A queued row ends refused under the epoch, its lease counted, its
        reason set and its document dropped; any other row, or none, is left as it was."""
        store = self.make()
        _, new = self.admitted(store, 4)
        assert store.refuse_queued(new[0].call_id, 7, "payload_unsealed")
        row = self.state(store, new[0].call_id)
        assert (row.state, row.epoch, row.lease_count, row.wait_reason, row.payload) == \
            ("refused", 7, 1, "payload_unsealed", None)
        self.to_state(store, new[1].call_id, "leased")
        self.to_state(store, new[2].call_id, "started")
        before = store.rows()
        for call_id in (new[0].call_id, new[1].call_id, new[2].call_id, secrets.token_hex(16)):
            assert not store.refuse_queued(call_id, 8, "payload_unsealed")
        assert store.rows() == before
        with pytest.raises(QueueError):
            store.refuse_queued(new[3].call_id, True, "payload_unsealed")  # type: ignore[arg-type]
        assert self.state(store, new[3].call_id).state == "queued"

    def test_a_move_outside_moves_is_refused(self) -> None:
        store = self.make()
        _, new = self.admitted(store, 3)
        queued, leased, started = (r.call_id for r in new)
        self.to_state(store, leased, "leased")
        self.to_state(store, started, "started")
        for call_id, now in ((queued, "queued"), (leased, "leased"), (started, "started")):
            for to in STATES:
                if to == "leased" or to in MOVES.get(now, frozenset()):
                    continue
                assert not store.transition(call_id, to), (now, to)
                assert self.state(store, call_id).state == now
        with pytest.raises(QueueError, match="lease"):
            store.transition(queued, "leased")
        with pytest.raises(QueueError, match="state"):
            store.transition(queued, "lost")
        with pytest.raises(QueueError, match="field"):
            store.transition(leased, "started", target="203.0.113.5")
        assert not store.transition(secrets.token_hex(16), "done")
        # Each move MOVES allows is taken.
        assert store.transition(leased, "queued")
        assert self.state(store, leased).state == "queued"
        assert store.transition(started, "failed", outcome_seq=12, wait_reason=None)
        assert self.state(store, started).outcome_seq == 12

    def test_a_final_state_never_changes(self) -> None:
        store = self.make()
        _, new = self.admitted(store, len(FINAL))
        for row, final in zip(new, sorted(FINAL), strict=True):
            self.to_state(store, row.call_id, final)
            for to in STATES:
                if to != "leased":
                    assert not store.transition(row.call_id, to)
            assert not store.lease(row.call_id, 2)
        assert store.requeue_older(10**6) == []
        assert {r.call_id: r.state for r in store.rows()} == {r.call_id: f for r, f in zip(new, sorted(FINAL), strict=True)}

    def test_a_final_row_keeps_no_payload(self) -> None:
        store = self.make()
        _, new = self.admitted(store, len(FINAL) + 3)
        unfinished = {new[0].call_id: "queued", new[1].call_id: "leased", new[2].call_id: "started"}
        for call_id, state in unfinished.items():
            self.to_state(store, call_id, state)
        for row, final in zip(new[3:], sorted(FINAL), strict=True):
            self.to_state(store, row.call_id, final)
        for row, kept in zip(new, store.rows(), strict=True):
            if kept.call_id in unfinished:
                assert kept.payload == row.payload and kept.state == unfinished[kept.call_id]
            else:
                assert kept.state in FINAL and kept.payload is None

    def test_requeue_older_returns_leased_rows_of_an_older_epoch_and_leaves_started_rows(self) -> None:
        store = self.make()
        _, new = self.admitted(store, 5)
        old_a, old_b, current, started, queued = (r.call_id for r in new)
        assert store.lease(old_a, 1) and store.lease(old_b, 1) and store.lease(current, 2)
        self.to_state(store, started, "started", epoch=1)
        assert store.requeue_older(2) == [old_a, old_b]
        for call_id in (old_a, old_b):
            row = self.state(store, call_id)
            assert (row.state, row.epoch, row.lease_count) == ("queued", None, 1)
            assert row.payload is not None
        assert self.state(store, current).state == "leased"
        assert self.state(store, started).state == "started"
        assert self.state(store, queued).state == "queued"
        assert store.requeue_older(2) == []
        # A row leased again counts its second lease.
        assert store.lease(old_a, 2)
        assert self.state(store, old_a).lease_count == 2

    def test_counts_and_rows_by_engagement_and_state(self) -> None:
        store = self.make()
        assert store.unfinished_engagements() == []
        _, a = self.admitted(store, 4)
        _, b = self.admitted(store, 2, engagement=OTHER)
        self.to_state(store, a[0].call_id, "leased")
        self.to_state(store, a[1].call_id, "done")
        self.to_state(store, b[0].call_id, "refused")
        self.to_state(store, b[1].call_id, "abandoned")
        assert store.counts(ENGAGEMENT) == {**dict.fromkeys(STATES, 0), "queued": 2, "leased": 1, "done": 1}
        assert store.counts(OTHER) == {**dict.fromkeys(STATES, 0), "refused": 1, "abandoned": 1}
        assert store.counts("eng-none") == dict.fromkeys(STATES, 0)
        assert [r.call_id for r in store.rows(engagement=ENGAGEMENT)] == [r.call_id for r in a]
        assert [r.call_id for r in store.rows(states=["queued"])] == [a[2].call_id, a[3].call_id]
        assert [r.call_id for r in store.rows(engagement=OTHER, states=["refused", "abandoned"])] == [r.call_id for r in b]
        assert store.rows(engagement=OTHER, states=["queued"]) == []
        with pytest.raises(QueueError, match="state"):
            store.rows(states=["lost"])
        assert store.unfinished_engagements() == [ENGAGEMENT]
        self.to_state(store, a[2].call_id, "halted")
        self.to_state(store, a[3].call_id, "failed")
        assert store.transition(a[0].call_id, "done")
        assert store.unfinished_engagements() == []

    def test_the_epoch_counts_up_and_an_admit_seq_is_set_once(self) -> None:
        store = self.make()
        assert [store.bump_epoch() for _ in range(3)] == [1, 2, 3]
        sub, _ = self.admitted(store, 1)
        assert store.submission(sub.sub_id).admit_seq is None  # type: ignore[union-attr]
        assert store.admit_seq(sub.sub_id, 41)
        assert not store.admit_seq(sub.sub_id, 42)
        assert not store.admit_seq("no-such-submission", 1)
        assert store.submission(sub.sub_id).admit_seq == 41  # type: ignore[union-attr]

    def test_withdraw_removes_a_submission_whose_admit_entry_is_not_recorded(self) -> None:
        # The commit service takes back a submission whose admit entry could not be written.
        store = self.make()
        keep, kept = self.admitted(store, 2)
        sub = submission()
        assert store.enqueue(sub, rows(sub, 4), cap=6) == 4
        assert store.withdraw(sub.sub_id)
        assert store.submission(sub.sub_id) is None
        assert [r.call_id for r in store.rows()] == [r.call_id for r in kept]
        assert store.counts(ENGAGEMENT)["queued"] == 2
        # The rows it held count against the cap no more.
        again = submission()
        assert store.enqueue(again, rows(again, 4), cap=6) == 4
        # Nothing is taken back once its admit entry is recorded, once a row has left queued, or when it is unknown.
        assert store.admit_seq(keep.sub_id, 7)
        assert not store.withdraw(keep.sub_id)
        assert store.lease(store.rows()[-1].call_id, 1)
        assert not store.withdraw(again.sub_id)
        assert not store.withdraw("no-such-submission")
        assert store.counts(ENGAGEMENT)["queued"] + store.counts(ENGAGEMENT)["leased"] == 6

    def test_wait_names_why_the_queued_rows_of_a_submission_wait(self) -> None:
        # The pump runs one submission at a time, and every other one waits behind it.
        store = self.make()
        sub, new = self.admitted(store, 3)
        other, kept = self.admitted(store, 2)
        self.to_state(store, new[0].call_id, "leased")
        self.to_state(store, new[1].call_id, "done")
        assert store.wait(sub.sub_id, "behind_submission") == 1
        assert [self.state(store, r.call_id).wait_reason for r in new] == [None, None, "behind_submission"]
        assert [self.state(store, r.call_id).wait_reason for r in kept] == [None, None]
        assert store.wait(sub.sub_id, None) == 1
        assert self.state(store, new[2].call_id).wait_reason is None
        assert self.state(store, new[2].call_id).state == "queued"
        assert store.wait("no-such-submission", "behind_submission") == 0
        with pytest.raises(QueueError):
            store.wait(other.sub_id, 7)  # type: ignore[arg-type]

    def test_set_wait_names_a_queued_rows_reason_and_refuses_any_other_row(self) -> None:
        # A deferral the scheduler records names why that one call waits, in its row.
        store = self.make()
        sub, new = self.admitted(store, 3)
        self.to_state(store, new[1].call_id, "leased")
        self.to_state(store, new[2].call_id, "done")
        assert store.set_wait(new[0].call_id, "target_slot_busy") is True
        assert [self.state(store, r.call_id).wait_reason for r in new] == ["target_slot_busy", None, None]
        assert self.state(store, new[0].call_id).state == "queued"
        assert store.set_wait(new[1].call_id, "capacity") is False
        assert store.set_wait(new[2].call_id, "capacity") is False
        assert store.set_wait("no-such-call", "capacity") is False
        assert [self.state(store, r.call_id).wait_reason for r in new[1:]] == [None, None]
        assert store.set_wait(new[0].call_id, None) is True
        assert self.state(store, new[0].call_id).wait_reason is None
        with pytest.raises(QueueError):
            store.set_wait(new[0].call_id, 7)  # type: ignore[arg-type]

    def test_a_new_row_carries_its_class_and_cost_and_keeps_them_through_every_move(self) -> None:
        # Admission sets each row's priority class and expected seconds, and no move changes them.
        store = self.make()
        sub = submission()
        classes = ("P1", "P2", "P3", "P4", "P3", "P4", "P2")
        new = [replace(r, priority_class=c, cost=60 * n) for n, (r, c) in enumerate(zip(rows(sub, len(classes)), classes,
                                                                                     strict=True))]
        assert store.enqueue(sub, new, cap=100) == len(new)
        expected = {r.call_id: (r.priority_class, r.cost) for r in new}

        def kept() -> dict[str, tuple[str, int]]:
            return {r.call_id: (r.priority_class, r.cost) for r in store.rows()}

        assert kept() == expected
        assert [(r.priority_class, r.cost) for r in store.next_queued(sub.sub_id, 3)] == [("P1", 0), ("P2", 60), ("P3", 120)]
        ids = [r.call_id for r in new]
        # Every move a row can take, and the waits and requeues around them.
        assert store.wait(sub.sub_id, "behind_submission") == len(new)
        assert store.lease(ids[0], 1) and store.lease(ids[1], 1) and store.lease(ids[2], 2)
        assert store.transition(ids[0], "queued", wait_reason="target_slot_busy")
        assert store.transition(ids[1], "started") and store.transition(ids[1], "done", outcome_seq=9)
        assert store.lease(ids[3], 1) and store.transition(ids[3], "failed")
        assert store.lease(ids[4], 1) and store.transition(ids[4], "started") and store.transition(ids[4], "halted")
        assert store.lease(ids[5], 1) and store.transition(ids[5], "refused")
        assert store.requeue_older(2) == []
        assert store.requeue_older(3) == [ids[2]]
        assert store.lease(ids[0], 3) and store.transition(ids[0], "abandoned")
        assert kept() == expected
        # No move sets a class or a cost.
        for field, value in (("priority_class", "P1"), ("cost", 0)):
            with pytest.raises(QueueError, match="field"):
                store.transition(ids[6], "queued", **{field: value})
        assert kept() == expected

    def test_a_class_outside_p1_to_p4_is_refused(self) -> None:
        store = self.make()
        for bad in ("P0", "P5", "p2", "", " P3", "P3 ", None, 3):
            sub = submission()
            new = rows(sub, 2)
            new[1] = replace(new[1], priority_class=bad)
            with pytest.raises(QueueError, match="class"):
                store.enqueue(sub, new, cap=100)
            assert store.submission(sub.sub_id) is None
        # A cost is a whole number of seconds, 0 or more.
        for bad in (-1, 1.5, "30", None, True):
            sub = submission()
            new = rows(sub, 1)
            new[0] = replace(new[0], cost=bad)
            with pytest.raises(QueueError, match="cost"):
                store.enqueue(sub, new, cap=100)
        assert store.rows() == []
        # Each of the four classes goes in.
        sub = submission()
        assert store.enqueue(sub, [replace(r, priority_class=c) for r, c in zip(rows(sub, 4), queuestore.PRIORITY_CLASSES,
                                                                                strict=True)], cap=100) == 4

    def test_queued_submissions_are_listed_oldest_first(self) -> None:
        store = self.make()
        assert store.queued_submissions() == []
        first, a = self.admitted(store, 2)
        second, _ = self.admitted(store, 1, engagement=OTHER)
        third, c = self.admitted(store, 1)
        assert store.queued_submissions() == [first.sub_id, second.sub_id, third.sub_id]
        # A submission with no queued row left is not listed, whatever its other rows are doing.
        self.to_state(store, a[0].call_id, "leased")
        self.to_state(store, a[1].call_id, "done")
        self.to_state(store, c[0].call_id, "started")
        assert store.queued_submissions() == [second.sub_id]

    # --- Schema version 3 ----------------------------------------------------------

    def test_a_row_keeps_its_alias_dedup_key_and_expiry_through_every_move(self) -> None:
        # Admission sets each row's target alias, dedup key and approval expiry, and nothing after it changes them.
        store = self.make()
        sub = replace(submission(), ranks_ignored=2)
        expiries = ("2026-11-04T12:00:00Z", None, "2026-12-31T23:59:59Z")
        new = [replace(r, target_alias=secrets.token_hex(32) if n % 3 else None,
                       dedup_key=None if n == 4 else secrets.token_hex(32), approval_expires=expiries[n % 3])
               for n, r in enumerate(rows(sub, 7))]
        assert store.enqueue(sub, new, cap=100) == len(new)
        assert store.submission(sub.sub_id) == sub
        assert store.submission(sub.sub_id).ranks_ignored == 2  # type: ignore[union-attr]
        expected = {r.call_id: (r.target_alias, r.dedup_key, r.approval_expires) for r in new}

        def kept() -> dict[str, tuple[str | None, str | None, str | None]]:
            return {r.call_id: (r.target_alias, r.dedup_key, r.approval_expires) for r in store.rows()}

        assert kept() == expected
        assert [(r.target_alias, r.dedup_key, r.approval_expires) for r in store.next_queued(sub.sub_id, 2)] == \
            [expected[r.call_id] for r in new[:2]]
        ids = [r.call_id for r in new]
        assert store.wait(sub.sub_id, "behind_submission") == len(new)
        assert store.set_wait(ids[6], "target_slot_busy")
        assert store.lease(ids[0], 1) and store.lease(ids[1], 1) and store.lease(ids[2], 2)
        assert store.transition(ids[0], "queued", wait_reason="target_slot_busy")
        assert store.transition(ids[1], "started") and store.transition(ids[1], "done", outcome_seq=9)
        assert store.lease(ids[3], 1) and store.transition(ids[3], "failed")
        assert store.lease(ids[4], 1) and store.transition(ids[4], "started") and store.transition(ids[4], "halted")
        assert store.lease(ids[5], 1) and store.transition(ids[5], "refused")
        assert store.requeue_older(3) == [ids[2]]
        assert store.lease(ids[0], 3) and store.transition(ids[0], "abandoned")
        assert kept() == expected
        # No move sets an alias, a dedup key or an expiry.
        for field in ("target_alias", "dedup_key", "approval_expires"):
            with pytest.raises(QueueError, match="field"):
                store.transition(ids[6], "queued", **{field: None})
        assert kept() == expected
        assert store.submission(sub.sub_id).ranks_ignored == 2  # type: ignore[union-attr]

    def test_a_malformed_alias_dedup_key_or_expiry_is_refused(self) -> None:
        store = self.make()
        hexes = ("A" * 64, "a" * 63, "a" * 65, "g" * 64, "", "a" * 64 + "\n", " " + "a" * 63, 7, b"a" * 64)
        stamps = ("2026-11-04T12:00:00", "2026-11-04 12:00:00Z", "2026-11-04T12:00:00+00:00", "2026-13-04T12:00:00Z",
                  "2026-02-30T12:00:00Z", "2026-11-04T12:00:00.5Z", "2026-11-04t12:00:00z", "2026-11-04T12:00:00Z\n",
                  "٢026-11-04T12:00:00Z", "", 1_700_000_000)
        cases = [*(("target_alias", v, "alias") for v in hexes), *(("dedup_key", v, "dedup") for v in hexes),
                 *(("approval_expires", v, "expir") for v in stamps)]
        for field, bad, words in cases:
            sub = submission()
            new = rows(sub, 2)
            new[1] = replace(new[1], **{field: bad})
            with pytest.raises(QueueError, match=words):
                store.enqueue(sub, new, cap=100)
            assert store.submission(sub.sub_id) is None, (field, bad)
        assert store.rows() == []
        # Unset, or set in form, each goes in.
        sub = submission()
        good = [replace(r, target_alias=a, dedup_key=d, approval_expires=e) for r, (a, d, e) in zip(rows(sub, 2), (
            (None, None, None), ("0123456789abcdef" * 4, "f" * 64, "2026-02-28T00:00:00Z")), strict=True)]
        assert store.enqueue(sub, good, cap=100) == 2

    def test_a_row_whose_call_document_is_not_sealed_is_refused(self) -> None:
        """Failed before its change, as a store took a document in plaintext."""
        store = self.make()
        sealed = queue_rows.document(ENGAGEMENT, "a" * 32, {"idx": 0})
        # The third case is the real prefix with its last (version) byte changed, then the sealed body: it matches
        # the prefix in every byte but the last, so the store refuses it. The fixed byte matters. Splice the body
        # straight onto SEALED_PREFIX[:-1] instead and the byte in that spot is a random nonce byte that one time in
        # 256 is the dropped 0x01, which rebuilds the full prefix, so the store would accept it and the test not raise.
        not_last = bytes([queuestore.SEALED_PREFIX[-1] ^ 0xFF])
        unsealed = (b'{"idx":0}', b"",
                    queuestore.SEALED_PREFIX[:-1] + not_last + sealed[len(queuestore.SEALED_PREFIX):],
                    b"knqp\x01" + sealed[len(queuestore.SEALED_PREFIX):], b"\x00" + sealed)
        for bad in unsealed:
            sub = submission()
            new = rows(sub, 2)
            # Built by hand on purpose, past tests/test_queue_rows.py's check: this is the document a store refuses.
            new[1] = replace(new[1], **{"payload": bad})
            with pytest.raises(QueueError, match="not sealed"):
                store.enqueue(sub, new, cap=100)
            assert store.submission(sub.sub_id) is None, bad
        assert store.rows() == []
        sub = submission()
        assert store.enqueue(sub, rows(sub, 2), cap=100) == 2

    def test_purge_takes_the_engagements_queued_and_final_rows_and_names_the_leased_and_started_ones(self) -> None:
        store = self.make()
        first, a = self.admitted(store, 3 + len(FINAL))
        second, b = self.admitted(store, 2)
        self.to_state(store, a[1].call_id, "leased")
        self.to_state(store, a[2].call_id, "started")
        for row, final in zip(a[3:], sorted(FINAL), strict=True):
            self.to_state(store, row.call_id, final)
        self.to_state(store, b[1].call_id, "started")
        before = {r.call_id: r for r in store.rows()}
        held = [a[1].call_id, a[2].call_id, b[1].call_id]
        # One queued row and every final one of the first submission, and the queued one of the second.
        assert store.purge(ENGAGEMENT) == (1 + len(FINAL) + 1, held)
        assert store.rows() == [before[c] for c in held]
        assert store.submission(first.sub_id) is not None and store.submission(second.sub_id) is not None
        assert store.counts(ENGAGEMENT) == {**dict.fromkeys(STATES, 0), "leased": 1, "started": 2}
        assert store.queued_submissions() == []
        # Run again, it takes nothing more and names the same rows; once one has finished, it takes that one.
        assert store.purge(ENGAGEMENT) == (0, held)
        assert store.transition(a[1].call_id, "done")
        assert store.purge(ENGAGEMENT) == (1, held[1:])
        assert [r.call_id for r in store.rows()] == held[1:]

    def test_purge_older_than_an_epoch_takes_the_leased_and_started_rows_a_dead_knightd_left(self) -> None:
        """Failed before its change: purge took no epoch, so a leased or started row a dead knightd
        left in a closed engagement stayed for good and its close never finished. Given an epoch, purge also takes
        the engagement's leased and started rows of every older one, and names only the rows of that epoch or later."""
        store = self.make()
        sub, a = self.admitted(store, 5)
        other, o = self.admitted(store, 1, engagement=OTHER)
        self.to_state(store, a[0].call_id, "leased", epoch=1)
        self.to_state(store, a[1].call_id, "started", epoch=2)
        self.to_state(store, a[2].call_id, "leased", epoch=3)
        self.to_state(store, a[3].call_id, "started", epoch=3)
        self.to_state(store, o[0].call_id, "leased", epoch=1)
        # The two older rows go with the queued one; the two of epoch 3 stay and are named.
        assert store.purge(ENGAGEMENT, older_than=3) == (3, [a[2].call_id, a[3].call_id])
        assert [r.call_id for r in store.rows(engagement=ENGAGEMENT)] == [a[2].call_id, a[3].call_id]
        assert [(r.call_id, r.state) for r in store.rows(engagement=OTHER)] == [(o[0].call_id, "leased")]
        # Past every epoch taken, nothing is kept and the submission goes with its last row.
        assert store.purge(ENGAGEMENT, older_than=4) == (2, [])
        assert store.rows(engagement=ENGAGEMENT) == []
        assert store.submission(sub.sub_id) is None
        assert store.submission(other.sub_id) == other

    def test_purge_refuses_an_epoch_that_is_not_a_whole_number_and_takes_nothing(self) -> None:
        """An epoch that is not a whole number, a bool, a string or a float, is refused before
        anything is read, so no row goes, the leased and started ones included."""
        store = self.make()
        sub, a = self.admitted(store, 3)
        self.to_state(store, a[0].call_id, "leased", epoch=1)
        self.to_state(store, a[1].call_id, "started", epoch=1)
        before = [(r.call_id, r.state) for r in store.rows()]
        for bad in (True, "3", 1.0):
            with pytest.raises(QueueError, match="is not a whole number"):
                store.purge(ENGAGEMENT, older_than=bad)  # type: ignore[arg-type]
            assert [(r.call_id, r.state) for r in store.rows()] == before
        assert store.submission(sub.sub_id) == sub

    def test_purge_takes_a_submission_left_with_no_row_and_leaves_other_engagements_alone(self) -> None:
        store = self.make()
        gone, _ = self.admitted(store, 3)
        other, o = self.admitted(store, 3, engagement=OTHER)
        self.to_state(store, o[1].call_id, "leased")
        self.to_state(store, o[2].call_id, "done")
        stays, s = self.admitted(store, 2)
        self.to_state(store, s[0].call_id, "leased")
        theirs = store.rows(engagement=OTHER)
        assert store.purge(ENGAGEMENT) == (4, [s[0].call_id])
        assert store.submission(gone.sub_id) is None
        assert store.submission(stays.sub_id) is not None
        assert store.submission(other.sub_id) == other
        assert store.rows(engagement=OTHER) == theirs
        assert store.queued_submissions() == [other.sub_id]
        # The cap counts what is left: the one leased row.
        again = submission()
        assert store.enqueue(again, rows(again, 3), cap=3) is None
        assert store.enqueue(again, rows(again, 2), cap=3) == 2
        # An engagement with no row has nothing to purge.
        assert store.purge("eng-none") == (0, [])
        assert store.rows(engagement=OTHER) == theirs

    def test_unfinished_costs_name_each_unfinished_row_once(self) -> None:
        store = self.make()
        assert store.unfinished_costs() == []
        sub = submission()
        new = [replace(r, target_alias=None if n == 2 else ("a" if n % 2 else "b") * 64, cost=30 * (n + 1))
               for n, r in enumerate(rows(sub, 6))]
        assert store.enqueue(sub, new, cap=100) == 6
        theirs = submission(OTHER)
        more = [replace(r, target_alias="c" * 64, cost=7) for r in rows(theirs, 2)]
        assert store.enqueue(theirs, more, cap=100) == 2
        self.to_state(store, new[1].call_id, "leased")
        self.to_state(store, new[3].call_id, "started")
        self.to_state(store, new[4].call_id, "done")
        self.to_state(store, more[0].call_id, "refused")
        unfinished = [new[0], new[1], new[2], new[3], new[5], more[1]]
        assert store.unfinished_costs() == [(r.engagement, r.target_alias, r.cost) for r in unfinished]
        store.purge(OTHER)
        assert store.unfinished_costs() == [(r.engagement, r.target_alias, r.cost) for r in unfinished[:-1]]
