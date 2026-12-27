"""What a knight-re instance has served: its generation file, its stamp, and the audit chain behind the stamp.

The folder is the test's own (tests/conftest.py `_private_vm_state`), and nothing here reaches a VM or a daemon. Every
test failed before the commit, which adds the module.
"""
import errno
import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from knight import audit, failure, paths, reconcile, vmstamp

GENERATION, OTHER = "a1" * 32, "b2" * 32
DAEMON, NEW_DAEMON = "re-1", "re-2"
RECREATE = "recreate it with sandbox/vm/knight-re.sh delete, create, build and start"


@pytest.fixture
def state(tmp_path, monkeypatch) -> Path:
    """The VM script's folder as sandbox/vm/knight-re.sh makes it, open to read and closed to write for others, and a LIMA_HOME."""
    (tmp_path / "vms").mkdir()
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "vms"))
    folder = paths.vm_state()
    folder.mkdir(parents=True)
    folder.chmod(0o755)
    return folder


def write(path: Path, data: bytes, mode: int = 0o600) -> Path:
    path.write_bytes(data)
    path.chmod(mode)
    return path


def held(state: Path, generation: str = GENERATION) -> dict:
    return json.loads((state / f"served.{generation}.json").read_text())


# --- the generation file ------------------------------------------------------------------------------------------


def test_the_generation_is_read_from_the_file_the_script_writes(state, tmp_path):
    # The key as sandbox/vm/knight-re.sh works it out: SHA-256 of the instance's path, its first 16 digits.
    key = hashlib.sha256(str((tmp_path / "vms").resolve() / "knight-re").encode()).hexdigest()[:16]
    assert vmstamp.generation_path() == state / f"generation.{key}"
    write(state / f"generation.{key}", GENERATION.encode() + b"\n")
    assert vmstamp.read_generation() == GENERATION


def test_a_lima_home_reached_through_a_link_names_the_same_file(state, tmp_path, monkeypatch):
    # The script resolves LIMA_HOME (pwd -P) before it makes the key, so a reader that did not would find no file.
    direct = vmstamp.generation_path()
    (tmp_path / "link").symlink_to(tmp_path / "vms")
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "link"))
    assert vmstamp.generation_path() == direct


def test_no_generation_file_refuses(state):
    with pytest.raises(vmstamp.VmStampError) as refused:
        vmstamp.read_generation()
    assert str(refused.value) == (f"knight-re has no generation file {vmstamp.generation_path()}, so what the VM has served is unknown: "
                                  f"sandbox/vm/knight-re.sh create writes one for each VM it makes; {RECREATE}")


def test_a_lima_home_that_is_not_there_refuses_as_unreadable(state, tmp_path, monkeypatch):
    monkeypatch.setenv("LIMA_HOME", str(tmp_path / "closed volume"))
    with pytest.raises(vmstamp.VmStampError, match="knight-re's generation file cannot be read, so what the VM has served is unknown: "):
        vmstamp.read_generation()


BAD_GENERATIONS = {
    "empty": (b"", "it does not hold 64 hex digits and a line feed"),
    "no line feed": (GENERATION.encode(), "it does not hold 64 hex digits and a line feed"),
    "65 digits": (b"a" * 65, "it does not hold 64 hex digits and a line feed"),
    "upper case": (GENERATION.upper().encode() + b"\n", "it does not hold 64 hex digits and a line feed"),
    "not ascii": (b"\xff" * 64 + b"\n", "'ascii' codec can't decode byte"),
    "a second line": (GENERATION.encode() + b"\nx", "it is over 65 bytes"),
}


@pytest.mark.parametrize("case", BAD_GENERATIONS)
def test_a_generation_file_that_holds_anything_else_refuses(state, case):
    data, why = BAD_GENERATIONS[case]
    path = write(vmstamp.generation_path(), data)
    with pytest.raises(vmstamp.VmStampError) as refused:
        vmstamp.read_generation()
    said = str(refused.value)
    assert said.startswith(f"knight-re's generation file {path} cannot be read, so what the VM has served is unknown: {why}"), said
    assert said.endswith(f"; {RECREATE}")


def _place(path: Path, kind: str, data: bytes) -> str:
    """Put `kind` at `path` where a good file holding `data` would pass, and give the words it is refused in."""
    good = path.with_name("elsewhere")
    if kind == "a link":
        write(good, data)
        path.symlink_to(good)
        return os.strerror(errno.ELOOP)
    if kind == "a pipe":
        os.mkfifo(path, 0o600)
        return "it is not a regular file"
    if kind == "a folder":
        path.mkdir(0o700)
        return "it is not a regular file"
    if kind == "readable by others":
        write(path, data, 0o640)
        return f"it is not owner-only and owned by user {os.geteuid()}"
    write(path, data)
    path.parent.chmod(0o775)
    return "others may write its folder"


KINDS = ["a link", "a pipe", "a folder", "readable by others", "a folder others may write"]


@pytest.mark.parametrize("kind", KINDS)
def test_a_generation_file_that_is_not_the_operators_own_plain_file_refuses(state, kind):
    why = _place(vmstamp.generation_path(), kind, GENERATION.encode() + b"\n")
    with pytest.raises(vmstamp.VmStampError) as refused:
        vmstamp.read_generation()
    assert why in str(refused.value), refused.value


# --- the stamp --------------------------------------------------------------------------------------------------------


def test_the_first_call_binds_the_generation_and_its_engagements_next_call_runs(state):
    assert vmstamp.refusal(GENERATION, DAEMON, "lab-001") is None and vmstamp.read_stamp(GENERATION) is None
    assert vmstamp.bind(GENERATION, DAEMON, "lab-001") is None
    path = state / f"served.{GENERATION}.json"
    assert held(state) == {"generation": GENERATION, "daemon_id": DAEMON, "engagement": "lab-001", "spent": None}
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    before = path.read_bytes()
    assert vmstamp.refusal(GENERATION, DAEMON, "lab-001") is None
    assert vmstamp.bind(GENERATION, DAEMON, "lab-001") is None and path.read_bytes() == before


def test_another_engagement_is_refused_on_a_generation_and_runs_on_the_next(state):
    assert vmstamp.bind(GENERATION, DAEMON, "lab-001") is None
    said = f"knight-re served engagement lab-001; {RECREATE} before engagement lab-002"
    assert vmstamp.refusal(GENERATION, DAEMON, "lab-002") == said
    # Two engagements that both found no stamp race to bind: the loser reads the winner's.
    assert vmstamp.bind(GENERATION, DAEMON, "lab-002") == (said, failure.POLICY)
    assert held(state)["engagement"] == "lab-001"
    assert vmstamp.refusal(OTHER, DAEMON, "lab-002") is None and vmstamp.bind(OTHER, DAEMON, "lab-002") is None


def test_a_new_daemon_id_under_a_spent_generation_is_refused(state):
    # The reason the generation exists: under knight-net's rule a new id reads as a new VM.
    assert vmstamp.bind(GENERATION, DAEMON, "lab-001") is None
    assert vmstamp.mark_spent(GENERATION, DAEMON, "lab-001", "a reason") is None
    said = f"knight-re is marked for recreate: a reason; {RECREATE} before its next call"
    for daemon_id in (DAEMON, NEW_DAEMON):
        for engagement in ("lab-001", "lab-002"):
            assert vmstamp.refusal(GENERATION, daemon_id, engagement) == said


def test_a_new_daemon_id_under_an_unspent_generation_is_refused_as_a_changed_guest(state):
    assert vmstamp.bind(GENERATION, DAEMON, "lab-001") is None
    said = (f"knight-re's daemon says it is {NEW_DAEMON}, and it said {DAEMON} when this VM was first used, so the guest changed under "
            f"Knight; {RECREATE} before its next call")
    assert vmstamp.refusal(GENERATION, NEW_DAEMON, "lab-001") == said
    assert vmstamp.bind(GENERATION, NEW_DAEMON, "lab-001") == (said, failure.POLICY)


def test_the_first_reason_a_generation_was_spent_for_stays(state):
    assert vmstamp.bind(GENERATION, DAEMON, "lab-001") is None
    assert vmstamp.mark_spent(GENERATION, NEW_DAEMON, "lab-002", "first") is None
    assert vmstamp.mark_spent(GENERATION, DAEMON, "lab-001", "second") is None
    # The mark keeps the engagement and the daemon id the stamp named, whoever marks it.
    assert held(state) == {"generation": GENERATION, "daemon_id": DAEMON, "engagement": "lab-001", "spent": "first"}


def test_a_generation_no_call_bound_can_be_marked_spent(state):
    assert vmstamp.mark_spent(GENERATION, DAEMON, "lab-001", "a reason") is None
    assert held(state) == {"generation": GENERATION, "daemon_id": DAEMON, "engagement": "lab-001", "spent": "a reason"}


GOOD = {"generation": GENERATION, "daemon_id": DAEMON, "engagement": "lab-001", "spent": None}
SHAPE = "it does not hold daemon_id, engagement, generation, spent for this generation, each of its kind"
BAD_STAMPS = {
    "not json": (b"{", "Expecting property name"),
    "a list": (b"[]", SHAPE),
    "a key too few": (json.dumps({k: v for k, v in GOOD.items() if k != "spent"}).encode(), SHAPE),
    "a key too many": (json.dumps({**GOOD, "x": 1}).encode(), SHAPE),
    "another generation": (json.dumps({**GOOD, "generation": OTHER}).encode(), SHAPE),
    "a daemon id Docker would not give": (json.dumps({**GOOD, "daemon_id": "a b"}).encode(), SHAPE),
    "an engagement that is no id": (json.dumps({**GOOD, "engagement": "../x"}).encode(), SHAPE),
    "an empty reason": (json.dumps({**GOOD, "spent": ""}).encode(), SHAPE),
    "spent as true": (json.dumps({**GOOD, "spent": True}).encode(), SHAPE),
    "too large": (json.dumps({**GOOD, "spent": "x" * vmstamp.STAMP_MAX}).encode(), f"it is over {vmstamp.STAMP_MAX} bytes"),
}


@pytest.mark.parametrize("case", BAD_STAMPS)
def test_a_stamp_that_cannot_be_read_whole_refuses_every_call_and_a_mark_replaces_it(state, case):
    data, why = BAD_STAMPS[case]
    path = write(state / f"served.{GENERATION}.json", data)
    head = f"knight-re's stamp {path} cannot be read, so which engagement the VM served is unknown: {why}"
    said = vmstamp.refusal(GENERATION, DAEMON, "lab-001")
    assert said is not None and said.startswith(head) and said.endswith(f"; {RECREATE}"), said
    assert vmstamp.bind(GENERATION, DAEMON, "lab-001") == (said, failure.POLICY) and path.read_bytes() == data
    # A mark leaves a stamp that refuses at least as much.
    assert vmstamp.mark_spent(GENERATION, DAEMON, "lab-001", "a reason") is None
    assert held(state) == {**GOOD, "spent": "a reason"}


@pytest.mark.parametrize("kind", KINDS)
def test_a_stamp_that_is_not_the_operators_own_plain_file_refuses(state, kind):
    why = _place(state / f"served.{GENERATION}.json", kind, json.dumps(GOOD).encode())
    said = vmstamp.refusal(GENERATION, DAEMON, "lab-001")
    assert said is not None and why in said, said


@pytest.mark.parametrize("bad", ["", "a1", GENERATION.upper(), GENERATION + "\n", "../" + "a" * 61])
def test_a_generation_the_script_does_not_write_names_no_stamp(state, bad):
    assert "the generation is not 64 hex digits" in str(vmstamp.refusal(bad, DAEMON, "lab-001"))
    refused = vmstamp.bind(bad, DAEMON, "lab-001")
    assert refused is not None and refused[1] == failure.INFRA_FATAL and "the generation is not 64 hex digits" in refused[0]
    assert "the generation is not 64 hex digits" in str(vmstamp.mark_spent(bad, DAEMON, "lab-001", "a reason"))
    assert list(state.iterdir()) == []


@pytest.mark.parametrize("daemon_id, engagement, why", [("a b", "lab-001", "the daemon id is not one Docker gives"),
                                                        (DAEMON, "../x", "the engagement id is not one Knight takes")])
def test_a_stamp_nothing_could_read_back_is_never_written(state, daemon_id, engagement, why):
    refused = vmstamp.bind(GENERATION, daemon_id, engagement)
    assert refused is not None and refused[1] == failure.INFRA_FATAL and why in refused[0]
    assert why in str(vmstamp.mark_spent(GENERATION, daemon_id, engagement, "a reason"))
    assert list(state.iterdir()) == []


def test_a_stamp_that_cannot_be_written_refuses_as_knights_own_state(state, monkeypatch):
    def full(path, data):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(paths, "write_private", full)
    monkeypatch.setattr(paths, "replace_private", full)
    refused = vmstamp.bind(GENERATION, DAEMON, "lab-001")
    assert refused == (f"knight-re's stamp cannot be written, so the VM cannot be bound to engagement lab-001: [Errno {errno.ENOSPC}] "
                       f"No space left on device; {RECREATE}", failure.INFRA_FATAL)
    assert vmstamp.mark_spent(GENERATION, DAEMON, "lab-001", "a reason") == (
        f"knight-re could not be marked for recreate: [Errno {errno.ENOSPC}] No space left on device; {RECREATE} before its next call")


def test_the_stamp_is_kept_beside_the_generation_whatever_knight_home_names(state, tmp_path, monkeypatch):
    # Two Knight homes on one machine share the VM, so what one home's engagement did there refuses the other's.
    assert vmstamp.bind(GENERATION, DAEMON, "lab-001") is None
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "another home"))
    assert "served engagement lab-001" in str(vmstamp.refusal(GENERATION, DAEMON, "lab-002"))
    assert not (tmp_path / "another home").exists()


# --- the audit chain, the second means ----------------------------------------------------------------------------------

RE = {"name": "knight-re", "host": "unix:///knight-test/re.sock", "id": DAEMON, "generation": GENERATION}
LANES = {"name": "desktop-linux", "host": "unix:///knight-test/desktop.sock", "id": "lanes-1"}


def never(engagement: str, call_id: object) -> bool:
    return False


def chain(monkeypatch, *entries: tuple[str, dict]) -> None:
    rows = [{"seq": seq, "kind": kind, "data": data} for seq, (kind, data) in enumerate(entries, start=1)]
    monkeypatch.setattr(audit, "entries", lambda engagement: rows)


def started(daemon: dict = RE, call_id: str = "c1") -> tuple[str, dict]:
    return audit.CALL_STARTED, {"call_id": call_id, "daemon": daemon}


def ended(start: int | None = 1, daemon: dict = RE, **data) -> tuple[str, dict]:
    return "call", {"status": "done", "daemon": daemon, "start_entry": start, **data}


def test_a_chain_of_finished_calls_and_of_other_daemons_calls_refuses_nothing(monkeypatch):
    chain(monkeypatch, started(), ended(), started(LANES), ended(3, LANES, unstopped=True), started(LANES), ("halt", {"daemon": RE}))
    assert vmstamp.chain_refusal(GENERATION, "lab-001", never) is None
    chain(monkeypatch)
    assert vmstamp.chain_refusal(GENERATION, "lab-001", never) is None


SPENT = {
    "unstopped": ({"unstopped": True}, "a call on it whose container may still stand", "a call of engagement lab-001 may still run on it"),
    "exploit": ({"vm_spent": "exploit"}, "an exploit class call on it", "an exploit class call of engagement lab-001 ran on it"),
    "a word of a later Knight": ({"vm_spent": "melted"}, "a call that spent it", "a call of engagement lab-001 may still run on it"),
}


@pytest.mark.parametrize("case", SPENT)
def test_a_call_that_spent_the_generation_refuses_when_its_mark_could_not_be_written(state, monkeypatch, case):
    data, said, mark = SPENT[case]

    def full(path, data):
        raise OSError(errno.ENOSPC, "No space left on device")

    assert vmstamp.bind(GENERATION, DAEMON, "lab-001") is None
    with monkeypatch.context() as m:
        m.setattr(paths, "replace_private", full)
        assert vmstamp.mark_spent(GENERATION, DAEMON, "lab-001", mark) is not None
    # The stamp alone lets the next call run, so the chain is what refuses it, and gives the mark to try again.
    assert vmstamp.refusal(GENERATION, DAEMON, "lab-001") is None
    chain(monkeypatch, started(), ended(**data))
    assert vmstamp.chain_refusal(GENERATION, "lab-001", never) == (
        f"knight-re takes no further call: audit chain entry 2 records {said}; {RECREATE} before its next call", failure.POLICY, mark)
    # A recreated VM is another generation.
    assert vmstamp.chain_refusal(OTHER, "lab-001", never) is None


@pytest.mark.parametrize("answer", [None, "abandoned"])
def test_a_start_whose_outcome_was_never_written_refuses_unless_its_process_lives(monkeypatch, answer):
    # knight reconcile's entry for an abandoned call says only that the outcome is unknown, so it answers nothing.
    rows = [started()] + ([ended(1, status=reconcile.ABANDONED)] if answer else [])
    chain(monkeypatch, *rows)
    assert vmstamp.chain_refusal(GENERATION, "lab-001", never) == (
        f"knight-re takes no further call: audit chain entry 1 records the start of a call on it whose outcome was never written, so its "
        f"container may still stand; {RECREATE} before its next call", failure.POLICY, "a call of engagement lab-001 may still run on it")
    asked = []
    assert vmstamp.chain_refusal(GENERATION, "lab-001", lambda *a: asked.append(a) or True) is None
    assert asked == [("lab-001", "c1")]


def test_a_call_that_ends_while_its_lease_is_asked_refuses_nothing(monkeypatch):
    def ends(engagement: str, call_id: object) -> bool:
        chain(monkeypatch, started(), ended())
        return False

    chain(monkeypatch, started())
    assert vmstamp.chain_refusal(GENERATION, "lab-001", ends) is None


@pytest.mark.parametrize("case", SPENT)
def test_a_call_that_spends_the_vm_while_its_lease_is_asked_refuses(monkeypatch, case):
    # The second read looks at the outcomes too, and not at the starts alone.
    data, said, mark = SPENT[case]

    def ends(engagement: str, call_id: object) -> bool:
        chain(monkeypatch, started(), ended(**data))
        return False

    chain(monkeypatch, started())
    assert vmstamp.chain_refusal(GENERATION, "lab-001", ends) == (
        f"knight-re takes no further call: audit chain entry 2 records {said}; {RECREATE} before its next call", failure.POLICY, mark)


@pytest.mark.parametrize("rows, seq", [([started(), ended(unstopped=True)], 2), ([started()], 1)], ids=["a call", "a start"])
def test_an_entry_on_knight_re_that_names_no_generation_refuses_with_no_mark(monkeypatch, rows, seq):
    bare = {k: v for k, v in RE.items() if k != "generation"}
    chain(monkeypatch, *[(kind, {**data, "daemon": bare}) for kind, data in rows])
    refused = vmstamp.chain_refusal(GENERATION, "lab-001", never)
    assert refused is not None and refused[1:] == (failure.POLICY, None)
    assert refused[0].startswith(f"knight-re takes no call of engagement lab-001: audit chain entry {seq} records ")
    assert refused[0].endswith("and it names no generation, so Knight cannot tell whether it was this VM")


@pytest.mark.parametrize("reads", [1, 2])
def test_a_chain_that_cannot_be_read_refuses_in_its_own_class(monkeypatch, reads):
    # The first read, and the second one made for a start whose lease was free.
    count = []

    def entries(engagement):
        count.append(engagement)
        if len(count) == reads:
            raise audit.LockTimeout("the chain's lock stayed held")
        return [{"seq": 1, "kind": audit.CALL_STARTED, "data": {"call_id": "c1", "daemon": RE}}]

    monkeypatch.setattr(audit, "entries", entries)
    refused = vmstamp.chain_refusal(GENERATION, "lab-001", never)
    assert refused == ("the audit chain of engagement lab-001 cannot be read and verified, so whether a call may still run on knight-re cannot "
                       "be checked, and no call runs on it: the chain's lock stayed held", failure.INFRA_TRANSIENT, None)
    assert len(count) == reads


def rows_of(*entries: tuple[str, dict]) -> list[dict]:
    return [{"seq": seq, "kind": kind, "data": data} for seq, (kind, data) in enumerate(entries, start=1)]


def test_the_commits_check_refuses_a_start_reconcile_abandoned_after_the_first_check(monkeypatch):
    # The first check found the start's lease held, by knight reconcile, and let the call through.
    chain(monkeypatch, started())
    assert vmstamp.chain_refusal(GENERATION, "lab-001", lambda *a: True) is None
    settled = rows_of(started(), ended(1, status=reconcile.ABANDONED))
    assert vmstamp.commit_refusal(settled, GENERATION, "lab-001") == (
        f"knight-re takes no further call: audit chain entry 1 records the start of a call on it whose outcome was never written, so its "
        f"container may still stand; {RECREATE} before its next call", failure.POLICY)
    # A recreated VM is another generation.
    assert vmstamp.commit_refusal(settled, OTHER, "lab-001") is None


@pytest.mark.parametrize("case", SPENT)
def test_the_commits_check_refuses_a_call_that_spent_the_generation(case):
    data, said, _ = SPENT[case]
    assert vmstamp.commit_refusal(rows_of(started(), ended(**data)), GENERATION, "lab-001") == (
        f"knight-re takes no further call: audit chain entry 2 records {said}; {RECREATE} before its next call", failure.POLICY)


def test_the_commits_check_leaves_finished_live_and_other_daemons_calls_alone():
    # A start no entry names may be a live call's, which only its lease can say; an abandoned one that ended after all
    # is answered.
    for entries in ([], [started(), ended()], [started()], [started(LANES), ended(1, LANES, status=reconcile.ABANDONED)],
                    [started(), ended(1, status=reconcile.ABANDONED), ended(1)]):
        assert vmstamp.commit_refusal(rows_of(*entries), GENERATION, "lab-001") is None, entries


# --- one call on knight-re at a time --------------------
# A call on a binary has no address, so no address slot holds two apart; two Ghidra calls could ask 7 GiB of the VM's 5.

def test_an_open_start_on_knight_re_holds_the_vm_until_its_outcome_reconcile_or_a_halt_frees_it():
    # A start no outcome names holds the VM, whether its process lives or not: a live one runs, and a dead one's
    # container may still stand until knight reconcile settles it.
    assert vmstamp.holders(rows_of(started()), GENERATION) == [1]
    reached = ("halt", {"daemons": [{"host": RE["host"], "id": DAEMON, "reached": True}]})
    for after in (ended(), ended(status=reconcile.ABANDONED), reached):
        assert vmstamp.holders(rows_of(started(), after), GENERATION) == [], after
    # An outcome that says a container may still run frees nothing, and nor does a halt that did not reach the VM.
    missed = ("halt", {"daemons": [{"host": RE["host"], "id": DAEMON, "reached": False}]})
    for after in (ended(status=reconcile.ABANDONED, unstopped=True), missed):
        assert vmstamp.holders(rows_of(started(), after), GENERATION) == [1], after


def test_a_start_holds_only_the_vm_it_ran_on_and_one_that_names_none_holds_any():
    # Another generation is a VM made again, which a start on the old one, maybe never closed, does not hold; a start
    # on another daemon is no call on knight-re. A start on knight-re that names no generation cannot be told from one
    # on this VM, so it holds every one (fail closed).
    nameless = {key: value for key, value in RE.items() if key != vmstamp.GENERATION_KEY}
    entries = rows_of(started(), started(LANES, "c2"), started(nameless, "c3"), started(dict(RE), "c4"), ended(4))
    assert vmstamp.holders(entries, GENERATION) == [1, 3]
    assert vmstamp.holders(entries, OTHER) == [3]
    assert vmstamp.holders([], GENERATION) == []


def test_the_refusal_names_each_call_that_holds_knight_re_and_what_frees_it():
    assert vmstamp.busy([4]) == (
        "the call at audit chain entry 4 holds knight-re, and calls on knight-re run one at a time, since two could ask more"
        " memory than the VM has; this call may start once that call's outcome says its containers are gone, or knight"
        " reconcile or knight halt releases it")
    assert vmstamp.busy([4, 9, 12]).startswith("the calls at audit chain entries 4, 9 and 12 hold knight-re, ")
    assert "once those calls' outcomes say their containers are gone" in vmstamp.busy([4, 9])
