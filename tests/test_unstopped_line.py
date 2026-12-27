"""K-unstopped-line: a call whose daemon did not confirm its containers were removed says so on the terminal.

On main eb1e88a5, `knight run --call` printed `done`, exit 0, and nothing more for a finished tool whose guard's
removal stalled: the cause was only in the run record's `cleanup` field, the chain entry, and section 9 of the report.
A later call on the same daemon said nothing of the earlier call's guard either. Both now print fixed lines (the
cleanup text cleaned through t()), and neither changes a call's status, exit, reasons or record.
"""

import json

import pytest
import yaml
from opabin import needs_opa

import fakebackend
import sealed
from knight import audit, cli, dispatch, osint, run, scope
from test_run import EXAMPLE, NMAP_XML, RM_STALLED, SCAN, home  # noqa: F401 - fixture

SECOND = "dvwa.lab.test"
FINISHED = "the call finished, but its daemon did not confirm its containers were removed: "
MAY_RUN = "a container of this call may still run; once this command has ended, knight reconcile lab-001 removes it"
EARLIER = "an earlier call at audit chain entry {seq} left a container on this call's daemon whose removal was not confirmed"
# Why the run's own confirm (reconcile.settle_own) finds the call's container still listed: the tests of
# the held path set it, so their call's start stays open as one whose containers the daemon still lists.
STILL_LISTED = "docker ps still lists it"
RELEASED = ("the run then checked again and its daemon lists none of this call's containers, so audit chain entry {seq} released "
            "the call's address and claim")


@pytest.fixture
def two_targets(tmp_path):
    path = tmp_path / "lab2.yaml"
    doc = yaml.safe_load(EXAMPLE.read_text())
    doc["scope"]["targets"] = ["juice-shop.lab.test", SECOND]
    path.write_text(yaml.safe_dump(doc))
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return path, public


def _stalls(fake, why=RM_STALLED):
    def scan(_r):
        # The name lookup's guard went; the tool's guard sticks.
        fake.remove_fails = why
        return NMAP_XML

    return scan


def _run(tmp_path, scope_path, public, call, capsys):
    call_file = tmp_path / f"call-{call['run_id']}-{call['target']}.json"
    call_file.write_text(json.dumps(call))
    capsys.readouterr()
    code = cli.main(["run", "--scope", str(scope_path), "--pub", str(public), "--call", str(call_file)])
    out, err = capsys.readouterr()
    return code, out, err


def _calls():
    return [e for e in audit.read("lab-001") if e["kind"] == "call"]


@needs_opa
def test_a_done_call_whose_guard_removal_stalled_says_so_beneath_done(tmp_path, home, monkeypatch, capsys, two_targets):
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2", SECOND: "172.18.0.3"}))
    fake.answers = {"nmap.service_scan": _stalls(fake)}
    fake.kill_call_fails = STILL_LISTED
    code, out, err = _run(tmp_path, *two_targets, dict(SCAN), capsys)
    (tool,) = fake.tools
    # OOM-FC: the holder's removal stalls too, and its cleanup folds in before the guard's (both_left in Docker._run).
    why = f"holder {tool.holder_box.name} may not have been removed: {RM_STALLED}; egress guard {tool.guard_box.name} may not have been removed: {RM_STALLED}"
    lines = out.splitlines()
    assert code == 0 and lines[0] == "done" and err == "", out + err
    assert lines[1] == f"  - {FINISHED}{why}", out
    # A call never names itself as an earlier call.
    assert "earlier call" not in out, out
    assert lines[2].startswith(f"  - {MAY_RUN}") and "knight halt lab-001 --reason 'a call may still run'" in lines[2], out
    # The record and the chain entry are what they were: done, unstopped, the cleanup text, and no reason added.
    record = json.loads(sealed.text(out.split("record: ", 1)[1].strip()))
    assert record["status"] == "done" and record["unstopped"] is True and record["cleanup"] == why and record["reasons"] == []
    entry = _calls()[-1]["data"]
    assert entry["status"] == "done" and entry["unstopped"] is True and entry["cleanup"] == why and entry["reasons"] == []


@needs_opa
def test_a_done_call_whose_run_then_confirmed_its_containers_gone_says_its_address_is_free(tmp_path, home, monkeypatch, capsys, two_targets):
    # The run confirms once more before it ends (reconcile.settle_own), so a removal that only
    # passed its bound is released by the call's own run. The first line still says what the outcome recorded; the
    # second says the release, never that a container may still run or that knight reconcile is needed.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2", SECOND: "172.18.0.3"}))
    fake.answers = {"nmap.service_scan": _stalls(fake)}
    code, out, err = _run(tmp_path, *two_targets, dict(SCAN), capsys)
    (release,) = [e for e in audit.read("lab-001") if e["kind"] == audit.SLOT_RELEASE]
    lines = out.splitlines()
    assert code == 0 and lines[0] == "done" and err == "", out + err
    assert lines[1].startswith(f"  - {FINISHED}"), out
    assert lines[2] == f"  - {RELEASED.format(seq=release['seq'])}", out
    assert MAY_RUN not in out and "knight halt" not in out, out


@needs_opa
def test_a_failed_call_whose_kill_its_run_then_confirmed_says_its_address_is_free(tmp_path, home, monkeypatch, capsys, two_targets):
    # A timeout kill the daemon did not confirm leaves no cleanup text, only the reason that its
    # container may still run, and the release line sat behind the cleanup text, so a run that then confirmed the
    # container gone and released its start said nothing of it. The release line stands on its own.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2", SECOND: "172.18.0.3"}))
    fake.answers = {"nmap.service_scan": lambda _r: NMAP_XML}
    fake.hang = lambda r: not r.resolving
    fake.kill_fails = "docker kill did not finish in 10 seconds, and docker ps still lists it"
    code, out, err = _run(tmp_path, *two_targets, dict(SCAN), capsys)
    (release,) = [e for e in audit.read("lab-001") if e["kind"] == audit.SLOT_RELEASE]
    entry = _calls()[-1]["data"]
    assert entry["status"] == "failed" and entry["unstopped"] is True and "cleanup" not in entry
    lines = out.splitlines()
    assert code == 1 and lines[0] == "failed" and err == "", out + err
    assert f"  - {RELEASED.format(seq=release['seq'])}" in lines, out
    assert FINISHED not in out and MAY_RUN not in out, out


@needs_opa
def test_a_later_call_on_the_same_daemon_names_the_earlier_calls_open_start(tmp_path, home, monkeypatch, capsys, two_targets):
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2", SECOND: "172.18.0.3"}))
    fake.answers = {"nmap.service_scan": _stalls(fake)}
    fake.kill_call_fails = STILL_LISTED
    _run(tmp_path, *two_targets, dict(SCAN), capsys)
    first = _calls()[-1]
    assert first["data"]["unstopped"] is True and first["data"]["start_entry"] in {e["seq"] for e in audit.open_starts(audit.read("lab-001"))}
    fake.remove_fails = None
    fake.answers = {"nmap.service_scan": lambda _r: NMAP_XML}
    code, out, _err = _run(tmp_path, *two_targets, dict(SCAN, run_id="r2", target=SECOND), capsys)
    later = _calls()[-1]["data"]
    assert later["daemon"]["id"] == first["data"]["daemon"]["id"]
    named = [line for line in out.splitlines() if EARLIER.format(seq=first["seq"]) in line]
    assert len(named) == 1 and "knight reconcile lab-001" in named[0] and "knight halt lab-001" in named[0], out
    # Information only: the later call's status, exit, reasons and record are its own.
    assert out.splitlines()[0] == later["status"] and code == {"done": 0}.get(later["status"], 1)
    assert not any(EARLIER.split(" {seq}")[0] in r for r in later["reasons"])
    record = json.loads(sealed.text(out.split("record: ", 1)[1].strip()))
    assert not any("earlier call" in r for r in record["reasons"])


@needs_opa
def test_a_clean_call_prints_no_cleanup_line_and_nor_does_the_call_after_it(tmp_path, home, monkeypatch, capsys, two_targets):
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2", SECOND: "172.18.0.3"}))
    fake.answers = {"nmap.service_scan": lambda _r: NMAP_XML}
    for call in (dict(SCAN), dict(SCAN, run_id="r2")):
        code, out, _err = _run(tmp_path, *two_targets, call, capsys)
        assert code == 0 and out.splitlines()[0] == "done", out
        assert FINISHED not in out and "earlier call" not in out and "may still run" not in out, out


@needs_opa
def test_the_cleanup_text_reaches_the_terminal_cleaned(tmp_path, home, monkeypatch, capsys, two_targets):
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2", SECOND: "172.18.0.3"}))
    fake.answers = {"nmap.service_scan": _stalls(fake, "docker rm said \x1b[2J\x1b]0;owned\x07 nothing")}
    code, out, _err = _run(tmp_path, *two_targets, dict(SCAN), capsys)
    assert code == 0 and FINISHED in out, out
    assert "\x1b" not in out and "\x07" not in out, repr(out)


# --- What the first four tests did not hold ----------------------------

SECOND_XML = NMAP_XML.replace(b"172.18.0.2", b"172.18.0.3")
# The keys of a stalled call's run record and of its chain entry's data, as main writes them: this branch adds a
# terminal line and must add no key to either. Read from main eb1e88a5 running this same stalled call
# (knight.__file__ a worktree at eb1e88a5); The Joust adds attack_ids and
# source_address to both. What a call says of how much of it got an answer adds extraports and requests to the record.
RECORD_KEYS = {"approval_basis", "argv", "assets", "attack_ids", "call", "call_id", "cleanup", "daemon", "egress", "evidence_sha256",
               "exec_sha256", "exit_code", "extraports", "guard_image_id", "image", "image_id", "members", "output", "pages", "parser",
               "parser_sandbox", "plan", "profile_id", "reasons", "requests", "resolve", "resolve_image", "resolve_image_id",
               "runtime", "seconds", "source_address", "start_entry", "status", "time", "unstopped"}
ENTRY_KEYS = {"approval_basis", "args_sha256", "attack_ids", "call_id", "claim_refused", "cleanup", "daemon", "decoy",
              "evidence_sha256", "lane", "lane_stopped", "plan", "profile", "reasons", "record", "record_sha256",
              "resolved_address", "rootful_override", "run_id", "run_stopped", "source_address", "start_entry", "status", "target", "tool",
              "unstopped"}


def _stalled_then(tmp_path, monkeypatch, capsys, two_targets, between=None, daemon=None):
    """A first call whose guard's removal stalls, then a second call on SECOND that finishes done; `between` runs
    between the two, and `daemon` gives the second call's daemon another id. Returns the first call's entry and the
    second call's exit code, output and entry."""
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2", SECOND: "172.18.0.3"}))
    fake.answers = {"nmap.service_scan": _stalls(fake)}
    fake.kill_call_fails = STILL_LISTED
    _run(tmp_path, *two_targets, dict(SCAN), capsys)
    first = _calls()[-1]
    if between is not None:
        between(first)
    if daemon is not None:
        fake.daemon_id = daemon
    fake.remove_fails = None
    fake.answers = {"nmap.service_scan": lambda _r: SECOND_XML}
    code, out, _err = _run(tmp_path, *two_targets, dict(SCAN, run_id="r2", target=SECOND), capsys)
    return first, code, out, _calls()[-1]["data"]


@needs_opa
def test_a_done_later_call_names_the_earlier_one_and_still_exits_0(tmp_path, home, monkeypatch, capsys, two_targets):
    # Information only, shown on a call that finished done: the line changes neither its status nor its exit.
    first, code, out, later = _stalled_then(tmp_path, monkeypatch, capsys, two_targets)
    assert later["status"] == "done" and out.splitlines()[0] == "done" and code == 0, out
    assert EARLIER.format(seq=first["seq"]) in out and later["reasons"] == [], out


@needs_opa
def test_an_earlier_call_whose_start_reconcile_closed_is_not_named(tmp_path, home, monkeypatch, capsys, two_targets):
    # knight reconcile closes the start with a slot_release once the kill is confirmed (audit.open_starts); the line
    # must not send the operator back to reconcile what is reconciled. The slot_release is written by hand here.
    def reconciled(first):
        audit.append("lab-001", audit.SLOT_RELEASE, {"start_entry": first["data"]["start_entry"]})

    first, code, out, _later = _stalled_then(tmp_path, monkeypatch, capsys, two_targets, between=reconciled)
    assert code == 0 and "earlier call" not in out, out


@needs_opa
def test_an_earlier_call_on_another_daemon_is_not_named(tmp_path, home, monkeypatch, capsys, two_targets):
    first, code, out, later = _stalled_then(tmp_path, monkeypatch, capsys, two_targets, daemon="another-daemon")
    assert later["daemon"]["id"] == "another-daemon" != first["data"]["daemon"]["id"]
    assert code == 0 and "earlier call" not in out, out


@needs_opa
def test_the_terminal_line_adds_no_key_to_the_record_or_the_chain_entry(tmp_path, home, monkeypatch, capsys, two_targets):
    # The commit's claim, held: the stalled call's record and chain entry carry the keys main writes, no more.
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2", SECOND: "172.18.0.3"}))
    fake.answers = {"nmap.service_scan": _stalls(fake)}
    _code, out, _err = _run(tmp_path, *two_targets, dict(SCAN), capsys)
    record = json.loads(sealed.text(out.split("record: ", 1)[1].strip()))
    assert set(record) == RECORD_KEYS, sorted(set(record) ^ RECORD_KEYS)
    assert set(_calls()[-1]["data"]) == ENTRY_KEYS, sorted(set(_calls()[-1]["data"]) ^ ENTRY_KEYS)


def test_a_batch_with_a_lookup_prints_every_row_its_summary_and_its_exit(tmp_path, home, monkeypatch, capsys, two_targets):
    # dispatch.execute_many returns osint.Result for a lookup, which has no cleanup, and
    # the --calls printer raised AttributeError after the batch, losing the summary and the exit code. A lookup now
    # gets no cleanup line, the call beneath it gets its own, and the batch ends as main's did.
    call = run.Result("done", dict(SCAN, engagement="lab-001"))
    call.cleanup = "egress guard g may not have been removed: docker rm timed out"
    lookup = osint.Result("done", {"engagement": "lab-001", "lane": "osint", "tool": "crtsh", "target": "example.com", "run_id": "r1"})
    monkeypatch.setattr(dispatch, "execute_many", lambda *a, **k: dispatch.Results([lookup, call]))
    path = tmp_path / "calls.json"
    path.write_text(json.dumps([dict(SCAN), dict(SCAN, run_id="r2")]))
    capsys.readouterr()
    code = cli.main(["run", "--scope", str(two_targets[0]), "--pub", str(two_targets[1]), "--calls", str(path)])
    out = capsys.readouterr().out.splitlines()
    assert code == 0, out
    rows = [n for n, line in enumerate(out) if line.lstrip().startswith(("0  ", "1  "))]
    assert len(rows) == 2 and "crtsh" in out[rows[0]] and out[rows[0] + 1] == out[rows[1]], out
    assert out[rows[1] + 1].strip() == f"{FINISHED}{call.cleanup}", out
    assert out[-1] == "2 done, 0 refused, 0 failed, 0 halted", out


def test_the_earlier_call_line_never_raises_on_a_chain_line_of_the_wrong_shape(home, monkeypatch, tmp_path):
    # The line once read the chain unverified, so a JSON line that is not an object raised after
    # a finished call. It reads the verified chain now, and a chain that does not verify gives no line.
    path = audit.chain_path("lab-001")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("[]\n", encoding="utf-8")
    result = run.Result("done", dict(SCAN, engagement="lab-001"))
    result.record = tmp_path / "record.json"
    assert cli._earlier_left_lines(result) == []



def test_a_batch_reads_the_chain_once_for_its_earlier_call_lines(tmp_path, home, monkeypatch, capsys, two_targets):
    # The --calls printer verified the whole chain once per row, so a
    # long batch on a long chain paid for it again and again after the run. It reads each engagement's chain once.
    audit.append("lab-001", "note", {"by": "hand"})
    rows = []
    for n in range(3):
        row = run.Result("done", dict(SCAN, engagement="lab-001", run_id=f"r{n}"))
        row.record = tmp_path / f"record-{n}.json"
        rows.append(row)
    monkeypatch.setattr(dispatch, "execute_many", lambda *a, **k: dispatch.Results(rows))
    real, reads = audit.entries, []
    monkeypatch.setattr(audit, "entries", lambda engagement, *a, **k: (reads.append(engagement), real(engagement, *a, **k))[1])
    path = tmp_path / "calls.json"
    path.write_text(json.dumps([dict(SCAN, run_id=f"r{n}") for n in range(3)]))
    capsys.readouterr()
    assert cli.main(["run", "--scope", str(two_targets[0]), "--pub", str(two_targets[1]), "--calls", str(path)]) == 0
    assert reads.count("lab-001") == 1, reads


# A notebook call whose note, named by its chain entry, could not be put in its slot after that entry
# (Result.note_dropped, run.write_kept) says so in one fixed line beneath its status, for one call and for each row of a
# batch; its status and exit stay as they were. Failed first: the result carried the word and no line printed it.
UNWRITTEN_LINE = "the note this call's entry names could not be put in its notebook slot, so that slot is empty: unwritten"


def test_a_note_that_could_not_be_put_in_its_slot_after_the_entry_is_named_beneath_the_call(tmp_path, home, monkeypatch, capsys, two_targets):
    done = run.Result("done", dict(SCAN, engagement="lab-001"))
    done.note_dropped = "unwritten"
    monkeypatch.setattr(run, "execute", lambda *a, **k: done)
    code, out, _err = _run(tmp_path, *two_targets, dict(SCAN), capsys)
    lines = out.splitlines()
    assert code == 0 and lines[0] == "done" and f"  - {UNWRITTEN_LINE}" in lines, out
    plain = run.Result("done", dict(SCAN, engagement="lab-001", run_id="r2"))
    monkeypatch.setattr(dispatch, "execute_many", lambda *a, **k: dispatch.Results([done, plain]))
    path = tmp_path / "calls.json"
    path.write_text(json.dumps([dict(SCAN), dict(SCAN, run_id="r2")]))
    capsys.readouterr()
    assert cli.main(["run", "--scope", str(two_targets[0]), "--pub", str(two_targets[1]), "--calls", str(path)]) == 0
    rows = capsys.readouterr().out.splitlines()
    # The first row's line beneath it, and none for the row whose note was put in its slot.
    first = next(n for n, line in enumerate(rows) if line.startswith("  0  "))
    assert rows[first + 1] == f"       {UNWRITTEN_LINE}" and UNWRITTEN_LINE not in "\n".join(rows[first + 2:]), rows
