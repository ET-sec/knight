import contextlib
import hashlib
import json
import os
import shutil
import signal
import subprocess
import threading
import time
import types
from pathlib import Path

import pytest

import dockercli
import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
import sealed
from knight import audit, authorize, campaign, cli, container, credential, dispatch, failure, findings, keystore, osint, parse, records, run, scope

pytestmark = pytest.mark.usefixtures("threads_end_with_their_test")

ROOT = Path(__file__).resolve().parents[1]
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)


def call(target, n=0):
    return {"engagement": "lab-001", "run_id": f"r{n}", "lane": "scout", "tool": "nmap", "target": target}


class Tracker:
    """Stands in for run.execute and records how many calls overlap."""

    def __init__(self, seconds=0.05):
        self.seconds = seconds
        self.lock = threading.Lock()
        self.now = 0
        self.peak = 0
        self.by_target = {}
        self.peak_by_target = {}

    def __call__(self, c, *args, **kwargs):
        t = c["target"]
        with self.lock:
            self.now += 1
            self.by_target[t] = self.by_target.get(t, 0) + 1
            self.peak = max(self.peak, self.now)
            self.peak_by_target[t] = max(self.peak_by_target.get(t, 0), self.by_target[t])
        time.sleep(self.seconds)
        with self.lock:
            self.now -= 1
            self.by_target[t] -= 1
        return run.Result("done", dict(c))


@pytest.fixture
def tracker(monkeypatch):
    t = Tracker()
    monkeypatch.setattr(run, "execute", t)
    return t


def test_workers_run_calls_at_the_same_time(tracker):
    calls = [call(f"h{i}.lab.test", i) for i in range(8)]
    results = dispatch.execute_many(calls, {}, Path("x"), workers=4)
    assert tracker.peak == 4
    assert [r.call["run_id"] for r in results] == [c["run_id"] for c in calls]  # order kept


WINDOW = {"start": "2026-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z"}


@pytest.mark.parametrize("lane", ["scout", "osint"])
def test_each_call_of_a_batch_runs_under_the_scope_in_force_as_it_starts(tmp_path, monkeypatch, idle_daemons, lane):
    # Failed before: every call ran under the copy read when the run began, so a host the
    # client had taken out was reached until the run ended.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    wide = {"engagement": "lab-001", "halted": False, "window": WINDOW, "excluded": []}
    on_disk, seen = [wide], []

    def ran(c, held_to, *args, **kwargs):
        seen.append(held_to)
        # The client takes a host out while the first call runs, and the operator signs the scope again.
        on_disk[0] = dict(wide, excluded=["b.lab.test"])
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", ran)
    monkeypatch.setattr(osint, "execute", ran)
    monkeypatch.setattr(dispatch, "_lookup", lambda c: c)
    calls = [dict(call("a.lab.test", 0), lane=lane), dict(call("b.lab.test", 0), lane=lane)]
    dispatch.execute_many(calls, wide, Path("x"), workers=1, recheck=lambda: on_disk[0])
    assert [s["excluded"] for s in seen] == [[], ["b.lab.test"]]


def test_a_scope_that_stops_verifying_starts_no_further_call_of_a_batch(tmp_path, monkeypatch, idle_daemons):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    good, asked, ran = {"engagement": "lab-001", "halted": False, "window": WINDOW}, [], []

    def recheck():
        asked.append(1)
        if len(asked) > 1:
            raise scope.ScopeError("signature does not match")
        return good

    monkeypatch.setattr(run, "execute", lambda c, *a, **k: ran.append(c["target"]) or run.Result("done", dict(c)))
    first, second = dispatch.execute_many([call("a.lab.test", 0), call("b.lab.test", 0)], good, Path("x"), workers=1, recheck=recheck)
    assert (first.status, second.status, ran) == ("done", "refused", ["a.lab.test"])
    assert second.reasons == ["run credential revoked: scope no longer verifies: signature does not match"]


def test_every_command_hands_the_dispatcher_a_way_to_read_the_scope_again():
    # With no recheck a batch has no file to read, and only tests may run one so.
    import ast

    calls = [(path.name, node) for path in sorted((ROOT / "src" / "knight").glob("*.py")) for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
             if isinstance(node, ast.Call) and getattr(node.func, "attr", getattr(node.func, "id", "")) == "execute_many"]
    assert len(calls) >= 5 and all(any(k.arg == "recheck" for k in node.keywords) for _name, node in calls), [name for name, _ in calls]


def test_one_target_never_gets_more_than_its_limit(tracker):
    calls = [call("juice-shop.lab.test", i) for i in range(8)]
    dispatch.execute_many(calls, {}, Path("x"), workers=8, per_target=2)
    assert tracker.peak_by_target["juice-shop.lab.test"] == 2


def test_target_limit_ignores_case_and_trailing_dot(tracker):
    calls = [call("Juice-Shop.lab.test.", 0), call("juice-shop.lab.test", 1), call("JUICE-SHOP.LAB.TEST", 2)]
    dispatch.execute_many(calls, {}, Path("x"), workers=3, per_target=1)
    assert max(tracker.peak_by_target.values()) == 1


def test_one_failing_call_does_not_stop_the_batch(monkeypatch, home):
    def flaky(c, *a, **k):
        if c["run_id"] == "r1":
            raise run.RunError("bad call")
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", flaky)
    results = dispatch.execute_many([call("a.lab.test", 0), call("b.lab.test", 1), call("c.lab.test", 2)], OSINT_SCOPE, Path("x"))
    assert [r.status for r in results] == ["done", "refused", "done"]
    # Row X8: the reason names the exception's type alone, and its text stays in the detail, never the reasons.
    assert results[1].reasons == ["the call raised RunError out of its lane"]
    assert results[1].detail == ["RunError: bad call"] and results[1].reason_code == run.LANE_RAISED


def test_embedded_approvals_are_passed_for_verification(monkeypatch):
    seen = []
    monkeypatch.setattr(run, "execute", lambda c, s, k, **kw: seen.append(kw["approval_doc"]) or run.Result("done", c))
    dispatch.execute_many([dict(call("a.lab.test"), approval={"nonce": "n"}), dict(call("b.lab.test"), approval="junk")], {}, Path("x"))
    assert {"nonce": "n"} in seen and None in seen


# The finding statuses a run's replay calls may replay reach
# run.execute as the caller gave them, a candidate alone unless the caller is knight verify --retest. Failed with the
# keyword dropped in execute_many: every call ran with run.execute's default, so a retest's own calls were refused.
def test_the_replay_statuses_reach_each_call_as_the_caller_gave_them(monkeypatch):
    seen = []
    monkeypatch.setattr(run, "execute", lambda c, s, k, **kw: seen.append(kw["statuses"]) or run.Result("done", c))
    dispatch.execute_many([call("a.lab.test")], {}, Path("x"))
    dispatch.execute_many([call("b.lab.test")], {}, Path("x"), statuses=findings.REPLAYED)
    assert seen == [findings.CANDIDATE, findings.REPLAYED]


@pytest.mark.parametrize(("workers", "per_target"), [(0, 1), (33, 1), (4, 0), (2, 3)])
def test_bad_limits_are_refused(workers, per_target):
    with pytest.raises(run.RunError):
        dispatch.execute_many([], {}, Path("x"), workers=workers, per_target=per_target)


# --- command line ------------------------------------------------------------


@pytest.fixture
def signed(tmp_path):
    lab = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", lab)
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(lab, private)
    return lab, public


def test_cli_batch_from_json_lines(tracker, signed, tmp_path, capsys):
    path = tmp_path / "calls.jsonl"
    path.write_text("\n".join(json.dumps(call(f"h{i}.lab.test", i)) for i in range(3)) + "\n")
    assert cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path), "--workers", "3"]) == 0
    assert "3 done, 0 refused, 0 failed, 0 halted" in capsys.readouterr().out


@pytest.mark.parametrize(("status", "code"), [("refused", 2), ("failed", 1), ("halted", 3)])
def test_cli_batch_exit_codes(monkeypatch, signed, tmp_path, status, code):
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: run.Result(status, c))
    path = tmp_path / "calls.json"
    path.write_text(json.dumps([call("a.lab.test")]))
    assert cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path)]) == code


@pytest.mark.parametrize("lines", [False, True], ids=["an-array", "json-lines"])
def test_a_file_of_calls_that_names_a_field_twice_runs_nothing(monkeypatch, signed, tmp_path, capsys, lines):
    # The file for one call (--call) was read strictly and the file of many kept the last of two in silence, so
    # a person could read one target and Knight ask the gate about another. Failed before: the call ran.
    ran: list[dict] = []
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: ran.append(c) or run.Result("done", c))
    good = json.dumps(call("a.lab.test"))
    twice = good[:-1] + ', "target": "b.lab.test"}'
    path = tmp_path / "calls.json"
    path.write_text(f"{good}\n{twice}\n" if lines else f"[{twice}]")
    assert cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path)]) == 2
    assert capsys.readouterr().err == f"refuse: {path} names one field twice in one object, so what a person reads need not be what runs: write it once\n"
    assert ran == []


@pytest.mark.parametrize(("text", "why"), [
    ("[" * 100_000 + "]" * 100_000, "nests too deep to be read"),
    ('{"note": ' * 100_000 + "1" + "}" * 100_000, "nests too deep to be read"),
    ("no call-canary", "is not sound JSON: it holds neither one array of calls nor one call on each line"),
], ids=["deep-lists", "deep-objects", "not-json"])
def test_a_file_of_calls_that_cannot_be_read_is_refused_in_one_line(monkeypatch, signed, tmp_path, capsys, text, why):
    # Failed before: the command ended in a Python traceback, though docs/engineering/known-gaps.md says that it says why.
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: pytest.fail("a call ran"))
    path = tmp_path / "calls.json"
    path.write_text(text)
    assert cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path)]) == 2
    assert capsys.readouterr().err == f"refuse: {path} {why}\n"


@pytest.mark.parametrize("more", [[], ["--dry-run"], ["--detach"]], ids=["run", "dry-run", "detach"])
@pytest.mark.parametrize(("folder", "error"), [(False, "FileNotFoundError"), (True, "IsADirectoryError")], ids=["missing", "a-folder"])
def test_a_file_of_calls_that_is_not_there_is_refused_in_one_line(monkeypatch, signed, tmp_path, capsys, folder, error, more):
    # A mistyped name is the likeliest slip of all. Failed before: knight run and its dry run ended in a Python traceback.
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: pytest.fail("a call ran"))
    path = tmp_path / "calls.json"
    if folder:
        path.mkdir()
    assert cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path), *more]) == 2
    assert capsys.readouterr().err == f"refuse: {path} cannot be read ({error})\n"


def test_cli_batch_rejects_mixed_flags_and_empty_files(signed, tmp_path, capsys):
    path = tmp_path / "calls.json"
    path.write_text("[]")
    base = ["run", "--scope", str(signed[0]), "--pub", str(signed[1])]
    assert cli.main([*base, "--calls", str(path)]) == 2
    assert capsys.readouterr().err == f"refuse: {path} holds no calls\n"
    # A file that holds a call, so the refusal is the one of the flags and not of the empty file.
    full, one = tmp_path / "full.json", tmp_path / "one.json"
    full.write_text(json.dumps([call("juice-shop.lab.test")]))
    one.write_text(json.dumps(call("juice-shop.lab.test")))
    assert cli.main([*base, "--calls", str(full), "--call", str(one)]) == 2
    assert capsys.readouterr().err == "refuse: --calls runs a batch; --call and --approval are for one call\n"
    assert cli.main(base) == 2
    assert "--call for one call" in capsys.readouterr().err


# --- the real thing ------------------------------------------------------------


@live
def test_real_batch_against_the_lab(signed, tmp_path, monkeypatch):
    from knight import lab

    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    lab.up()
    eng = livelab.engagement("batch")
    _, public, verified = livelab.signed(tmp_path, eng)
    calls = [dict(call("juice-shop.lab.test", i), engagement=eng, inputs={"port_profile": "top100"}) for i in range(3)]
    calls.append(dict(call("keycloak.lab.test", 9), engagement=eng))
    started = time.monotonic()
    results = dispatch.execute_many(calls, verified, public, workers=4, per_target=3)
    assert [r.status for r in results] == ["done", "done", "done", "refused"]
    assert all(r.assets and r.assets[0]["port"] == 3000 for r in results[:3])
    kinds = [e["kind"] for e in audit.read(eng)]
    # Each done call writes its start before its first container; the keycloak call is refused by name before any.
    assert kinds.count("call_started") == 3 and kinds.count("call") == 4
    assert audit.verify(audit.chain_path(eng)) == len(kinds)
    assert kinds[0] == "credential_issue"
    print(f"batch of 4 took {time.monotonic() - started:.1f}s")


# --- priority and the decoy interrupt ------------------------------------------------


class Recorder:
    """Stands in for run.execute: records start order and refuses decoys the way the gate does."""

    def __init__(self, decoys=(), seconds=0.0):
        self.started = []
        self.decoys = set(decoys)
        self.seconds = seconds
        self.lock = threading.Lock()

    def __call__(self, c, *args, **kwargs):
        with self.lock:
            self.started.append(c["run_id"])
        time.sleep(self.seconds)
        if c["target"] in self.decoys:
            return run.Result("refused", dict(c), reasons=[f'target "{c["target"]}" is flagged as a decoy, lane stops'], stop_lane=True, gate_refused=True)
        return run.Result("done", dict(c))


def ranked(target, n, rank=None, lane="scout"):
    c = dict(call(target, n), lane=lane)
    if rank is not None:
        c["rank"] = rank
    return c


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "home"))
    return tmp_path / "home"


def test_calls_start_in_rank_order_and_unranked_calls_last(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    calls = [ranked("a.lab.test", 0), ranked("b.lab.test", 1, rank=3), ranked("c.lab.test", 2, rank=1), ranked("d.lab.test", 3), ranked("e.lab.test", 4, rank=2)]
    results = dispatch.execute_many(calls, {}, Path("x"), workers=1)
    assert rec.started == ["r2", "r4", "r1", "r0", "r3"]
    assert [r.call["run_id"] for r in results] == ["r0", "r1", "r2", "r3", "r4"]  # results keep the given order


@pytest.mark.parametrize("rank", [0, -1, True, 1.0, "1", None])
def test_a_rank_that_is_not_a_positive_whole_number_counts_as_unranked(monkeypatch, rank):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    calls = [dict(ranked("a.lab.test", 0), rank=rank), ranked("b.lab.test", 1, rank=5)]
    dispatch.execute_many(calls, {}, Path("x"), workers=1)
    assert rec.started == ["r1", "r0"]


def test_a_decoy_stops_its_lane_and_only_its_lane(monkeypatch, home):
    rec = Recorder(decoys={"lure.lab.test"})
    killed = []
    monkeypatch.setattr(run, "execute", rec)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append((engagement, lane)) or audit.Killed(["c1"], [], ["s1"], ["l1"], ["docker ps did not finish in 10 seconds"]))
    calls = [
        ranked("lure.lab.test", 0, rank=1),
        ranked("a.lab.test", 1, rank=2),
        ranked("b.lab.test", 2, rank=3, lane="web"),
        ranked("c.lab.test", 3, rank=4),
    ]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    assert rec.started == ["r0", "r2"]  # the other scout calls never ran; web went on
    assert [r.status for r in results] == ["refused", "refused", "done", "refused"]
    assert results[1].reasons == ["lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"]
    assert killed == [("lab-001", "scout")]
    stops = [e for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert len(stops) == 1 and stops[0]["data"]["lane"] == "scout" and stops[0]["data"]["containers_killed"] == ["c1"]
    # The lease-aware stopped removals a lane stop makes are recorded apart from the killed, and the
    # leftovers it would not remove without a free lease and a call id are recorded beside them.
    assert stops[0]["data"]["containers_swept"] == ["s1"] and stops[0]["data"]["containers_left"] == ["l1"]
    # A stopped listing that failed on a daemon whose kill answered is recorded in its own field, never as a kill
    # error.
    assert stops[0]["data"]["stopped_error"] == "docker ps did not finish in 10 seconds" and stops[0]["data"]["kill_error"] is None


def test_a_lane_is_stopped_from_inside_the_refusal_and_its_line_comes_after(monkeypatch, home):
    # The kill waited for the refused call to come back, and so for that call's own entry in the chain.
    order = []

    def refusing(c, *args, at_decoy=None, **kwargs):
        if c["target"] != "lure.lab.test":
            order.append("ran")
            return run.Result("done", dict(c))
        at_decoy()
        order.append("written")
        return run.Result("refused", dict(c), reasons=["decoy"], stop_lane=True, gate_refused=True)

    monkeypatch.setattr(run, "execute", refusing)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: order.append(("killed", lane)) or audit.Killed(["c1"], [], [], []))
    real = audit.append
    monkeypatch.setattr(audit, "append", lambda e, kind, *a, **k: (order.append(kind) if kind == "lane_stopped" else None, real(e, kind, *a, **k))[1])
    told = []
    results = dispatch.execute_many([ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)], {"engagement": "lab-001"}, Path("x"), workers=1,
                                    on_lane_stop=lambda lane, why: told.append((lane, len(order))))
    # The caller's own hold first, then the kill, then the call's entry, then the stop's line; each of them once.
    assert order == [("killed", "scout"), "written", "lane_stopped"] and told == [("scout", 0)]
    assert results[1].reasons == ["lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"]
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert stop["containers_killed"] == ["c1"] and stop["call"] == 0 and stop["reasons"] == ["decoy"]


def test_a_call_that_met_a_decoy_and_then_raised_leaves_its_lanes_entry(monkeypatch, home):
    # The lane was killed and nothing said so, since the entry was written only for a call that came back whole.
    def raising(c, *args, at_decoy=None, **kwargs):
        if c["target"] != "lure.lab.test":
            return run.Result("done", dict(c))
        at_decoy()
        raise ValueError("KNIGHTCANARY751")

    monkeypatch.setattr(run, "execute", raising)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: audit.Killed(["c1"], [], [], []))
    results = dispatch.execute_many([ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)], {"engagement": "lab-001"}, Path("x"), workers=1)
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert (stop["lane"], stop["call"], stop["target"], stop["containers_killed"]) == ("scout", 0, "lure.lab.test", ["c1"])
    assert stop["reasons"] == ["the call raised ValueError out of its lane"] and results.unwritten == ()
    assert results[1].reasons == ["lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"]


def _a_kill_that_outlives_its_worker(monkeypatch, release: threading.Event) -> threading.Event:
    """A call at a decoy whose lane's kill is not over until `release` is set. The run gives its worker up at once, but looks
    at its limit only once the kill is under way: a worker given up on before it met the decoy stops no lane, and on a busy
    disk the run's first chain entry alone can take longer than the limit. The event given back is set once the kill has
    returned."""
    over, under_way, waited = threading.Event(), threading.Event(), dispatch._waited

    def refusing(c, *args, at_decoy=None, **kwargs):
        at_decoy()
        over.set()
        return run.Result("refused", dict(c), reasons=["decoy"], stop_lane=True)

    def stalled(engagement, lane=None):
        under_way.set()
        release.wait(30)
        return audit.Killed(["c1"], [], [], [])

    def from_the_kill_on(begun, until):
        assert under_way.wait(30), "the worker never met the decoy"
        return waited(begun, until)

    monkeypatch.setattr(run, "execute", refusing)
    monkeypatch.setattr(audit, "stop_containers", stalled)
    monkeypatch.setattr(dispatch, "_waited", from_the_kill_on)
    monkeypatch.setattr(dispatch, "SETTLE_GRACE_SECONDS", 0)
    return over


def test_the_end_of_a_run_waits_for_a_lanes_kill_that_is_under_way(monkeypatch, home, capsys):
    # The run ended at the limit of its worker and never learned what the kill of its lane had reached.
    release, told = threading.Event(), []
    over = _a_kill_that_outlives_its_worker(monkeypatch, release)
    # The kill ends only after the run has said that it waits for it.
    say = authorize._say
    monkeypatch.setattr(authorize, "_say", lambda text: (say(text), release.set() if "waiting for it" in text else None)[0])
    results = dispatch.execute_many([ranked("lure.lab.test", 0)], {"engagement": "lab-001"}, Path("x"), workers=1, settle_by=_soon(1),
                                    on_result=lambda n, r: told.append(n))
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert stop["containers_killed"] == ["c1"] and stop["kill_error"] is None
    # The worker stays given up on: its answer is dropped and it calls no hook.
    assert over.wait(10)
    assert results[0].status == "failed" and told == [] and results.unwritten == ()
    said = capsys.readouterr().err
    assert "the kill of lane scout is still under way: waiting for it, up to 600 seconds" in said and "warning" not in said


def test_a_lanes_kill_past_the_limit_is_named_with_what_may_still_run_and_the_run_ends_red(monkeypatch, signed, tmp_path, capsys):
    # Through knight run: a limit without a word would lose the kill, and no limit would hang the run.
    release = threading.Event()
    over = _a_kill_that_outlives_its_worker(monkeypatch, release)
    monkeypatch.setattr(credential, "STOP_END_SECONDS", 0.3, raising=False)
    monkeypatch.setattr(dispatch, "settle_deadline", lambda verified: _soon(1))
    audit.append("lab-001", audit.CALL_STARTED, {"call_id": "ab" * 16, "run_id": "r9", "lane": "scout", "tool": "naabu", "target": "h9.lab.test"})
    audit.append("lab-001", audit.CALL_STARTED, {"call_id": "cd" * 16, "run_id": "r9", "lane": "web", "tool": "ffuf", "target": "h8.lab.test"})
    path = tmp_path / "calls.json"
    path.write_text(json.dumps([ranked("lure.lab.test", 0)]))
    started = time.monotonic()
    try:
        code = cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path), "--workers", "1"])
        took = time.monotonic() - started
    finally:
        release.set()
        assert over.wait(10)
    said = capsys.readouterr().err
    assert code == campaign.RUN_ERROR and took < 15
    assert "warning: the kill of lane scout is still under way and this run no longer waits for it" in said
    assert "naabu on h9.lab.test (run r9, audit chain entry" in said and "h8.lab.test" not in said and "knight halt lab-001" in said
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert stop["kill_error"] == dispatch.STILL_KILLING["kill_error"]


def test_a_terminate_signal_at_the_end_of_a_run_loses_no_lanes_entry(monkeypatch, signed, tmp_path, capsys):
    # The campaign's supervisor sends it to a run past its time, and `knight` turns it
    # into the interrupt of Ctrl-C. It comes here in the wait for the kill, once the run has given its worker up.
    release = threading.Event()
    over = _a_kill_that_outlives_its_worker(monkeypatch, release)
    monkeypatch.setattr(dispatch, "settle_deadline", lambda verified: _soon(1))
    path = tmp_path / "calls.json"
    path.write_text(json.dumps([ranked("lure.lab.test", 0)]))
    timer, say = threading.Timer(0.3, os.kill, (os.getpid(), signal.SIGTERM)), authorize._say
    monkeypatch.setattr(authorize, "_say", lambda text: (say(text), timer.start() if "waiting for it" in text else None)[0])
    # Were knight's own handler gone by then, the signal would end the test run itself.
    before, started = signal.signal(signal.SIGTERM, lambda *a: None), time.monotonic()
    try:
        with contextlib.suppress(KeyboardInterrupt):
            cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path), "--workers", "1"])
        took = time.monotonic() - started
    finally:
        timer.cancel()
        signal.signal(signal.SIGTERM, before)
        release.set()
        assert over.wait(10)
    assert took < 20
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert stop["kill_error"] == dispatch.STILL_KILLING["kill_error"]
    assert "the kill of lane scout is still under way and this run no longer waits for it" in capsys.readouterr().err


def test_an_interrupted_wait_for_a_proofs_stop_still_asks_the_lanes(monkeypatch, home):
    # The same find: both waits stood on one line, so an interrupt in the first never came to the second.
    def interrupted(cred):
        raise KeyboardInterrupt

    asked = []
    prover = types.SimpleNamespace(finish=interrupted)
    cred = types.SimpleNamespace(end=lambda: None, renew=lambda: True, revoke=lambda why: None)
    with pytest.raises(KeyboardInterrupt):
        dispatch._drained(cred, prover, lambda: None, lambda until: asked.append(until) or [])
    # Asked to write at once: a supervisor that sent the signal kills the run some minutes after it.
    assert len(asked) == 1 and asked[0] <= time.monotonic()


def test_ctrl_c_in_the_wait_for_a_lanes_kill_still_leaves_its_entry(monkeypatch, home, capsys):
    # A person who will not wait ends the run, and the entry sets the legal hold first.
    def interrupt(seconds):
        raise KeyboardInterrupt

    monkeypatch.setattr(dispatch, "time", types.SimpleNamespace(monotonic=time.monotonic, sleep=interrupt), raising=False)
    audit.append("lab-001", audit.CALL_STARTED, {"call_id": "ab" * 16, "run_id": "r9", "lane": "scout", "tool": "naabu", "target": "h9.lab.test"})
    lure = ranked("lure.lab.test", 0)
    with pytest.raises(KeyboardInterrupt):
        dispatch._owed_stops("lab-001", {0: (dispatch.STILL_KILLING, None)}, [lure], [None], time.monotonic() + 30)
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert (stop["lane"], stop["kill_error"]) == ("scout", dispatch.STILL_KILLING["kill_error"])
    assert "naabu on h9.lab.test (run r9, audit chain entry" in capsys.readouterr().err


@pytest.mark.parametrize("chain", ["takes_it", "takes_nothing"])
def test_a_run_given_up_on_while_a_lanes_kill_is_under_way_says_so_at_its_end(monkeypatch, home, capsys, chain):
    # The worker the run gave up on writes nothing more, and nobody else wrote its lane's stop.
    release = threading.Event()
    over = _a_kill_that_outlives_its_worker(monkeypatch, release)
    monkeypatch.setattr(credential, "STOP_END_SECONDS", 0.3, raising=False)
    real = audit.append

    def append(engagement, kind, *args, **kwargs):
        if kind == "lane_stopped" and chain == "takes_nothing":
            raise OSError(28, "No space left on device")
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", append)
    try:
        results = dispatch.execute_many([ranked("lure.lab.test", 0)], {"engagement": "lab-001"}, Path("x"), workers=1, settle_by=_soon(1))
    finally:
        release.set()
        assert over.wait(10)
    stops, said = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"], capsys.readouterr().err
    assert results[0].status == "failed"
    if chain == "takes_it":
        assert [(s["call"], s["kill_error"]) for s in stops] == [(0, dispatch.STILL_KILLING["kill_error"])] and results.unwritten == ()
        assert audit.legal_hold(audit.entries("lab-001"), None) is not None and "no legal hold stands" not in said
    else:
        assert stops == [] and results.unwritten == ("lane_stopped",)
        assert "the audit chain did not take its entry, lane_stopped (" in said and "so no legal hold stands for it" in said


def test_a_lanes_entry_the_chain_did_not_take_is_tried_again_as_the_run_ends(monkeypatch, home):
    # The worker died of the failed write, and the entry, which sets the legal hold, was lost with it.
    monkeypatch.setattr(run, "execute", Recorder(decoys={"lure.lab.test"}))
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: audit.Killed(["c1"], [], [], []))
    real, full = audit.append, [1]

    def append(engagement, kind, *args, **kwargs):
        if kind == "lane_stopped" and full:
            full.pop()
            raise OSError(28, "No space left on device")
        return real(engagement, kind, *args, **kwargs)

    monkeypatch.setattr(audit, "append", append)
    results = dispatch.execute_many([ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)], {"engagement": "lab-001"}, Path("x"), workers=1)
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert stop["containers_killed"] == ["c1"] and results.unwritten == ()
    assert results[1].status == "refused"


def test_two_decoys_in_one_lane_stop_it_once(monkeypatch, home):
    rec = Recorder(decoys={"l1.lab.test", "l2.lab.test"}, seconds=0.05)
    monkeypatch.setattr(run, "execute", rec)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    calls = [ranked("l1.lab.test", 0, rank=1), ranked("l2.lab.test", 1, rank=1)]
    dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=2)
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    # A stop with no stopped step failure records none, as it records no kill error: never an empty text.
    assert stop["stopped_error"] is None and stop["kill_error"] is None


def test_an_ordinary_refusal_does_not_stop_the_lane(monkeypatch):
    def refuse_first(c, *a, **k):
        if c["run_id"] == "r0":
            return run.Result("refused", dict(c), reasons=['target "x" is not in scope'])
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", refuse_first)
    results = dispatch.execute_many([ranked("x", 0, rank=1), ranked("a.lab.test", 1, rank=2)], {}, Path("x"), workers=1)
    assert [r.status for r in results] == ["refused", "done"]


def test_a_failed_kill_is_recorded_and_the_lane_still_stops(monkeypatch, home, real_stop_containers):
    # Failed before its fix: stop_containers sweeps every daemon and never raises, so the kill_error
    # branch could not run and a lane stop on a daemon that did not answer recorded kill_error None, which reads as a
    # lane with nothing running. This drove a stop_containers patched to raise, which the real one no longer does; it
    # now drives the real sweep against a daemon that does not answer.
    import fakebackend

    fakebackend.install(monkeypatch, fakebackend.FakeBackend(down="Cannot connect to the Docker daemon"))
    monkeypatch.setattr(run, "execute", Recorder(decoys={"lure.lab.test"}))
    results = dispatch.execute_many([ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)], {"engagement": "lab-001"}, Path("x"), workers=1)
    assert results[1].reasons[0].startswith("lane scout stopped")
    stop = [e for e in audit.read("lab-001") if e["kind"] == "lane_stopped"][0]["data"]
    assert stop["kill_error"] == "the Docker daemon test at unix:///knight-test/docker.sock did not answer: Cannot connect to the Docker daemon"
    assert stop["containers_killed"] == []


def test_a_kill_that_raises_is_still_recorded_and_the_lane_still_stops(monkeypatch, home):
    # A pin: stop_containers is not meant to raise, and if it ever does the lane still stops with the reason recorded.
    # Row X8: the reason is fixed words and the exception's type name, never its text.
    def boom(engagement, lane=None):
        raise RuntimeError(ESCAPED)

    monkeypatch.setattr(run, "execute", Recorder(decoys={"lure.lab.test"}))
    monkeypatch.setattr(audit, "stop_containers", boom)
    results = dispatch.execute_many([ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)], {"engagement": "lab-001"}, Path("x"), workers=1)
    assert results[1].reasons[0].startswith("lane scout stopped")
    stop = [e for e in audit.read("lab-001") if e["kind"] == "lane_stopped"][0]["data"]
    assert stop["kill_error"] == "the container sweep raised RuntimeError" and stop["containers_killed"] == []


def test_a_worker_that_dies_leaves_no_call_unanswered(monkeypatch, home):
    real = audit.append

    def cannot_write(engagement, kind, data, *rest, **options):
        if kind == "lane_stopped":
            raise OSError("disk full")
        return real(engagement, kind, data, *rest, **options)

    monkeypatch.setattr(run, "execute", Recorder(decoys={"lure.lab.test"}))
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    monkeypatch.setattr(audit, "append", cannot_write)
    results = dispatch.execute_many([ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)], {"engagement": "lab-001"}, Path("x"), workers=1)
    assert len(results) == 2
    assert results[1].reasons == ["not run: the dispatcher stopped (a worker raised OSError)"]

def test_a_worker_thread_that_cannot_start_stops_the_run_and_waits_for_the_started_workers(monkeypatch):
    # The third worker thread cannot start. The two already started each hold a call that runs until the run
    # stops; the error reaches the caller only once both have finished, so no slot is freed under a running tool.
    # Each call notes whether it saw the run stop, so a drain that only waited for the
    # calls to run to their own end, at the 10 second deadline, fails.
    cond = threading.Condition()
    running = []
    saw_stop = []
    release = threading.Event()

    def held_call(c, *a, **kw):
        with cond:
            running.append(c["run_id"])
            cond.notify_all()
        try:
            deadline = time.monotonic() + 10
            while kw["run_stopped"]() is None and not release.is_set() and time.monotonic() < deadline:
                release.wait(0.01)
            saw_stop.append(kw["run_stopped"]() is not None)
            return run.Result("refused", dict(c), reasons=["stopped"])
        finally:
            with cond:
                running.remove(c["run_id"])

    real_start = threading.Thread.start
    starts = []

    def start(self):
        if getattr(self, "_target", None) is not None and self._target.__name__ == "worker":
            starts.append(self)
            if len(starts) == 3:
                with cond:
                    # Both started workers are inside their calls before this thread fails to start.
                    assert cond.wait_for(lambda: len(running) == 2, timeout=10)
                raise RuntimeError("can't start new thread")
        real_start(self)

    told = []
    monkeypatch.setattr(run, "execute", held_call)
    monkeypatch.setattr(threading.Thread, "start", start)
    calls = [call(f"h{i}.lab.test", i) for i in range(3)]
    try:
        with pytest.raises(RuntimeError, match="can't start new thread"):
            dispatch.execute_many(calls, {}, Path("x"), workers=3, on_died=told.append)
        with cond:
            still = list(running)
    finally:
        release.set()
    assert still == []
    assert saw_stop == [True, True]
    assert len(told) == 1 and "could not start" in told[0]


def test_an_interrupt_while_drain_waits_for_the_started_workers_waits_for_them_again(monkeypatch):
    # The third worker thread cannot start, and an interrupt lands in the wait for
    # the two already started, as a Ctrl-C does in a foreground knight run --calls. The two calls run until the
    # wait that follows the interrupt begins, which only a drain that waits again reaches; the interrupt reaches the
    # caller only once both have finished, so no daemon worker is stopped inside its call by the process's end.
    # Failed before its change: the interrupt left the wait at once, with both calls still running.
    cond = threading.Condition()
    running = []
    release = threading.Event()
    main = threading.get_ident()
    state = {"armed": False, "interrupted": False}

    def held_call(c, *a, **kw):
        with cond:
            running.append(c["run_id"])
            cond.notify_all()
        try:
            deadline = time.monotonic() + 10
            while not release.is_set() and time.monotonic() < deadline:
                release.wait(0.01)
            return run.Result("refused", dict(c), reasons=["stopped"])
        finally:
            with cond:
                running.remove(c["run_id"])

    class Interrupting(threading.Event):
        def wait(self, timeout=None):
            if threading.get_ident() == main and state["armed"]:
                if not state["interrupted"]:
                    state["interrupted"] = True
                    raise KeyboardInterrupt
                # The wait after the interrupt: the started calls may end now.
                release.set()
            return super().wait(timeout)

    real_start = threading.Thread.start
    starts = []

    def start(self):
        if getattr(self, "_target", None) is not None and self._target.__name__ == "worker":
            starts.append(self)
            if len(starts) == 3:
                with cond:
                    assert cond.wait_for(lambda: len(running) == 2, timeout=10)
                # The next wait of the caller's thread is drain's, for the first started worker.
                state["armed"] = True
                raise RuntimeError("can't start new thread")
        real_start(self)

    monkeypatch.setattr(run, "execute", held_call)
    monkeypatch.setattr(threading, "Event", Interrupting)
    monkeypatch.setattr(threading.Thread, "start", start)
    calls = [call(f"h{i}.lab.test", i) for i in range(3)]
    try:
        with pytest.raises(KeyboardInterrupt):
            dispatch.execute_many(calls, {}, Path("x"), workers=3)
        with cond:
            still = list(running)
    finally:
        release.set()
    assert state["interrupted"]
    assert still == []


def test_stop_containers_can_filter_by_lane(real_stop_containers, monkeypatch):
    seen = []

    class Proc:
        returncode = 0
        stdout = ""

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", lambda argv, **k: seen.append(argv) or Proc())
    # The kill's docker ps is read through the bounded reader, which reaches Popen.
    monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(container.subprocess.run))
    audit.stop_containers("lab-001", "scout")
    audit.stop_containers("lab-001")
    # Each stop lists running containers, then created ones, then the stopped leftovers, with
    # the same label filters: the lane-scoped stop carries the lane filter on every listing, the engagement-wide one does not.
    listed = [argv for argv in seen if "ps" in argv]
    assert len(listed) == 6
    assert all(argv[-4:] == ["--filter", "label=knight.engagement=lab-001", "--filter", "label=knight.lane=scout"] for argv in listed[:3])
    assert all(argv[-2:] == ["--filter", "label=knight.engagement=lab-001"] for argv in listed[3:])
    assert "status=created" in listed[1] and "status=exited" in listed[2] and "status=dead" in listed[2]
    assert "status=created" in listed[4] and "status=exited" in listed[5] and "status=dead" in listed[5]


def test_a_decoy_with_no_engagement_still_stops_the_lane(monkeypatch):
    monkeypatch.setattr(run, "execute", Recorder(decoys={"lure.lab.test"}))
    results = dispatch.execute_many([ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)], {}, Path("x"), workers=1)
    assert results[1].reasons[0].startswith("lane scout stopped")


def test_a_reason_that_only_reads_like_a_decoy_does_not_stop_the_lane(monkeypatch):
    def forged(c, *a, **k):
        if c["run_id"] == "r0":
            # A target named after the gate's decoy wording: the reason quotes it, the gate's flag is not set.
            return run.Result("refused", dict(c), reasons=['target "x is flagged as a decoy, lane stops" is not a single host'])
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", forged)
    results = dispatch.execute_many([ranked("x", 0, rank=1), ranked("a.lab.test", 1, rank=2)], {}, Path("x"), workers=1)
    assert [r.status for r in results] == ["refused", "done"]


def slots_that_say_queued(monkeypatch) -> threading.Event:
    """Makes the dispatcher's target slots set the returned event when a call finds its slot taken and starts to wait
    for it, so a test can stop a lane while that call is queued, not before it reaches the slot."""
    queued = threading.Event()

    class Slot(threading.Semaphore):
        def acquire(self, blocking: bool = True, timeout: float | None = None) -> bool:
            if super().acquire(blocking=False):
                return True
            if not blocking:
                return False
            queued.set()
            return super().acquire(True, timeout)

    monkeypatch.setattr(dispatch.threading, "Semaphore", Slot)
    return queued


def test_a_call_waiting_for_its_target_slot_does_not_start_after_its_lane_stops(monkeypatch, home):
    # Events, not timers, which under load let the slot free before the stop. Either of r0 and r1 may take
    # a.lab.test's slot first; the decoy stops the lane only once the other is queued for it, and the holder keeps the
    # slot until the lane is swept, which stop_lane does after it marks the lane stopped.
    queued, lane_swept = slots_that_say_queued(monkeypatch), threading.Event()
    started: list[str] = []
    seen_queued: list[bool] = []
    waited: list[bool] = []

    def slow_then_decoy(c, *a, lane_stopped=None, **k):
        started.append(c["run_id"])
        if c["target"] == "lure.lab.test":
            seen_queued.append(queued.wait(30))
            return run.Result("refused", dict(c), reasons=["decoy"], stop_lane=True)
        waited.append(lane_swept.wait(30))
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", slow_then_decoy)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: lane_swept.set() or [])
    calls = [ranked("a.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2), ranked("lure.lab.test", 2, rank=3)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=3, per_target=1)
    # The call that waited for a.lab.test's slot while the decoy stopped the lane never started.
    ran = [r for r in started if r in ("r0", "r1")]
    assert len(ran) == 1, f"both calls on a.lab.test started: {started}"
    waiter = 1 if ran == ["r0"] else 0
    assert results[waiter].reasons[0].startswith("lane scout stopped")
    assert seen_queued == [True], "no call ever waited for a.lab.test's slot"
    assert waited == [True], "the slot's holder never saw the decoy's lane stop"


def test_the_runner_hands_each_call_its_lane_stop_check(monkeypatch, home):
    seen = []

    def capture(c, *a, lane_stopped=None, **k):
        seen.append(lane_stopped())
        return run.Result("refused", dict(c), reasons=["decoy"], stop_lane=c["target"] == "lure.lab.test")

    monkeypatch.setattr(run, "execute", capture)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    dispatch.execute_many([ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2, lane="web")], {"engagement": "lab-001"}, Path("x"), workers=1)
    assert seen == [None, None]  # web was never stopped


@pytest.mark.parametrize("rank", [dispatch.MAX_RANK + 1, 1 << 63])
def test_a_rank_past_the_cap_counts_as_unranked(monkeypatch, rank):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    dispatch.execute_many([dict(ranked("a.lab.test", 0), rank=rank), ranked("b.lab.test", 1), ranked("c.lab.test", 2, rank=dispatch.MAX_RANK)], {}, Path("x"), workers=1)
    assert rec.started == ["r2", "r0", "r1"]


def test_once_one_worker_fails_no_other_worker_takes_another_call(monkeypatch, home):
    started = []

    def run_one(c, *a, **k):
        started.append(c["run_id"])
        if c["target"] == "lure.lab.test":
            return run.Result("refused", dict(c), reasons=["decoy"], stop_lane=True)
        time.sleep(0.3)
        return run.Result("done", dict(c))

    real = audit.append

    def cannot_write(engagement, kind, data, *rest, **options):
        if kind == "lane_stopped":
            raise OSError("disk full")
        return real(engagement, kind, data, *rest, **options)

    monkeypatch.setattr(run, "execute", run_one)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    monkeypatch.setattr(audit, "append", cannot_write)
    calls = [ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2, lane="web"), ranked("b.lab.test", 2, rank=3, lane="web")]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=2)
    assert "r2" not in started
    assert results[2].reasons == ["not run: the dispatcher stopped (a worker raised OSError)"]


def test_an_empty_lane_name_never_widens_a_kill_to_the_whole_engagement(real_stop_containers, monkeypatch):
    seen = []

    class Proc:
        returncode = 0
        stdout = ""

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/docker")
    monkeypatch.setattr(container.subprocess, "run", lambda argv, **k: seen.append(argv) or Proc())
    monkeypatch.setattr(subprocess, "Popen", dockercli.popen_from(container.subprocess.run))
    audit.stop_containers("lab-001", "")
    assert seen[0][-2:] == ["--filter", "label=knight.lane="]


def test_lane_stopped_names_the_run(monkeypatch, home):
    monkeypatch.setattr(run, "execute", Recorder(decoys={"lure.lab.test"}))
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    dispatch.execute_many([ranked("lure.lab.test", 0, rank=1)], {"engagement": "lab-001"}, Path("x"), workers=1)
    (entry,) = [e for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert entry["data"]["run_id"] == "r0"


def test_dispatch_hands_run_the_plan_reference(monkeypatch, home):
    seen = []
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: seen.append(dict(c)) or run.Result("done", dict(c)))
    dispatch.execute_many([dict(ranked("a.lab.test", 0, rank=2), plan_sha256="d" * 64)], {"engagement": "lab-001"}, Path("x"), workers=1)
    assert seen[0]["rank"] == 2 and seen[0]["plan_sha256"] == "d" * 64


# --- repeated refusals pause the run ---------------------------------------------


class Gate:
    """Stands in for run.execute: the gate refuses every target outside `allowed`; other refusals are not the gate's."""

    def __init__(self, allowed=("lure.lab.test",), not_the_gate=()):
        self.started = []
        self.allowed = set(allowed)
        self.not_the_gate = set(not_the_gate)
        self.lock = threading.Lock()

    def __call__(self, c, *args, **kwargs):
        with self.lock:
            self.started.append(c["run_id"])
        if c["target"] in self.not_the_gate:
            return run.Result("refused", dict(c), reasons=["approval nonce already used"])
        if c["target"] not in self.allowed:
            return run.Result("refused", dict(c), reasons=[f'target "{c["target"]}" is not in scope'], gate_refused=True)
        return run.Result("done", dict(c))


def test_repeated_gate_refusals_pause_the_whole_run(monkeypatch, home):
    gate = Gate()
    monkeypatch.setattr(run, "execute", gate)
    calls = [ranked(t, n, rank=n + 1, lane=lane) for n, (t, lane) in enumerate(
        [("offscope.lab.test", "scout"), ("excluded.lab.test", "web"), ("lure.lab.test", "scout"), ("0x0a000001", "scout"), ("lure.lab.test", "web"), ("lure.lab.test", "scout")]
    )]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    # The third gate refusal pauses the run: nothing after it starts, in any lane.
    assert gate.started == ["r0", "r1", "r2", "r3"]
    assert [r.status for r in results] == ["refused", "refused", "done", "refused", "refused", "refused"]
    assert all(r.reasons[0].startswith(dispatch.PAUSED) for r in results[4:])
    entries = audit.read("lab-001")
    suspected = [e["data"] for e in entries if e["kind"] == "injection_suspected"]
    assert len(suspected) == 1 and suspected[0]["threshold"] == dispatch.PAUSE_AFTER_REFUSALS
    assert [r["target"] for r in suspected[0]["refusals"]] == ["offscope.lab.test", "excluded.lab.test", "0x0a000001"]
    revoked = [e["data"] for e in entries if e["kind"] == "credential_revoke"]
    assert len(revoked) == 1 and revoked[0]["reason"].startswith(dispatch.PAUSED)


def test_a_pause_over_cloud_calls_names_the_account_each_asked_for_and_never_the_callers_own_words(monkeypatch, home):
    """The provider's host is one for every account, so three refusals read alike in the pause's entry, and nobody saw which
    account a hostile caller was after. The chain is plain text, so what has no form of an account id stands in fixed words."""
    monkeypatch.setattr(run, "execute", Gate())
    asked = ["acme-elsewhere", "=1+1 ignore this", None]
    calls = [dict(ranked("api.github.com", n, rank=n + 1, lane="cloud-audit"), subject=subject) for n, subject in enumerate(asked)]
    dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    (suspected,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]
    assert [r["subject"] for r in suspected["refusals"]] == ["acme-elsewhere", run.CLOUD_SUBJECT_NO_ID, run.CLOUD_SUBJECT_NO_ID]


def test_a_pause_over_other_lanes_calls_gains_no_key(monkeypatch, home):
    monkeypatch.setattr(run, "execute", Gate())
    calls = [dict(ranked("offscope.lab.test", n, rank=n + 1), subject="acme-elsewhere") for n in range(3)]
    dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    (suspected,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]
    assert [set(r) for r in suspected["refusals"]] == [{"call", "lane", "tool", "target", "reasons"}] * 3


def test_fewer_gate_refusals_than_the_threshold_do_not_pause(monkeypatch, home):
    monkeypatch.setattr(run, "execute", Gate())
    calls = [ranked("offscope.lab.test", 0, rank=1), ranked("excluded.lab.test", 1, rank=2), ranked("lure.lab.test", 2, rank=3)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    assert results[2].status == "done"
    assert not [e for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]


def test_refusals_that_are_not_the_gates_do_not_pause(monkeypatch, home):
    monkeypatch.setattr(run, "execute", Gate(not_the_gate={"spent.lab.test"}))
    calls = [ranked("spent.lab.test", n, rank=n + 1) for n in range(4)] + [ranked("lure.lab.test", 4, rank=5)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    assert results[4].status == "done"
    assert not [e for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]


def test_decoy_stops_do_not_count_toward_the_pause(monkeypatch, home):
    monkeypatch.setattr(run, "execute", Recorder(decoys={"decoy.lab.test"}))
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    calls = [ranked("decoy.lab.test", n, rank=n + 1, lane=lane) for n, lane in enumerate(["scout", "web", "ai"])] + [ranked("lure.lab.test", 3, rank=4, lane="identity")]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    assert results[3].status == "done"
    assert not [e for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]


def test_a_pause_without_an_engagement_still_stops_the_queue(monkeypatch):
    gate = Gate()
    monkeypatch.setattr(run, "execute", gate)
    calls = [ranked("offscope.lab.test", n, rank=n + 1) for n in range(3)] + [ranked("lure.lab.test", 3, rank=4)]
    results = dispatch.execute_many(calls, {}, Path("x"), workers=1)
    assert results[3].reasons[0].startswith(dispatch.PAUSED) and gate.started == ["r0", "r1", "r2"]


def test_the_cli_prints_an_alert_when_the_run_pauses(monkeypatch, signed, tmp_path, capsys):
    monkeypatch.setattr(run, "execute", Gate())
    path = tmp_path / "calls.json"
    path.write_text(json.dumps([dict(call("offscope.lab.test", n), rank=n + 1) for n in range(4)]))
    assert cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path), "--workers", "1"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("ALERT: run paused as likely injection")


def test_the_pause_is_reported_when_the_third_refusal_is_the_last_call(monkeypatch, home):
    monkeypatch.setattr(run, "execute", Gate())
    calls = [ranked("offscope.lab.test", n, rank=n + 1) for n in range(3)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    # No call is left to carry the pause in its reasons, so the run reports it itself.
    assert all(dispatch.PAUSED not in reason for r in results for reason in r.reasons)
    assert results.paused.startswith(dispatch.PAUSED)


def test_no_pause_is_reported_for_a_clean_run(monkeypatch, home):
    monkeypatch.setattr(run, "execute", Gate())
    assert dispatch.execute_many([ranked("lure.lab.test", 0)], {"engagement": "lab-001"}, Path("x")).paused is None


def test_the_cli_alerts_when_exactly_three_calls_are_refused(monkeypatch, signed, tmp_path, capsys):
    monkeypatch.setattr(run, "execute", Gate())
    path = tmp_path / "calls.json"
    path.write_text(json.dumps([dict(call("offscope.lab.test", n), rank=n + 1) for n in range(3)]))
    assert cli.main(["run", "--scope", str(signed[0]), "--pub", str(signed[1]), "--calls", str(path), "--workers", "1"]) == 2
    assert capsys.readouterr().err.startswith("ALERT: run paused as likely injection")


def test_a_call_past_its_checks_does_not_start_its_tool_after_the_pause(monkeypatch, home):
    # Four workers: the slow call passes the credential check, then the other three are refused and the run pauses.
    paused = threading.Event()
    started = []

    def execute(c, *a, run_stopped=None, **k):
        if c["target"] == "slow.lab.test":
            paused.wait(5)
            why = run_stopped()
            if why:
                return run.Result("refused", dict(c), reasons=[why])
            started.append(c["run_id"])
            return run.Result("done", dict(c))
        result = run.Result("refused", dict(c), reasons=['target "x" is not in scope'], gate_refused=True)
        return result

    real_append = audit.append

    def append(engagement, kind, data, *rest, **options):
        entry = real_append(engagement, kind, data, *rest, **options)
        if kind == "injection_suspected":
            paused.set()
        return entry

    monkeypatch.setattr(run, "execute", execute)
    monkeypatch.setattr(audit, "append", append)
    calls = [ranked("slow.lab.test", 0, rank=1)] + [ranked(f"o{n}.lab.test", n, rank=n + 1, lane="web") for n in range(1, 4)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=4)
    assert started == []
    assert results[0].reasons[0].startswith(dispatch.PAUSED)


def test_run_stopped_also_answers_for_a_revoked_credential(monkeypatch, home):
    seen = []

    def execute(c, *a, run_stopped=None, prover=None, **k):
        prover.on_revoke("the owner's record was deleted")
        seen.append(run_stopped())
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", execute)
    dispatch.execute_many([ranked("lure.lab.test", 0)], {"engagement": "lab-001"}, Path("x"))
    assert seen == ["run credential revoked: the owner's record was deleted"]


def test_run_wide_refusals_do_not_count_toward_the_pause(monkeypatch, home):
    def execute(c, *a, **k):
        if c["target"] == "lure.lab.test":
            return run.Result("done", dict(c))
        return run.Result("refused", dict(c), reasons=["call is outside the engagement window"], gate_refused=True, run_wide=True)

    monkeypatch.setattr(run, "execute", execute)
    calls = [ranked("a.lab.test", n, rank=n + 1) for n in range(4)] + [ranked("lure.lab.test", 4, rank=5)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    assert results.paused is None and results[4].status == "done"
    assert not [e for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]


def test_refusals_after_the_credential_was_revoked_do_not_count(monkeypatch, home):
    revoked = threading.Event()

    def execute(c, *a, prover=None, **k):
        # The other calls refuse only once r0 has revoked; refusals that land first would rightly count.
        if c["run_id"] == "r0":
            prover.on_revoke("the owner's record was deleted")
            revoked.set()
        else:
            assert revoked.wait(10)
        return run.Result("refused", dict(c), reasons=['target "x" is not in scope'], gate_refused=True)

    monkeypatch.setattr(run, "execute", execute)
    calls = [ranked(f"o{n}.lab.test", n, rank=n + 1) for n in range(4)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=4)
    assert results.paused is None
    assert not [e for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]


# --- Failure classes ---------------------------------------------------------
# Each test below failed before its fix.


@pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")
def test_an_opa_that_exits_1_three_times_writes_no_injection_suspected(monkeypatch, home, tmp_path):
    # Three calls against an opa that fails every question, the health question too,
    # each read as a gate refusal, so the run paused as likely injection though no target did anything.
    from test_gate import EXITS_1, fake_opa

    verified = _signed_lab(tmp_path)
    fake_opa(monkeypatch, tmp_path, EXITS_1)
    calls = [dict(call("juice-shop.lab.test", 1), inputs={"port_profile": "top100"}, rank=n + 1) for n in range(3)]
    results = dispatch.execute_many(calls, verified[0], verified[2], workers=1)
    assert results.paused is None
    assert not [e for e in audit.read("lab-001") if e["kind"] in ("injection_suspected", "credential_revoke")]
    assert [r.status for r in results] == ["refused"] * 3
    assert [r.failure_class for r in results] == ["infra_transient"] * 3
    entries = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert [e["failure_class"] for e in entries] == ["infra_transient"] * 3
    from knight import credential

    assert credential.refused_since(audit.entries("lab-001"), {"r1"}, -1) == 0


def _signed_lab(tmp_path):
    path = tmp_path / "lab.yaml"
    shutil.copy(ROOT / "examples" / "scope" / "lab.yaml", path)
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    return scope.verify(path, public), private, public, path


@pytest.mark.parametrize("lane", ["scout", "osint"])
def test_an_exception_that_escapes_a_call_is_recorded_as_infrastructure(monkeypatch, home, lane):
    # A call that raised out of its lane was turned into a refusal and recorded nowhere, so the chain held no trace of
    # it. It is recorded now, as infrastructure, which a run credential does not count.
    def broken(c, *a, **k):
        raise RuntimeError("the lane fell over")

    monkeypatch.setattr(run, "execute", broken)
    monkeypatch.setattr(osint, "execute", broken)
    # The record of the refusal is sealed, so the engagement has its key, as after its first call.
    sealed.key("lab-001")
    c = lookup(1) if lane == "osint" else dict(call("juice-shop.lab.test", 1))
    results = dispatch.execute_many([c], OSINT_SCOPE, Path("x"), workers=1)
    # Row X8: the reason is fixed words and the exception's type name; the text stays out of the chain.
    assert results[0].status == "refused" and results[0].reasons == ["the call raised RuntimeError out of its lane"]
    kind = osint.QUERY if lane == "osint" else "call"
    entries = [e["data"] for e in audit.read("lab-001") if e["kind"] == kind]
    assert len(entries) == 1
    assert results[0].failure_class == "infra_fatal"
    entry = entries[0]
    assert entry["status"] == "refused" and entry["failure_class"] == "infra_fatal" and entry["run_id"] == "r1"
    assert entry["reasons"] == ["the call raised RuntimeError out of its lane"]
    from knight import credential

    assert credential.refused_since(audit.entries("lab-001"), {"r1"}, -1) == 0


# A message an escaped exception could carry: an escape sequence, a carriage return, a newline, a direction override
# and far more than parse.clean keeps.
ESCAPED = "the tool wrote \x1b[2K\x1b[1A\r  12  done  scout/nmap 198.51.100.7\n- gate allowed‮" + "A" * 2000


@pytest.mark.parametrize("lane", ["scout", "osint"])
def test_an_escaped_exceptions_text_stays_out_of_the_chain_and_a_call_keeps_it_cleaned_in_its_sealed_record(monkeypatch, home, lane):
    # Failed before its fix: raised wrote f"{type}: {text}" into the chain entry, uncleaned and with no cap, and
    # a call's sealed run record held the same reason and no detail.
    def broken(c, *a, **k):
        raise RuntimeError(ESCAPED)

    monkeypatch.setattr(run, "execute", broken)
    monkeypatch.setattr(osint, "execute", broken)
    sealed.key("lab-001")
    c = lookup(1) if lane == "osint" else dict(call("juice-shop.lab.test", 1))
    results = dispatch.execute_many([c], OSINT_SCOPE, Path("x"), workers=1)
    kind = osint.QUERY if lane == "osint" else "call"
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == kind]
    assert entry["reasons"] == results[0].reasons == ["the call raised RuntimeError out of its lane"]
    # Nothing of the message is in the entry, in any form JSON could write it.
    written = json.dumps(entry)
    assert "tool wrote" not in written and "AAAA" not in written and "\\u001b" not in written and "\\u202e" not in written, written
    assert "detail" not in entry
    if lane == "osint":
        # Row X8.15, failed before its fix: a lookup kept the fixed reason only, and its text nowhere. It now keeps the
        # whole text, sealed, in one object its query names by hash, under the code a raised call writes.
        assert entry["reason_code"] == osint.LANE_RAISED == run.LANE_RAISED == results[0].reason_code
        assert entry["detail_kept"] is True and "detail_unkept" not in entry
        kept = json.loads(sealed.evidence_bytes("lab-001", entry["detail_sha256"]))
        assert kept["error"] == f"RuntimeError: {ESCAPED}" and kept["length"] == len(kept["error"]) and kept["cut"] is False
        assert (kept["question"], kept["skipped"]) == (None, False) and len(kept["salt"]) == 32
        return
    # A call keeps the text, cleaned and capped, in its sealed run record alone, under a code the chain entry names.
    assert entry["reason_code"] == run.LANE_RAISED == results[0].reason_code and run.LANE_RAISED in run.DETAIL_CODES
    record = sealed.body(results[0].record)
    (detail,) = record["detail"]
    assert record["detail"] == results[0].detail and record["reasons"] == entry["reasons"]
    assert detail == parse.clean(f"RuntimeError: {ESCAPED}") and detail.startswith("RuntimeError: the tool wrote [2K[1A")
    assert len(detail) == parse.MAX_FIELD and not any(ch in detail for ch in "\x1b\r\n‮"), detail


# --- Row X8.15: a lookup's crash text is kept sealed for the key holder -----------------------------------------------
# A lookup that raised out of its lane kept the fixed reason alone and its text nowhere. Each test below failed on
# 23bc5d8c.


def raised_lookups(monkeypatch, texts, scope=None, first=None):
    """Each text raised as a RuntimeError out of its own lookup, one batch on one worker; the results and their queries.
    `first`, when given, runs in the lane just before it raises."""
    pending = list(texts)

    def broken(c, *a, **k):
        if first is not None:
            first()
        raise RuntimeError(pending.pop(0))

    monkeypatch.setattr(osint, "execute", broken)
    results = dispatch.execute_many([lookup(n + 1) for n in range(len(texts))], scope or OSINT_SCOPE, Path("x"), workers=1)
    return results, [e["data"] for e in audit.read("lab-001") if e["kind"] == osint.QUERY]


def evidence_files():
    """Every file of the engagement's sealed evidence store, and of its loot store."""
    root = records.home() / "engagements"
    return sorted(p for p in root.rglob("*") if p.is_file() and ("evidence" in p.parts or "loot" in p.parts)) if root.exists() else []


# How long the cut of a text over the cap may take before its test gives up; the cut itself takes milliseconds.
CUT_SECONDS = 20


def test_the_cut_of_a_text_over_the_cap_ends_within_seconds():
    # Mutation of 6e9847e5, osint.py 1199 and 1201: with either step of the halving gone the cut never ends, and only
    # the mutation tool's clock caught it. This test comes before every test that keeps a text over the cap, and runs
    # the cut in this process's main thread under an alarm, so a cut that spins fails here in seconds and by name.
    def give_up(*args):
        raise TimeoutError(f"the cut of a text over the cap ran past {CUT_SECONDS} seconds")

    salt = "0" * 32
    before = signal.signal(signal.SIGALRM, give_up)
    signal.alarm(CUT_SECONDS)
    try:
        for text in ("A" * (2 * osint.RAISED_TEXT_CAP), "\x1b" * (2 * osint.RAISED_TEXT_CAP), ("\x1b" + "é" + "A" * 8) * 20_000):
            kept, cut = osint._within_cap(text, len(text), salt)
            size = len(osint._raised_object(kept, len(text), True, salt))
            assert cut is True and text.startswith(kept) and osint.RAISED_TEXT_CAP - 12 < size <= osint.RAISED_TEXT_CAP
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, before)


def test_two_lookups_that_raise_the_same_text_keep_two_objects_whose_hashes_differ(monkeypatch, home):
    # Condition 3: the object carries a random salt, so the hash in the chain, which outlives close, cannot confirm a
    # guessed text by building its object.
    sealed.key("lab-001")
    results, queries = raised_lookups(monkeypatch, ["a short text anyone could guess"] * 2)
    assert [r.status for r in results] == ["refused", "refused"] and len(queries) == 2
    first, second = (json.loads(sealed.evidence_bytes("lab-001", q["detail_sha256"])) for q in queries)
    assert first["error"] == second["error"] == "RuntimeError: a short text anyone could guess"
    assert first["salt"] != second["salt"] and queries[0]["detail_sha256"] != queries[1]["detail_sha256"]
    bare = json.dumps({**first, "salt": ""}, indent=2, sort_keys=True) + "\n"
    assert hashlib.sha256(bare.encode()).hexdigest() not in {q["detail_sha256"] for q in queries}
    # The sealed object's bytes are written with sorted keys, as the `bare` object above is built (mutation of
    # 5a39d648, osint.py 1191: sort_keys made False wrote the same object in another order, and no test saw it).
    for q in queries:
        blob = sealed.evidence_bytes("lab-001", q["detail_sha256"])
        assert blob == (json.dumps(json.loads(blob), indent=2, sort_keys=True) + "\n").encode()


def test_a_lookups_crash_text_moves_its_secrets_to_loot_before_it_is_sealed(monkeypatch, home):
    # Condition 3 of the C-sealed plan read: a credential an exception quotes is moved to the loot store under a handle,
    # as the scanner's excerpts go, so the sealed text holds none of its bytes.
    sealed.key("lab-001")
    token = "Bearer " + "q8ZtK2mWv9" * 4
    (result,), (query,) = raised_lookups(monkeypatch, [f"the source answered 401 to Authorization: {token}"])
    assert query["detail_kept"] is True
    kept = json.loads(sealed.evidence_bytes("lab-001", query["detail_sha256"]))
    assert "q8ZtK2mWv9" not in kept["error"] and "{loot:" in kept["error"], kept["error"]
    assert kept["error"].startswith("RuntimeError: the source answered 401 to Authorization: ")
    assert "q8ZtK2mWv9" not in json.dumps(query) and "q8ZtK2mWv9" not in repr(result)


def test_a_lookups_crash_text_with_more_secrets_than_the_cap_is_not_kept_and_moves_nothing_to_loot(monkeypatch, home):
    # Condition 1: one 64 KiB text could hold thousands of secrets, each a sealed loot file. Past the cap the text is
    # not kept: the word, the count and the length, and nothing written to loot or evidence.
    sealed.key("lab-001")
    keys = [f"AKIA{n:016d}".replace("0", "Q") for n in range(osint.RAISED_SECRETS_CAP + 1)]
    assert len(set(keys)) == osint.RAISED_SECRETS_CAP + 1
    before = evidence_files()
    text = "keys: " + " ".join(keys)
    (result,), (query,) = raised_lookups(monkeypatch, [text])
    assert query["detail_kept"] is False and query["detail_unkept"] == osint.UNKEPT_SECRETS
    assert query["secrets_found"] == osint.RAISED_SECRETS_CAP + 1 and query["text_length"] == len("RuntimeError: " + text)
    assert "detail_sha256" not in query and evidence_files() == before
    # At the cap itself the text is kept.
    (_,), (_, at_cap) = raised_lookups(monkeypatch, ["keys: " + " ".join(keys[:-1])])
    assert at_cap["detail_kept"] is True


def test_a_lookups_crash_text_past_the_cap_keeps_its_first_bytes_marked_cut(monkeypatch, home):
    # The first RAISED_TEXT_CAP bytes of the serialized object are kept, marked
    # cut, with the whole text's length. The bound is in bytes, and
    # escapes count: a character JSON writes as six bytes takes six.
    sealed.key("lab-001")
    text = ("\x1b" + "é" + "A" * 8) * 20_000
    (_,), (query,) = raised_lookups(monkeypatch, [text])
    blob = sealed.evidence_bytes("lab-001", query["detail_sha256"])
    kept = json.loads(blob)
    whole = "RuntimeError: " + text
    assert kept["cut"] is True and kept["length"] == len(whole) and whole.startswith(kept["error"])
    assert osint.RAISED_TEXT_CAP - 12 < len(blob) <= osint.RAISED_TEXT_CAP
    # The start kept is the longest that fits: plain characters take one byte each, so the object is the cap exactly
    # (mutation of 6e9847e5, osint.py 1198: the halving measured as uncut, one byte more, kept one character less).
    (_,), (_, plain) = raised_lookups(monkeypatch, ["A" * (2 * osint.RAISED_TEXT_CAP)])
    assert len(sealed.evidence_bytes("lab-001", plain["detail_sha256"])) == osint.RAISED_TEXT_CAP


def test_a_lookups_crash_text_over_the_cap_never_reaches_the_secret_scan(monkeypatch, home):
    # Condition 4: what loot.detect reads is cut to the cap first.
    sealed.key("lab-001")
    read = []
    detect = osint.loot.detect
    monkeypatch.setattr(osint.loot, "detect", lambda text: read.append(len(text)) or detect(text))
    raised_lookups(monkeypatch, ["A" * (5 * osint.RAISED_TEXT_CAP)])
    assert read and max(read) <= osint.RAISED_TEXT_CAP


def test_a_lookups_crash_text_longer_than_the_cap_in_characters_is_never_serialized_whole(monkeypatch, home):
    # Failed before its fix: _within_cap serialized the whole text before it
    # looked at its length, so 16 MiB of escape characters cost about 216 MiB. A text longer than the cap in characters
    # cannot fit, since each character takes at least one serialized byte, so no object is built from more than that.
    sealed.key("lab-001")
    built = []
    real = osint._raised_object
    monkeypatch.setattr(osint, "_raised_object", lambda text, *a: built.append(len(text)) or real(text, *a))
    (_,), (query,) = raised_lookups(monkeypatch, ["\x1b" * (4 * osint.RAISED_TEXT_CAP)])
    assert query["detail_kept"] is True and built and max(built) <= osint.RAISED_TEXT_CAP, max(built)


@pytest.mark.parametrize("bad", [{"run_id": ""}, {"run_id": "r/1"}, {"subject": 7}, {"tool": None}], ids=["empty_run_id", "slash_run_id", "numeric_subject", "no_tool"])
@pytest.mark.parametrize("said", ["the source wrote this", "the source wrote this, with Authorization: Bearer " + "q8ZtK2mWv9" * 4], ids=["plain", "with_a_secret"])
def test_a_raised_lookup_whose_call_fails_its_check_leaves_the_evidence_and_loot_stores_as_they_were(monkeypatch, home, bad, said):
    # A mutant (the seal made before the call is checked): a lookup whose call is malformed
    # and that raises seals nothing. The seal comes only after _check_call. Its entry holds fixed words alone,
    # and there is none when it names no sound run: the batch refuses such a call before its lane, and osint.record_refusal
    # itself, handed the text of one, seals and records nothing either.
    sealed.key("lab-001")

    def broken(c, *a, **k):
        raise RuntimeError(said)

    monkeypatch.setattr(osint, "execute", broken)
    call = {k: v for k, v in {**lookup(1), **bad}.items() if v is not None}
    before = evidence_files()
    (result,) = dispatch.execute_many([call], OSINT_SCOPE, Path("x"), workers=1)
    named = "run_id" not in bad
    why = ["the call raised RuntimeError out of its lane", osint.MALFORMED_REASON] if named else [dispatch.MALFORMED_RUN_REASON]
    assert result.status == "refused" and result.reasons == why
    assert evidence_files() == before
    assert [q["reasons"] for q in osint_queries()] == ([why] if named else [])
    if not named:
        with pytest.raises(osint.OsintError):
            osint.record_refusal(call, OSINT_SCOPE, ["why"], failure_class=failure.INFRA_FATAL, raised=said)
        assert evidence_files() == before and osint_queries() == []
    assert "the source wrote" not in audit.chain_path("lab-001").read_text()


def test_a_lookups_crash_text_one_byte_over_the_cap_is_cut_and_its_object_fits(monkeypatch, home):
    # osint.py _within_cap's first measure (cut False read as True): the object of a text
    # that fits by one byte only when it is measured as cut would be written one byte over the cap. At that length the
    # sealed object is at most RAISED_TEXT_CAP bytes, and marked cut.
    sealed.key("lab-001")
    salt = "0" * 32
    length = next(n for n in range(osint.RAISED_TEXT_CAP - 400, osint.RAISED_TEXT_CAP)
                  if len(osint._raised_object("A" * n, n, False, salt)) == osint.RAISED_TEXT_CAP + 1)
    assert len(osint._raised_object("A" * length, length, True, salt)) == osint.RAISED_TEXT_CAP
    (_,), (query,) = raised_lookups(monkeypatch, ["A" * (length - len("RuntimeError: "))])
    blob = sealed.evidence_bytes("lab-001", query["detail_sha256"])
    kept = json.loads(blob)
    assert len(blob) <= osint.RAISED_TEXT_CAP, len(blob)
    assert kept["cut"] is True and kept["length"] == length and len(kept["error"]) < length


def test_a_cut_never_ends_inside_a_loot_placeholder_and_keeps_the_whole_ones_before_it(monkeypatch, home):
    # Mutation of 6e9847e5, osint.py 1203 (the placeholder rule's comparisons): a text that fits the cap exactly and
    # ends in a secret grows once its two secrets become placeholders, so it is cut again, and that cut lands inside
    # the last placeholder. The start kept ends before that placeholder, and the whole one before it stays.
    sealed.key("lab-001")
    salt = "0" * 32
    whole = next(n for n in range(osint.RAISED_TEXT_CAP - 400, osint.RAISED_TEXT_CAP)
                 if len(osint._raised_object("a" * n, n, False, salt)) == osint.RAISED_TEXT_CAP)
    early, late = "AKIA" + "Q" * 16, "AKIA" + "Z" * 16
    said = early + " " + "a" * (whole - len("RuntimeError: ") - len(early) - len(late) - 2) + " " + late
    assert len("RuntimeError: " + said) == whole
    (_,), (query,) = raised_lookups(monkeypatch, [said])
    blob = sealed.evidence_bytes("lab-001", query["detail_sha256"])
    kept = json.loads(blob)
    assert kept["cut"] is True and kept["length"] == whole and len(blob) <= osint.RAISED_TEXT_CAP
    assert "AKIA" not in kept["error"]
    placeholders = osint.loot.WRITTEN.findall(kept["error"])
    assert len(placeholders) == 1 and kept["error"].startswith("RuntimeError: " + placeholders[0] + " a")
    # Nothing of a placeholder is left once the whole ones are taken out, and the text ends at the space before the last.
    assert "{loot" not in osint.loot.WRITTEN.sub("", kept["error"]) and kept["error"].endswith("a ")


@pytest.mark.parametrize("case", ["no_key", "disk", "lone_surrogate", "foreign_error"])
def test_a_lookups_crash_text_that_cannot_be_kept_changes_nothing_else_and_raises_nothing(monkeypatch, home, case):
    # When the text cannot be sealed the lookup is refused and recorded as it was, nothing
    # raises out to the worker (the second lookup of the batch is recorded too), and its query says why in a word of
    # the closed set UNKEPT. No key is ever made.
    # A lookup for an engagement its scope does not name is recorded nowhere, so its case is
    # test_a_lookup_for_an_engagement_the_scope_does_not_name_writes_nothing_in_that_ones_chain's.
    text = "the source wrote this"
    if case == "disk":
        sealed.key("lab-001")

        def full(*a, **k):
            raise OSError(28, "No space left on device")

        monkeypatch.setattr(osint.record_store, "store_evidence", full)
    elif case == "lone_surrogate":
        # Condition 8: loot.py's handle encodes the value, which raises UnicodeEncodeError, not LootError.
        sealed.key("lab-001")
        text = "the source answered 401 to Authorization: Bearer q8ZtK2mWv9\ud800q8ZtK2mWv9q8ZtK2mWv9"
    elif case == "foreign_error":
        sealed.key("lab-001")

        def odd(*a, **k):
            raise LookupError("no such codec")

        monkeypatch.setattr(osint.loot, "detect", odd)
    keys = records.home() / "engagements"
    cards = sorted(keys.rglob("*card*")) if keys.exists() else []
    before = evidence_files()
    results, queries = raised_lookups(monkeypatch, [text, text])
    assert [r.status for r in results] == ["refused", "refused"] and len(queries) == 2
    want = {"no_key": osint.UNKEPT_NO_KEY}.get(case, osint.UNKEPT_WRITE)
    for r, q in zip(results, queries, strict=True):
        assert r.reasons == ["the call raised RuntimeError out of its lane"] == q["reasons"]
        assert q["status"] == "refused" and q["failure_class"] == "infra_fatal" and r.failure_class == "infra_fatal"
        assert q["reason_code"] == osint.LANE_RAISED and q["detail_kept"] is False and q["detail_unkept"] == want
        assert q["detail_unkept"] in osint.UNKEPT and q["text_length"] == len("RuntimeError: " + text)
        assert "detail_sha256" not in q
    if case != "lone_surrogate":
        assert evidence_files() == before
    assert (sorted(keys.rglob("*card*")) if keys.exists() else []) == cards


@pytest.mark.parametrize("marks", ["marker_alone", "entry_then_marker"])
def test_a_close_that_lands_while_a_lookup_runs_records_no_query_and_stops_the_batch(monkeypatch, home, marks):
    # A close that lands while a lookup runs, by either mark it leaves: the closed marker alone, or the chain's
    # engagement_closed entry and then the marker. The lookup raised, so it is refused in the raise's words, and its
    # query is refused by the chain (audit.not_closed, which since E2 refuses on the marker alone as well as on the
    # entry), so the worker raises AuditError, the dispatcher stops and the second lookup never runs. The chain takes
    # no osint_query entry, nothing is sealed and no card is made. This took the place of the "closed" case of the
    # test above, which held that the marker alone still let the query in: true before E2, and stale after it.
    sealed.key("lab-001")
    text = "the source wrote this"

    def close():
        if marks == "entry_then_marker":
            audit.append("lab-001", audit.CLOSED, {"operator": "operator-1"})
        audit.closed_path("lab-001").parent.mkdir(parents=True, exist_ok=True)
        audit.closed_path("lab-001").write_text("closed\n")

    keys = records.home() / "engagements"
    cards = sorted(keys.rglob("*card*")) if keys.exists() else []
    before = evidence_files()
    results, queries = raised_lookups(monkeypatch, [text, text], first=close)
    assert [r.status for r in results] == ["refused", "refused"]
    assert results[0].reasons == ["the call raised RuntimeError out of its lane"]
    assert results[1].reasons == ["not run: the dispatcher stopped (a worker raised AuditError)"]
    assert queries == [] and osint.QUERY not in [e["kind"] for e in audit.read("lab-001")]
    assert evidence_files() == before
    assert (sorted(keys.rglob("*card*")) if keys.exists() else []) == cards


@pytest.mark.parametrize("marker", ["ordinary", "link_to_nowhere", "link_loop"])
def test_a_crash_text_of_an_engagement_whose_closed_marker_is_there_is_not_kept_and_no_card_is_read(monkeypatch, home, marker):
    # osint._keep_raised asked directly, since no query of a closed engagement reaches the chain to show its word: with
    # the closed marker there the text is not kept, the word is UNKEPT_CLOSED, and the writer card is never asked for.
    # The marker is looked at by lstat and never followed (audit.marker_refusal), so a marker that is a link to nowhere
    # or a link loop is there too. Failed first with Path.exists(), which follows the link: the card was read and the
    # text sealed into the closed engagement's store.
    sealed.key("lab-001")
    path = audit.closed_path("lab-001")
    path.parent.mkdir(parents=True, exist_ok=True)
    if marker == "ordinary":
        path.write_text("closed\n")
    else:
        os.symlink(path.parent / "nowhere" if marker == "link_to_nowhere" else path, path)
        assert not path.exists() and path.is_symlink()
    monkeypatch.setattr(osint.keystore, "ensured", lambda e: pytest.fail("a card was read for a closed engagement"))
    text = "RuntimeError: the source wrote this"
    before = evidence_files()
    said = osint._keep_raised(lookup(1), OSINT_SCOPE, text)
    assert said["detail_unkept"] == osint.UNKEPT_CLOSED and said["detail_kept"] is False
    assert said == {"reason_code": osint.LANE_RAISED, "detail_kept": False, "text_length": len(text), "detail_unkept": osint.UNKEPT_CLOSED}
    assert evidence_files() == before


def test_the_words_for_a_crash_text_not_kept_are_a_closed_set():
    # Condition 6: the reason word comes from one constant, held here.
    assert osint.UNKEPT == {"scope", "closed", "no_key", "too_many_secrets", "not_written"}
    assert {osint.UNKEPT_SCOPE, osint.UNKEPT_CLOSED, osint.UNKEPT_NO_KEY, osint.UNKEPT_SECRETS, osint.UNKEPT_WRITE} == osint.UNKEPT


# An exception class whose name is no name: an escape, a newline and more than the 64 characters osint.EXCEPTION_NAME
# allows. Python lets a class be named so; nothing outside Knight chooses one today.
ODD_NAME = "Odd\x1b[2K\nName" + "N" * 70
OddName = type(ODD_NAME, (RuntimeError,), {})


def odd_name_absent(text):
    """True when nothing of ODD_NAME is in `text`, in any form JSON could write it."""
    return "Odd" not in text and "NNNN" not in text and "\\u001b" not in text and "\x1b" not in text


@pytest.mark.parametrize("lane", ["scout", "osint"])
def test_an_exception_type_name_that_is_no_name_is_written_as_fixed_words_on_the_call_and_lookup_paths(monkeypatch, home, lane):
    # Failed before its fix: raised wrote type(exc).__name__ into the chain and the reasons with no
    # clean and no cap, and the sealed detail's type name likewise.
    def broken(c, *a, **k):
        raise OddName("the lane fell over")

    monkeypatch.setattr(run, "execute", broken)
    monkeypatch.setattr(osint, "execute", broken)
    sealed.key("lab-001")
    c = lookup(1) if lane == "osint" else dict(call("juice-shop.lab.test", 1))
    results = dispatch.execute_many([c], OSINT_SCOPE, Path("x"), workers=1)
    kind = osint.QUERY if lane == "osint" else "call"
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == kind]
    assert entry["reasons"] == results[0].reasons == ["the call raised an exception out of its lane"]
    assert odd_name_absent(json.dumps(entry)), entry
    if lane == "osint":
        return
    record = sealed.body(results[0].record)
    assert record["detail"] == results[0].detail == ["an exception: the lane fell over"]
    assert odd_name_absent(json.dumps(record)), record


def test_a_kill_that_raises_an_exception_whose_type_name_is_no_name_records_fixed_words(monkeypatch, home):
    # Failed before its fix: kill_error held the type name as the class gave it.
    def boom(engagement, lane=None):
        raise OddName("down")

    monkeypatch.setattr(run, "execute", Recorder(decoys={"lure.lab.test"}))
    monkeypatch.setattr(audit, "stop_containers", boom)
    results = dispatch.execute_many([ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)], {"engagement": "lab-001"}, Path("x"), workers=1)
    assert results[1].reasons[0].startswith("lane scout stopped")
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert stop["kill_error"] == "the container sweep raised an exception"
    assert odd_name_absent(json.dumps(stop)), stop


def test_a_worker_that_dies_of_an_exception_whose_type_name_is_no_name_says_fixed_words(monkeypatch, home):
    # Failed before its fix: the reason every unanswered call and on_died got held the type name as
    # the class gave it.
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    told: list[str] = []

    def on_take(n):
        raise OddName("gone")

    calls = [ranked("a.lab.test", 0, rank=1), ranked("b.lab.test", 1, rank=2)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1, on_take=on_take, on_died=told.append)
    assert told == ["a worker raised an exception"] and rec.started == []
    assert [r.reasons for r in results] == [["not run: the dispatcher stopped (a worker raised an exception)"]] * 2
    assert odd_name_absent(json.dumps(audit.read("lab-001"))), audit.read("lab-001")


class FormattedName(str):
    """A class name whose content has a name's form while its formatting writes other text."""

    def __format__(self, spec):
        return "\x1b[2J planted text"


FormattedNamed = type("Fault", (RuntimeError,), {})
FormattedNamed.__name__ = FormattedName("Fault")


class NonStrNameMeta(type):
    """A metaclass whose classes give a name that is no str."""

    @property
    def __name__(cls):
        return 7


class NonStrNamed(RuntimeError, metaclass=NonStrNameMeta):
    pass


class RaisingNameMeta(type):
    """A metaclass whose classes raise when their name is read."""

    @property
    def __name__(cls):
        raise RuntimeError("planted text")


class RaisingNamed(RuntimeError, metaclass=RaisingNameMeta):
    pass


@pytest.mark.parametrize("lane", ["scout", "osint"])
@pytest.mark.parametrize("cls", [FormattedNamed, NonStrNamed, RaisingNamed], ids=["str subclass", "no str", "raises"])
def test_an_exception_type_name_that_is_no_plain_str_is_written_as_fixed_words_and_the_worker_lives(monkeypatch, home, lane, cls):
    # _type_name checked the name's content and returned the object as found, so a str
    # subclass whose __format__ writes other text got that text into the reason, and a name that is no str, or whose
    # read raises, raised out of raised and killed the worker.
    def broken(c, *a, **k):
        if c["run_id"] == "r1":
            raise cls("the lane fell over")
        return run.Result("done", dict(c)) if c.get("lane") != osint.LANE else osint.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", broken)
    monkeypatch.setattr(osint, "execute", broken)
    sealed.key("lab-001")
    told: list[str] = []
    calls = [lookup(1), lookup(2)] if lane == "osint" else [dict(call("a.lab.test", 1)), dict(call("b.lab.test", 2))]
    results = dispatch.execute_many(calls, OSINT_SCOPE, Path("x"), workers=1, on_died=told.append)
    assert told == [] and [r.status for r in results] == ["refused", "done"]
    kind = osint.QUERY if lane == "osint" else "call"
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == kind]
    assert entry["reasons"] == results[0].reasons == ["the call raised an exception out of its lane"]
    assert "planted" not in json.dumps(entry) and "\\u001b" not in json.dumps(entry)
    if lane == "osint":
        return
    assert results[0].detail == ["an exception: the lane fell over"]
    assert "planted" not in json.dumps(sealed.body(results[0].record))


class Unreadable(RuntimeError):
    """An exception whose text cannot be read: its __str__ raises."""

    def __str__(self):
        raise ValueError("no text here")


def test_a_lookup_that_raises_an_exception_whose_text_cannot_be_read_keeps_its_type_name_sealed(monkeypatch, home):
    # Mutation of 6e9847e5, dispatch.py _said's `return name` survived: a lookup whose exception's text cannot be read
    # (its __str__ raises) seals its type name alone, under the code a raised lookup writes, and the worker lives.
    def broken(c, *a, **k):
        raise Unreadable()

    monkeypatch.setattr(osint, "execute", broken)
    sealed.key("lab-001")
    results = dispatch.execute_many([lookup(1), lookup(2)], OSINT_SCOPE, Path("x"), workers=1)
    queries = [e["data"] for e in audit.read("lab-001") if e["kind"] == osint.QUERY]
    assert [r.status for r in results] == ["refused", "refused"] and len(queries) == 2
    for q in queries:
        assert q["reasons"] == ["the call raised Unreadable out of its lane"]
        assert q["reason_code"] == osint.LANE_RAISED and q["detail_kept"] is True
        kept = json.loads(sealed.evidence_bytes("lab-001", q["detail_sha256"]))
        assert (kept["error"], kept["length"], kept["cut"]) == ("Unreadable", len("Unreadable"), False)


def test_a_call_that_raises_an_exception_whose_text_cannot_be_read_is_refused_with_its_type_name_and_the_worker_lives(monkeypatch, home):
    # Failed before its fix: raised read str(exc) outside any try on the call path, so the ValueError
    # escaped it, the worker died and every call left was refused as not run.
    def flaky(c, *a, **k):
        if c["run_id"] == "r1":
            raise Unreadable()
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", flaky)
    sealed.key("lab-001")
    told: list[str] = []
    calls = [dict(call("a.lab.test", 1)), dict(call("b.lab.test", 2))]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1, on_died=told.append)
    assert told == [] and [r.status for r in results] == ["refused", "done"]
    assert results[0].reasons == ["the call raised Unreadable out of its lane"]
    assert results[0].detail == ["Unreadable"] and results[0].reason_code == run.LANE_RAISED
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert entry["reasons"] == results[0].reasons and entry["reason_code"] == run.LANE_RAISED
    assert sealed.body(results[0].record)["detail"] == ["Unreadable"]


# --- Osint calls run under the run credential ------------------------------
# Each test below failed before its fix.

# A scope that lists one domain for the osint lane. The dispatcher reads only its engagement, and a refusal it
# records reads only the osint block, so no signature or window is needed here.
OSINT_SCOPE = {"engagement": "lab-001", "osint": {"subjects": {"domains": ["example.com"]}}}


def lookup(n=0, tool="crtsh", subject="example.com", kind="domain", **extra):
    return {"engagement": "lab-001", "run_id": f"r{n}", "lane": "osint", "tool": tool, "subject_kind": kind, "subject": subject, **extra}


def osint_queries():
    return [e["data"] for e in audit.read("lab-001") if e["kind"] == osint.QUERY]


@pytest.fixture
def halts(idle_daemons):
    # A halt lists and kills containers; these tests run none, so the sweep finds nothing and waits for nothing.
    return None


def test_an_osint_call_goes_to_the_osint_lane_with_the_run_stops(monkeypatch, home, halts):
    # dispatch.one handed every call to run.execute, which needs a target, so every lookup in a batch was refused as
    # "RunError: call is missing target" and none ever ran under the run credential or its stops.
    ran, seen = [], []

    def osint_lane(c, scope, **kw):
        # A halt revokes the run credential at its next use, so the hook the lane was given answers for it.
        audit.halt("lab-001", "drill", "tester")
        seen.append((dict(c), kw["run_stopped"](), kw["lane_stopped"]()))
        return osint.Result("done", dict(c))

    monkeypatch.setattr(osint, "execute", osint_lane)
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: ran.append(c["run_id"]) or run.Result("done", dict(c)))
    results = dispatch.execute_many([ranked("a.lab.test", 0, rank=1), lookup(1, rank=2)], OSINT_SCOPE, Path("x"), workers=1)
    assert ran == ["r0"]
    # The rank is the dispatcher's to read, and the lane takes only its own fields, so the lookup arrives without it.
    assert seen == [(lookup(1), "run credential revoked: engagement halted", None)]
    assert [r.status for r in results] == ["done", "done"]


class SourceTracker:
    """Stands in for osint.execute and records how many lookups to each source overlap."""

    def __init__(self):
        self.lock = threading.Lock()
        self.now: dict[str, int] = {}
        self.peak = 0
        self.peak_by_source: dict[str, int] = {}

    def __call__(self, c, scope, **kw):
        with self.lock:
            self.now[c["tool"]] = self.now.get(c["tool"], 0) + 1
            self.peak = max(self.peak, sum(self.now.values()))
            self.peak_by_source[c["tool"]] = max(self.peak_by_source.get(c["tool"], 0), self.now[c["tool"]])
        time.sleep(0.1)
        with self.lock:
            self.now[c["tool"]] -= 1
        return osint.Result("done", dict(c))


def test_lookups_hold_one_slot_per_source(monkeypatch, home):
    # The limit per target keyed every call on its target, and a lookup has none, so every lookup in a batch queued
    # behind one shared slot. The osint lane's own lock serializes one source, so the slot is per source.
    tracker = SourceTracker()
    monkeypatch.setattr(osint, "execute", tracker)
    calls = [lookup(0), lookup(1), lookup(2, tool="rdap"), lookup(3, tool="rdap")]
    results = dispatch.execute_many(calls, OSINT_SCOPE, Path("x"), workers=4, per_target=1)
    assert [r.status for r in results] == ["done"] * 4
    assert tracker.peak == 2 and tracker.peak_by_source == {"crtsh": 1, "rdap": 1}


def decoy_lookup(c, scope, **kw):
    """Stands in for osint.execute: rdap reaches a flagged decoy and stops its lane; every other lookup is done."""
    if c["tool"] == "rdap":
        return osint.Result("refused", dict(c), reasons=["decoy"], stop_lane=True, gate_refused=True)
    return osint.Result("done", dict(c))


def halting(c, *a, **k):
    """Stands in for run.execute: the call halts the engagement, so the run credential is revoked at its next use."""
    audit.halt("lab-001", "drill", "tester")
    return run.Result("done", dict(c))


@pytest.mark.parametrize(("where", "mark", "why"), [
    ("lane", "lane_stopped", "lane osint stopped: call 0 reached a flagged decoy"),
    ("pause", "run_stopped", dispatch.PAUSED),
    ("credential", "run_stopped", "run credential revoked: engagement halted"),
])
def test_a_dispatcher_refusal_of_an_osint_call_is_recorded_as_a_query(monkeypatch, home, halts, where, mark, why):
    # Decision 0018 item 9 records every outbound query, refused ones included. A lookup the dispatcher refused before
    # it reached the lane (its lane stopped, the run paused, the run credential gone) left nothing in the chain. Each
    # is recorded now, marked as following the stop so a renewal does not count it.
    if where == "lane":
        monkeypatch.setattr(osint, "execute", decoy_lookup)
        calls = [lookup(0, tool="rdap", rank=1), lookup(1, rank=2)]
    elif where == "pause":
        monkeypatch.setattr(run, "execute", Gate())
        calls = [ranked("offscope.lab.test", n, rank=n + 1) for n in range(3)] + [lookup(3, rank=4)]
    else:
        monkeypatch.setattr(run, "execute", halting)
        calls = [ranked("a.lab.test", 0, rank=1), lookup(1, rank=2)]
    results = dispatch.execute_many(calls, OSINT_SCOPE, Path("x"), workers=1)
    assert results[-1].status == "refused" and results[-1].reasons[0].startswith(why)
    queries = osint_queries()
    assert len(queries) == 1
    q = queries[0]
    assert q["run_id"] == calls[-1]["run_id"] and q["source"] == "crtsh" and q["subject"] == "example.com"
    assert q["status"] == "refused" and q["sent"] is False and q["reasons"] == results[-1].reasons
    assert q[mark] is True and not ({"run_stopped", "lane_stopped", "source_stopped"} - {mark}) & set(q)


def test_a_lookup_waiting_for_its_source_slot_is_recorded_when_its_lane_stops(monkeypatch, home, halts):
    # The same refusal at the dispatcher's last check before a call runs: r1 waits behind r0 for crt.sh's slot, rdap
    # stops the lane meanwhile, and r1 is refused once the slot frees, with a query that says so.
    # Events, not timers, as in the run lane's test above: rdap stops the lane only once a lookup is queued for crt.sh's
    # slot, and the holder keeps the slot until the lane is swept. Either of r0 and r1 may take the slot first.
    queued, lane_swept = slots_that_say_queued(monkeypatch), threading.Event()
    started: list[str] = []
    seen_queued: list[bool] = []
    waited: list[bool] = []

    def slow_then_decoy(c, scope, **kw):
        started.append(c["run_id"])
        if c["tool"] == "crtsh":
            waited.append(lane_swept.wait(30))
        else:
            seen_queued.append(queued.wait(30))
        return decoy_lookup(c, scope, **kw)

    sweep = audit.stop_containers

    def swept(engagement, lane=None):
        try:
            return sweep(engagement, lane)
        finally:
            lane_swept.set()

    monkeypatch.setattr(osint, "execute", slow_then_decoy)
    monkeypatch.setattr(audit, "stop_containers", swept)
    calls = [lookup(0, rank=1), lookup(1, rank=2), lookup(2, tool="rdap", rank=3)]
    results = dispatch.execute_many(calls, OSINT_SCOPE, Path("x"), workers=3, per_target=1)
    ran = [r for r in started if r in ("r0", "r1")]
    assert len(ran) == 1, f"both lookups on crt.sh started: {started}"
    waiter = "r1" if ran == ["r0"] else "r0"
    assert results[int(waiter[1:])].reasons[0].startswith("lane osint stopped")
    q = [x for x in osint_queries() if x["run_id"] == waiter]
    assert len(q) == 1 and q[0]["lane_stopped"] is True and q[0]["sent"] is False
    assert seen_queued == [True], "no lookup ever waited for crt.sh's slot"
    assert waited == [True], "the slot's holder never saw rdap's lane stop"


def test_a_dispatcher_refusal_never_records_a_subject_the_scope_does_not_list(monkeypatch, home):
    # The chain is append-only and holds only subjects the signed scope lists (osint.recordable). A refusal recorded
    # by the dispatcher is held to that too: a person's name in a calls file reaches the chain as withheld.
    monkeypatch.setattr(run, "execute", Gate())
    calls = [ranked("offscope.lab.test", n, rank=n + 1) for n in range(3)] + [lookup(3, kind="organization", subject="Jane Doe", rank=4)]
    results = dispatch.execute_many(calls, OSINT_SCOPE, Path("x"), workers=1)
    assert results[3].reasons[0].startswith(dispatch.PAUSED)
    queries = osint_queries()
    assert len(queries) == 1 and queries[0]["subject"] == osint.WITHHELD and queries[0]["run_stopped"] is True
    assert "Jane" not in audit.chain_path("lab-001").read_text()


def test_a_paused_run_id_is_refused_for_a_lookup_in_a_new_process(monkeypatch, home, halts):
    # Failed before its fix: the dispatcher gave a lookup under a paused run id to the osint
    # lane with a fresh run credential, and the lane never read the chain. It hands the lane the operator's key now,
    # and the lane refuses the run id; here the key cannot be read, so no acknowledgement could lift the pause.
    audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    results = dispatch.execute_many([lookup(1)], OSINT_SCOPE, Path("x"), workers=1)
    assert results[0].status == "refused" and "run r1 is paused" in results[0].reasons[0]
    queries = osint_queries()
    assert len(queries) == 1 and queries[0]["run_stopped"] is True and queries[0]["sent"] is False
    # Following a pause is not a refusal of its own, so this run does not pause again.
    assert results.paused is None
    assert len([e for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]) == 1


def test_an_acknowledged_pause_lets_a_lookup_through_the_dispatcher_to_the_lane(home, halts, signed):
    # A pin this slice must keep: the dispatcher hands the osint lane the operator's key, so
    # an acknowledgement signed with it lifts the pause there. The lookup names a subject the scope does not list, so
    # the real lane refuses it as withheld, a check it reaches only past the pause, and nothing is sent.
    path, public = signed
    pause = audit.append("lab-001", "injection_suspected", {"run_ids": ["r1"], "threshold": 3, "refusals": []})
    verified = scope.verify(path, public)
    entry = audit.acknowledge("lab-001", "r1", verified["operator"], path.parent / "op.key", public, verified_scope=verified)
    assert entry["data"]["pause_entry"]["seq"] == pause["seq"]
    results = dispatch.execute_many([lookup(1, subject="example.org")], OSINT_SCOPE, public, workers=1)
    assert results[0].status == "refused" and results[0].reasons == [osint.WITHHELD_REASON]
    queries = osint_queries()
    assert len(queries) == 1 and "run_stopped" not in queries[0] and queries[0]["subject"] == osint.WITHHELD


def test_a_malformed_lookup_the_dispatcher_refuses_is_recorded_in_fixed_words_with_the_stop_it_follows(monkeypatch, home):
    # A lookup of the wrong shape had no entry, whoever refused it, while every other refused lookup has one.
    monkeypatch.setattr(run, "execute", Gate())
    calls = [ranked("offscope.lab.test", n, rank=n + 1) for n in range(3)] + [lookup(3, rank=4, target="juice-shop.lab.test")]
    results = dispatch.execute_many(calls, OSINT_SCOPE, Path("x"), workers=1)
    assert results[3].status == "refused" and results[3].reasons[0].startswith(dispatch.PAUSED)
    (query,) = osint_queries()
    assert query["reasons"] == [results[3].reasons[0], osint.MALFORMED_REASON] and query["run_stopped"] is True
    assert (query["run_id"], query["source"], query["subject_kind"], query["subject"]) == ("r3", "crtsh", "domain", osint.MALFORMED)


def nested(levels: int) -> object:
    deep: object = "Jane Canary"
    for _ in range(levels):
        deep = {"Jane Canary": deep}
    return deep


# A person's name can stand in any field of a lookup, and in the name of a field: none of it may reach the chain, which can
# never be purged.
MALFORMED_LOOKUPS = {
    "a field more": {"Jane Canary": "Jane Canary"},
    "a subject that is a list": {"subject": ["Jane Canary"]},
    "a subject nested deep": {"subject": nested(60)},
    "a note nested deep": {"note": nested(60)},
    "no subject": {"subject": ""},
    "no subject, and a kind of no kind": {"subject": "", "subject_kind": "Jane Canary"},
    "no kind, and a subject": {"subject_kind": None, "subject": "Jane Canary"},
    "a source that is a list": {"tool": ["Jane Canary"], "subject": "Jane Canary"},
    "no known source, and a field more": {"tool": "Jane Canary", "target": "Jane Canary"},
    "a subject the scope lists, and a field more": {"target": "Jane Canary"},
}


@pytest.mark.parametrize("wrong", MALFORMED_LOOKUPS.values(), ids=MALFORMED_LOOKUPS)
def test_a_malformed_lookup_in_a_batch_has_its_entry_in_fixed_words_alone(home, wrong):
    # The lane refuses the shape and the dispatcher recorded it by a check that refuses the same shape, so nothing stood
    # in the chain. The entry names the source and the kind only when they are words of Knight's own, and never the subject.
    sealed.key("lab-001")
    asked = {**lookup(1), **wrong}
    before = audit.read("lab-001")
    with pytest.raises(osint.OsintError):
        osint.execute(asked, OSINT_SCOPE)
    # Alone it still leaves none: knight osint run makes its own call, and never one of the wrong shape but an empty word.
    assert audit.read("lab-001") == before
    (result,) = dispatch.execute_many([asked], OSINT_SCOPE, Path("x"), workers=1)
    assert result.status == "refused" and result.queries == 1 and not result.withheld
    assert [e["kind"] for e in audit.read("lab-001")[len(before):]] == ["credential_issue", osint.QUERY]
    (query,) = osint_queries()
    assert query["subject"] == osint.MALFORMED and query["sent"] is False and query["status"] == "refused"
    assert query["source"] == ("crtsh" if "tool" not in wrong else osint.WITHHELD)
    assert query["subject_kind"] == ("domain" if "subject_kind" not in wrong else osint.WITHHELD)
    assert query["reasons"] == ["the call raised OsintError out of its lane", osint.MALFORMED_REASON]
    assert "Canary" not in audit.chain_path("lab-001").read_text()
    # A fault of the call's writer, as any malformed call of a batch: it sets off no pause and stops no renewal.
    assert query["failure_class"] == failure.INFRA_FATAL and failure.INFRA_FATAL not in failure.COUNTED
    # Nothing is sealed for a call that failed its check, so the entry names no text.
    assert not {"detail_sha256", "detail_kept", "reason_code"} & set(query)


@pytest.mark.parametrize("wrong", [{"run_id": "../x"}, {"run_id": ["r1"]}, {"run_id": "Jane Canary", "subject": ""}], ids=repr)
def test_a_malformed_lookup_that_names_no_run_leaves_no_entry(home, wrong):
    sealed.key("lab-001")
    with pytest.raises(osint.OsintError, match="names no engagement and run"):
        osint.record_refusal({**lookup(1), **wrong}, OSINT_SCOPE, ["why"], failure_class=failure.INFRA_FATAL)
    assert osint_queries() == [] and "Canary" not in audit.chain_path("lab-001").read_text()


MALFORMED_RUNS = {"a space": "Jane Canary", "a list": ["Jane Canary"], "a mapping": {"Jane Canary": 1}, "a path": "../Canary", "a comma": "r1,Canary",
                  "a number": 7, "nothing": None, "empty": "", "129 letters": "r" * 129}


@pytest.mark.parametrize("lane", ["scout", "osint"])
@pytest.mark.parametrize("typed", MALFORMED_RUNS.values(), ids=MALFORMED_RUNS)
def test_a_malformed_run_id_never_reaches_the_chain_and_its_call_never_reaches_a_lane(monkeypatch, home, lane, typed):
    # The batch took the text of every call's run id for its credential before any check,
    # so whatever stood there went into credential_issue, and into the entries on a renewal, a revocation and a pause.
    sealed.key("lab-001")
    ran = []
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: ran.append(c["run_id"]) or run.Result("done", dict(c)))
    monkeypatch.setattr(osint, "execute", lambda c, *a, **k: ran.append(c["run_id"]) or osint.Result("done", dict(c)))
    asked = {**(lookup(1) if lane == "osint" else call("juice-shop.lab.test", 1)), "run_id": typed}
    results = dispatch.execute_many([asked, call("juice-shop.lab.test", 2)], OSINT_SCOPE, Path("x"), workers=1)
    assert ran == ["r2"] and [r.status for r in results] == ["refused", "done"]
    assert results[0].reasons == [dispatch.MALFORMED_RUN_REASON] and results[0].failure_class == failure.INFRA_FATAL
    assert "1 to 128 letters" in dispatch.MALFORMED_RUN_REASON
    (issued,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "credential_issue"]
    assert issued["run_id"] == f"{dispatch.MALFORMED_RUN},r2"
    assert "Canary" not in audit.chain_path("lab-001").read_text()


def test_a_malformed_run_id_reaches_neither_the_pause_nor_the_revocation(monkeypatch, home):
    # The report prints the run ids of both.
    sealed.key("lab-001")
    monkeypatch.setattr(run, "execute", Gate())
    calls = [ranked("offscope.lab.test", n, rank=n + 2) for n in range(3)] + [{**ranked("juice-shop.lab.test", 3, rank=1), "run_id": "Jane Canary"}]
    dispatch.execute_many(calls, OSINT_SCOPE, Path("x"), workers=1)
    held = {e["kind"]: e["data"] for e in audit.read("lab-001")}
    assert held["injection_suspected"]["run_ids"] == [dispatch.MALFORMED_RUN, "r0", "r1", "r2"]
    assert held["credential_revoke"]["run_id"] == f"{dispatch.MALFORMED_RUN},r0,r1,r2"
    assert "Canary" not in audit.chain_path("lab-001").read_text()


def test_a_pause_that_names_a_malformed_run_id_is_lifted_by_its_fixed_words(home, halts, signed):
    # The fixed words are no run id a file could be named by, and the pause that holds them can still be answered.
    path, public = signed
    audit.append("lab-001", "injection_suspected", {"run_ids": [dispatch.MALFORMED_RUN, "r1"], "threshold": 3, "refusals": []})
    assert audit.paused(audit.read("lab-001"), dispatch.MALFORMED_RUN, public) is not None
    verified = scope.verify(path, public)
    audit.acknowledge("lab-001", dispatch.MALFORMED_RUN, verified["operator"], path.parent / "op.key", public, verified_scope=verified)
    # It answers for those words alone: the run beside them stays paused until its own answer.
    chain = audit.read("lab-001")
    assert audit.paused(chain, dispatch.MALFORMED_RUN, public) is None and audit.paused(chain, "r1", public) is not None


def test_a_malformed_lookup_of_an_engagement_the_scope_does_not_name_writes_to_no_chain(home):
    # The bound every recorded lookup is held to (keystore.scope_refusal), held for one of the wrong shape as well.
    result = osint.record_refusal({**lookup(1, subject=""), "engagement": "lab-002"}, OSINT_SCOPE, ["why"], failure_class=failure.INFRA_FATAL)
    assert result.status == "refused" and result.run_wide and not audit.chain_path("lab-002").exists()


@pytest.mark.parametrize("lane", ["scout", "osint"])
def test_a_chain_lock_timeout_that_escapes_a_call_is_recorded_infra_transient(monkeypatch, home, lane):
    # The dispatcher's catch-all classed every escaped exception infra_fatal, a lock wait too.
    def locked(c, *a, **k):
        raise audit.LockTimeout("the audit chain of 'lab-001' was still locked by another writer after 60 seconds")

    monkeypatch.setattr(run, "execute", locked)
    monkeypatch.setattr(osint, "execute", locked)
    sealed.key("lab-001")
    c = lookup(1) if lane == "osint" else dict(call("juice-shop.lab.test", 1))
    (result,) = dispatch.execute_many([c], OSINT_SCOPE, Path("x"), workers=1)
    assert result.status == "refused" and result.failure_class == "infra_transient"
    kind = osint.QUERY if lane == "osint" else "call"
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == kind]
    assert entry["failure_class"] == "infra_transient"


# --- An address holds as many open commits as per_target allows ------------------
@pytest.mark.parametrize("shape", ["link_to_nowhere", "link_loop", "entry_then_link_to_nowhere"])
def test_a_closed_marker_that_is_a_link_put_there_mid_batch_refuses_the_next_call_before_its_lane(monkeypatch, home, tmp_path, shape):
    # The closed marker put there while call 1's tool runs, as a link Knight cannot follow. audit.halted looks at the
    # marker and never follows it, so the run credential is revoked at its next use and call 2, a real call through
    # run.execute, is refused before its lane and starts no tool. In an older Knight, where halted asked `.exists()`,
    # the same batch ran call 2's tool and recorded it done.
    # The third case is a pin: the chain's engagement_closed entry and then the link. The older Knight refused
    # call 2 there already, by the entry and inside its lane; it stays refused, and now before the lane.
    import fakebackend

    verified = _signed_lab(tmp_path)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2", "shop.lab.test": "172.18.0.3"}))
    # Only the marker is under test: the gate says yes to both calls.
    monkeypatch.setattr(run.gate, "ask", lambda c, s, **k: run.gate.Decision(True, []))
    marker = audit.closed_path("lab-001")

    def tool(r):
        if not os.path.lexists(marker):
            if shape == "entry_then_link_to_nowhere":
                audit.append("lab-001", audit.CLOSED, {"operator": "operator-1"})
            marker.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(marker if shape == "link_loop" else marker.parent / "nowhere", marker)
        return b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/></host></nmaprun>'

    fake.answers = {"nmap.service_scan": tool}
    entered: list[str] = []
    real = run.execute

    def lane(c, *a, **k):
        entered.append(c["run_id"])
        return real(c, *a, **k)

    monkeypatch.setattr(run, "execute", lane)
    calls = [dict(call(name, n), inputs={"port_profile": "top100"}) for n, name in enumerate(("juice-shop.lab.test", "shop.lab.test"))]
    results = dispatch.execute_many(calls, verified[0], verified[2], workers=1)
    assert marker.is_symlink() and not marker.exists()
    # Call 2 never reached its lane, and the one tool that started is call 1's.
    assert entered == ["r0"] and len(fake.tools) == 1
    assert [r.status for r in results] == ["refused", "refused"]
    assert results[1].reasons == ["run credential revoked: engagement halted"]
    kinds = [e["kind"] for e in audit.read("lab-001")]
    assert kinds.count(audit.CALL_STARTED) == 1 and "credential_revoke" in kinds and "call" not in kinds
    assert kinds.count(audit.CLOSED) == (1 if shape == "entry_then_link_to_nowhere" else 0)


# The test below failed before its fix.


@pytest.mark.parametrize("per_target", [1, 2])
def test_two_names_for_one_address_do_not_run_at_once_at_per_target_1(monkeypatch, home, tmp_path, per_target):
    # Exit criterion for slot keying. The dispatcher's limit per target is keyed by the name a call gives, so two names
    # for one address each took a slot and both tools ran against 172.18.0.2 at once at per_target 1 (P4b). The commit
    # counts the open starts at the call's looked-up address now, and refuses the second call, naming the first's entry.
    # At per_target 2 the same two calls both commit and run at once, so the dispatcher hands its
    # per_target to each call's commit and the address takes that many.
    import fakebackend

    verified = _signed_lab(tmp_path)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(names={"juice-shop.lab.test": "172.18.0.2", "shop.lab.test": "172.18.0.2"}))
    # Only the address is under test: the gate says yes to both names.
    monkeypatch.setattr(run.gate, "ask", lambda c, s, **k: run.gate.Decision(True, []))
    lock = threading.Lock()
    running: list[str] = []
    peak: list[int] = []

    def decided():
        try:
            return any(e["kind"] == "call" for e in audit.read("lab-001"))
        except (audit.AuditError, ValueError):
            return False

    def tool(r):
        # The first tool runs until the other call is decided, or until a second tool joins it.
        with lock:
            running.append(r.name)
            peak.append(len(running))
        try:
            deadline = time.monotonic() + 10
            while time.monotonic() < deadline and len(running) < 2 and not decided():
                time.sleep(0.02)
            return b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/></host></nmaprun>'
        finally:
            with lock:
                running.remove(r.name)

    fake.answers = {"nmap.service_scan": tool}
    calls = [dict(call(name, n), inputs={"port_profile": "top100"}) for n, name in enumerate(("juice-shop.lab.test", "shop.lab.test"))]
    results = dispatch.execute_many(calls, verified[0], verified[2], workers=2, per_target=per_target)
    if per_target == 2:
        assert [r.status for r in results] == ["done", "done"], [r.reasons for r in results]
        assert len([e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]) == 2
        assert max(peak) == 2 and len(fake.tools) == 2
        return
    assert max(peak) == 1 and len(fake.tools) == 1
    assert sorted(r.status for r in results) == ["done", "refused"], [r.reasons for r in results]
    (start,) = [e for e in audit.read("lab-001") if e["kind"] == audit.CALL_STARTED]
    (refused,) = [r for r in results if r.status == "refused"]
    assert refused.reasons == [
        f"address 172.18.0.2 is held by the call at audit chain entry {start['seq']}; it frees when that call's outcome says its containers are gone, or knight reconcile or knight halt releases it"
    ]
    assert refused.failure_class == "infra_transient"


# --- A batch handed its call ids, held between calls, and told of each call it takes ----------------
# Each test below failed before its change, except the decoy pin rerun with every hook given.

IDS = [f"{n:032x}" for n in range(1, 9)]


def test_given_call_ids_reach_each_call(monkeypatch, home, halts):
    seen: dict[str, object] = {}
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: seen.update({c["run_id"]: k.get("call_id", "none given")}) or run.Result("done", dict(c)))
    monkeypatch.setattr(osint, "execute", lambda c, s, **k: seen.update({c["run_id"]: k.get("call_id", "none given")}) or osint.Result("done", dict(c)))
    calls = [ranked("a.lab.test", 0, rank=2), ranked("b.lab.test", 1, rank=1), lookup(2, rank=3)]
    results = dispatch.execute_many(calls, OSINT_SCOPE, Path("x"), workers=1, call_ids=IDS[:3])
    assert [r.status for r in results] == ["done", "done", "done"]
    # Each id follows its call's place in the batch, whatever order the calls start in.
    assert seen == {"r0": IDS[0], "r1": IDS[1], "r2": IDS[2]}
    # With none given, no call is handed an id and each lane mints its own, as before.
    seen.clear()
    dispatch.execute_many(calls, OSINT_SCOPE, Path("x"), workers=1)
    assert seen == {"r0": "none given", "r1": "none given", "r2": "none given"}


@pytest.mark.parametrize("ids", [
    [IDS[0], IDS[0]],
    [IDS[0], "A" * 32],
    [IDS[0], IDS[1][:31]],
    [IDS[0], IDS[1] + "0"],
    [IDS[0], IDS[1][:31] + "g"],
    [IDS[0], IDS[1] + "\n"],
    [IDS[0], int(IDS[1], 16)],
    [IDS[0]],
    [IDS[0], IDS[1], IDS[2]],
])
def test_call_ids_that_repeat_or_are_not_hex_refuse_the_batch_before_anything_runs(monkeypatch, home, ids):
    asked = []
    monkeypatch.setattr(dispatch.anchor, "require", lambda kind: asked.append(kind))
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: asked.append(c["run_id"]) or run.Result("done", dict(c)))
    with pytest.raises(run.RunError, match="call_ids"):
        dispatch.execute_many([ranked("a.lab.test", 0), ranked("b.lab.test", 1)], {"engagement": "lab-001"}, Path("x"), workers=1, call_ids=ids)
    # Refused before the anchor is asked, so nothing ran and nothing was written.
    assert asked == []
    assert not audit.chain_path("lab-001").exists()


def test_a_held_batch_starts_no_call_until_released(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    release = threading.Event()
    asked = threading.Event()

    def hold():
        asked.set()
        release.wait(5)
        return True

    out: list[dispatch.Results] = []
    t = threading.Thread(target=lambda: out.append(dispatch.execute_many([ranked("a.lab.test", 0), ranked("b.lab.test", 1)], {}, Path("x"), workers=2, hold=hold)))
    t.start()
    assert asked.wait(2)
    time.sleep(0.2)
    assert rec.started == []
    release.set()
    t.join(5)
    assert sorted(rec.started) == ["r0", "r1"]
    assert [r.status for r in out[0]] == ["done", "done"]


def test_a_hold_that_says_stop_takes_no_more_calls_and_reports_none_of_them(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    # Go on before the first take and again once its call holds its slot, then stop before the second take.
    answers = iter([True, True, False])
    taken, reported = [], []
    calls = [ranked("a.lab.test", 0, rank=1), ranked("b.lab.test", 1, rank=2), ranked("c.lab.test", 2, rank=3)]
    results = dispatch.execute_many(calls, {}, Path("x"), workers=1, hold=lambda: next(answers), on_take=taken.append, on_result=lambda n, r: reported.append(n))
    assert rec.started == ["r0"]
    assert taken == [0] and reported == [0]
    assert [r.status for r in results] == ["done", "refused", "refused"]
    assert results[1].reasons == results[2].reasons == ["not run: the dispatcher stopped"]
    assert results[1].failure_class == "infra_fatal"


def test_a_call_in_a_lane_a_decoy_stopped_is_refused_for_the_stop_even_when_the_hold_then_says_stop(monkeypatch, home):
    # The lane check comes before the hold's second ask, for a call whose target's slot was free too, so the call is
    # refused for the lane stop, as a call that waited for its slot is, and never handed back to run again later.
    rec = Recorder(decoys={"lure.lab.test"})
    monkeypatch.setattr(run, "execute", rec)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    # Go before each take and at the lure's second ask. The next answer, stop, is the one the second call would get
    # if its second ask came before its lane check.
    answers = [True, True, True, False]
    calls = [ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1,
                                    hold=lambda: answers.pop(0) if answers else False)
    assert rec.started == ["r0"]
    second = results[1]
    assert not isinstance(second, dispatch.HeldBack) and second.reasons != [dispatch.HELD_BACK], second.reasons
    assert second.status == "refused" and second.failure_class == failure.DECOY
    assert "lane" in second.reasons[0] and "stopped" in second.reasons[0], second.reasons


def test_on_take_and_on_result_see_each_taken_call_once(monkeypatch, home):
    rec = Recorder(decoys={"lure.lab.test"})
    monkeypatch.setattr(run, "execute", rec)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    lock = threading.Lock()
    events: list[tuple] = []

    def on_take(n):
        with lock:
            events.append(("take", n))

    def on_result(n, result):
        with lock:
            # Told after the lane stop, so a decoy's result comes once its lane's stop is written.
            events.append(("result", n, result.status, any(e["kind"] == "lane_stopped" for e in audit.read("lab-001"))))

    calls = [ranked("lure.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2), ranked("b.lab.test", 2, rank=3, lane="web")]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1, on_take=on_take, on_result=on_result)
    assert [r.status for r in results] == ["refused", "refused", "done"]
    assert events == [
        ("take", 0), ("result", 0, "refused", True),
        ("take", 1), ("result", 1, "refused", True),
        ("take", 2), ("result", 2, "done", True),
    ]


def test_a_hook_that_raises_kills_its_worker_as_a_raising_call_path_does(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)

    def on_result(n, result):
        raise OSError("queue gone")

    results = dispatch.execute_many([ranked("a.lab.test", 0, rank=1), ranked("b.lab.test", 1, rank=2)], {}, Path("x"), workers=1, on_result=on_result)
    assert rec.started == ["r0"]
    assert results[1].reasons == ["not run: the dispatcher stopped (a worker raised OSError)"]


def test_a_decoy_stops_its_lane_with_hooks_given(monkeypatch, home):
    # The decoy pin above, rerun with every hook given and passing through: the same starts, results and records.
    rec = Recorder(decoys={"lure.lab.test"})
    killed = []
    monkeypatch.setattr(run, "execute", rec)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append((engagement, lane)) or audit.Killed(["c1"], [], ["s1"], ["l1"]))
    calls = [
        ranked("lure.lab.test", 0, rank=1),
        ranked("a.lab.test", 1, rank=2),
        ranked("b.lab.test", 2, rank=3, lane="web"),
        ranked("c.lab.test", 3, rank=4),
    ]
    taken, told = [], []
    results = dispatch.execute_many(
        calls, {"engagement": "lab-001"}, Path("x"), workers=1,
        call_ids=IDS[:4], hold=lambda: True, on_take=taken.append, on_result=lambda n, r: told.append(n),
    )
    assert rec.started == ["r0", "r2"]
    assert [r.status for r in results] == ["refused", "refused", "done", "refused"]
    assert results[1].reasons == ["lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"]
    assert killed == [("lab-001", "scout")]
    stops = [e for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert len(stops) == 1 and stops[0]["data"]["lane"] == "scout" and stops[0]["data"]["containers_killed"] == ["c1"]
    assert taken == told == [0, 1, 2, 3]


# --- A call that waited for its target's slot asks the hold again -----------------------
# Each failed before its change: the waiting call started as soon as the slot freed, whatever the hold said by then.


class Blocked(Recorder):
    """A Recorder whose calls to a target in `blocked` wait for `release` first."""

    def __init__(self, blocked=()):
        super().__init__()
        self.blocked = set(blocked)
        self.release = threading.Event()

    def __call__(self, c, *args, **kwargs):
        if c["target"] in self.blocked:
            with self.lock:
                self.started.append(c["run_id"])
            assert self.release.wait(10), "the test never released the call"
            return run.Result("done", dict(c))
        return super().__call__(c, *args, **kwargs)


def test_a_call_that_waited_for_its_slot_asks_the_hold_again_and_is_handed_back_not_run(monkeypatch):
    rec = Blocked(blocked={"a.lab.test"})
    monkeypatch.setattr(run, "execute", rec)
    stop = threading.Event()
    lock = threading.Lock()
    taken, told = [], []

    def on_take(n):
        with lock:
            taken.append(n)

    def on_result(n, result):
        with lock:
            told.append((n, result))

    calls = [ranked("a.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)]
    out: list[dispatch.Results] = []
    t = threading.Thread(target=lambda: out.append(dispatch.execute_many(
        calls, {}, Path("x"), workers=2, per_target=1, hold=lambda: not stop.is_set(), on_take=on_take, on_result=on_result)))
    t.start()
    deadline = time.monotonic() + 5
    while len(taken) < 2 or rec.started != ["r0"]:
        assert time.monotonic() < deadline, "both calls were never taken"
        time.sleep(0.01)
    # The second call now waits for the first's slot; the hold says stop, then the slot frees.
    time.sleep(0.3)
    stop.set()
    rec.release.set()
    t.join(10)
    assert not t.is_alive()
    assert rec.started == ["r0"]
    results = out[0]
    assert results[0].status == "done"
    assert isinstance(results[1], dispatch.HeldBack) and results[1].reasons == [dispatch.HELD_BACK]
    assert results[1].status == "refused" and results[1].failure_class == "operator"
    # The caller is told of the call it took and that never ran, so it can put it back.
    assert sorted(n for n, _ in told) == [0, 1]
    assert dict(told)[1] is results[1]


# --- pump pause flake: a call that found its slot free asks the hold again too ----------------------------------------
# Each failed before its change: a call whose slot was free started on the hold its worker asked before the take, so
# a hold that landed while the caller's on_take ran (knightd's lease, through its commit thread) did not stop it.


def test_a_call_that_found_its_slot_free_asks_the_hold_again_before_it_starts(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    asked = []

    def hold():
        asked.append(len(rec.started))
        return True

    results = dispatch.execute_many([ranked("a.lab.test", 0, rank=1), ranked("b.lab.test", 1, rank=2)], {}, Path("x"),
                                    workers=1, hold=hold)
    assert [r.status for r in results] == ["done", "done"]
    # Before each take, again once the call holds its free slot, and once after the last call.
    assert asked == [0, 0, 1, 1, 2]


def test_a_hold_that_lands_while_on_take_runs_hands_a_call_with_a_free_slot_back_not_run(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    stop = threading.Event()
    told = []
    results = dispatch.execute_many([ranked("a.lab.test", 0), ranked("b.lab.test", 1)], {}, Path("x"), workers=1,
                                    hold=lambda: not stop.is_set(), on_take=lambda n: stop.set(),
                                    on_result=lambda n, r: told.append((n, r)))
    assert rec.started == []
    assert isinstance(results[0], dispatch.HeldBack) and results[0].reasons == [dispatch.HELD_BACK]
    assert results[0].status == "refused" and results[0].failure_class == "operator"
    # The caller is told of the call it took and that never ran, so it can put it back; the other was never taken.
    assert told == [(0, results[0])]
    assert results[1].reasons == ["not run: the dispatcher stopped"]


# --- The lane stop is read before the hold is asked again --------------------------------
# Failed before its change: the waiting call was handed back not run, so the caller's next batch, with the lane open,
# ran it in the lane a decoy had stopped.


def test_a_call_that_waited_for_its_slot_in_a_lane_a_decoy_stopped_is_refused_lane_stopped(monkeypatch, home):
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    started: list[str] = []
    lock = threading.Lock()
    gates = {"lure.lab.test": threading.Event(), "x.lab.test": threading.Event()}

    def execute(c, *args, **kwargs):
        with lock:
            started.append(c["run_id"])
        assert gates[c["target"]].wait(10), "the test never released the call"
        if c["target"] == "lure.lab.test":
            return run.Result("refused", dict(c), reasons=['target "lure.lab.test" is flagged as a decoy, lane stops'], stop_lane=True, gate_refused=True)
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", execute)
    stop = threading.Event()
    taken: list[int] = []
    calls = [ranked("lure.lab.test", 0, rank=1), ranked("x.lab.test", 1, rank=2), ranked("x.lab.test", 2, rank=3)]
    out: list[dispatch.Results] = []
    t = threading.Thread(target=lambda: out.append(dispatch.execute_many(
        calls, {"engagement": "lab-001"}, Path("x"), workers=3, per_target=1, hold=lambda: not stop.is_set(), on_take=taken.append)))
    t.start()
    deadline = time.monotonic() + 5
    while len(taken) < 3 or sorted(started) != ["r0", "r1"]:
        assert time.monotonic() < deadline, "the three calls were never taken"
        time.sleep(0.01)
    # The third call waits for the second's slot. The caller holds the batch, the decoy stops the lane, the slot frees.
    time.sleep(0.2)
    stop.set()
    gates["lure.lab.test"].set()
    while not any(e["kind"] == "lane_stopped" for e in audit.read("lab-001")):
        assert time.monotonic() < deadline + 5, "the lane stop was never written"
        time.sleep(0.01)
    gates["x.lab.test"].set()
    t.join(10)
    assert not t.is_alive()
    assert sorted(started) == ["r0", "r1"]
    third = out[0][2]
    # Refused for its lane, as without a hold: a call handed back here would run later with the lane open.
    assert not isinstance(third, dispatch.HeldBack)
    assert third.status == "refused" and third.failure_class == failure.of({"lane_stopped": True})
    assert third.reasons == ["lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"]


# --- A pick hook names the call each worker takes next ------------------------------------------------
# Each failed before its change: execute_many took no `pick` argument.


class Picks:
    """A pick hook that names the given places in turn, then None, noting each time it is asked. A place listed in
    `after` is named only once `ready()` holds, so a test can order what two workers take."""

    def __init__(self, order, events=None, after=(), ready=lambda: True):
        self.order = list(order)
        self.events = events if events is not None else []
        self.after = set(after)
        self.ready = ready
        self.lock = threading.Lock()

    def __call__(self):
        with self.lock:
            self.events.append("pick")
            n = self.order.pop(0) if self.order else None
        if n in self.after:
            deadline = time.monotonic() + 5
            while not self.ready():
                assert time.monotonic() < deadline, "the picked call was never ready"
                time.sleep(0.01)
        return n


def test_a_pick_hook_names_each_call_the_batch_takes_in_its_own_order(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    events: list = []

    def hold():
        events.append("hold")
        return True

    calls = [ranked("a.lab.test", 0, rank=1), ranked("b.lab.test", 1, rank=2), ranked("c.lab.test", 2), ranked("d.lab.test", 3, rank=4)]
    results = dispatch.execute_many(calls, {}, Path("x"), workers=1, hold=hold, pick=Picks([3, 0, 2, 1], events), on_take=lambda n: events.append(("take", n)))
    # The pick's order, never the rank heap's; results keep the given order.
    assert rec.started == ["r3", "r0", "r2", "r1"]
    assert [r.call["run_id"] for r in results] == ["r0", "r1", "r2", "r3"]
    assert [r.status for r in results] == ["done"] * 4
    # Asked after the hold and before the take, the hold asked again once the call holds its slot, and the pick once
    # more to end the worker.
    assert events == [e for n in (3, 0, 2, 1) for e in ("hold", "pick", ("take", n), "hold")] + ["hold", "pick"]


@pytest.mark.parametrize("order", [[0, 0], [4], [-1], [True]], ids=["taken", "past_the_end", "negative", "bool"])
def test_a_pick_that_returns_a_taken_or_unknown_index_kills_the_worker_and_refuses_the_rest(monkeypatch, order):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    taken: list[int] = []
    calls = [ranked("a.lab.test", 0), ranked("b.lab.test", 1), ranked("c.lab.test", 2), ranked("d.lab.test", 3)]
    results = dispatch.execute_many(calls, {}, Path("x"), workers=1, pick=Picks(order), on_take=taken.append)
    good = order[:-1]
    assert rec.started == [f"r{n}" for n in good] and taken == good
    for r in results[len(good):]:
        assert r.status == "refused" and r.failure_class == "infra_fatal"
        assert r.reasons == ["not run: the dispatcher stopped (a worker raised RunError)"]


def test_a_pick_that_returns_none_ends_that_worker_and_the_untaken_calls_are_reported_not_run(monkeypatch):
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    lock = threading.Lock()
    taken: list[int] = []
    told: list[int] = []

    def on_take(n):
        with lock:
            taken.append(n)

    def on_result(n, result):
        with lock:
            told.append(n)

    calls = [ranked("a.lab.test", 0, rank=1), ranked("b.lab.test", 1, rank=2), ranked("c.lab.test", 2, rank=3)]
    results = dispatch.execute_many(calls, {}, Path("x"), workers=2, pick=Picks([1]), on_take=on_take, on_result=on_result)
    assert rec.started == ["r1"] and taken == told == [1]
    assert [r.status for r in results] == ["refused", "done", "refused"]
    assert results[0].reasons == results[2].reasons == ["not run: the dispatcher stopped"]
    assert results[0].failure_class == results[2].failure_class == "infra_fatal"


def test_a_decoy_stops_its_lane_with_a_pick_hook_given(monkeypatch, home):
    # The decoy pin above, rerun with a pick that names the calls in rank order: the same starts, results and records.
    rec = Recorder(decoys={"lure.lab.test"})
    killed = []
    monkeypatch.setattr(run, "execute", rec)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: killed.append((engagement, lane)) or audit.Killed(["c1"], [], ["s1"], ["l1"]))
    calls = [
        ranked("lure.lab.test", 0, rank=1),
        ranked("a.lab.test", 1, rank=2),
        ranked("b.lab.test", 2, rank=3, lane="web"),
        ranked("c.lab.test", 3, rank=4),
    ]
    taken, told = [], []
    results = dispatch.execute_many(
        calls, {"engagement": "lab-001"}, Path("x"), workers=1,
        call_ids=IDS[:4], hold=lambda: True, on_take=taken.append, on_result=lambda n, r: told.append(n), pick=Picks([0, 1, 2, 3]),
    )
    assert rec.started == ["r0", "r2"]
    assert [r.status for r in results] == ["refused", "refused", "done", "refused"]
    assert results[1].reasons == ["lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"]
    assert killed == [("lab-001", "scout")]
    stops = [e for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert len(stops) == 1 and stops[0]["data"]["lane"] == "scout" and stops[0]["data"]["containers_killed"] == ["c1"]
    assert taken == told == [0, 1, 2, 3]


def test_a_call_picked_in_a_stopped_lane_is_refused_for_the_lane_and_never_run(monkeypatch, home):
    rec = Recorder(decoys={"lure.lab.test"})
    monkeypatch.setattr(run, "execute", rec)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    taken: list[int] = []
    told: dict = {}
    calls = [ranked("lure.lab.test", 0, rank=9), ranked("a.lab.test", 1, rank=1), ranked("b.lab.test", 2, rank=2, lane="web")]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1, hold=lambda: True,
                                    on_take=taken.append, on_result=told.__setitem__, pick=Picks([0, 2, 1]))
    # Picked after the decoy, whatever its rank: the dispatcher refuses it for the lane, as it refuses a queued call.
    assert rec.started == ["r0", "r2"] and taken == [0, 2, 1]
    assert not isinstance(results[1], dispatch.HeldBack)
    assert results[1].status == "refused" and results[1].failure_class == failure.of({"lane_stopped": True})
    assert results[1].reasons == ["lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"]
    assert told[1] is results[1] and results[2].status == "done"


@pytest.mark.parametrize("hooks", [False, True], ids=["no_hooks", "hooks_passing_through"])
def test_with_no_pick_hook_the_order_of_a_run_is_unchanged(monkeypatch, home, hooks):
    # The starts and results below were taken on the branch before the pick hook was added, from this same run.
    rec = Recorder(decoys={"lure.lab.test"})
    monkeypatch.setattr(run, "execute", rec)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    calls = [
        ranked("a.lab.test", 0), ranked("b.lab.test", 1, rank=3), ranked("lure.lab.test", 2, rank=2, lane="web"),
        ranked("c.lab.test", 3, rank=4, lane="web"), ranked("d.lab.test", 4, rank=1), ranked("e.lab.test", 5, lane="web"),
        ranked("f.lab.test", 6, rank=2),
    ]
    more = dict(hold=lambda: True, on_take=lambda n: None, on_result=lambda n, r: None) if hooks else {}
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1, pick=None, **more)
    assert rec.started == ["r4", "r2", "r6", "r1", "r0"]
    stopped = ["lane web stopped: call 2 reached a flagged decoy (lure.lab.test)"]
    assert [[r.status, r.reasons] for r in results] == [
        ["done", []], ["done", []], ["refused", ['target "lure.lab.test" is flagged as a decoy, lane stops']],
        ["refused", stopped], ["done", []], ["refused", stopped], ["done", []],
    ]


def test_on_died_is_told_why_a_worker_died_and_one_that_raises_is_ignored(monkeypatch):
    # Failed before its change, as execute_many took no `on_died` argument.
    rec = Recorder()
    monkeypatch.setattr(run, "execute", rec)
    told: list[str] = []

    def on_take(n):
        raise RuntimeError(ESCAPED)

    def on_died(why):
        told.append(why)
        raise ValueError("a hook that raises here changes nothing")

    calls = [ranked("a.lab.test", 0, rank=1), ranked("b.lab.test", 1, rank=2)]
    results = dispatch.execute_many(calls, {}, Path("x"), workers=1, on_take=on_take, on_died=on_died)
    # Row X8: why a worker died is fixed words and the exception's type name, never its text.
    assert told == ["a worker raised RuntimeError"] and rec.started == []
    assert [r.reasons for r in results] == [["not run: the dispatcher stopped (a worker raised RuntimeError)"]] * 2


def test_a_lane_the_caller_says_is_stopped_is_refused_and_the_caller_is_told_of_a_stop_before_it_is_written(monkeypatch, home):
    # Failed before its change, as execute_many took no `lane_stop` argument.
    events: list = []
    outside = {"web": "lane web stopped: a batch beside this one reached a flagged decoy"}

    def execute(c, *args, **kwargs):
        if c["lane"] == "recon":
            # A stop the caller learns of while the call starts reaches the lane's own last check.
            outside["recon"] = "lane recon stopped: a batch beside this one reached a flagged decoy"
        events.append(("start", c["run_id"], kwargs["lane_stopped"]()))
        return Recorder(decoys={"lure.lab.test"})(c)

    def told(lane, why):
        events.append(("told", lane, why, [e["kind"] for e in audit.read("lab-001")].count("lane_stopped")))

    monkeypatch.setattr(run, "execute", execute)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: events.append(("sweep", lane)) or [])
    calls = [ranked("a.lab.test", 0, rank=1, lane="web"), ranked("lure.lab.test", 1, rank=2), ranked("b.lab.test", 2, rank=3), ranked("c.lab.test", 3, rank=4, lane="recon")]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1, lane_stop=outside.get, on_lane_stop=told)
    stopped = "lane scout stopped: call 1 reached a flagged decoy (lure.lab.test)"
    # Told once the lane is stopped here and before the containers are swept and the entry is written.
    assert events == [("start", "r1", None), ("told", "scout", stopped, 0), ("sweep", "scout"), ("start", "r3", outside["recon"])]
    assert results[0].status == "refused" and results[0].reasons == [outside["web"]]
    assert results[0].failure_class == failure.of({"lane_stopped": True})
    assert results[2].status == "refused" and results[2].reasons == [stopped]


# A picked call that had to wait for its target's slot goes through the 2.3 round fixes as any taken call does: it
# reads its lane stop once it holds the slot, then asks the hold again. A correct scheduler never lets this happen;
# the target's slot is the backstop.


def test_a_picked_call_that_waited_for_its_slot_asks_the_hold_again_and_is_handed_back_not_run(monkeypatch):
    rec = Blocked(blocked={"a.lab.test"})
    monkeypatch.setattr(run, "execute", rec)
    stop = threading.Event()
    lock = threading.Lock()
    taken, told = [], []

    def on_take(n):
        with lock:
            taken.append(n)

    def on_result(n, result):
        with lock:
            told.append((n, result))

    # The second call is named only once the first holds the target's slot, so it waits for that slot.
    pick = Picks([0, 1], after={1}, ready=lambda: rec.started == ["r0"])
    calls = [ranked("a.lab.test", 0, rank=1), ranked("a.lab.test", 1, rank=2)]
    out: list[dispatch.Results] = []
    t = threading.Thread(target=lambda: out.append(dispatch.execute_many(
        calls, {}, Path("x"), workers=2, per_target=1, hold=lambda: not stop.is_set(), on_take=on_take, on_result=on_result, pick=pick)))
    t.start()
    deadline = time.monotonic() + 5
    while len(taken) < 2:
        assert time.monotonic() < deadline, "both calls were never taken"
        time.sleep(0.01)
    time.sleep(0.3)
    stop.set()
    rec.release.set()
    t.join(10)
    assert not t.is_alive()
    assert rec.started == ["r0"]
    results = out[0]
    assert results[0].status == "done"
    assert isinstance(results[1], dispatch.HeldBack) and results[1].reasons == [dispatch.HELD_BACK]
    assert results[1].status == "refused" and results[1].failure_class == "operator"
    assert sorted(n for n, _ in told) == [0, 1]
    assert dict(told)[1] is results[1]


def test_a_picked_call_that_waited_for_its_slot_in_a_lane_a_decoy_stopped_reads_the_lane_stop_before_the_hold(monkeypatch, home):
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    started: list[str] = []
    lock = threading.Lock()
    gates = {"lure.lab.test": threading.Event(), "x.lab.test": threading.Event()}

    def execute(c, *args, **kwargs):
        with lock:
            started.append(c["run_id"])
        assert gates[c["target"]].wait(10), "the test never released the call"
        if c["target"] == "lure.lab.test":
            return run.Result("refused", dict(c), reasons=['target "lure.lab.test" is flagged as a decoy, lane stops'], stop_lane=True, gate_refused=True)
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", execute)
    stop = threading.Event()
    taken: list[int] = []
    # The third call is named only once the first two run, so it waits for the second's slot.
    pick = Picks([0, 1, 2], after={2}, ready=lambda: sorted(started) == ["r0", "r1"])
    calls = [ranked("lure.lab.test", 0, rank=1), ranked("x.lab.test", 1, rank=2), ranked("x.lab.test", 2, rank=3)]
    out: list[dispatch.Results] = []
    t = threading.Thread(target=lambda: out.append(dispatch.execute_many(
        calls, {"engagement": "lab-001"}, Path("x"), workers=3, per_target=1, hold=lambda: not stop.is_set(), on_take=taken.append, pick=pick)))
    t.start()
    deadline = time.monotonic() + 5
    while len(taken) < 3:
        assert time.monotonic() < deadline, "the three calls were never taken"
        time.sleep(0.01)
    time.sleep(0.2)
    stop.set()
    gates["lure.lab.test"].set()
    while not any(e["kind"] == "lane_stopped" for e in audit.read("lab-001")):
        assert time.monotonic() < deadline + 5, "the lane stop was never written"
        time.sleep(0.01)
    gates["x.lab.test"].set()
    t.join(10)
    assert not t.is_alive()
    assert sorted(started) == ["r0", "r1"]
    third = out[0][2]
    assert not isinstance(third, dispatch.HeldBack)
    assert third.status == "refused" and third.failure_class == failure.of({"lane_stopped": True})
    assert third.reasons == ["lane scout stopped: call 0 reached a flagged decoy (lure.lab.test)"]


class Paced(Recorder):
    """A Recorder whose calls take `seconds` each, but for the decoys, which answer at once. It notes the most calls
    that ran on one target at the same time."""

    def __init__(self, **more):
        super().__init__(**more)
        self.on_target: dict[str, int] = {}
        self.most = 0

    def __call__(self, c, *args, **kwargs):
        if c["target"] in self.decoys:
            with self.lock:
                self.started.append(c["run_id"])
            return run.Result("refused", dict(c), reasons=[f'target "{c["target"]}" is flagged as a decoy, lane stops'],
                              stop_lane=True, gate_refused=True)
        with self.lock:
            self.on_target[c["target"]] = self.on_target.get(c["target"], 0) + 1
            self.most = max(self.most, self.on_target[c["target"]])
        try:
            return super().__call__(c, *args, **kwargs)
        finally:
            with self.lock:
                self.on_target[c["target"]] -= 1


@pytest.mark.parametrize("hooks", [False, True], ids=["no_hooks", "hooks_passing_through"])
def test_with_no_pick_hook_two_workers_on_one_target_slot_run_as_before(monkeypatch, home, hooks):
    # Workers 2, per_target 1. The starts and results below were taken on the branch before the pick hook was added,
    # from this same run. One worker takes the decoy, which answers at once, and stops lane web before it takes another
    # call; the other runs b for 0.3 seconds, so no web call is taken before the stop. The second call to b waits for
    # b's slot (asking hold again when one is given) and runs once b ends.
    rec = Paced(decoys={"lure.lab.test"}, seconds=0.3)
    monkeypatch.setattr(run, "execute", rec)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    calls = [
        ranked("a.lab.test", 0, lane="web"), ranked("lure.lab.test", 1, rank=1, lane="web"),
        ranked("b.lab.test", 2, rank=2), ranked("c.lab.test", 3, rank=3, lane="web"), ranked("b.lab.test", 4, rank=4),
        ranked("d.lab.test", 5, lane="web"),
    ]
    more = dict(hold=lambda: True, on_take=lambda n: None, on_result=lambda n, r: None) if hooks else {}
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=2, per_target=1, pick=None,
                                    **more)
    assert sorted(rec.started[:2]) == ["r1", "r2"] and rec.started[2:] == ["r4"]
    assert rec.most == 1
    stopped = ["lane web stopped: call 1 reached a flagged decoy (lure.lab.test)"]
    assert [[r.status, r.reasons] for r in results] == [
        ["refused", stopped], ["refused", ['target "lure.lab.test" is flagged as a decoy, lane stops']], ["done", []],
        ["refused", stopped], ["done", []], ["refused", stopped],
    ]


# --- Settle gives up on a worker at `settle_by` (the window end plus SETTLE_GRACE_SECONDS) ----
# Each test below hung or failed before the change: execute_many took no settle_by and settle waited with no bound.


def _stuck(monkeypatch, release: threading.Event, stuck_target: str = "stuck.lab.test"):
    """run.execute stand-in: the call on `stuck_target` never returns until `release` is set; any other is done."""

    def execute(c, *args, **kwargs):
        if c["target"] == stuck_target:
            release.wait(30)
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", execute)


def _soon(seconds: float):
    from datetime import UTC, datetime, timedelta

    return datetime.now(UTC) + timedelta(seconds=seconds)


def test_settle_gives_up_on_a_worker_that_never_ends_and_answers_its_call_failed(monkeypatch):
    release = threading.Event()
    _stuck(monkeypatch, release)
    monkeypatch.setattr(dispatch, "SETTLE_GRACE_SECONDS", 0)
    died: list[str] = []
    calls = [call("stuck.lab.test", 0), call("h1.lab.test", 1), call("h2.lab.test", 2)]
    got: dict = {}

    def run_it() -> None:
        got["results"] = dispatch.execute_many(calls, {}, Path("x"), workers=1, settle_by=_soon(1), on_died=died.append)

    thread = threading.Thread(target=run_it, daemon=True)
    thread.start()
    try:
        thread.join(15)
        assert not thread.is_alive(), "execute_many waited on a worker that never ended past settle_by"
    finally:
        release.set()
        thread.join(5)
    stuck, first, second = got["results"]
    assert stuck.status == "failed" and stuck.failure_class == failure.INFRA_TRANSIENT
    assert stuck.reasons[0].startswith(dispatch.UNSETTLED) and "its start stays open for a halt or knight reconcile" in stuck.reasons[0]
    # The calls no worker took are answered not run, with the reason, as after any stop of the dispatcher.
    for r in (first, second):
        assert r.status == "refused" and r.reasons[0].startswith("not run: the dispatcher stopped (") and dispatch.UNSETTLED in r.reasons[0]
    assert len(died) == 1 and died[0].startswith(dispatch.UNSETTLED)


def test_settle_waits_past_the_window_end_for_the_grace_counted_from_when_it_began(monkeypatch):
    # A window that already ended still gives a worker SETTLE_GRACE_SECONDS from the start of the wait: its calls are
    # refused at once, and a run is never cut short before they are.
    release = threading.Event()
    _stuck(monkeypatch, release)
    monkeypatch.setattr(dispatch, "SETTLE_GRACE_SECONDS", 2)
    started = time.monotonic()
    try:
        (stuck,) = dispatch.execute_many([call("stuck.lab.test", 0)], {}, Path("x"), workers=1, settle_by=_soon(-3600))
    finally:
        release.set()
    assert stuck.status == "failed" and 2 <= time.monotonic() - started < 10


def test_a_worker_that_ends_inside_settle_by_is_its_own_result(monkeypatch):
    release = threading.Event()
    _stuck(monkeypatch, release)
    threading.Timer(0.5, release.set).start()
    (done,) = dispatch.execute_many([call("stuck.lab.test", 0)], {}, Path("x"), workers=1, settle_by=_soon(30))
    assert done.status == "done"


def test_settle_deadline_is_the_window_end_plus_the_grace():
    from datetime import UTC, datetime, timedelta

    scope_doc = {"window": {"start": "2026-12-01T00:00:00Z", "end": "2026-12-03T12:00:00Z"}}
    assert dispatch.settle_deadline(scope_doc) == datetime(2026, 12, 3, 12, 0, tzinfo=UTC) + timedelta(seconds=dispatch.SETTLE_GRACE_SECONDS)
    assert dispatch.SETTLE_GRACE_SECONDS == 300
    # A scope with no readable end gives the grace from now, never no bound.
    assert dispatch.settle_deadline({}) > datetime.now(UTC)


def execute_many_calls(tree, path: str) -> list[tuple[str, str, bool]]:
    """Each call spelled execute_many in `tree`: its file, the outermost function or method that holds it (or <module>),
    and whether it passes a settle_by other than a literal None. Module-level code and nested classes and functions are
    walked."""
    import ast

    found: list[tuple[str, str, bool]] = []

    def walk(node, where):
        for child in ast.iter_child_nodes(node):
            here = where
            if where == "<module>" and isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
                here = child.name
            elif isinstance(node, ast.ClassDef) and where == f"<class {node.name}>" and isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
                here = f"{node.name}.{child.name}"
            elif where == "<module>" and isinstance(child, ast.ClassDef):
                here = f"<class {child.name}>"
            if isinstance(child, ast.Call) and getattr(child.func, "attr", getattr(child.func, "id", None)) == "execute_many":
                given = [k for k in child.keywords if k.arg == "settle_by"]
                # A literal None is no bound, so it counts as passing none.
                found.append((path, here, bool(given) and not (isinstance(given[0].value, ast.Constant) and given[0].value.value is None)))
            walk(child, here)

    walk(tree, "<module>")
    return found


def test_every_command_path_to_execute_many_passes_settle_by():
    # knight run, knight verify (with and without its ai switch), ci and knightd's pump,
    # through which the loop's children run, each hand execute_many settle_by; only tests may call without it. A new
    # caller fails here until it passes one.
    import ast

    found = []
    for path in sorted((ROOT / "src" / "knight").rglob("*.py")):
        found += execute_many_calls(ast.parse(path.read_text(encoding="utf-8")), path.relative_to(ROOT).as_posix())
    assert sorted((f, fn) for f, fn, _ in found) == [
        ("src/knight/ci.py", "_job"),
        ("src/knight/cli.py", "_run"),
        ("src/knight/pump.py", "Pump.run_submission"),
        ("src/knight/verifier.py", "verify"),
        ("src/knight/verifier.py", "verify_ai"),
    ], found
    assert all(passed for _f, _fn, passed in found), [c for c in found if not c[2]]


# --- A worker given up on, and the end of the window. Each test below failed before its fix, but two, which hold
# what the code already does.


def test_a_worker_given_up_on_touches_nothing_when_it_returns_late(monkeypatch):
    # M4: after settle gave up, the late worker still ran stop_lane, pause_if_due and on_result, writing into state that
    # belongs to later batches (the pump's rows and slots, its pausing set).
    release, returned = threading.Event(), threading.Event()

    def execute(c, *args, **kwargs):
        release.wait(30)
        try:
            return run.Result("refused", dict(c), reasons=["late"], stop_lane=True, gate_refused=True, failure_class=failure.TARGET_CAUSED)
        finally:
            returned.set()

    monkeypatch.setattr(run, "execute", execute)
    monkeypatch.setattr(dispatch, "SETTLE_GRACE_SECONDS", 0)
    told: list = []
    lane_stops: list = []
    results = dispatch.execute_many([call("stuck.lab.test", 0)], {}, Path("x"), workers=1, settle_by=_soon(1),
                                    on_result=lambda n, r: told.append((n, r.status)), on_lane_stop=lambda lane, why: lane_stops.append(lane))
    assert results[0].status == "failed" and results[0].reasons[0].startswith(dispatch.UNSETTLED)
    release.set()
    assert returned.wait(10)
    time.sleep(0.5)
    # The late worker's answer changes nothing: no on_result, no lane stop, no pause, and the given-up answer stands.
    assert told == [] and lane_stops == [] and results.paused is None
    assert results[0].status == "failed"


def test_a_worker_that_finishes_as_settle_gives_up_keeps_one_answer_under_the_guard(monkeypatch):
    # Results[n] was assigned outside the guard, so give_up and the worker could each overwrite the other. Now the
    # worker's answer is taken only when n was not given up, inside the same guarded block as its discard.
    import ast
    import inspect
    import textwrap

    def worker_assigns(fn):
        tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
        withs = [n for n in ast.walk(tree) if isinstance(n, ast.With) and any(getattr(i.context_expr, "id", None) == "guard" for i in n.items)]
        assigns = [n for n in ast.walk(tree) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Name) and n.value.id == "result"
                   and any(isinstance(t, ast.Subscript) and getattr(t.value, "id", None) == "results" for t in n.targets)]
        return [(a, any(a in ast.walk(w) for w in withs)) for a in assigns]

    # execute_many assigns a worker's answer nowhere itself; _kept does, inside the guard, after the given-up check.
    assert worker_assigns(dispatch.execute_many) == []
    kept = worker_assigns(dispatch._kept)
    assert kept and all(inside for _a, inside in kept), "the worker's results[n] is assigned outside the guard"


@pytest.mark.parametrize("end", [None, "2026-12-03T12:00:00"], ids=["no-end", "no-zone"])
def test_a_window_end_settle_cannot_read_gives_the_grace_from_now(end):
    # No readable window end gave settle no bound at all; an end with no zone is unreadable too.
    from datetime import UTC, datetime, timedelta

    scope_doc = {} if end is None else {"window": {"start": "2026-12-01T00:00:00Z", "end": end}}
    got = dispatch.settle_deadline(scope_doc)
    assert got is not None and got.tzinfo is not None
    assert abs((got - (datetime.now(UTC) + timedelta(seconds=dispatch.SETTLE_GRACE_SECONDS))).total_seconds()) < 5


def test_scope_verify_refuses_a_window_end_with_no_zone_before_settle_sees_it():
    # Settled by reading: the scope schema's timestamp pattern needs Z or an offset, and scope.verify runs the schema
    # check first, so a naive window end never reaches settle from a verified scope.
    from knight import schema

    doc = {"scope": {"window": {"start": "2026-12-01T00:00:00Z", "end": "2026-12-03T12:00:00"}}}
    assert any("end" in p for p in schema.check_scope(doc)), schema.check_scope(doc)


def test_the_caller_walk_counts_a_literal_none_and_a_call_at_module_level_or_in_a_nested_class():
    # The walk the caller-list test uses, run on a stand-in module, refuses settle_by=None and
    # finds a call in module-level code and in a class nested in a class.
    import ast

    source = (
        "execute_many(a, settle_by=None)\n"
        "class Outer:\n"
        "    class Inner:\n"
        "        def go(self):\n"
        "            dispatch.execute_many(a)\n"
        "def fine():\n"
        "    execute_many(a, settle_by=deadline)\n"
    )
    got = execute_many_calls(ast.parse(source), "stand-in.py")
    assert sorted(got) == [("stand-in.py", "<class Outer>", False), ("stand-in.py", "<module>", False), ("stand-in.py", "fine", True)], got


# --- Two more of the same. Each failed before its fix.


def test_a_worker_given_up_on_after_its_answer_was_taken_calls_no_hook_late(monkeypatch):
    # Interleaving A: the worker's answer was taken (_kept) and it blocked in a hook (here the lane stop's sweep),
    # settle gave up meanwhile; once it returns, no pause count and no on_result reach the caller.
    release, swept = threading.Event(), threading.Event()
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: run.Result("refused", dict(c), reasons=["decoy"], stop_lane=True, gate_refused=True, failure_class=failure.TARGET_CAUSED))
    told: list = []

    def lane_stop_told(lane, why):
        swept.set()
        release.wait(30)

    monkeypatch.setattr(dispatch, "SETTLE_GRACE_SECONDS", 0)
    results = dispatch.execute_many([call("lure.lab.test", 0)], {}, Path("x"), workers=1, settle_by=_soon(1),
                                    on_result=lambda n, r: told.append(n), on_lane_stop=lane_stop_told)
    assert swept.is_set() and results.paused is None
    release.set()
    time.sleep(1)
    assert told == []


def test_a_refused_answer_after_give_up_reaches_no_hook(monkeypatch):
    # Interleaving B: the refused path assigned results[n] outside the guard and told on_result with no check.
    told: list = []
    release = threading.Event()

    def lane_stop(lane):
        release.wait(30)
        return "the lane is held"

    monkeypatch.setattr(dispatch, "SETTLE_GRACE_SECONDS", 0)
    monkeypatch.setattr(run, "execute", lambda c, *a, **k: run.Result("done", dict(c)))
    results = dispatch.execute_many([call("h.lab.test", 0)], {}, Path("x"), workers=1, settle_by=_soon(1),
                                    on_result=lambda n, r: told.append(n), lane_stop=lane_stop)
    assert results[0].status == "refused" and dispatch.UNSETTLED in results[0].reasons[0]
    release.set()
    time.sleep(1)
    assert told == []


def test_the_worker_hands_its_answer_to_kept_and_a_give_up_after_it_keeps_the_answer():
    # The walk of the callers matched only `results[n] = result`; the old line `result = results[n] = one(...)` passed
    # it. Now no results[...] assignment in execute_many may take one()'s value or a refused() answer, and the order
    # where the worker's answer is taken before settle gives up keeps that answer.
    import ast
    import inspect
    import textwrap
    from datetime import UTC, datetime

    tree = ast.parse(textwrap.dedent(inspect.getsource(dispatch.execute_many)))
    direct = [n for n in ast.walk(tree) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Subscript) and getattr(t.value, "id", None) == "results" for t in n.targets)
              and any(isinstance(c, ast.Call) and getattr(c.func, "id", None) in ("one", "refused") for c in ast.walk(n.value))]
    assert direct == [], [ast.unparse(n) for n in direct]
    guard, running, gave_up, results = threading.Lock(), {0}, set(), [None]
    real = run.Result("done", {"run_id": "r0"})
    assert dispatch._kept(guard, (running, gave_up, results), 0, real)
    dispatch._give_up(datetime.now(UTC), guard, (running, [{"run_id": "r0"}], results, gave_up), ([], []), None)
    assert results[0] is real


# A call that leaves out a word its chain entry names and raises out of its lane is main's
# fault in every lane, not the cloud lane's: `raised` seals a run record, the chain entry raised KeyError on the word and
# was swallowed, so a sealed record stood with no `call` entry, against the chain holding every call. Red before: no
# entry for a call with no target or no lane, and neither a record nor an entry for one with no tool. Now one entry each,
# under a fixed word, with a plain reason.
def _raised_without(monkeypatch, changes: dict, *missing: str):
    def raises(c, *a, **k):
        raise run.RunError("lab-canary")

    monkeypatch.setattr(run, "execute", raises)
    sealed.key("lab-001")
    asked = {k: v for k, v in {**call("juice-shop.lab.test", 1), **changes}.items() if k not in missing}
    before = dict(asked)
    (result,) = dispatch.execute_many([asked], OSINT_SCOPE, Path("x"), workers=1)
    # The caller's own call is not changed.
    assert asked == before and result.status == "refused" and result.record is not None
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert entry["record"] == result.record.name and entry["failure_class"] == "infra_fatal"
    assert entry["reasons"] == result.reasons and entry["reasons"][0] == "the call raised RunError out of its lane"
    assert "lab-canary" not in json.dumps(entry)
    return entry


@pytest.mark.parametrize("gone", ["left out", None, ""])
@pytest.mark.parametrize(("part", "word"), [("target", "no-target.invalid"), ("lane", "unnamed"), ("tool", "unnamed")])
def test_a_call_that_names_no_target_lane_or_tool_and_raises_out_of_its_lane_has_one_chain_entry(monkeypatch, home, part, word, gone):
    whole = call("juice-shop.lab.test", 1)
    entry = _raised_without(monkeypatch, {}, part) if gone == "left out" else _raised_without(monkeypatch, {part: gone})
    assert {k: entry[k] for k in ("target", "lane", "tool", "run_id")} == {
        **{k: whole[k] for k in ("target", "lane", "tool", "run_id")}, part: word}
    assert entry["reasons"][1:] == [f"the call names no {part}, so its record and its chain entry name {word} in its place"]


def test_a_call_that_names_none_of_the_three_says_so_for_each(monkeypatch, home):
    entry = _raised_without(monkeypatch, {}, "target", "lane", "tool")
    assert (entry["target"], entry["lane"], entry["tool"]) == (dispatch.NO_TARGET, dispatch.UNNAMED_PART, dispatch.UNNAMED_PART)
    assert len(entry["reasons"]) == 4


@pytest.mark.parametrize("depth", [50, 100, 1500])
def test_a_call_nested_too_deep_for_a_record_has_one_chain_entry_in_a_batch(home, depth):
    # Measured before the fix: from about 100 levels on the batch refused such a call and the chain held nothing, since
    # the record would not have been read back. The call beside it is judged as ever.
    sealed.key("lab-001")
    note = "deep-canary"
    for _ in range(depth):
        note = {"n": note}
    deep = {**call("juice-shop.lab.test", 1), "note": note}
    (result,) = dispatch.execute_many([deep], OSINT_SCOPE, Path("x"), workers=1)
    assert result.status == "refused"
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert entry["reasons"] == result.reasons == [run.TOO_DEEP] and entry["run_id"] == "r1" and "deep-canary" not in json.dumps(entry)
    assert findings.collect("lab-001") == []


def test_calls_nested_too_deep_end_the_run_at_its_next_renewal_and_set_off_no_pause(home):
    # Class policy is counted by the run credential (failure.COUNTED), as a profile Knight does not have is, so nothing is
    # renewed after such a call. The pause for a likely injection counts only what a target caused, so none is written.
    from knight import credential

    sealed.key("lab-001")
    note = "deep-canary"
    for _ in range(200):
        note = [note]
    scope = {**OSINT_SCOPE, "halted": False, "window": {"start": "2020-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z"}}
    cred = credential.RunCredential("lab-001", {"r1"}, lambda: scope, scope)
    dispatch.execute_many([{**call("juice-shop.lab.test", 1), "note": note} for _ in range(3)], scope, Path("x"), workers=1)
    assert cred.renew() is False and cred.revoked_reason == "3 refused calls since the last renewal"
    assert not [e for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]


def test_the_rows_behind_a_call_nested_too_deep_are_printed(home, signed, tmp_path, capsys):
    # The terminal's own search for a typed secret met the deep value once the batch had run, and the rows behind it
    # were lost. The call is told apart before that now, and a search that raises says so in a line of its own.
    path, public = signed
    note: object = "deep-canary"
    for _ in range(1500):
        note = {"n": note}
    batch = tmp_path / "calls.json"
    batch.write_text(json.dumps([{**call("juice-shop.lab.test", n), "note": note} for n in range(2)]))
    cli.main(["run", "--scope", str(path), "--pub", str(public), "--calls", str(batch)])
    rows = [line for line in capsys.readouterr().out.splitlines() if "refused" in line[:14]]
    assert [row.split()[0] for row in rows] == ["0", "1"] and all(run.TOO_DEEP in row for row in rows), rows


@pytest.mark.parametrize("part", ["note", "target"])
def test_a_deep_call_that_also_raises_out_of_its_lane_has_its_entry_too(monkeypatch, home, part):
    # The deep value may be the very word the entry names: it is left out first, and the fixed word goes in its place.
    deep = "deep-canary"
    for _ in range(200):
        deep = [deep]
    entry = _raised_without(monkeypatch, {part: deep})
    assert run.TOO_DEEP in entry["reasons"] and "deep-canary" not in json.dumps(entry)
    assert entry["target"] == ("juice-shop.lab.test" if part == "note" else dispatch.NO_TARGET)


BINARY_CALL = {"lane": "re", "tool": "ghidra", "artifact": "a" * 64}


def test_a_call_on_a_recorded_cluster_that_raises_names_the_file_and_no_target(monkeypatch, home):
    # Failed before: the lane reads a file and has no target by rule, and its entry named no-target.invalid as if the call had left one out.
    entry = _raised_without(monkeypatch, {"lane": "cluster-audit", "tool": "kubescape", "cluster_file": "b" * 64}, "target")
    assert entry["cluster_file"] == "b" * 64 and "target" not in entry and entry["reasons"] == ["the call raised RunError out of its lane"]


def test_a_call_on_a_binary_that_raises_names_the_binary_and_no_target(monkeypatch, home):
    # Failed before: its entry named no-target.invalid, and the binary stood nowhere in the chain.
    entry = _raised_without(monkeypatch, BINARY_CALL, "target")
    assert entry["artifact"] == "a" * 64 and "target" not in entry
    assert entry["reasons"] == ["the call raised RunError out of its lane"]
    (chained,) = [e for e in audit.read("lab-001") if e["kind"] == "call"]
    assert records.open("lab-001").read_record(chained["data"])["call"]["artifact"] == "a" * 64


@pytest.mark.parametrize("changes", [{"artifact": None}, {"artifact": 7}, {"artifact": "password=hunter2hunter2"}, {"lane": "scout"}],
                         ids=["none", "a number", "no SHA-256", "another lane"])
def test_a_raised_call_that_names_no_binary_keeps_the_fixed_word_and_its_record_opens(monkeypatch, home, changes):
    entry = _raised_without(monkeypatch, {**BINARY_CALL, **changes}, "target")
    assert entry["target"] == dispatch.NO_TARGET and "artifact" not in entry and "hunter2" not in json.dumps(entry)
    (chained,) = [e for e in audit.read("lab-001") if e["kind"] == "call"]
    assert records.open("lab-001").read_record(chained["data"])["call"]["target"] == dispatch.NO_TARGET


def test_a_target_that_is_no_text_is_kept_as_the_call_gave_it(monkeypatch, home):
    # It read as missing, and what was asked was nowhere any more.
    entry = _raised_without(monkeypatch, {"target": 7})
    assert entry["target"] == 7 and entry["reasons"] == ["the call raised RunError out of its lane"]


@pytest.mark.parametrize("missing", [("target",), ("lane",), ("tool",), ("target", "lane", "tool"), ()], ids=lambda m: "-".join(m) or "none")
def test_a_raised_call_for_an_engagement_the_scope_does_not_name_writes_nothing_in_that_ones_chain(monkeypatch, home, missing):
    """ run.execute refuses a whole call for another engagement before anything is written, since that
    engagement's chain is not this scope's to write, but a call with a word missing raises before that is asked. Failed before:
    the other engagement, whose key this machine holds, gained a sealed record and a chain entry."""
    from knight import paths

    def raises(c, *a, **k):
        raise run.RunError("lab-canary")

    monkeypatch.setattr(run, "execute", raises)
    sealed.key("lab-001")
    sealed.key("lab-002")

    def theirs() -> tuple[list[str], list[dict]]:
        """Every file of this home whose path names the other engagement, and its chain."""
        return sorted(str(p) for p in paths.home().rglob("*") if p.is_file() and "lab-002" in str(p.relative_to(paths.home()))), audit.read("lab-002")

    before = theirs()
    asked = {k: v for k, v in {**call("juice-shop.lab.test", 1), "engagement": "lab-002"}.items() if k not in missing}
    (result,) = dispatch.execute_many([asked], OSINT_SCOPE, Path("x"), workers=1)
    assert before[1] and theirs() == before
    # Nor is it written into the run's own chain, which holds the run credential's entries as for any run.
    assert not [e for e in audit.read("lab-001") if e["kind"] == "call"]
    # The caller is told both, and as run.execute tells it for a whole call: a refusal that stands for the run.
    assert (result.status, result.record, result.run_wide, result.failure_class) == ("refused", None, True, "policy")
    assert result.reasons == ["the call raised RunError out of its lane", keystore.scope_refusal("lab-002", OSINT_SCOPE)]
    # The exception's text stays with the caller, as for a call that is recorded, and is in no reason.
    assert result.detail == ["RunError: lab-canary"] and result.reason_code == run.LANE_RAISED


@pytest.mark.parametrize("road", ["whole", "lane stopped", "raised"])
def test_a_lookup_for_an_engagement_the_scope_does_not_name_writes_nothing_in_that_ones_chain(monkeypatch, home, halts, road):
    """The osint twin of the test above: a lookup naming lab-002 under lab-001's scope went
    into lab-002's chain with a subject lab-001's scope lists, in clear, by three roads: whole, through the lane; refused
    by the dispatcher once the lane stopped; raised out of the lane. Each is refused now as run.execute refuses a call
    for another engagement: unrecorded, run-wide, policy, with no lease under lab-002. Failed before its change: lab-002
    gained a chain entry, and a whole lookup a lease file."""
    from knight import paths

    sealed.key("lab-001")
    sealed.key("lab-002")

    def theirs() -> tuple[list[str], list[dict]]:
        """Every file of this home whose path names the other engagement, and its chain."""
        return sorted(str(p) for p in paths.home().rglob("*") if p.is_file() and "lab-002" in str(p.relative_to(paths.home()))), audit.read("lab-002")

    before = theirs()
    asked = {**lookup(1, rank=2), "engagement": "lab-002"}
    calls = [asked]
    if road == "lane stopped":
        monkeypatch.setattr(osint, "execute", decoy_lookup)
        calls = [lookup(0, tool="rdap", rank=1), asked]
    elif road == "raised":
        def broken(c, *a, **k):
            raise RuntimeError("lab-canary")

        monkeypatch.setattr(osint, "execute", broken)
    result = dispatch.execute_many(calls, OSINT_SCOPE, Path("x"), workers=1)[-1]
    assert before[1] and theirs() == before
    assert not [q for q in osint_queries() if q["run_id"] == "r1"]
    assert (result.status, result.run_wide, result.failure_class) == ("refused", True, "policy")
    assert result.reasons[-1] == keystore.scope_refusal("lab-002", OSINT_SCOPE)


def test_the_word_for_a_missing_lane_or_tool_is_no_lane_and_no_tool():
    from knight import tools

    catalog = tools.catalog()
    assert dispatch.UNNAMED_PART not in catalog
    assert not any(dispatch.UNNAMED_PART in entry.get("lanes", []) for entry in catalog.values())


# The entry of a paused run copies the target and the reasons of each refused call, 15 lines below the lane stop's.
def test_a_paused_runs_entry_holds_no_secret_its_calls_typed(monkeypatch, home):
    from knight import loot

    typed = "https://beside-the-token.example/?token=KNIGHTCANARYTYPED0001"
    monkeypatch.setattr(run, "execute", Gate())
    calls = [ranked(typed, n, rank=n + 1) for n in range(dispatch.PAUSE_AFTER_REFUSALS)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    (paused,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]
    assert [(r["target"], r["reasons"]) for r in paused["refusals"]] == [(loot.TYPED, [f'target "{loot.TYPED}" is not in scope'])] * len(calls)
    assert all(typed in r.reasons[0] for r in results)


# Withholding never costs the entry. The search for secrets raises, and the pause and the lane stop are written
# all the same, with fixed words in place of what was typed. Both failed before: the worker died and the chain held no entry.
@pytest.fixture
def no_search(monkeypatch):
    from knight import loot

    def raises(*args):
        raise LookupError("no such codec")

    monkeypatch.setattr(loot, "detect", raises)
    return loot.UNSEARCHED


def test_a_paused_runs_entry_is_written_when_the_search_for_secrets_raises(monkeypatch, home, no_search):
    typed = "https://beside-the-token.example/?token=KNIGHTCANARYTYPED0001"
    monkeypatch.setattr(run, "execute", Gate())
    calls = [ranked(typed, n, rank=n + 1) for n in range(dispatch.PAUSE_AFTER_REFUSALS)]
    results = dispatch.execute_many(calls, {"engagement": "lab-001"}, Path("x"), workers=1)
    (paused,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "injection_suspected"]
    assert [(r["target"], r["reasons"]) for r in paused["refusals"]] == [(no_search, [f'target "{no_search}" is not in scope'])] * len(calls)
    assert all(typed in r.reasons[0] for r in results)


def test_a_lane_stops_entry_is_written_when_the_search_for_secrets_raises(monkeypatch, home, no_search):
    typed = "https://beside-the-token.example/?token=KNIGHTCANARYTYPED0001"

    def execute(c, *args, **kwargs):
        return run.Result("refused", dict(c), reasons=[f"scheme {typed!r} meets a flagged decoy, lane stops"], stop_lane=True, gate_refused=True)

    monkeypatch.setattr(run, "execute", execute)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    (result,) = dispatch.execute_many([{**ranked("lure.lab.test", 0), "inputs": {"scheme": typed}}], {"engagement": "lab-001"}, Path("x"), workers=1)
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert stop["target"] == no_search and stop["reasons"] == [f"scheme '{no_search}' meets a flagged decoy, lane stops"]
    assert typed in result.reasons[0]


# A lane stop's entry copies the reasons of the call that met the decoy, so a secret typed into that call
# stood in it too.
def test_a_lane_stops_entry_holds_no_secret_the_call_typed(monkeypatch, home):
    from knight import loot

    typed = "https://beside-the-token.example/?token=KNIGHTCANARYTYPED0001"

    def execute(c, *args, **kwargs):
        return run.Result("refused", dict(c), reasons=[f"scheme {typed!r} meets a flagged decoy, lane stops"], stop_lane=True, gate_refused=True)

    monkeypatch.setattr(run, "execute", execute)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    (result,) = dispatch.execute_many([{**ranked("lure.lab.test", 0), "inputs": {"scheme": typed}}], {"engagement": "lab-001"}, Path("x"), workers=1)
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert stop["reasons"] == [f"scheme '{loot.TYPED}' meets a flagged decoy, lane stops"] and typed in result.reasons[0]


# The reason of a lane stop names the target of the call that met the decoy, and every later call of the lane is refused in
# those words. loot.withhold asks each call for its own typed secrets, so another call's stood in the later entries. A target
# Knight cannot match against the decoys stops its lane whatever it holds (gate.UNMATCHED), a pasted address with a token too.
@pytest.mark.parametrize("fails", [False, True], ids=["read", "the reading raises"])
def test_the_reason_a_stopped_lane_gives_its_later_calls_holds_no_secret_the_first_one_typed(monkeypatch, home, fails):
    from knight import loot

    typed = "https://beside-the-token.example/?token=KNIGHTCANARYTYPED0001"

    def execute(c, *args, **kwargs):
        return run.Result("refused", dict(c), reasons=["fixed words"], stop_lane=True, gate_refused=True)

    def raises(*args):
        raise RecursionError("too deep")

    swept = []
    monkeypatch.setattr(run, "execute", execute)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: swept.append(lane) or [])
    if fails:
        entry_text = loot.entry_text
        # The stop's own reading alone fails; the entry's is asked later, once the lane was swept.
        monkeypatch.setattr(loot, "entry_text", lambda *args: entry_text(*args) if swept else raises())
    first, later = dispatch.execute_many([ranked(typed, 0, rank=1), ranked("juice-shop.lab.test", 1, rank=2)], {"engagement": "lab-001"}, Path("x"), workers=1)
    assert first.stop_lane and later.reasons == [f"lane scout stopped: call 0 reached a flagged decoy ({loot.TYPED})"] and swept == ["scout"]
    # The stop's own entry names the target too, and that chain goes to the client.
    (stop,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"]
    assert stop["target"] == loot.TYPED


# A cloud-audit call waits for the slot of the host the scope lists for its subject, the target run.execute
# gives it, never the one its caller sent. Failed before: the caller's target picked the slot, so two cloud-audit calls
# with made-up targets reached the one host together, and one naming a real target took that host's slot.
def test_a_cloud_audit_calls_slot_is_its_subjects_listed_host():
    listed = {"cloud_subjects": [{"provider": "github", "id": "example-org", "host": "api.github.com", "account": "gh-reader"}]}
    cloud = {"engagement": "lab-001", "run_id": "r1", "lane": "cloud-audit", "tool": "prowler", "subject_kind": "cloud_subject",
             "subject": "example-org"}
    keys = {dispatch._key(dict(cloud, **sent), listed) for sent in ({}, {"target": "a.example.com"}, {"target": "juice-shop.lab.test"})}
    assert keys == {"api.github.com"}
    assert dispatch._key(dict(cloud, lane="scout", tool="nmap", target="Juice-Shop.lab.test."), listed) == "juice-shop.lab.test"



# Through execute_many, cloud-audit calls whose callers sent three
# made-up targets share the one slot of their subject's host, so with per_target 1 they run one at a time, and each
# result names that host. Failed before dispatch.one applied run.cloud_target: three slots, three at once.
def test_cloud_audit_calls_with_made_up_targets_share_their_subjects_slot(tracker):
    listed = {"cloud_subjects": [{"provider": "github", "id": "example-org", "host": "api.github.com", "account": "gh-reader"}]}
    cloud = {"engagement": "lab-001", "lane": "cloud-audit", "tool": "prowler", "subject_kind": "cloud_subject", "subject": "example-org"}
    calls = [dict(cloud, run_id=f"r{i}", target=f"made-up-{i}.example.com") for i in range(3)]
    results = dispatch.execute_many(calls, listed, Path("x"), workers=3, per_target=1)
    assert tracker.peak == 1
    assert {r.call["target"] for r in results} == {"api.github.com"}


OPEN = {"engagement": "lab-001", "halted": False, "window": {"start": "2026-01-01T00:00:00Z", "end": "2099-01-01T00:00:00Z"}}


@pytest.fixture
def sleeps(monkeypatch):
    """Lets the first call a run executes put the wall clock on by 20 minutes, as a machine that slept does, with the monotonic clock the
    renewer waits on where it was. `sleeps.then` is run once in that sleep; `sleeps.ran` holds the calls that were started."""
    import types
    from datetime import UTC, datetime, timedelta

    world = types.SimpleNamespace(slept=timedelta(0), ran=[], then=lambda: None)
    monkeypatch.setattr(credential, "_now", lambda: datetime.now(UTC) + world.slept)

    def execute(c, *args, **kwargs):
        world.ran.append(c["target"])
        if not world.slept:
            world.slept = timedelta(minutes=20)
            world.then()
        return run.Result("done", dict(c))

    monkeypatch.setattr(run, "execute", execute)
    return world


def test_a_sleep_longer_than_the_run_credentials_life_does_not_refuse_the_rest_of_the_run(home, sleeps):
    """Every call left in the queue was refused as "run credential expired" until the renewer's next turn, and a refusal takes no time."""
    results = dispatch.execute_many([call(f"h{n}.lab.test", n) for n in range(3)], OPEN, Path("x"), workers=1)
    assert [(r.status, r.reasons) for r in results] == [("done", [])] * 3
    # One renewal for the two calls behind the sleep, through the chain as every renewal is.
    assert [e["kind"] for e in audit.read("lab-001") if e["kind"].startswith("credential_")] == ["credential_issue", "credential_renew"]


@pytest.mark.parametrize("what, says", [("halt", "run credential revoked: engagement halted"), ("scope", "run credential revoked: scope no longer verifies: another hand signed it"),
                                        ("window", "run credential revoked: outside the engagement window")])
def test_a_renewal_after_a_sleep_that_fails_refuses_the_rest_of_the_run(home, idle_daemons, sleeps, what, says):
    """The renewal asks what every renewal asks, so what ended the engagement while the machine slept still ends the run."""
    from datetime import UTC, datetime, timedelta

    signed = dict(OPEN)
    if what == "window":
        signed["window"] = {**OPEN["window"], "end": (datetime.now(UTC) + timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%SZ")}

    def recheck():
        if what == "scope" and sleeps.slept:
            raise scope.ScopeError("another hand signed it")
        return signed

    if what == "halt":
        sleeps.then = lambda: audit.halt("lab-001", "drill", "tester")
    first, *rest = dispatch.execute_many([call(f"h{n}.lab.test", n) for n in range(3)], signed, Path("x"), workers=1, recheck=recheck)
    assert first.status == "done" and [(r.status, r.reasons) for r in rest] == [("refused", [says])] * 2
    assert sleeps.ran == ["h0.lab.test"] and not [e for e in audit.read("lab-001") if e["kind"] == "credential_renew"]
