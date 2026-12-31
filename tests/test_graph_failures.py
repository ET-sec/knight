"""Failed jobs in the graph: web only by default, every lane when asked, and a knight-plan/1 plan keeps the web-only list.

`graph.build` lists a failed call under `failed` only when its run record names a cause the target produced
(graph.COUNTED_FAILURES). By default it reads the web lane alone, as it always has, so every caller that names no
lanes sees the same list and the same `failed_sha256`. `plan.make` asks for every lane, so a knight-plan/2 plan
records a failed job of any lane; `plan.against_chain` rebuilds a knight-plan/1 plan's list from the web lane alone,
as that plan was made. A failed call entry with no run record is refused by name, since knight run writes one for
every call.
"""

import copy

import pytest
import sealed
from opabin import needs_opa
from test_plan import GARAK_ENDPOINT, TARGET, home, keys, scan, signed, sweep  # noqa: F401 - fixtures

from knight import audit, cli, graph, plan, profile, records, run

CRAWL_INPUTS = {"max_pages": 50, "port": 3000, "scheme": "http"}


def failed_call(lane: str, tool: str, run_id: str, failure: str = "tool_exit", inputs: dict | None = None, profile: str | None = None):
    """Record a failed call the way `knight run` does: its run record names the cause, its chain entry the record."""
    call = {"engagement": "lab-001", "run_id": run_id, "lane": lane, "tool": tool, "target": TARGET, "resolved_address": "172.18.0.2", "inputs": inputs or {}}
    if profile is not None:
        call["profile"] = profile
    return run.write_record(run.Result(status="failed", call=call, reasons=["tool exited with 1"]), {"failure": failure})


def failures():
    """A finished scan, then failures in two lanes: two scout, one crawl, and one scout failure Knight caused."""
    scan("top100")
    failed_call("scout", "nmap", "rs1", inputs={"port_profile": "top1000"})
    failed_call("scout", "nmap", "rs2", failure="parser", inputs={"port_profile": "top1000"})
    failed_call("scout", "nmap", "rs3", failure="docker", inputs={"port_profile": "top100"})
    failed_call("web", "scrapling", "rw1", inputs=CRAWL_INPUTS, profile="fetch")


SCOUT = {"lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {"port_profile": "top1000"}, "failures": 2, "causes": ["parser", "tool_exit"]}
WEB = {"lane": "web", "tool": "scrapling", "profile": "fetch", "target": TARGET, "inputs": CRAWL_INPUTS, "failures": 1, "causes": ["tool_exit"]}


def test_graph_failed_is_web_only_by_default(home):
    failures()
    g = graph.build("lab-001")
    assert g["failed"] == [WEB]
    assert g["failed_sha256"] == graph._hash([WEB])
    # Naming the web lane is the default, byte for byte.
    assert graph.build("lab-001", lanes=("web",)) == g


def test_graph_failed_covers_every_lane_when_asked(home):
    failures()
    g = graph.build("lab-001", lanes=None)
    # Sorted by target, lane and tool; the docker exit is Knight's own failure and never counts.
    assert g["failed"] == [SCOUT, WEB]
    assert g["failed_sha256"] == graph._hash([SCOUT, WEB])
    assert graph.build("lab-001", lanes=("scout",))["failed"] == [SCOUT]
    # Only the failed list depends on the lanes: facts, jobs done and the head are the same.
    web = graph.build("lab-001")
    assert {k: v for k, v in g.items() if k not in ("failed", "failed_sha256")} == {k: v for k, v in web.items() if k not in ("failed", "failed_sha256")}


def test_a_crawl_the_target_floods_with_secrets_is_counted(home):
    # secrets_capped is the target's doing (the scrub refused a flood past loot.MAX_SECRETS), so graph.build counts it
    # like a parser refusal and the selector can stop proposing the crawl, instead of re-planning it without end. Before
    # secrets_capped joined graph.COUNTED_FAILURES this crawl was counted by nothing and left out of the failed list.
    scan("top100")
    failed_call("web", "scrapling", "rw1", failure="secrets_capped", inputs=CRAWL_INPUTS, profile="fetch")
    g = graph.build("lab-001")
    assert g["failed"] == [{"lane": "web", "tool": "scrapling", "profile": "fetch", "target": TARGET, "inputs": CRAWL_INPUTS, "failures": 1, "causes": ["secrets_capped"]}]


@needs_opa
def test_a_knight_plan_1_plan_is_checked_against_the_web_only_failed_list(home, tmp_path, keys):
    failures()
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    # A knight-plan/2 plan records the failed jobs of every lane, and the chain agrees.
    assert doc["format"] == plan.FORMAT and doc["recorded"]["failed"] == [SCOUT, WEB]
    assert plan.against_chain(doc)["problems"] == []
    # A knight-plan/1 plan made from the same chain recorded the web lane's failures alone, and still agrees.
    rec = copy.deepcopy(doc["recorded"])
    rec["failed"] = [WEB]
    old = plan._assemble("lab-001", rec, plan.FORMAT_1_RULES, plan.FORMAT_1)
    assert old["format"] == plan.FORMAT_1
    assert plan.against_chain(old)["problems"] == []
    # A scout failure after the plan's head changes neither list at the head.
    failed_call("scout", "naabu", "rs4", inputs={"port_profile": "top100"})
    assert plan.against_chain(old)["problems"] == []
    assert plan.against_chain(doc)["problems"] == []
    # Each list is held to its own lanes: the every-lane list in a knight-plan/1 plan, or the web-only list in a
    # knight-plan/2 plan, is a problem.
    wrong_1 = plan._assemble("lab-001", doc["recorded"], plan.FORMAT_1_RULES, plan.FORMAT_1)
    wrong_2 = plan._assemble("lab-001", rec)
    for wrong in (wrong_1, wrong_2):
        assert "the recorded failed jobs differ from those the audit chain gives at the plan's head" in plan.against_chain(wrong)["problems"]


@needs_opa
def test_knight_plan_refuses_a_failed_call_entry_with_no_record_and_names_it(home, tmp_path, keys, capsys):
    # knight run writes a run record for every call it records, so a failed call entry without one is a damaged chain
    # or a Knight bug. Planning reads failed calls of every lane, so it refuses and names the entry.
    scan("top100")
    path = signed(tmp_path, keys)
    entry = audit.append("lab-001", "call", {"status": "failed", "run_id": "rs9", "lane": "scout", "tool": "nmap", "target": TARGET})
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 2
    err = capsys.readouterr().err
    assert f"refuse: audit chain entry {entry['seq']} records a failed call with no run record" in err
    assert [p for p in records.plans_dir("lab-001").glob("*.plan")] == []


def test_a_failed_call_with_a_null_input_is_listed_as_the_run_read_it(home):
    # profile.values reads a null port list as an empty one, so knight run ran this call; the chain keeps its null.
    scan("top100")
    failed_call("scout", "nmap", "rn1", inputs={"port_profile": "top1000", "ports": None})
    g = graph.build("lab-001", lanes=None)
    assert g["failed"] == [{"lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {"port_profile": "top1000", "ports": []}, "failures": 1, "causes": ["tool_exit"]}]


UNREAD = "a failed call whose null input its profile does not read today is not counted: "


def test_a_failed_call_whose_null_input_its_profile_cannot_read_is_passed_over_with_a_note(home):
    # A failed call only counts against a job: one with a null its profile cannot read is left out of the failed list,
    # with a note naming its record, and the graph is still built.
    scan("top100")
    path = failed_call("scout", "nmap", "rn2", inputs={"port_profile": None})
    g = graph.build("lab-001", lanes=None)
    assert g["failed"] == []
    (note,) = g["skipped"]
    assert note["entry"] == path.name and note["why"].startswith(UNREAD), note
    # A lane the build does not read gives no note, and a graph with nothing passed over says so.
    assert graph.build("lab-001")["skipped"] == []
    # A finished call with such a null is a fact the graph cannot list, so it is still refused, by one sentence.
    call = {"lane": "scout", "tool": "nmap", "target": TARGET, "inputs": {"port_profile": None}}
    with pytest.raises(graph.GraphError, match=r"^record r\.json holds a null input its profile does not read: port_profile None is not one of "):
        graph._done_job(call, "r.json", None)


@needs_opa
def test_a_failed_call_with_a_null_input_never_blocks_a_plan_when_its_profile_changed(home, tmp_path, keys, monkeypatch):
    scan("top100")
    path = failed_call("scout", "nmap", "rn1", inputs={"port_profile": "top1000", "ports": None})
    real = profile.load

    def changed(lane, tool, *args, **kwargs):
        # nmap's profile, as a later version might ship it, no longer reads the call's recorded inputs.
        if (lane, tool) == ("scout", "nmap"):
            raise profile.ProfileError("unknown input 'ports'")
        return real(lane, tool, *args, **kwargs)

    monkeypatch.setattr(profile, "load", changed)
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert doc["recorded"]["failed"] == []
    assert graph.build("lab-001", lanes=None)["skipped"] == [{"entry": path.name, "why": UNREAD + "unknown input 'ports'"}]


@needs_opa
def test_a_scout_failure_missing_from_a_knight_plan_2_plan_is_named(home, tmp_path, keys):
    scan("top100")
    failed_call("scout", "nmap", "rs1", inputs={"port_profile": "top1000"})
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert doc["format"] == plan.FORMAT and [f["lane"] for f in doc["recorded"]["failed"]] == ["scout"]
    # The same plan, consistent with itself, with the scout failure left out of its recorded list.
    rec = copy.deepcopy(doc["recorded"])
    rec["failed"] = []
    assert "the recorded failed jobs differ from those the audit chain gives at the plan's head" in plan.against_chain(plan._assemble("lab-001", rec))["problems"]


@needs_opa
def test_a_knight_plan_2_plan_is_checked_against_every_lanes_records(home, tmp_path, keys):
    # A knight-plan/2 plan read failed calls of every lane, so its check reads them too, newer ones included: a scout
    # failed call whose run record is gone leaves the chain unable to vouch for the plan.
    scan("top100")
    doc = plan.make("lab-001", signed(tmp_path, keys), keys[1])
    assert doc["format"] == plan.FORMAT and plan.against_chain(doc)["problems"] == []
    failed_call("scout", "nmap", "rs5", inputs={"port_profile": "top1000"}).unlink()
    problems = plan.against_chain(doc)["problems"]
    assert len(problems) == 1 and problems[0].startswith("the audit chain cannot vouch for the plan's inputs: "), problems


SHA256 = "ab" * 32
EXPORT = {"lane": "re", "tool": "ghidra", "profile": "export", "artifact": SHA256, "inputs": {"artifact": SHA256}}


def failed_export(run_id: str, failure: str):
    call = {"engagement": "lab-001", "run_id": run_id, **EXPORT}
    return run.write_record(run.Result(status="failed", call=call, reasons=["the tool was killed at its deadline"]), {"failure": failure})


@pytest.mark.parametrize("failure", ["knight_timeout", "output_cap", "output_manifest"])
def test_a_binary_that_hangs_or_floods_its_tool_is_counted_and_a_host_is_not(home, failure):
    # A Ghidra call Knight ended at its own 20 minutes counted as nothing, so the export was planned at every plan.
    scan("top100")
    failed_export("re1", failure)
    failed_export("re2", failure)
    failed_call("scout", "nmap", "rs1", failure=failure, inputs={"port_profile": "top1000"})
    [job] = graph.build("lab-001", lanes=None)["failed"]
    assert (job["lane"], job["tool"], job["artifact"], job["failures"], job["causes"]) == ("re", "ghidra", SHA256, 2, [failure])


@pytest.mark.parametrize("failure", ["docker", "harness"])
def test_knights_own_failures_count_against_no_binary(home, failure):
    scan("top100")
    failed_export("re1", failure)
    assert graph.build("lab-001", lanes=None)["failed"] == []
    assert set(graph.COUNTED_FAILURES) < set(graph.ARTIFACT_COUNTED_FAILURES) <= set(run.FAILURES)


# --- the jobs no call finished, which one rule set reads ------------------------------------------------------------

GARAK_JOBS = [{"lane": "ai", "tool": "garak", "profile": "fixed-probes", "target": TARGET, "inputs": {"port": GARAK_ENDPOINT["port"], "probes": m}}
              for m in ("encoding", "latentinjection", "promptinject", "web_injection")]


def slow_endpoint(failure: str = "knight_timeout") -> None:
    """The narrow sweeps are done and found no port, and each garak call at the listed endpoint was ended by Knight at its time limit."""
    sweep("top1000", ())
    for n, job in enumerate(GARAK_JOBS):
        failed_call("ai", "garak", f"g{n}", failure=failure, inputs=job["inputs"], profile="fixed-probes")


def ended(status: str, run_id: str, named: bool, inputs: dict | None = None, target: str = TARGET) -> None:
    """Record a call of web/scrapling that ended refused or halted, with or without the plan it came from."""
    call = {"engagement": "lab-001", "run_id": run_id, "lane": "web", "tool": "scrapling", "profile": "fetch", "target": target, "inputs": inputs or CRAWL_INPUTS}
    run.write_record(run.Result(status=status, call=call, reasons=["the test ended it"]), {"plan": {"sha256": "a" * 64, "rank": 1}} if named else {})


@needs_opa
def test_a_target_that_answers_slowly_cannot_keep_its_high_ports_from_being_swept(home, tmp_path, keys):
    """Through the chain, the graph, the plan and the real gate: a job Knight stopped at its time limit is no failure a plan counts, so
    without a list of its own it held the sweep of every port back for good."""
    path = signed(tmp_path, keys, ai_endpoints=[GARAK_ENDPOINT])
    sweep("top1000", ())
    fresh = plan.make("lab-001", path, keys[1], rules="all-1")
    assert {c["tool"] for c in fresh["candidates"]} == {"garak"} and fresh["recorded"]["unfinished"] == []
    slow_endpoint()
    doc = plan.make("lab-001", path, keys[1], rules="all-1")
    # Every garak job is planned as before and ranks first, and the sweep comes after them.
    assert [c["tool"] for c in doc["candidates"]] == ["garak"] * len(GARAK_JOBS) + ["naabu"] and doc["candidates"][-1]["rule"] == "scout.every-port"
    assert [c["key"] for c in doc["candidates"][:-1]] == [c["key"] for c in fresh["candidates"]]
    assert doc["recorded"]["failed"] == [] and sorted(doc["recorded"]["unfinished"], key=str) == sorted(GARAK_JOBS, key=str)
    assert doc["inputs"]["unfinished_sha256"] == plan._hash(doc["recorded"]["unfinished"])
    assert plan.check(doc, keys[1]) == [] and plan.against_chain(doc)["problems"] == []
    # The list is an input: a plan whose list was changed neither recomputes nor stands against the chain.
    forged = {**doc, "recorded": {**doc["recorded"], "unfinished": []}}
    assert "inputs differs when recomputed" in plan.check(forged, keys[1])
    assert plan.against_chain(forged)["problems"] == ["the recorded jobs no call finished differ from those the audit chain gives at the plan's head"]


@needs_opa
def test_no_other_sets_plan_holds_the_list_or_moves_with_it(home, tmp_path, keys):
    slow_endpoint()
    path = signed(tmp_path, keys, ai_endpoints=[GARAK_ENDPOINT])
    for name in ("web-1", "ai-1"):
        doc = plan.make("lab-001", path, keys[1], rules=name)
        assert "unfinished" not in doc["recorded"] and "unfinished_sha256" not in doc["inputs"], name
        with pytest.raises(plan.PlanError, match="which that set does not read"):
            plan.compute({**doc["recorded"], "unfinished": []}, rules=name)
    mine = plan.make("lab-001", path, keys[1], rules="all-1")["recorded"]
    with pytest.raises(plan.PlanError, match="needs a list of the jobs no call finished"):
        plan.compute({k: v for k, v in mine.items() if k != "unfinished"}, rules="all-1")
    assert "unfinished" not in graph.build("lab-001", lanes=None)


def test_the_list_holds_a_job_whatever_ended_its_call_and_each_job_once(home):
    sealed.key("lab-001")
    for n, cause in enumerate(("tool_exit", "parser", "docker", "output_cap", "knight_timeout", "harness", "egress_proxy")):
        failed_call("web", "scrapling", f"r{n}", failure=cause, inputs={**CRAWL_INPUTS, "port": 3000 + n}, profile="fetch")
        failed_call("web", "scrapling", f"s{n}", failure=cause, inputs={**CRAWL_INPUTS, "port": 3000 + n}, profile="fetch")
    got = graph.unfinished("lab-001")
    assert sorted(j["inputs"]["port"] for j in got) == list(range(3000, 3007)) and all(set(j) == {"lane", "tool", "profile", "target", "inputs"} for j in got)
    head = audit.entries("lab-001")
    first = next(e["seq"] for e in head if e["kind"] == "call")
    assert [j["inputs"]["port"] for j in graph.unfinished("lab-001", upto=first)] == [3000]


def test_a_refused_or_halted_call_counts_when_a_plan_named_it_and_one_that_names_no_job_is_passed_over(home):
    sealed.key("lab-001")
    ended("refused", "r1", named=True)
    ended("halted", "r2", named=True, inputs={**CRAWL_INPUTS, "port": 3001})
    ended("refused", "r3", named=False, inputs={**CRAWL_INPUTS, "port": 3002})
    ended("halted", "r4", named=False, inputs={**CRAWL_INPUTS, "port": 3003})
    ended("refused", "r5", named=True, inputs={"port": {"not": "plain"}})
    assert sorted(j["inputs"]["port"] for j in graph.unfinished("lab-001")) == [3000, 3001]
    scan("top100")
    assert len(graph.unfinished("lab-001")) == 2


def test_a_record_that_does_not_check_out_is_refused_as_the_graph_refuses_it(home):
    sealed.key("lab-001")
    result = failed_call("web", "scrapling", "r1", failure="knight_timeout", inputs=CRAWL_INPUTS, profile="fetch")
    del result
    (record,) = [p for p in records.run_dir("lab-001", "r1").iterdir() if p.is_file()]
    record.write_bytes(record.read_bytes()[:-1] + b"x")
    with pytest.raises(graph.GraphError, match="does not match the hash in the audit chain"):
        graph.unfinished("lab-001")
