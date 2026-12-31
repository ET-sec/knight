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
from opabin import needs_opa
from test_plan import TARGET, home, keys, scan, signed  # noqa: F401 - fixtures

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
