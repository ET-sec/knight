"""Rule set web-1: rule web.first-crawl plans one same-origin crawl of each port where nmap found HTTP or HTTPS.

The rule reads service nodes the scout put in the graph and the jobs done,
never a page: a crawl's pages add facts, and the only thing a finished crawl
changes in the plan is that its origin is not crawled again.
"""

import json
import re
from pathlib import Path

import pytest
from opabin import needs_opa

from knight import audit, cli, decision, plan, profile, records, run
from test_plan import CRAWL, TARGET, crawled, home, keys, listed, scan, signed, sweep  # noqa: F401 - fixtures



def service(port: int, name: str = "http", method: str = "probed", state: str = "open", extra: str = "") -> str:
    return f'<port protocol="tcp" portid="{port}"><state state="{state}" reason="syn-ack"/><service name="{name}" method="{method}" conf="10"{extra}/></port>'


def nmap(*ports: str, address: str = "172.18.0.2") -> bytes:
    return f'<?xml version="1.0"?><nmaprun><host><address addr="{address}" addrtype="ipv4"/><ports>{"".join(ports)}</ports></host></nmaprun>'.encode()


def crawls(doc) -> list[tuple[str, dict]]:
    return [(c["key"], c["inputs"]) for c in doc["candidates"] if c["rule"] == "web.first-crawl"]


def made(tmp_path, keys, **changes):
    return plan.make("lab-001", signed(tmp_path, keys, **changes), keys[1])


# --- the rule ----------------------------------------------------------------------


@needs_opa
def test_the_lab_scan_plans_a_crawl_of_juice_shop(home, tmp_path, keys):
    scan("top100")
    doc = made(tmp_path, keys)
    (c,) = [c for c in doc["candidates"] if c["lane"] == "web"]
    assert (c["key"], c["rule"], c["tool"], c["profile"], c["target"]) == (CRAWL, "web.first-crawl", "scrapling", "fetch", TARGET)
    assert c["inputs"] == {"scheme": "http", "port": 3000, "max_pages": 50}
    assert c["why"] == "port 3000 speaks HTTP and no crawl of that origin has finished"
    # A recon job, scored like every other, and its cost from the weights.
    assert c["priority"] == "0.333334" and c["cost"] == plan.load_weights()["cost"]["web/scrapling/http"] == 4


@needs_opa
def test_tls_names_plan_an_https_crawl(home, tmp_path, keys):
    scan("top1000", output=nmap(service(443, "http", extra=' tunnel="ssl"'), service(8443, "https-alt"), service(9443, "https")))
    assert crawls(made(tmp_path, keys)) == [
        (f"web/scrapling/https/{TARGET}/443", {"scheme": "https", "port": 443, "max_pages": 50}),
        (f"web/scrapling/https/{TARGET}/8443", {"scheme": "https", "port": 8443, "max_pages": 50}),
        (f"web/scrapling/https/{TARGET}/9443", {"scheme": "https", "port": 9443, "max_pages": 50}),
    ]


@needs_opa
def test_every_http_name_nmap_uses_is_read_and_nothing_else(home, tmp_path, keys):
    ports = [service(80, "http"), service(8000, "http-alt"), service(3128, "http-proxy"), service(22, "ssh"), service(5432, "postgresql"), service(8081, "http-mgmt")]
    scan("top1000", output=nmap(*ports))
    assert sorted(i["port"] for _, i in crawls(made(tmp_path, keys))) == [80, 3128, 8000]


@pytest.mark.parametrize(
    "port",
    [
        service(80, "http", method="table"),  # only a guess from nmap's port table
        service(80, "http", state="closed"),
        service(80, "http", state="filtered"),
        '<port protocol="udp" portid="80"><state state="open"/><service name="http" method="probed"/></port>',
        '<port protocol="tcp" portid="80"><state state="open"/></port>',  # no service at all
    ],
)
@needs_opa
def test_a_guessed_closed_udp_or_unnamed_port_is_not_crawled(home, tmp_path, keys, port):
    scan("top1000", output=nmap(port))
    assert crawls(made(tmp_path, keys)) == []


@needs_opa
def test_a_finished_crawl_of_the_origin_is_not_planned_again(home, tmp_path, keys):
    scan("top1000")
    assert crawls(made(tmp_path, keys)) == [(CRAWL, {"scheme": "http", "port": 3000, "max_pages": 50})]
    # Whoever ran it and whatever its page budget, the origin was crawled.
    crawled(inputs={"scheme": "http", "port": 3000, "max_pages": 5})
    assert made(tmp_path, keys)["candidates"] == []


@needs_opa
def test_a_crawl_with_the_profiles_defaults_counts_for_port_80(home, tmp_path, keys):
    scan("top1000", output=nmap(service(80), service(8080)))
    crawled(inputs={})
    assert [i["port"] for _, i in crawls(made(tmp_path, keys))] == [8080]


@needs_opa
def test_another_scheme_or_port_or_target_does_not_count_as_the_crawl(home, tmp_path, keys):
    scan("top1000")
    crawled(scheme="https", port=3000)
    crawled(port=3001, run_id="rc2")
    crawled(target="other.lab.test", run_id="rc3")
    assert [k for k, _ in crawls(made(tmp_path, keys))] == [CRAWL]


@pytest.mark.parametrize("status", ["failed", "refused", "halted"])
@needs_opa
def test_a_crawl_that_did_not_finish_is_planned_again(home, tmp_path, keys, status):
    scan("top1000")
    call = {"engagement": "lab-001", "run_id": "rc", "lane": "web", "tool": "scrapling", "profile": "fetch", "target": TARGET, "inputs": {"scheme": "http", "port": 3000, "max_pages": 50}}
    run.write_record(run.Result(status=status, call=call), {})
    assert [k for k, _ in crawls(made(tmp_path, keys))] == [CRAWL]


@needs_opa
def test_one_port_on_two_addresses_is_one_origin(home, tmp_path, keys):
    scan("top1000", output=nmap(service(80), address="172.18.0.2"))
    scan("top1000", output=nmap(service(80), address="172.18.0.3"), run_id="r2")
    assert [k for k, _ in crawls(made(tmp_path, keys))] == [f"web/scrapling/http/{TARGET}/80"]


@needs_opa
def test_crawls_rank_after_a_cheaper_sweep_then_by_key_text(home, tmp_path, keys):
    sweep("top100", ports=(80, 443, 8080))
    listed([80, 443, 8080], output=nmap(service(8080), service(80), service(443, "http", extra=' tunnel="ssl"')))
    doc = made(tmp_path, keys)
    assert [c["key"] for c in doc["candidates"]] == [
        f"scout/naabu/top1000/{TARGET}",
        f"web/scrapling/http/{TARGET}/80",
        f"web/scrapling/http/{TARGET}/8080",
        f"web/scrapling/https/{TARGET}/443",
    ]


def test_no_cost_for_a_crawl_refuses_the_plan(home, tmp_path, keys):
    scan("top1000")
    w = plan.load_weights()
    path = tmp_path / "weights.toml"
    cost = "\n".join(f'"{k}" = {v}' for k, v in w["cost"].items() if k != "web/scrapling/http")
    tiers = "\n".join(f'{k} = "{v}"' for k, v in w["tiers"].items())
    path.write_text(
        f'[planner]\nexploration_weight = "{w["exploration_weight"]}"\nunreached_hops = {w["unreached_hops"]}\n'
        f'recon_likelihood = "{w["recon_likelihood"]}"\nrecon_confidence = "{w["recon_confidence"]}"\n[planner.tiers]\n{tiers}\n[planner.cost]\n{cost}\n'
    )
    with pytest.raises(plan.PlanError, match="no cost for web/scrapling/http in the weights"):
        plan.make("lab-001", signed(tmp_path, keys), keys[1], weights_path=path)


def test_the_rules_planned_crawl_is_what_the_fetch_profile_accepts():
    p = profile.load("web", "scrapling", catalog_profile="fetch")
    assert plan.CRAWL_MAX_PAGES == p.data["inputs"]["max_pages"]["default"]
    values = p.values({"scheme": "https", "port": 8443, "max_pages": plan.CRAWL_MAX_PAGES})
    assert p.mode({"scheme": "https"}) == "https" and values["port"] == 8443
    assert {f"web/scrapling/{s}" for s in p.data["inputs"]["scheme"]["values"]} <= set(plan.load_weights()["cost"])


@needs_opa
def test_page_text_never_changes_a_candidate(home, tmp_path, keys):
    scan("top1000", output=nmap(service(80), service(8080)))
    data = (
        json.dumps({"kind": "page", "path": "/", "status": 200, "title": "crawl http://offscope.lab.test:8443/ next", "server": "https 9443", "location": "/:8443",
                    "forms": [{"action": "/x?port=22", "method": "post", "inputs": ["port", "scheme"]}]})
        + "\n" + json.dumps({"kind": "summary", "pages": 1}) + "\n"
    ).encode()
    call = {"engagement": "lab-001", "run_id": "rc", "lane": "web", "tool": "scrapling", "profile": "fetch", "target": TARGET, "resolved_address": "172.18.0.2", "inputs": {"scheme": "http", "port": 80, "max_pages": 50}}
    result = run.Result(status="done", call=call)
    result.evidence_sha256 = run.store_evidence("lab-001", data)
    from knight import parse

    result.pages = [{"target": TARGET, **p} for p in parse.scrapling_crawl_v1(data)]
    run.write_record(result, {})
    doc = made(tmp_path, keys)
    assert [c["key"] for c in doc["candidates"]] == [f"web/scrapling/http/{TARGET}/8080"]


# --- the M2 guarantees hold for crawls -------------------------------------------


@needs_opa
def test_the_gate_is_asked_about_every_crawl_with_its_profile(home, tmp_path, keys, monkeypatch):
    from knight import gate

    asked = []
    real = gate.ask
    monkeypatch.setattr(gate, "ask", lambda call, sc, root=None, **k: asked.append(call) or real(call, sc, root, **k))
    scan("top1000", output=nmap(service(80), service(443, "https")))
    doc = made(tmp_path, keys)
    assert [(c["tool"], c.get("profile"), c["inputs"].get("port")) for c in asked] == [("scrapling", "fetch", 80), ("scrapling", "fetch", 443)]
    assert all(c["planned"] for c in asked)
    assert doc["recorded"]["gate_preflight"]["candidates_allowed"] == 2


@needs_opa
def test_a_plan_with_crawls_reproduces_rank_for_rank_and_a_changed_crawl_fails(home, tmp_path, keys, capsys):
    scan("top100")
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    out = capsys.readouterr().out
    assert f"    2  0.333334  cost 4   {CRAWL}" in out and "web.first-crawl: port 3000 speaks HTTP" in out
    record = out.strip().splitlines()[-1].removeprefix("record: ")
    assert cli.main(["plan", "--check", record, "--pub", str(keys[1])]) == 0
    assert "reproduces: 2 candidates, rank for rank" in capsys.readouterr().out
    doc = records.read_plan(Path(record))
    for change, field in ((lambda c: c["inputs"].update(port=8080), "inputs"), (lambda c: c.update(profile="stealth"), "profile")):
        bad = json.loads(json.dumps(doc))
        change(bad["candidates"][1])
        assert any(p.startswith(f"rank 2 differs when recomputed in {field}") for p in plan.check(bad, keys[1]))


@needs_opa
def test_a_crawl_is_recorded_in_the_decision_and_claimed_only_as_planned(home, tmp_path, keys, capsys):
    scan("top100")
    path = signed(tmp_path, keys)
    calls = tmp_path / "calls.json"
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1]), "--calls-out", str(calls), "--run-id", "rw"]) == 0
    (entry,) = [e for e in audit.read("lab-001") if e["kind"] == "plan"]
    (c,) = [c for c in entry["data"]["candidates"] if c["lane"] == "web"]
    assert (c["rank"], c["key"], c["profile"], c["rule"]) == (2, CRAWL, "fetch", "web.first-crawl")
    (crawl_call,) = [c for c in json.loads(calls.read_text()) if c["lane"] == "web"]
    from knight import binding
    from knight import scope as scope_mod

    # The hash the harness sets on the call before its claim (run._execute).
    crawl_call["exec_sha256"] = binding.exec_sha256("web", "scrapling", "fetch", crawl_call["inputs"])

    verified = scope_mod.verify(path, keys[1])
    ref = decision.plan_ref(crawl_call)
    # A call that swaps the crawl's port or drops its profile is not the planned job.
    # The check the run loop's commit makes (commit.check), read only over the verified chain.
    entries = audit.entries("lab-001")
    for changed in (dict(crawl_call, inputs=dict(crawl_call["inputs"], port=22)), {k: v for k, v in crawl_call.items() if k != "profile"}):
        reason, _ = decision.claim_check(entries, changed, ref, verified)
        assert reason is not None and re.fullmatch(r"the call differs from plan [0-9a-f]{12} rank 2 in (inputs|profile)", reason)
    reason, claim = decision.claim_check(entries, crawl_call, ref, verified)
    assert reason is None and claim["rank"] == 2 and type(claim["plan_entry"]) is int


@needs_opa
def test_a_finished_crawl_makes_the_plan_stale(home, tmp_path, keys, capsys):
    scan("top100")
    path = signed(tmp_path, keys)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    record = capsys.readouterr().out.strip().splitlines()[-1].removeprefix("record: ")
    crawled()
    assert cli.main(["plan", "--check", record, "--pub", str(keys[1])]) == 3
    out = capsys.readouterr().out
    assert "stale" in out and "call done web scrapling juice-shop.lab.test" in out
    # Planned again, the crawl is done and only the wider sweep is left.
    assert [c["key"] for c in made(tmp_path, keys)["candidates"]] == [f"scout/naabu/top1000/{TARGET}"]


# --- A crawl that keeps failing stops, and crawls per plan are capped -----------


def failed_crawl(port: int = 3000, run_id: str = "rf", scheme: str = "http", failure: str = "tool_exit", max_pages: int = 50):
    call = {"engagement": "lab-001", "run_id": run_id, "lane": "web", "tool": "scrapling", "profile": "fetch", "target": TARGET, "resolved_address": "172.18.0.2", "inputs": {"scheme": scheme, "port": port, "max_pages": max_pages}}
    run.write_record(run.Result(status="failed", call=call, reasons=["tool exited with 137"]), {"failure": failure})


@needs_opa
def test_a_crawl_that_failed_once_is_planned_again(home, tmp_path, keys):
    scan("top1000")
    failed_crawl()
    assert [k for k, _ in crawls(made(tmp_path, keys))] == [CRAWL]


@needs_opa
def test_a_crawl_that_failed_twice_is_not_planned_again_and_the_plan_says_why(home, tmp_path, keys):
    scan("top1000", output=nmap(service(80), service(3000)))
    failed_crawl()
    failed_crawl(run_id="rf2")
    doc = made(tmp_path, keys)
    assert [k for k, _ in crawls(doc)] == [f"web/scrapling/http/{TARGET}/80"]
    why = "the crawl of http port 3000 failed 2 times (the crawler exited with an error), so no rule plans it again; run it by hand to retry"
    assert {"entry": TARGET, "why": why} in doc["skipped"]
    assert doc["recorded"]["failed"] == [{"lane": "web", "tool": "scrapling", "profile": "fetch", "target": TARGET, "inputs": {"max_pages": 50, "port": 3000, "scheme": "http"}, "failures": 2, "causes": ["tool_exit"]}]
    assert doc["inputs"]["failed_sha256"] == plan._hash(doc["recorded"]["failed"])
    # Failures of another scheme on the port are another origin.
    failed_crawl(scheme="https", run_id="rf3")
    assert [k for k, _ in crawls(made(tmp_path, keys))] == [f"web/scrapling/http/{TARGET}/80"]


@needs_opa
def test_a_crawl_that_finishes_after_failing_is_done(home, tmp_path, keys):
    scan("top1000")
    failed_crawl()
    failed_crawl(run_id="rf2")
    crawled()
    doc = made(tmp_path, keys)
    assert crawls(doc) == [] and not [s for s in doc["skipped"] if "failed" in s["why"]]


@needs_opa
def test_at_most_sixteen_crawls_of_one_target_per_plan_and_the_rest_wait(home, tmp_path, keys):
    scan("top1000", output=nmap(*[service(p) for p in range(8000, 8040)]))
    doc = made(tmp_path, keys)
    ports = [i["port"] for _, i in crawls(doc)]
    assert len(ports) == plan.MAX_CRAWLS == 16 and ports == sorted(ports)[:16] == list(range(8000, 8016))
    assert {"entry": TARGET, "why": "24 more HTTP origins wait for the next plan"} in doc["skipped"]
    # Once those sixteen are done, the next plan takes the next sixteen.
    for p in range(8000, 8016):
        crawled(port=p, run_id=f"c{p}")
    assert [i["port"] for _, i in crawls(made(tmp_path, keys))] == list(range(8016, 8032))


@needs_opa
def test_failed_crawls_are_checked_against_the_chain(home, tmp_path, keys):
    scan("top1000")
    failed_crawl()
    failed_crawl(run_id="rf2")
    doc = made(tmp_path, keys)
    assert plan.check(doc, keys[1]) == []
    forged = json.loads(json.dumps(doc))
    forged["recorded"]["failed"] = []
    assert "inputs differs when recomputed" in plan.check(forged, keys[1])
    # A forged list that is consistent with itself still fails against the audit chain.
    again = plan._assemble("lab-001", forged["recorded"])
    again["recorded"]["gate_preflight"] = doc["recorded"]["gate_preflight"]
    assert plan.check(again, keys[1]) == []
    assert "the recorded failed jobs differ from those the audit chain gives at the plan's head" in plan.against_chain(again)["problems"]



@needs_opa
def test_the_skipped_note_names_both_kinds_that_counted(home, tmp_path, keys):
    scan("top1000")
    failed_crawl(failure="parser")
    failed_crawl(run_id="rf2")
    why = "the crawl of http port 3000 failed 2 times (the parser refused its output, or the crawler exited with an error), so no rule plans it again; run it by hand to retry"
    assert {"entry": TARGET, "why": why} in made(tmp_path, keys)["skipped"]


@needs_opa
def test_knights_own_failures_never_stop_an_origin(home, tmp_path, keys):
    scan("top1000")
    for n, failure in enumerate(["docker", "output_cap", "knight_timeout", "harness"]):
        failed_crawl(failure=failure, run_id=f"rf{n}")
    assert [k for k, _ in crawls(made(tmp_path, keys))] == [CRAWL]


@needs_opa
def test_a_plan_made_before_jobs_named_their_profile_is_refused_and_told_to_plan_again(home, tmp_path, keys):
    # A plan an earlier Knight made records a finished and a failed crawl with no catalog profile; the chain now gives
    # them one. The check still refuses the plan, and says it was made by an earlier Knight rather than forged.
    scan("top1000")
    crawled(port=3000)
    failed_crawl(port=8080, run_id="rf")
    doc = made(tmp_path, keys)
    assert plan.against_chain(doc)["problems"] == []
    old = json.loads(json.dumps(doc["recorded"]))
    for key in ("done", "failed"):
        assert [j["profile"] for j in old[key] if j["tool"] == "scrapling"] == ["fetch"]
        old[key] = [{k: v for k, v in j.items() if k != "profile"} for j in old[key]]
    again = plan._assemble("lab-001", old)
    assert plan.against_chain(again)["problems"] == [plan.EARLIER_DONE, plan.EARLIER_FAILED]
    # A list that differs by more than the profile is still named as differing.
    old["done"] = old["done"][1:]
    assert plan.against_chain(plan._assemble("lab-001", old))["problems"][0] == "the recorded jobs done differ from those the audit chain gives at the plan's head"


@needs_opa
def test_a_recorded_job_that_names_another_profile_of_its_tool_reads_as_differing_never_as_an_earlier_knight(home, tmp_path, keys):
    # Only a recorded list that matches the chain's once the chain's own profiles alone are left out is an earlier Knight's plan; a
    # recorded job naming another profile of the same tool than the chain is a changed plan, and reads as one.
    scan("top1000")
    crawled(port=3000)
    failed_crawl(port=8080, run_id="rf")
    doc = made(tmp_path, keys)
    changed = json.loads(json.dumps(doc["recorded"]))
    for key in ("done", "failed"):
        for j in changed[key]:
            if j["tool"] == "scrapling":
                j["profile"] = "crawl"
    problems = plan.against_chain(plan._assemble("lab-001", changed))["problems"]
    assert problems == ["the recorded jobs done differ from those the audit chain gives at the plan's head",
                        "the recorded failed jobs differ from those the audit chain gives at the plan's head"]


# --- that change on its term: a plan is checked in the shape it was recorded in -----------------
SWAP_INPUTS = {"scheme": "http", "port": 3000, "method": "GET", "object": "/api/notes/1", "marker": "knight-lab-note-of-owner"}


def swapped(account: str, run_id: str, status: str = "done") -> None:
    """A swap call by `account` of the owner's note, finished or failed (the sign-in tool's exit)."""
    call = {"engagement": "lab-001", "run_id": run_id, "lane": "web", "tool": "signin", "profile": "swap", "target": TARGET,
            "resolved_address": "172.18.0.2", "inputs": dict(SWAP_INPUTS), "account": account, "owner_account": "owner"}
    if status == "done":
        run.write_record(run.Result(status="done", call=call), {})
    else:
        run.write_record(run.Result(status="failed", call=call, reasons=["tool exited with 1"]), {"failure": "tool_exit"})


def accountless(jobs: list) -> list:
    """`jobs` as a Knight before row A recorded them: a swap's job named no account, so two readers' were one job, and
    their failures were one count."""
    out: dict = {}
    for job in jobs:
        bare = {k: v for k, v in job.items() if k not in ("account", "owner_account")}
        key = json.dumps({k: v for k, v in bare.items() if k not in ("failures", "causes")}, sort_keys=True)
        if key in out and "failures" in bare:
            out[key] = {**out[key], "failures": out[key]["failures"] + bare["failures"],
                        "causes": sorted({*out[key]["causes"], *bare["causes"]})}
        else:
            out.setdefault(key, bare)
    return list(out.values())


@needs_opa
def test_a_plan_recorded_before_swaps_named_their_accounts_still_checks_against_the_chain(home, tmp_path, keys):
    scan("top1000")
    swapped("low", "rs1")
    swapped("other", "rs2")
    swapped("low", "rs3", status="failed")
    swapped("other", "rs4", status="failed")
    doc = made(tmp_path, keys)
    swaps = [j for j in doc["recorded"]["done"] if j["tool"] == "signin"]
    assert [(j["account"], j["owner_account"]) for j in swaps] == [("low", "owner"), ("other", "owner")]
    assert plan.against_chain(doc)["problems"] == []
    # The same plan as a Knight before row A recorded it: one swap job done, one failed twice, no account named.
    old = json.loads(json.dumps(doc["recorded"]))
    old["done"], old["failed"] = accountless(old["done"]), accountless(old["failed"])
    assert [j for j in old["failed"] if j["tool"] == "signin"][0]["failures"] == 2
    assert plan.against_chain(plan._assemble("lab-001", old))["problems"] == []


@needs_opa
def test_a_new_plan_whose_swap_accounts_were_changed_fails_against_the_chain(home, tmp_path, keys):
    scan("top1000")
    swapped("low", "rs1")
    swapped("other", "rs2", status="failed")
    doc = made(tmp_path, keys)
    for key, why in (("done", "the recorded jobs done differ"), ("failed", "the recorded failed jobs differ")):
        forged = json.loads(json.dumps(doc["recorded"]))
        (job,) = [j for j in forged[key] if j["tool"] == "signin"]
        job["account"] = "owner2"
        problems = plan.against_chain(plan._assemble("lab-001", forged))["problems"]
        assert problems and problems[0].startswith(why), problems


# Failed before the fix: a web-2 plan with every swap account taken out read as one an earlier
# Knight recorded, and passed, though web-2 never planned without the names.
@needs_opa
def test_a_web_2_plan_whose_swap_accounts_were_all_taken_out_fails_against_the_chain(home, tmp_path, keys):
    scan("top1000")
    swapped("low", "rs1")
    swapped("other", "rs2", status="failed")
    doc = made(tmp_path, keys)
    assert plan.against_chain({**doc, "rules": "web-2"})["problems"] == []
    stripped = json.loads(json.dumps(doc["recorded"]))
    stripped["done"], stripped["failed"] = accountless(stripped["done"]), accountless(stripped["failed"])
    # against_chain reads the plan's rules, its recorded inputs and its head; check, which runs first, recomputes the rest.
    problems = plan.against_chain({**doc, "rules": "web-2", "recorded": stripped})["problems"]
    assert problems == ["the recorded jobs done differ from those the audit chain gives at the plan's head",
                        "the recorded failed jobs differ from those the audit chain gives at the plan's head"]
    # A web-1 plan in that shape still reads as an earlier Knight's.
    assert plan.against_chain({**doc, "recorded": stripped})["problems"] == []


def test_every_rule_set_but_the_ones_before_the_names_is_held_to_the_chains_accounts():
    from knight import rules

    # The others came after the names, so they are held as well, those that plan no account at all among them.
    assert set(rules.RULE_SETS) - plan.UNNAMED_ACCOUNT_RULES == {"web-2", "web-3", "re-1", "re-2", "infra-1", "infra-2", "emulate-1", "actor-1", "all-1"}
    assert plan.UNNAMED_ACCOUNT_RULES <= set(rules.RULE_SETS)
