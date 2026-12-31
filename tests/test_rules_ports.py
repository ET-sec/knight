"""rules/ports.py in rule set all-1: the sweep of every TCP port, nmap's scripts that only look, and the slow jobs that wait.

Each test failed before the module existed, so each imports it for itself.
"""

from __future__ import annotations

import importlib
from decimal import Decimal
from typing import Any

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from opabin import needs_opa
from test_plan import GARAK_ENDPOINT, home, keys, scan, signed, sweep  # noqa: F401 - fixtures
from test_rules_all_1 import CRAWLED, PORT, TARGET, app, job, notes, service, under
from test_rules_all_1 import recorded as recorded_by

from knight import decision, plan, profile, tools

OTHER = "other.lab.test"


def ports() -> Any:
    return importlib.import_module("knight.rules.ports")


def recorded(nodes: Any = (), done: Any = (), failed: Any = (), **sc: Any) -> dict:
    """What a plan of all-1 records of a target whose top 1000 ports were swept and no more."""
    rec = recorded_by(nodes, done, failed, **sc)
    return {**rec, "done": [swept("top1000"), *done]}


def swept(width: str = "all", target: str = TARGET, tool: str = "naabu", **inputs: Any) -> dict:
    return job("scout", tool, None, {"port_profile": width, **inputs}, target)


def looked(word: str, *at: int) -> dict:
    return job("scout", "nmap-scripts", "look", {"script_set": word, "ports": list(at)})


def ranked(nodes: Any = (), done: Any = (), failed: Any = (), **sc: Any) -> dict:
    """A plan of all-1 over a target whose top 1000 ports were swept."""
    return plan.compute(recorded(nodes, done, failed, **sc), rules="all-1")


def of(got: dict, rule: str) -> list[dict]:
    return [c for c in got["candidates"] if c["rule"] == rule]


def looks(got: dict) -> dict[str, list[int]]:
    return {c["inputs"]["script_set"]: c["inputs"]["ports"] for c in of(got, "scout.look-scripts")}


SSH = service(22, "ssh")
SSH_LOOKED = [looked("remote_access", 22), looked("finished_scan", 22)]


# --- every TCP port ---------------------------------------------------------------------------------------------


def test_every_port_is_swept_once_the_two_narrow_sweeps_are_done():
    (one,) = ranked()["candidates"]
    assert (one["rule"], one["key"], one["inputs"], one["cost"]) == ("scout.every-port", f"scout/naabu/all/{TARGET}", {"port_profile": "all"}, 65)
    fresh = recorded()
    for width, rule in ((None, "scout.first-look"), ("top100", "scout.wider-ports")):
        fresh["done"] = [swept(width)] if width else []
        assert [c["rule"] for c in plan.compute(fresh, rules="all-1")["candidates"]] == [rule]


@pytest.mark.parametrize("done", [
    [swept()], [swept(tool="nmap")], [swept(slice="2/2"), swept(slice="1/2")], [swept(slice=f"{n}/8") for n in range(1, 9)]], ids=["whole", "by nmap", "two halves", "eight parts"])
def test_a_finished_sweep_of_every_port_ends_it_and_brings_no_narrow_one_back(done):
    assert ranked(done=done)["candidates"] == []
    # And with no other sweep before it: web-1 reads a sweep of every port as none.
    alone = {**recorded(), "done": done}
    assert plan.compute(alone, rules="all-1")["candidates"] == []
    assert [c["rule"] for c in plan.compute(under(alone, "web-1"), rules="web-1")["candidates"]] == ["scout.first-look"]


@pytest.mark.parametrize("done", [[swept(slice="1/2")], [swept(stop_after="1h")], [swept(slice="1/2"), swept(slice="2/2", stop_after="1h")], [swept(slice="1/2"), swept(slice="2/4")], [swept(target=OTHER)], [swept("listed", ports=[1, 2])]],
                         ids=["one half", "told to stop", "one half told to stop", "parts of two sets", "another target", "a list of ports"])
def test_a_sweep_of_part_of_the_ports_does_not_end_it(done):
    assert [c["rule"] for c in ranked(done=done)["candidates"]] == ["scout.every-port"]


def test_a_slice_of_the_top_1000_leaves_a_gap_no_older_set_closes_and_this_rule_does():
    rec = {**recorded(), "done": [swept("top1000", slice="1/4")]}
    assert [c["rule"] for c in plan.compute(rec, rules="all-1")["candidates"]] == ["scout.every-port"]


@pytest.mark.parametrize("done", [[swept(exclude_ports=[9100])], [swept("top1000", exclude_ports=[502])], [swept("top100", tool="nmap", exclude_ports=[502])]])
def test_where_a_person_left_ports_out_no_rule_sweeps_them(done):
    """A printer or a controller somebody spared by hand is not asked by a rule an hour later, by no sweep, scan or script."""
    got = ranked(done=done)
    assert got["candidates"] == [] and "left ports out by hand" in notes(got)
    port = done[0]["inputs"]["exclude_ports"][0]
    # The same with no narrow sweep before it, where web-1 alone would plan both.
    alone = {**recorded([service(port, None, basis={}), service(22, None, basis={})]), "done": done}
    (names,) = plan.compute(alone, rules="all-1")["candidates"]
    assert names["rule"] == "scout.identify-services" and names["inputs"]["ports"] == [22]
    seen = {**recorded([service(port, "jetdirect"), service(22, "ssh")]), "done": done}
    assert looks(plan.compute(seen, rules="all-1")) == {"remote_access": [22], "finished_scan": [22]}


def test_a_sweep_that_failed_twice_stops_with_a_note_and_the_narrow_ones_do_not_count():
    failed = {**swept(), "failures": 2, "causes": ["parser"]}
    got = ranked(failed=[failed])
    assert got["candidates"] == [] and "scout/naabu all failed 2 times (parser)" in notes(got)
    others = [{**swept(**inputs), "failures": 5, "causes": ["parser"]} for inputs in ({"width": "top1000"}, {"slice": "1/8"}, {"exclude_ports": [9100]})]
    assert [c["rule"] for c in ranked(failed=[*others, {**failed, "failures": 1}])["candidates"]] == ["scout.every-port"]


def test_a_service_scan_that_failed_twice_on_the_same_ports_stops_and_one_with_a_new_port_does_not():
    """web-1 has no cap for it, and a job planned for ever would keep the slow jobs of its target waiting for ever."""
    failed = [{**job("scout", "nmap", None, {"port_profile": "listed", "ports": [22]}), "failures": 2, "causes": ["parser"]}]
    got = ranked([service(22, None, basis={})], failed=failed)
    assert [c["rule"] for c in got["candidates"]] == ["scout.every-port"] and "scout/nmap listed failed 2 times (parser)" in notes(got)
    assert of(ranked([service(p, None, basis={}) for p in (22, 23)], failed=failed), "scout.identify-services")[0]["inputs"]["ports"] == [22, 23]


def test_the_sweep_the_rule_plans_leaves_no_target_named_as_swept_in_part():
    rec = recorded(done=[swept(), swept("top1000", slice="1/4")])
    assert decision.part_swept(rec) == [] and plan.compute(rec, rules="all-1")["candidates"] == []


def test_a_host_that_answers_on_every_port_is_asked_about_two_thousand_and_no_more():
    """A sweep of every port of a host that says yes to all of them would otherwise bring 65 service scans of a thousand ports."""
    every = [service(p, None, basis={}) for p in range(1, 4001)]
    done, asked = [swept()], []
    for _ in range(6):
        got = ranked(every, done)
        named = of(got, "scout.identify-services")
        if not named:
            break
        asked += named[0]["inputs"]["ports"]
        done.append(job("scout", "nmap", None, named[0]["inputs"]))
    assert len(asked) == len(set(asked)) == ports().MAX_NAMED == 2000
    assert "asks about 2000 open ports of a target at the most" in notes(got) and got["candidates"] == []
    # And no more where the last scan would step over the cap.
    before = job("scout", "nmap", None, {"port_profile": "listed", "ports": list(range(1, 1951))})
    (last,) = of(ranked(every, [swept(), before]), "scout.identify-services")
    assert last["inputs"]["ports"] == list(range(1951, 2001)) and last["why"].startswith("50 open ports found")


# --- nmap's look scripts ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("name, sets", [
    ("http", {"web"}), ("ssl/http", {"web", "tls"}), ("https", {"web", "tls"}), ("ssh", {"remote_access"}), ("ms-wbt-server", {"remote_access", "tls"}),
    ("ssl/imap", {"mail_and_chat", "tls"}), ("microsoft-ds", {"files_and_shares"}), ("mysql", {"databases", "tls"}), ("smtp", {"mail_and_chat", "tls"}), ("ftp", {"monitoring_and_middleware", "tls"}),
    ("ipp", {"web", "monitoring_and_middleware"}), ("vnc-http", {"web"}), ("vp3", {"databases"}), ("redis", {"databases"}), ("ldaps", {"databases", "tls"}), ("domain", {"names"}),
    ("unknown", {"monitoring_and_middleware"}), (None, {"monitoring_and_middleware"}), ("ssl/unknown", {"monitoring_and_middleware", "tls"}),
    ("rm -rf /; http", {"monitoring_and_middleware"})])
def test_the_name_nmap_gave_a_port_picks_the_sets_that_look_at_it(name, sets):
    done = [CRAWLED, job("scout", "agent-probe", "fingerprint", {"scheme": "http", "port": PORT})]
    got = ranked([service(PORT, name)], [*done, job("infra", "nuclei", "detect", {"scheme": "http", "port": PORT}), job("infra", "nuclei", "detect", {"scheme": "https", "port": PORT}),
                                         job("web", "scrapling", "fetch", {"scheme": "https", "port": PORT}), job("scout", "agent-probe", "fingerprint", {"scheme": "https", "port": PORT})])
    assert looks(got) == dict.fromkeys({*sets, "finished_scan"}, [PORT])
    if name and " " in name:
        assert name not in str(got["candidates"]) + notes(got)


# nmap 7.993's own lists: LIKELY_HTTP_SERVICES and LIKELY_SSL_SERVICES of nselib/shortport.lua, and the names of
# SPECIALIZED_PREPARE_TLS in nselib/sslcert.lua, the services its certificate and cipher scripts start TLS inside of.
NMAP_HTTP = {"http", "https", "ipp", "http-alt", "https-alt", "vnc-http", "oem-agent", "soap", "http-proxy", "caldav", "carddav", "webdav"}
NMAP_TLS = {"ftps", "ftps-data", "ftps-control", "https", "https-alt", "imaps", "ircs", "ldapssl", "ms-wbt-server", "pop3s", "sip-tls", "smtps", "telnets", "tor-orport"}
NMAP_STARTTLS = {"ftp", "nntp", "imap", "ldap", "lmtp", "pop3", "postgresql", "smtp", "mysql", "xmpp", "vnc", "ms-sql-s"}


def test_every_service_nmaps_scripts_take_for_http_or_tls_is_looked_at_as_that():
    assert "7.993" == profile.load("scout", "nmap-scripts", catalog_profile="look").data["version"], "read the two lists again in the new version"
    assert NMAP_HTTP <= ports().SETS["web"] and NMAP_TLS | NMAP_STARTTLS <= ports().SETS["tls"]


def test_a_port_nmap_has_not_named_is_named_first():
    got = ranked([service(22, None, basis={})])
    assert [c["rule"] for c in got["candidates"]] == ["scout.identify-services"]


def test_closed_ports_udp_ports_and_another_targets_ports_are_not_looked_at():
    assert looks(ranked([service(22, "ssh", state="closed"), service(53, "domain", protocol="udp"), service(22, "ssh", target=OTHER)])) == {}


def test_a_set_that_finished_is_not_run_again_and_a_new_port_is_looked_at_alone():
    assert looks(ranked([SSH], SSH_LOOKED)) == {}
    assert looks(ranked([SSH, service(2222, "ssh")], SSH_LOOKED)) == {"remote_access": [2222], "finished_scan": [22, 2222]}


def test_a_person_s_own_choice_of_scripts_is_no_run_of_a_set():
    assert "remote_access" in looks(ranked([SSH], [job("scout", "nmap-scripts", "chosen", {"mode": "chosen", "scripts": ["sshv1"], "ports": [22]})]))


def test_one_set_looks_at_twenty_ports_of_a_target_in_all_and_a_note_counts_the_rest():
    many = [service(p, "ssh") for p in range(1, 31)]
    got = ranked(many)
    assert looks(got) == {"remote_access": list(range(1, 21)), "finished_scan": list(range(1, 31))}
    assert "10 more open ports fit nmap's remote_access scripts than the cap of 20" in notes(got)
    after = ranked(many, [looked("remote_access", *range(1, 21)), looked("finished_scan", *range(1, 31))])
    assert looks(after) == {} and "10 more open ports fit" in notes(after)


def test_the_set_that_reads_the_finished_scan_takes_a_thousand_ports_and_says_what_is_left():
    many = [service(p, "ssh") for p in range(1, 1201)]
    done = [looked("remote_access", *range(1, 21))]
    assert looks(ranked(many, done)) == {"finished_scan": list(range(1, 1001))}
    after = ranked(many, [*done, looked("finished_scan", *range(1, 1001))])
    assert looks(after) == {} and "200 more open ports fit nmap's finished_scan scripts than the cap of 1000" in notes(after)


def test_a_set_that_failed_twice_stops_and_no_other_set_does():
    got = ranked([SSH, service(3306, "mysql")], failed=[{**looked("databases", 3306), "failures": 2, "causes": ["tool_exit"]}])
    assert looks(got) == {"remote_access": [22], "tls": [3306], "finished_scan": [22, 3306]}
    assert "scout/nmap-scripts databases failed 2 times (tool_exit)" in notes(got)


def test_every_set_of_the_profile_but_no_other_word_is_planned_and_priced():
    prof = profile.load("scout", "nmap-scripts", catalog_profile="look")
    words = set(prof.data["argv_by_profile"])
    module = ports()
    assert {*module.SETS, module.FINISHED} == words
    cost = plan.load_weights(None, "all-1")["cost"]
    for word in words:
        assert prof.mode({"script_set": word, "ports": [22]}) == word and f"scout/nmap-scripts/{word}" in cost
    entry = tools.catalog()["nmap-scripts"]
    assert entry["status"] == "current" and entry["profiles"]["look"] == "scan" and "look" not in entry["staging_only"]["profiles"]
    assert module.CALL_PORTS <= prof.data["inputs"]["ports"]["max_items"]


def test_the_scripts_that_only_run_at_a_staging_target_are_never_planned():
    """They could stop a fragile device, and being scans they would start with nobody asked."""
    marks = [{"target": TARGET, "environment": "staging"}]
    got = ranked([service(104, "dicom"), service(502, "modbus")], environments=marks)
    assert {c["profile"] for c in of(got, "scout.look-scripts")} == {"look"}


# --- the slow jobs wait -----------------------------------------------------------------------------------------


def test_the_slow_jobs_wait_for_the_quick_ones_and_then_rank_last():
    quick = ranked([service(), SSH])
    assert {c["rule"] for c in quick["candidates"]} == {"web.first-crawl", "agents.fingerprint", "infra.nuclei-detect"}
    assert "nmap's look scripts wait until the quicker jobs" in notes(quick) and "the sweep of every port waits until" in notes(quick)
    then = ranked([SSH])
    assert [c["rule"] for c in then["candidates"]] == ["scout.look-scripts", "scout.look-scripts", "scout.every-port"] and then["skipped"] == []
    last = ranked([SSH], SSH_LOOKED)
    assert [c["rule"] for c in last["candidates"]] == ["scout.every-port"] and last["skipped"] == []


def test_one_targets_quick_job_ranks_before_anothers_slow_one_and_keeps_only_its_own_waiting():
    """A loop takes a plan's jobs from the top until its budget is full, so a sweep of the crown jewel would stand in front of the
    crawl of the next host; and a job that never finishes on one host must keep no other from being looked at."""
    jewel = {"targets": [TARGET, OTHER], "assets": [{"target": OTHER, "tier": "crown_jewel"}]}
    got = ranked([service()], [swept("top1000", OTHER)], **jewel)
    assert [c["target"] for c in got["candidates"]] == [TARGET] * 3 + [OTHER] and got["candidates"][-1]["rule"] == "scout.every-port"
    assert Decimal(got["candidates"][-1]["priority"]) > Decimal(got["candidates"][0]["priority"])
    assert {s["entry"] for s in got["skipped"]} == {TARGET}
    assert [c["rank"] for c in got["candidates"]] == [1, 2, 3, 4] and got["selected"] == got["candidates"][0]["key"]


GARAK = {"ai_endpoints": [GARAK_ENDPOINT]}


@pytest.mark.parametrize("held", ["failed", "unfinished"])
def test_a_quick_job_a_call_tried_holds_nothing_back_and_ranks_before_the_slow_ones(held):
    """A slow AI endpoint would else keep the target's look scripts and its sweep of every port waiting for good."""
    before = ranked(**GARAK)
    quick = [c for c in before["candidates"] if c["tool"] == "garak"]
    assert len(quick) == len(before["candidates"]) and "the sweep of every port waits" in notes(before)
    jobs = [job("ai", "garak", c["profile"], c["inputs"]) for c in quick]
    tried = [{**j, "failures": 1, "causes": ["parser"]} for j in jobs] if held == "failed" else jobs

    def planned(some: list[dict]) -> dict:
        return plan.compute({**recorded(**GARAK), held: some}, rules="all-1")

    after = planned(tried)
    assert [c["tool"] for c in after["candidates"]] == ["garak"] * len(quick) + ["naabu"] and "waits" not in notes(after)
    # One that never failed is still left, so the slow jobs wait for that one.
    assert "naabu" not in {c["tool"] for c in planned(tried[1:])["candidates"]}
    # Nor does one tried at another target.
    assert "naabu" not in {c["tool"] for c in planned([{**j, "target": OTHER} for j in tried])["candidates"]}


def test_a_job_that_waits_for_a_signature_holds_nothing_back():
    done = [CRAWLED, *(job(lane, tool, prof, {"scheme": "http", "port": PORT}) for lane, tool, prof in
                       (("scout", "agent-probe", "fingerprint"), ("infra", "nuclei", "detect"), ("web", "zap", "baseline"), ("web", "api-map", "static"))),
            looked("web", PORT), looked("finished_scan", PORT)]
    got = ranked([service(), *app()], done, web_daemon="knight-net")
    assert {c["rule"] for c in got["candidates"]} == {"web.zap-active", "scout.every-port"}


@settings(max_examples=150, deadline=None)
@given(nodes=st.lists(st.builds(service, st.integers(1, 70), st.sampled_from(["ssh", "http", "ssl/http", "mysql", "domain", None, "x y"]),
                                basis=st.sampled_from([{"service": "derived"}, {"service": "inferred"}, {}])), max_size=12, unique_by=lambda n: n["port"]))
def test_a_loop_that_finishes_every_job_comes_to_an_end_and_starts_none_twice(nodes):
    done, seen = [], set()
    for _ in range(60):
        got = ranked(nodes, done)
        slow = [c["rule"] in ("scout.look-scripts", "scout.every-port") for c in got["candidates"]]
        assert not any(slow) or all(slow)
        if not got["candidates"]:
            break
        for c in got["candidates"]:
            call = (c["tool"], c.get("profile"), repr(sorted(c["inputs"].items())))
            assert call not in seen, call
            seen.add(call)
            done.append(job(c["lane"], c["tool"], c.get("profile"), c["inputs"]))
            if c["rule"] == "scout.identify-services":
                nodes = [{**n, "basis": {"service": "inferred"}} if n["port"] in c["inputs"]["ports"] and not n["basis"] else n for n in nodes]
    assert got["candidates"] == [] and any(j["inputs"].get("port_profile") == "all" for j in done)


@needs_opa
def test_the_real_gate_lets_each_slow_job_start_with_no_signature(home, tmp_path, keys):  # noqa: F811
    path = signed(tmp_path, keys)
    sweep("top1000", (22,))
    scan("top1000", output=SSH_XML, run_id="r2")
    looking = plan.make("lab-001", path, keys[1], rules="all-1")
    assert set(looks(looking)) == {"remote_access", "finished_scan"} and looking["recorded"]["gate_preflight"]["needs_signature"] == []
    assert looking["recorded"]["gate_preflight"]["candidates_allowed"] == len(looking["candidates"]) and plan.check(looking, keys[1]) == []
    empty = signed(tmp_path, keys, targets=[OTHER])
    sweep("top1000", (), OTHER, run_id="r3")
    whole = plan.make("lab-001", empty, keys[1], rules="all-1")
    assert [c["rule"] for c in whole["candidates"]] == ["scout.every-port"] and whole["recorded"]["gate_preflight"]["needs_signature"] == []


SSH_XML = b"""<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap" version="7.993"><host><status state="up" reason="user-set"/><address addr="172.18.0.2" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" method="probed" conf="10"/></port></ports></host>
<runstats><finished exit="success"/></runstats></nmaprun>"""
