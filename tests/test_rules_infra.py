"""Rule set infra-1: web-1's rules, then one nuclei call for each HTTP origin nmap identified and each reviewed set.

The set is frozen at its declared modules' hashes and calls web-1's rules whole, so a web-1 plan stays what it was. A
plan allows nothing: default-logins and kev-verify are exploit class, and the last tests ask the real gate, which holds
each to its own signed approval at every autonomy level.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import sealed
from opabin import needs_opa
from test_plan import TARGET, home, keys, scan, signed, sweep  # noqa: F401 - home and keys are fixtures
from test_rules_hashing import SRC, copy_of, point_at
from test_rules_registry import FORBIDDEN, _imports

from knight import audit, graph, nuclei_list, plan, profile, rules, run, scope
from knight.rules import hashing, infra_1, infra_1_set, infra_2, infra_2_set, web_1

WEB_1 = ("knight.rules.web_1_set", "knight.rules.web_1", "knight.rules.common", "knight.naming", "knight.addresses")
OWN = ("knight.rules.infra_1_set", "knight.rules.infra_1", "knight.rules.caps")
SETS = ("detect", "default-logins", "kev-verify")
ORIGIN = {"scheme": "http", "port": 3000}


def service(port: int, name: str = "http", basis: str = "derived", **changes) -> dict:
    """A service node as the graph builds one from an nmap scan that identified it."""
    return {"kind": "service", "host": f"host:{TARGET}", "protocol": "tcp", "state": "open", "port": port, "service": name, "basis": {"service": basis}} | changes


def dry(path: Path, keys) -> dict:
    return plan.make("lab-001", path, keys[1], dry_run=True, rules="infra-1")


def nuclei(doc: dict) -> list[dict]:
    return [c for c in doc["candidates"] if c["tool"] == "nuclei"]


def job(name: str, port: int = 3000, scheme: str = "http", **changes) -> dict:
    """A finished or failed nuclei call as the graph lists one."""
    return {"lane": "infra", "tool": "nuclei", "profile": name, "target": TARGET, "inputs": {"scheme": scheme, "port": port}} | changes


# --- registry and freeze -----------------------------------------------------------------------------------------


def test_the_frozen_set_hash_matches():
    held = rules.get("infra-1")
    assert held.modules == (*OWN, *WEB_1) == infra_1_set.SET["modules"] and set(held.frozen) == set(held.modules)
    assert hashing.frozen_problems(held) == [] and hashing.module_hashes(held) == held.frozen
    # web-1's modules are frozen at web-1's own hashes: the set carries web-1's rules, never a copy of them.
    assert {m: held.frozen[m] for m in WEB_1} == rules.get("web-1").frozen
    assert hashing.closure(held.modules[:1]) == set(held.modules)


def test_a_changed_rule_module_stops_the_plan_and_says_a_new_set_is_needed(home, tmp_path, keys, monkeypatch):
    text = (SRC / "rules" / "infra_1.py").read_text(encoding="utf-8").replace("MAX_JOBS = 48", "MAX_JOBS = 49")
    point_at(monkeypatch, "knight.rules.infra_1", copy_of(tmp_path, "rules/infra_1.py", text))
    (problem,) = hashing.frozen_problems(rules.get("infra-1"))
    assert problem.startswith("knight.rules.infra_1 is frozen at ") and problem.endswith("; infra-1 is frozen, so a change belongs in a new rule set")
    with pytest.raises(plan.PlanError, match=r"^rule set infra-1 is frozen and this checkout differs from it: knight\.rules\.infra_1 is frozen at "):
        plan.make("lab-001", signed(tmp_path, keys), keys[1], rules="infra-1")
    assert audit.read("lab-001") == []


def test_the_rules_import_no_fast_moving_module():
    for name in ("infra_1", "infra_1_set"):
        assert _imports(SRC / "rules" / f"{name}.py") & FORBIDDEN == set()


def test_the_sets_the_rule_names_are_the_profiles_knight_ships():
    assert infra_1.SETS == SETS
    for name in SETS:
        prof = profile.load("infra", "nuclei", catalog_profile=name).data
        assert prof["lane"] == "infra" and {"scheme", "port"} <= set(prof["inputs"])


# --- what it plans -----------------------------------------------------------------------------------------------


@needs_opa
def test_infra_1_plans_one_signed_nuclei_call_per_lab_service_and_set(home, tmp_path, keys):
    path = signed(tmp_path, keys)
    sweep("top1000")
    scan("top100")
    doc = dry(path, keys)
    found = nuclei(doc)
    assert {c["key"] for c in found} == {f"infra/nuclei/http/{TARGET}/3000/{name}" for name in SETS} and len(found) == 3
    assert {c["profile"] for c in found} == set(SETS) and all(c["inputs"] == ORIGIN and c["rule"] == "infra.nuclei" for c in found)
    # web-1's own work is planned beside it, as web-1 plans it.
    web = plan.make("lab-001", path, keys[1], dry_run=True)
    assert [c["key"] for c in doc["candidates"] if c["tool"] != "nuclei"] == [c["key"] for c in web["candidates"]]
    # The two exploit class sets wait for a signature each; the scan does not.
    needs = plan.preflight(doc, scope.verify(path, keys[1]))["needs_signature"]
    assert {c["profile"] for c in doc["candidates"] if c["rank"] in needs} == {"default-logins", "kev-verify"}


@needs_opa
@pytest.mark.parametrize("level", ["ask", "standing", "autonomous"])
def test_no_autonomy_level_runs_a_planned_exploit_set_without_its_signature(home, tmp_path, keys, level):
    path = signed(tmp_path, keys, autonomy={"level": level, "allow_never_auto": []})
    sweep("top1000")
    scan("top100")
    doc = dry(path, keys)
    needs = plan.preflight(doc, scope.verify(path, keys[1]))["needs_signature"]
    assert {c["profile"] for c in doc["candidates"] if c["rank"] in needs} == {"default-logins", "kev-verify"}


def test_infra_1_plans_nothing_off_the_scope(home, tmp_path, keys):
    """What a scan of a host outside the signed scope found gets no call, and neither does a node of another host."""
    path = signed(tmp_path, keys)
    scan("top100", target="outside.lab.test")
    doc = dry(path, keys)
    assert nuclei(doc) == [] and {c["target"] for c in doc["candidates"]} == {TARGET}
    assert infra_1._nuclei_jobs(TARGET, [], [service(3000, host="host:outside.lab.test")]) == ([], [])


@pytest.mark.parametrize("node", [
    service(3000, basis="table"), service(5984, name="couchdb"), service(3000, state="closed"), service(3000, protocol="udp"), service(0), service(65536), service(True), service("3000"),
    {"kind": "host", "host": f"host:{TARGET}"}, None], ids=["a guess", "no http", "closed", "udp", "port 0", "past the last port", "a boolean", "text", "a host", "nothing"])
def test_a_port_nmap_did_not_identify_as_http_gets_no_call(node):
    assert infra_1._nuclei_jobs(TARGET, [], [node]) == ([], [])


def test_https_is_its_own_origin_and_ports_come_lowest_first():
    jobs, notes = infra_1._nuclei_jobs(TARGET, [], [service(8443, name="ssl/http"), service(80)])
    assert [(j["inputs"]["scheme"], j["inputs"]["port"], j["profile"]) for j in jobs] == [("http", 80, n) for n in SETS] + [("https", 8443, n) for n in SETS]
    assert notes == [] and [j["mode"] for j in jobs] == ["http"] * 3 + ["https"] * 3


# --- what it plans once, and what it stops at ---------------------------------------------------------------------


def test_a_finished_set_is_not_planned_again_at_that_origin_alone():
    done = [job("detect"), job("kev-verify", port=3001), job("default-logins", scheme="https"), job("kev-verify", target="outside.lab.test"), job("kev-verify", tool="other")]
    jobs, _notes = infra_1._nuclei_jobs(TARGET, done, [service(3000)])
    assert [j["profile"] for j in jobs] == ["default-logins", "kev-verify"]


def test_a_set_that_failed_twice_for_a_cause_the_target_produced_is_dropped_and_the_plan_says_why():
    failed = [job("kev-verify", failures=1, causes=["parser"]), job("kev-verify", failures=1, causes=["tool_exit"]), job("detect", failures=1, causes=["parser"]),
              job("default-logins", failures=5, causes=["timeout"])]
    jobs, notes = infra_1._nuclei_jobs(TARGET, [], [service(3000)], failed)
    assert [j["profile"] for j in jobs] == ["detect", "default-logins"]
    assert notes == [{"entry": TARGET, "why": "infra/nuclei/kev-verify on port 3000 failed 2 times (parser, tool_exit), at the cap of 2 this rule set sets, so no rule plans it again; run it by hand to retry"}]
    # The same set at another port is another job.
    assert [j["profile"] for j in infra_1._nuclei_jobs(TARGET, [], [service(3001)], failed)[0]] == list(SETS)


def test_a_failed_call_the_chain_holds_reaches_the_cap_with_its_set(home):
    """The graph keeps the profile a failed call names, so two failures of one set never close the other two."""
    for run_id in ("f1", "f2"):
        call = {"engagement": "lab-001", "run_id": run_id, **job("kev-verify"), "resolved_address": "172.18.0.2"}
        sealed.key("lab-001")
        result = run.Result(status="failed", call=call, reasons=["tool exited with 1"], exit_code=1)
        result.evidence_sha256 = run.store_evidence("lab-001", b"not a nuclei line\n")
        run.write_record(result, {"failure": "tool_exit"})
    failed = graph.build("lab-001", lanes=None)["failed"]
    jobs, notes = infra_1._nuclei_jobs(TARGET, [], [service(3000)], failed)
    assert [j["profile"] for j in jobs] == ["detect", "default-logins"] and len(notes) == 1 and "infra/nuclei/kev-verify on port 3000 failed 2 times" in notes[0]["why"]


def test_one_plan_holds_at_most_the_rules_cap_and_notes_the_rest():
    jobs, notes = infra_1._nuclei_jobs(TARGET, [], [service(8000 + n) for n in range(18)])
    assert len(jobs) == infra_1.MAX_JOBS == 48 and jobs[-1]["inputs"]["port"] == 8015
    assert notes == [{"entry": TARGET, "why": "6 more nuclei calls wait for the next plan"}]


def test_web_1s_jobs_come_first_and_unchanged():
    nodes = [service(3000)]
    web, notes = web_1._rule_jobs(TARGET, [], nodes, [])
    jobs, own = infra_1._rule_jobs(TARGET, [], nodes, [])
    assert jobs[: len(web)] == web and own == notes and len(jobs) == len(web) + 3


# --- infra-2: file-read in kev-verify's place ---------------------------------------------------------------------
# A public rule set never changes in place, so file-read came with a set of its own and infra-1 stays as it was.
SETS_2 = ("detect", "default-logins", "file-read")


def test_infra_2_is_frozen_at_its_own_modules_and_carries_web_1s_rules():
    held = rules.get("infra-2")
    assert held.modules == ("knight.rules.infra_2_set", "knight.rules.infra_2", "knight.rules.caps", *WEB_1) == infra_2_set.SET["modules"] and set(held.frozen) == set(held.modules)
    assert hashing.frozen_problems(held) == [] and {m: held.frozen[m] for m in WEB_1} == rules.get("web-1").frozen
    for name in ("infra_2", "infra_2_set"):
        assert _imports(SRC / "rules" / f"{name}.py") & FORBIDDEN == set()


def test_infra_2_plans_file_read_and_never_kev_verify_beside_it():
    assert infra_2.SETS == SETS_2 and "kev-verify" in infra_1.SETS
    jobs, notes = infra_2._nuclei_jobs(TARGET, [job("kev-verify")], [service(3000)])
    assert notes == [] and [(j["profile"], j["inputs"], j["rule"]) for j in jobs] == [(name, {"scheme": "http", "port": 3000, "checks": "all"}, "infra.nuclei") for name in SETS_2]
    for name in SETS_2:
        assert "checks" in profile.load("infra", "nuclei", catalog_profile=name).data["inputs"]


def test_a_finished_call_of_the_severe_templates_alone_leaves_the_whole_set_to_plan():
    """A call of the critical templates finished and asked nothing of the others. One that names no pick ran them all, as its profile's default."""
    severe = job("detect", inputs={"scheme": "http", "port": 3000, "checks": "critical"})
    assert [j["profile"] for j in infra_2._nuclei_jobs(TARGET, [severe], [service(3000)])[0]] == list(SETS_2)
    for whole in (job("detect"), job("detect", inputs={"scheme": "http", "port": 3000, "checks": "all"})):
        assert [j["profile"] for j in infra_2._nuclei_jobs(TARGET, [severe, whole], [service(3000)])[0]] == ["default-logins", "file-read"]


@needs_opa
def test_infra_2s_two_attacks_wait_for_a_signature_each_and_its_scan_does_not(home, tmp_path, keys):
    path = signed(tmp_path, keys)
    sweep("top1000")
    scan("top100")
    doc = plan.make("lab-001", path, keys[1], dry_run=True, rules="infra-2")
    assert {c["profile"] for c in nuclei(doc)} == set(SETS_2)
    needs = plan.preflight(doc, scope.verify(path, keys[1]))["needs_signature"]
    assert {c["profile"] for c in doc["candidates"] if c["rank"] in needs} == {"default-logins", "file-read"}


def test_infra_2_plans_the_services_checks_at_each_open_port_they_are_for():
    """One call a port, a scan, and none where nmap found a web server, where the set has no check of that port, or where one has finished."""
    held = {port for one in nuclei_list.sets()["services"].values() for port in one.ports or ()}
    # The controllers of machines and buildings are left to a person, who asks their owner first.
    minded = {102, 502, 1911, 4911, 44818}
    assert minded < held and infra_2.PORTS == held - minded and infra_2.TALKS not in infra_2.SETS and infra_2.TALKS not in infra_1.SETS
    nodes = [service(21, name="ftp"), service(25, name="smtp", basis="table"), service(9090), service(12345, name="unknown"), service(22, name="ssh", state="closed"), service(110, name="pop3", protocol="udp"), service(502, name="modbus"),
             service(6379, name="redis", host="host:outside.lab.test")]
    jobs, notes = infra_2._nuclei_jobs(TARGET, [], nodes)
    talks = [j for j in jobs if j["profile"] == "services"]
    assert notes == [] and [(j["rule"], j["mode"], j["inputs"]) for j in talks] == [("infra.services", "tcp", {"scheme": "tcp", "port": port, "checks": "all"}) for port in (21, 25)]
    assert [j["profile"] for j in jobs if j["inputs"]["port"] == 9090] == list(SETS_2)
    again = infra_2._nuclei_jobs(TARGET, [job("services", inputs={"scheme": "tcp", "port": 21, "checks": "all"})], nodes)[0]
    assert [j["inputs"]["port"] for j in again if j["profile"] == "services"] == [25]
    assert infra_1._nuclei_jobs(TARGET, [], [service(21, name="ftp")]) == ([], [])
