"""The findings no verdict judges: a sign-in service's answers, a group of a collected Windows directory, and a control that failed on a
recorded cluster file. Each is a candidate a person closes.

Every output is made up in the form its parser reads, and every record is written as the run loop writes it. Each test failed before: no lane
read sign_in_walks, directory_paths or cluster_controls, so an issuer that sent its codes to a look-alike host stood in no list and no report.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

import directoryline
import kubescapeout as k
import sealed
from knight import audit, findings, parse, records, report, run, scope
from knight.verify import cluster, identity

ROOT = Path(__file__).resolve().parents[1]
ENGAGEMENT, TARGET, ADDRESS = "lab-001", "idp.lab.test", "192.0.2.10"
CLIENT, NONCE, FILE = "shop-client", "ab" * 32, "7" * 64
BASE = "S-1-5-21-1-2-3"


def kept(run_id: str, call: dict[str, Any], raw: bytes, parser: str, field: str, status: str = "done") -> dict[str, Any]:
    """One call's record and entry, as the run loop writes them, its rows by the call's own parser; the entry."""
    sealed.key(ENGAGEMENT)
    named = {"engagement": ENGAGEMENT, "run_id": run_id, **call}
    rows = [{key: named[key] for key in ("target", "cluster_file") if key in named} | row for row in parse.PARSERS[parser](raw)]
    run.write_record(run.Result(status, named, evidence_sha256=run.store_evidence(ENGAGEMENT, raw), **{field: rows}), {"parser": parser})
    return [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"][-1]


Answer = tuple[str, str | None, str]
SOUND: tuple[Answer, ...] = (("redirect", "registered", "accepted"), ("redirect", "lookalike_host", "refused"), ("redirect", "other_path", "refused"), ("redirect", "other_scheme", "refused"),
                             ("state", None, "returned"), ("pkce", None, "asked_at_authorize"), ("nonce", None, "matches"), ("audience", None, "matches"))


def walk(run_id: str, *answers: Answer, status: str = "done", client: str = CLIENT, **inputs: Any) -> dict[str, Any]:
    """One sign-in walk; `answers` stand in place of the sound one of the same check and variant."""
    said = {answer[:2]: answer for answer in (*SOUND, *answers)}
    line = {"checks": [{"check": c, "variant": v, "outcome": o, "status": 302} for c, v, o in said.values()], "error": None, "nonce": NONCE}
    call = {"lane": "identity", "tool": "oidcflow", "profile": "flow", "target": TARGET, "resolved_address": ADDRESS,
            "inputs": {"scheme": "http", "port": 8080, "client_id": client, "redirect": "http://app.lab.test/cb", "checks": "redirect,state,pkce,nonce,audience", **inputs}}
    return kept(run_id, call, json.dumps(line).encode() + b"\n", "oidcflow_v1", "sign_in_walks", status)


def directory(run_id: str, *paths: list[str], file: str = FILE, cut: tuple[str, ...] = (), status: str = "done") -> dict[str, Any]:
    end = {**directoryline.rows()[1], "paths": len(paths), "cut": list(cut)}
    rows = [{"format": end["format"], "line": "path", "nodes": nodes, "edges": ["MemberOf"] * (len(nodes) - 2) + ["AdminTo"]} for nodes in paths]
    call = {"lane": "identity", "tool": "directory-paths", "target": TARGET, "inputs": {"data": file}}
    return kept(run_id, call, directoryline.output([*rows, end]), "directory_paths_v1", "directory_paths", status)


def scan(run_id: str, file: str = FILE, status: str = "done", **change: Any) -> dict[str, Any]:
    call = {"lane": "cluster-audit", "tool": "kubescape", "cluster_file": file, "inputs": {"cluster": file}}
    return kept(run_id, call, k.output(**change), "kubescape_json_v1", "cluster_controls", status)


def found() -> list[dict[str, Any]]:
    got = findings.collect(ENGAGEMENT)
    assert all(f["status"] == "candidate" and findings.problems(f) == [] for f in got)
    return got


def only() -> dict[str, Any]:
    (f,) = found()
    return f


def text(lines: list[Any]) -> str:
    return " ".join("".join(p if isinstance(p, str) else p.text for p in line.parts) for line in lines)


def section(name: str) -> str:
    _head, vouched = records.open(ENGAGEMENT).vouched_records()
    return text(getattr(report, name)(report._Chain(audit.entries(ENGAGEMENT)), list(vouched)))


# --- the sign-in walk ---------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("answer", identity.WALK_FAULTS, ids=lambda a: "-".join(str(w) for w in a))
def test_each_answer_the_standards_forbid_is_one_candidate(answer: Answer) -> None:
    entry, fault = walk("w1", answer), identity.WALK_FAULTS[answer]
    f = only()
    assert (f["lane"], f["target"], f["basis"], f["title"]) == ("identity", TARGET, "observed", fault.title)
    assert f["standards"] == {"type": "identity.sign_in_check_failed", "client": CLIENT, "check": answer[0], "variant": answer[1], "outcome": answer[2], "cwe": fault.cwe}
    assert f["severity"] == {"scale": "knight-identity", "rating": fault.rating}
    assert f["location"] == {"url": f"http://{TARGET}:8080", "scheme": "http", "host": TARGET, "port": 8080, "path": "/", "path_truncated": True, "method": "GET", "param": None}
    assert f["found_by"] == {"lane": "identity", "tool": "oidcflow", "profile": "flow", "parser": "oidcflow_v1"} and [s["chain_seq"] for s in f["sources"]] == [entry["seq"]]
    assert NONCE not in json.dumps(f) and "app.lab.test" not in json.dumps(f)


def test_every_answer_of_the_walk_is_a_fault_or_sound_or_says_nothing() -> None:
    """A word the walk learns to say tomorrow is on one of the three lists, or this turns red."""
    every = {(check, variant, outcome) for check, outcomes in parse.OIDCFLOW_OUTCOMES.items() for outcome in outcomes
             for variant in (parse.OIDCFLOW_VARIANTS if check == "redirect" else (None,))}
    nothing = {answer for answer in every if answer[2] in ("unread", "off_origin")} | {("redirect", "registered", "refused")}
    assert set(identity.WALK_FAULTS) | set(SOUND) | nothing == every and not set(identity.WALK_FAULTS) & (set(SOUND) | nothing)
    assert set(identity.WALK_OPEN) <= {answer[0] for answer in identity.WALK_FAULTS}


def test_a_sound_walk_a_broken_one_and_one_with_no_code_for_the_registered_address_make_none() -> None:
    walk("w1")
    walk("w2", ("redirect", "lookalike_host", "accepted"), status="failed")
    # Nothing after the base case counts unless it handed out a code.
    walk("w3", ("redirect", "registered", "unread"), ("redirect", "lookalike_host", "accepted"))
    walk("w4", ("redirect", "lookalike_host", "unread"), ("pkce", None, "unread"))
    assert findings.collect(ENGAGEMENT) == []


def test_a_second_walk_adds_its_source_and_another_client_port_or_answer_is_another_finding() -> None:
    first, second = walk("w1", ("state", None, "absent")), walk("w2", ("state", None, "absent"))
    assert [s["chain_seq"] for s in only()["sources"]] == [first["seq"], second["seq"]]
    walk("w3", ("state", None, "absent"), client="other-client")
    walk("w4", ("state", None, "absent"), port=8443)
    walk("w5", ("state", None, "changed"))
    assert len({f["id"] for f in found()}) == 4


# --- a collected directory ----------------------------------------------------------------------------------------------


GROUPS = {"S-1-1-0": "everyone", "S-1-5-11": "authenticated_users", "S-1-5-32-545": "users", "S-1-5-32-546": "guests", f"{BASE}-513": "domain_users", f"{BASE}-514": "domain_guests",
          f"{BASE}-515": "domain_computers"}


@pytest.mark.parametrize("node", GROUPS)
def test_a_group_that_holds_every_account_and_leads_to_a_computer_is_one_candidate(node: str) -> None:
    directory("d1", [f"{BASE}-1101", node, f"{BASE}-1001"], [f"{BASE}-1102", node, f"{BASE}-1001"], [f"{BASE}-1102", node, f"{BASE}-1002"])
    f = only()
    word = GROUPS[node]
    assert f["standards"] == {"type": "identity.everyone_administers_a_computer", "group": word, "computers": 2, "whole": True, "data_sha256": FILE, "cwe": "CWE-269"}
    assert f["title"] == f"{identity.DIRECTORY_GROUPS[word]} reaches a computer as its administrator, so every account in it does"
    assert (f["severity"], f["basis"], f["location"]["host"], f["location"]["url"]) == ({"scale": "knight-identity", "rating": "high"}, "derived", TARGET, None)
    # No id of the directory stands in the finding: each says whose account or machine it is.
    assert "S-1-" not in json.dumps(f)


def test_a_path_by_any_other_group_is_no_finding_and_the_report_counts_it() -> None:
    directory("d1", [f"{BASE}-1101", f"{BASE}-512", f"{BASE}-1001"], [f"{BASE}-1102", "S-1-5-32-544", f"{BASE}-1001"], [f"{BASE}-513", f"{BASE}-1002"])
    assert findings.collect(ENGAGEMENT) == []
    said = section("_directory_reads")
    assert "3 paths from an account to a computer as its administrator, to 2 computers" in said and "is not shown to be safe" in said and "none tried" in said
    assert "S-1-" not in said


def test_the_group_nearest_to_the_computer_is_the_one_that_gives_the_right() -> None:
    directory("d1", [f"{BASE}-1101", f"{BASE}-513", "S-1-5-32-545", f"{BASE}-1200", f"{BASE}-1001"])
    assert only()["standards"]["group"] == "users"


def test_a_cut_walk_says_at_least_and_the_file_is_part_of_the_id() -> None:
    directory("d1", [f"{BASE}-1101", "S-1-1-0", f"{BASE}-1001"], cut=("paths",))
    assert "at least 1 computer," in "".join(findings.LANES["identity"].listing(only())) and "so there are more" in section("_directory_reads")
    directory("d2", [f"{BASE}-1101", "S-1-1-0", f"{BASE}-1001"], cut=("paths",))
    assert len(only()["sources"]) == 2
    # The same group in a later collection is a finding of its own, so rejecting the first never hides the second.
    directory("d3", [f"{BASE}-1101", "S-1-1-0", f"{BASE}-1001"], file="8" * 64)
    assert len(found()) == 2


# --- a recorded cluster file --------------------------------------------------------------------------------------------


def test_a_control_that_failed_is_one_candidate_that_names_no_object() -> None:
    scan("k1")
    f = only()
    assert (f["lane"], f["target"], f["title"]) == ("cluster-audit", FILE, "Control C-0057 failed on a recorded cluster: Privileged container")
    assert f["standards"] == {"type": "cluster.control_failed", "control": "C-0057", "framework": "nsa", "objects": 1, "which": parse.kubescape_json_v1(k.output())[0]["which"]}
    assert (f["severity"], f["basis"]) == ({"scale": "kubescape", "level": "high"}, "derived")
    assert f["location"] == {"url": None, "scheme": None, "host": FILE, "port": None, "path": None, "path_truncated": False, "method": None, "param": None}
    assert f["found_by"] == {"lane": "cluster-audit", "tool": "kubescape", "profile": None, "parser": "kubescape_json_v1"}
    said = json.dumps(f) + "".join(findings.LANES["cluster-audit"].listing(f)) + section("_cluster_reads")
    assert k.SECRET not in said and "web-7d4b9" not in said and "shop" not in said


def test_two_frameworks_find_one_thing_and_another_file_or_other_objects_are_another() -> None:
    scan("k1")
    scan("k2", first=k.summary("mitre"))
    assert len(only()["sources"]) == 2 and only()["standards"]["framework"] == "nsa"
    scan("k3", file="8" * 64)
    scan("k4", first=k.summary("mitre", owned={}))
    scan("k5", controls=[k.control(severity="Unknown")])
    got = found()
    assert len(got) == 4 and sorted(f["severity"]["level"] for f in got) == ["high", "high", "high", "unrated"]


def test_a_control_nobody_judged_makes_none_and_the_report_counts_it_with_why() -> None:
    controls = [k.control(status="passed"), k.control("C-0313", "passed"), k.control("C-0237"), k.control("C-0030", "passed", sub="irrelevant")]
    results = [k.result(k.POD, k.judged(status="passed"), k.judged("C-0313", "passed"), k.judged("C-0237"))]
    scan("k1", first=k.summary(controls=["C-0030", "C-0057", "C-0092", "C-0237", "C-0313"]), controls=controls, results=results)
    assert findings.collect(ENGAGEMENT) == []
    said = section("_cluster_reads")
    assert "of 5 controls 0 failed, 1 passed and 4 were judged by nobody, so neither good nor bad" in said
    for why in ("1 made for a live cluster alone and left out by kubescape", "1 needing an image's registry", "1 wanting a list nobody filled in", "1 with nothing in the file to look at"):
        assert why in said, why


def test_the_report_names_the_kinds_a_file_held_none_of() -> None:
    """Failed before: no page said that nobody recorded the roles, and a workload that may do everything read as passed."""
    controls = [k.control("C-0272", "passed"), k.control("C-0260"), k.control()]
    results = [k.result(k.DEPLOYMENT, k.judged("C-0272", "passed"), k.judged("C-0260"), k.judged())]
    scan("k1", first=k.summary(owned={}, controls=["C-0057", "C-0092", "C-0260", "C-0272"], Deployment=1, ServiceAccount=1, ClusterRole=1, ClusterRoleBinding=1), controls=controls, results=results)
    said = section("_cluster_reads")
    assert "2 failed, 0 passed and 2 were judged by nobody" in said and "1 asking for something the file does not hold" in said
    assert "It held no Role or RoleBinding. Every cluster has some, so the file was not recorded whole: a control that looks one up did not pass." in said
    assert "It held no CiliumClusterwideNetworkPolicy, CiliumNetworkPolicy or NetworkPolicy, which some control looks up: the cluster has none, or nobody recorded them." in said


def test_a_control_a_mend_out_of_sight_may_answer_says_where_to_look() -> None:
    scan("k1", controls=[k.control("C-0059")], results=[k.result(k.DEPLOYMENT, k.judged("C-0059"))])
    (one,) = findings.collect(ENGAGEMENT)
    assert "A mend made in a ConfigMap is not in the file, so look there first." in " ".join(" ".join(findings.LANES["cluster-audit"].listing(one)).split())
    lines, _none = report.cluster_section6(report._Chain(audit.entries(ENGAGEMENT)), [one], {}, report.RENDERER)
    assert "A mend made in a ConfigMap is not in the file, so look there first." in text(lines)


def test_the_names_of_the_controls_are_the_releases_own() -> None:
    held = json.loads((ROOT / "containers" / "kubescape" / "rules" / "allcontrols.json").read_bytes())["controls"]
    assert cluster.CONTROLS == {c["controlID"]: c["name"] for c in held} and len(cluster.CONTROLS) == 290
    assert cluster.title("C-9999") == "Control C-9999 failed on a recorded cluster"
    assert set(cluster.LEVELS) == {word or cluster.UNRATED for word in parse.KUBE_SEVERITY.values()}


# --- what all of them share ---------------------------------------------------------------------------------------------


KINDS: dict[str, Callable[[str], dict[str, Any]]] = {
    "walk": lambda run_id: walk(run_id, ("redirect", "lookalike_host", "accepted")),
    "directory": lambda run_id: directory(run_id, [f"{BASE}-1101", "S-1-1-0", f"{BASE}-1001"]),
    "cluster": lambda run_id: scan(run_id),
}
CLOSES = {"walk": findings.WALK_CLOSES, "directory": findings.DIRECTORY_CLOSES, "cluster": cluster.CLOSES}


def printed(f: dict[str, Any]) -> str:
    chain, row = report._Chain(audit.entries(ENGAGEMENT)), findings.LANES[f["lane"]]
    return text(row.section6(chain, [f], {}, "any")[0]) + " " + text(row.section10(chain, f, "any"))


@pytest.mark.parametrize("kind", KINDS)
def test_knight_verify_makes_no_call_for_one_and_a_verdict_on_one_is_forged(kind: str) -> None:
    entry = KINDS[kind]("r1")
    f = only()
    row = findings.LANES[f["lane"]]
    assert row.replayable is not None and row.replayable(f) == f"finding {f['id']}: {CLOSES[kind]}"
    assert CLOSES[kind] in " ".join(row.listing(f)) and CLOSES[kind] in printed(f) and f["title"] in printed(f)
    # The next finished call on the same thing may have said it again, so a verdict before it is stale.
    calls = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert row.reported_after(f, entry["seq"] - 1, calls, None) == entry["seq"] and row.reported_after(f, entry["seq"], calls, None) is None
    audit.append(ENGAGEMENT, "finding_replayed", {"finding": f["id"], "result": "reproduced", "by": dict(findings.VERIFIER), "replay_entry": entry["seq"], "replay_entries": [entry["seq"]]})
    with pytest.raises(findings.FindingError, match="judges what it cannot"):
        findings.collect(ENGAGEMENT)


@pytest.mark.parametrize("kind", KINDS)
def test_a_person_closes_one_and_a_later_answer_never_opens_it_again(kind: str, tmp_path: Path) -> None:
    from test_run import _jwt_scope

    _verified, public = _jwt_scope(tmp_path, "close")
    KINDS[kind]("r1")
    f = only()
    findings.reject(ENGAGEMENT, f["id"], "as the owner means it", "operator-1", tmp_path / "close.key", public, verified_scope=scope.verify(tmp_path / "close.yaml", public))
    later = KINDS[kind]("r2")
    (g,) = findings.collect(ENGAGEMENT, public_key=public)
    assert (g["status"], g["verification"]["result"], len(g["sources"])) == ("dropped", "rejected", 2) and findings.problems(g) == []
    again = findings.WALK_AGAIN.format(seq=later["seq"])
    assert (again in " ".join(findings.LANES[g["lane"]].listing(g))) == (kind == "walk") == (again in printed(g))


BROKEN: dict[str, Callable[[dict[str, Any]], Any]] = {
    "another title": lambda f: f.update(title="The service is unsafe"), "another id": lambda f: f.update(id="F-" + "0" * 24), "another lane": lambda f: f.update(lane="infra"),
    "another tool": lambda f: f["found_by"].update(tool="jwt_tool"), "another parser": lambda f: f["found_by"].update(parser="jwt_tool_v1"),
    "another host": lambda f: f["location"].update(host="other.lab.test"), "another severity": lambda f: f.update(severity={"scale": f["severity"]["scale"], next(k for k in f["severity"] if k != "scale"): "critical"}),
    "a word beside": lambda f: f["standards"].update(more="x"), "no type": lambda f: f["standards"].pop("type"), "an excerpt": lambda f: f.update(evidence_excerpt="x"),
    "a reproduce block": lambda f: f.update(reproduce={"lane": f["lane"]}), "verified": lambda f: f.update(status="verified"), "a list for a word": lambda f: f["standards"].update(check=["x"], group=["x"], control=["x"]),
}


@pytest.mark.parametrize("broken", BROKEN)
@pytest.mark.parametrize("kind", KINDS)
def test_a_document_a_hand_changed_is_refused(kind: str, broken: str) -> None:
    KINDS[kind]("r1")
    f = only()
    BROKEN[broken](f)
    assert findings.problems(f)


FORGED = {
    "walk": ("sign_in_walks", ({"check": "redirect"}, {"check": ["x"], "variant": None, "outcome": "x"}, "x", {"check": "state", "variant": "registered", "outcome": "absent"}, {"check": "state", "variant": None, "outcome": "matches"})),
    "directory": ("directory_paths", ({"line": "path"}, "x", {"line": "read", "cut": None}, {"line": "path", "nodes": [4], "cut": []})),
    "cluster": ("cluster_controls", ({"control_id": "C-0057"}, "x", {"control_id": "x", "state": "failed", "framework": "nsa", "severity": None, "counted": 1, "which": None},
                                     {"control_id": "C-0057", "state": "failed", "framework": "nsa", "severity": "Severe", "counted": 1, "which": None},
                                     {"control_id": "C-0057", "state": "failed", "framework": "nsa", "severity": None, "counted": 1, "which": "x"})),
}


@pytest.mark.parametrize(("kind", "row"), [(kind, row) for kind, (_field, rows) in FORGED.items() for row in rows])
def test_a_record_of_another_shape_stops_the_listing_and_quotes_nothing_of_it(kind: str, row: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    KINDS[kind]("r1")
    field, real = FORGED[kind][0], records.Reader.vouched_records

    def changed(self: Any, *args: Any, **kwargs: Any) -> Any:
        head, vouched = real(self, *args, **kwargs)
        return head, [(e, d, {**body, field: [row]}) for e, d, body in vouched]

    monkeypatch.setattr(records.Reader, "vouched_records", changed)
    with pytest.raises(findings.FindingError, match="^record "):
        findings.collect(ENGAGEMENT)


def test_no_renderer_before_version_18_reads_one() -> None:
    for make in KINDS.values():
        make("r1")
    for renderer in report.RENDERERS:
        assert len(findings.collect(ENGAGEMENT, without=report.left_out(renderer))) == (3 if renderer in ("knight.report/19", "knight.report/20") else 0), renderer


@pytest.mark.parametrize(("found", "words"), [(True, "which is a finding"), (False, "says nothing of how strong the key is"), (None, "nothing was tried")])
def test_an_offline_look_at_a_token_has_a_line_of_its_own_and_is_no_test_of_the_target(found: bool | None, words: str) -> None:
    # Failed before: no line spoke of it, and the target left the list of what was not tested.
    call = {"engagement": ENGAGEMENT, "run_id": "o1", "lane": "identity", "tool": "jwt_tool", "profile": "offline", "target": TARGET, "inputs": {"list": "common"}}
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"x"), jwt_keys=[{"target": TARGET, "alg": "HS256", "found": found}]), {"parser": "jwt_offline_v1"})
    line = section("_offline_reads")
    assert line.startswith("Offline token check: ") and words in line and "the target was sent nothing" in line


# The parsers knight.report/18 already knew.
EARLIER_PARSERS = frozenset({
    "agent_platform_v1", "agent_scan_inspect_v1", "api_map_v1", "callback_v1", "canary_plant_v1", "confirm_v1", "falco_json_v1", "ffuf_json_v1",
    "garak_report_v1", "ghidra_json_v1", "invoke_atomic_v1", "mcp_call_v1", "mcp_fuzz_v1", "naabu_json_v1", "nmap_xml_v1", "nuclei_jsonl_v1",
    "param_finder_v1", "playwright_har_v1", "pyrit_attack_v1", "re_identify_v1", "rea_evidence_v1", "rea_pieces_v1", "replay_burst_v1", "replay_v1",
    "scrapling_crawl_v1", "seed_v1", "signin_v1", "smugglex_json_v1", "sqlmap_json_v1", "stealth_crawl_v1", "swap_v1", "swaplist_v1", "upgrade_v1",
    "wcvs_json_v1", "workflow_v1", "workflow_variant_v1", "zap_json_v1", "zap_websocket_v1",
})


def test_a_renderer_before_19_learns_the_words_of_the_later_lanes_and_19_does_not() -> None:
    # Failed before: Knight's own words were one list for every version, so a shareable copy of version 18 that hid `grafana-detect` or a value spelled
    # `owner` rendered other bytes than its signed file.
    new, old = report._record_words([], [], report.RENDERER), report._record_words([], [], report.NO_LATER_LANES[-1])
    assert old < new and {"framework", "setting"} <= new - old
    # So are the names ffuf's, grpcurl's and the kept output's parsers brought: a value spelled `certificate` is learned as before.
    assert {"certificate", "messages", "methods", "reflection"} <= new - old
    # What a template says is Knight's own only where a finding names that template: the list holds plain words, and a host may bear one.
    named = [{"lane": "infra", "title": "x", "standards": {"template": "grafana-detect"}}]
    said = {"grafana-detect", "cwe-200"}
    assert not said & new and said <= report._record_words([], named, report.RENDERER) and not said & report._record_words([], named, report.NO_LATER_LANES[-1])
    assert "knight-agent-ollama" not in report._record_words([], named, report.RENDERER)
    # The one name an older parser gained is new from the same version on.
    assert "matcher" in new - old
    # What came out of a package is said from knight.report/18 on, so its parser's names are new there and unknown to /17.
    assert "pieces" in old and "pieces" not in report._record_words([], [], report.NO_PACKAGES[-1])
    # A parser that joins is in one of the two lists, by the version its field names became Knight's own words in.
    assert set(report.parsers.FIELDS) == EARLIER_PARSERS | report.LANE_PARSERS and not EARLIER_PARSERS & report.LANE_PARSERS


def test_the_shareable_copy_learns_the_later_lanes_names_from_19_on() -> None:
    # Failed before: a cluster's name, the paper its owner signed, the name an emulation account signs in by and a token check's id were in no table.
    sc = {"cluster_files": [{"cluster": "acme-prod", "owner_consent_ref": "acme-letter-7"}], "accounts": [{"id": "a1x", "ssh_user": "acme-svc"}],
          "token_checks": [{"id": "acme-bank-login"}]}
    named = {"acme-prod", "acme-letter-7", "acme-svc", "acme-bank-login"}
    # A login that is a plain word is learned in quotes alone, so the tester's own word stays.
    plain = {v.text for v in report._hidden([], {"accounts": [{"id": "a1x", "ssh_user": "atomic"}]}, [], report.RENDERER)}
    assert '"atomic"' in plain and "atomic" not in plain
    assert named <= {v.text for v in report._hidden([], sc, [], report.RENDERER)}
    assert not named & {v.text for v in report._hidden([], sc, [], report.NO_LATER_LANES[-1])}


def test_every_finished_read_of_the_later_lanes_has_a_row_of_its_own_in_the_exchange_file() -> None:
    # Failed before: each fell to the rule for what was not tested.
    from knight import sarif

    text_of = (ROOT / "src" / "knight" / "report.py").read_text(encoding="utf-8")
    rows = {opening: (rule, kind) for opening, rule, kind, _place in sarif.COVERAGE}
    for opening in ("Cloud account read: ", "Cloud repositories read: ", "Recorded cluster file read: ", "Sign-in walk: ", "Collected directory read: ", "Offline token check: "):
        assert f'"{opening}"' in text_of and rows[opening] == ("read_in_part", "notApplicable")
    assert "read_in_part" in sarif.COVERAGE_TEXT


def busy_check(*statuses: int) -> None:
    """One done token check whose forged tokens met these statuses, as the run loop writes it."""
    call = {"engagement": ENGAGEMENT, "run_id": "t1", "lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "resolved_address": ADDRESS,
            "inputs": {"scheme": "http", "port": 8080, "attack": "alg_none", "check": "legacy"}}
    sealed.key(ENGAGEMENT)
    rows = [{"target": TARGET, "attack": "alg_none", "status": status} for status in statuses]
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"x"), jwt_checks=rows), {"parser": "jwt_tool_v1"})


def test_a_token_check_a_gateway_answered_has_words_of_its_own_from_19_on_and_older_reports_stay() -> None:
    # The state alone was tested first, and the line had no words for it, so one busy reply stopped the whole report.
    busy_check(401, 503)
    _head, vouched = records.open(ENGAGEMENT).vouched_records()
    calls = list(vouched)
    chain = report._Chain(audit.entries(ENGAGEMENT))
    (line,) = report._answered_lines(chain, calls, report.RENDERER)
    assert "a forged token was answered with 408, 429 or a server error, so that token was not judged" in text([line])
    assert report._answered_lines(chain, calls, "knight.report/18") == []
    assert "0 were answered in full, 1 in part" in text([report._fact(chain.claim("call", [], []), *report._answers_said(calls))])
    assert "1 was answered in full, 0 in part" in text([report._fact(chain.claim("call", [], []), *report._answers_said(calls, True, False))])


def test_a_target_only_an_offline_look_named_is_listed_as_not_tested_from_19_on() -> None:
    # Failed before: the row of the look counted as an answer of the target.
    call = {"engagement": ENGAGEMENT, "run_id": "o1", "lane": "identity", "tool": "jwt_tool", "profile": "offline", "target": TARGET, "inputs": {"list": "common"}}
    sealed.key(ENGAGEMENT)
    run.write_record(run.Result("done", call, evidence_sha256=run.store_evidence(ENGAGEMENT, b"x"), jwt_keys=[{"target": TARGET, "alg": "HS256", "found": False}]), {"parser": "jwt_offline_v1"})
    _head, vouched = records.open(ENGAGEMENT).vouched_records()
    calls = list(vouched)
    chain = report._Chain(audit.entries(ENGAGEMENT))

    def seven(renderer: str) -> str:
        return text(list(report._not_tested(chain, {"targets": [TARGET]}, calls, [], report.Notes({}, "0" * 64), renderer).lines))

    said = f"Target {TARGET}: no call that tests it ran to completion"
    assert said + ", only ones that ask it nothing or read what others recorded." in seven(report.RENDERER)
    assert said not in seven("knight.report/18") and said not in seven("knight.report/13")


@pytest.mark.parametrize(("checks", "words"), [
    ([("discovery", None, 503)], "only a gateway answered the sign-in walk"),
    # The description was read, so the service answered, though a gateway spoke for it afterwards.
    ([("redirect", "registered", 503), ("state", None, None)], "did not get a plain answer to every check"),
    ([("redirect", "registered", 200), ("state", None, None)], "did not get a plain answer to every check"),
], ids=["a-gateway-alone", "a-gateway-after-the-description", "a-page-and-no-code"])
def test_a_walk_answered_in_part_has_words_beside_what_was_not_tested_in_full(checks: list[tuple[str, str | None, int | None]], words: str) -> None:
    # The report's line for a call not answered in full had no words for a walk, though the walk's state could put one there.
    call = {"lane": "identity", "tool": "oidcflow", "profile": "flow", "target": TARGET, "resolved_address": ADDRESS,
            "inputs": {"scheme": "http", "port": 8080, "client_id": CLIENT, "redirect": "https://app.example.com/cb", "checks": "state"}}
    line = {"checks": [{"check": check, "variant": variant, "outcome": "unread", "status": status} for check, variant, status in checks],
            "error": None, "nonce": NONCE}
    kept("w1", call, json.dumps(line).encode() + b"\n", "oidcflow_v1", "sign_in_walks")
    calls = list(records.open(ENGAGEMENT).vouched_records()[1])  # read twice below
    (said,) = report._answered_lines(report._Chain(audit.entries(ENGAGEMENT)), calls, report.RENDERER)
    assert words in text([said]) and "no sound count" not in text([said])
    # The redirect may be a client's own name, and neither line of the report on a walk names it, though section 7's names the client.
    reads = text(report._walk_reads(report._Chain(audit.entries(ENGAGEMENT)), calls))
    assert CLIENT in reads and "app.example.com" not in reads + text([said])
