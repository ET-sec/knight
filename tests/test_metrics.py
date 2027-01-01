"""The lab answer key, lab/answer-key.yaml: what the bundled lab holds, pinned to the recorded nmap, naabu and ZAP
output the golden lab engagement replays.

The key is a regression key for this lab. Each value it holds is checked against the one place that value comes
from: the open port against the nmap and naabu recordings, the rules against the ZAP baseline recording, the host
against the example scope and the compose file, and the Juice Shop version tag against the compose file's image.

The metrics, src/knight/metrics.py, score one engagement at one chain head against that key: findings counted as
report.sign counts them, false positives, and coverage as found over expected, in whole numbers. The scorer is held
on hand-made findings and services, and the chain reader on the committed demo bundle installed in the test's home."""

import copy
import hashlib
import json
import re
import shutil
from pathlib import Path

import demo_build
import pytest
import yaml

from knight import audit, demo, findings, gate, joust, metrics, parse, report, scope
from test_packaging import bundled
from test_run import home  # noqa: F401 - a fixture

ROOT = Path(__file__).resolve().parents[1]
NMAP = ROOT / "tests" / "fixtures" / "nmap" / "juice-shop.xml"
NAABU = ROOT / "tests" / "fixtures" / "naabu" / "connect-scan.jsonl"
ZAP = ROOT / "tests" / "fixtures" / "zap" / "juice-shop-baseline.json"
NMAP_PROFILE = ROOT / "profiles" / "scout" / "nmap.yaml"
COMPOSE = ROOT / "lab" / "compose.yaml"
SCOPE = ROOT / "examples" / "scope" / "lab.yaml"


def _key_path() -> Path:
    """The answer key, at the path src/knight/demo.py ANSWER_KEY names, read at each call so a test may move it."""
    return ROOT.joinpath(*demo.ANSWER_KEY)


def _key() -> dict:
    return yaml.safe_load(_key_path().read_text(encoding="utf-8"))


def _keys_of(value) -> set[str]:
    """Every mapping key anywhere in a loaded YAML document."""
    if isinstance(value, dict):
        return set(value) | {k for v in value.values() for k in _keys_of(v)}
    if isinstance(value, list):
        return {k for v in value for k in _keys_of(v)}
    return set()


def test_the_answer_key_open_ports_equal_what_the_recorded_nmap_and_naabu_output_show():
    key = _key()
    assert key["version"] == 1
    lab = key["lab"]
    nmap = parse.nmap_xml_v1(NMAP.read_bytes())
    naabu = parse.naabu_json_v1(NAABU.read_bytes())
    nmap_open = sorted(r["port"] for r in nmap if r["state"] == "open")
    naabu_open = sorted(r["port"] for r in naabu if r["state"] == "open")
    assert key["ports"]["open"] == nmap_open == naabu_open == [lab["port"]]
    assert {r["protocol"] for r in nmap + naabu} == {lab["protocol"]}
    assert {r["state"] for r in nmap + naabu if r["port"] == lab["port"]} == {lab["state"]}
    # The key names the profile the recordings were scanned with, and nmap reports every other port of it closed.
    profile = yaml.safe_load(NMAP_PROFILE.read_text(encoding="utf-8"))
    argv = profile["argv_by_profile"][key["ports"]["scanned"]]
    size = int(argv[argv.index("--top-ports") + 1])
    text = NMAP.read_text(encoding="utf-8")
    assert f'numservices="{size}"' in text
    assert re.search(r'<extraports state="closed" count="(\d+)"', text).group(1) == str(size - len(nmap_open))
    # nmap's XML calls port 3000 ppp from its port table; the parser reads http from the HTTP answer nmap recorded,
    # and the key holds the parser's word and says in its header that it does not copy nmap's.
    assert re.search(r'<port protocol="tcp" portid="3000"><state [^>]*/><service name="ppp" ', text)
    (scanned,) = [r for r in nmap if r["port"] == lab["port"]]
    assert (scanned["service"], scanned["service_method"]) == (lab["service"], "fingerprint")
    assert lab["service"] != "ppp"
    assert "ppp" in _key_path().read_text(encoding="utf-8")


def test_the_answer_key_rules_equal_the_rule_ids_the_recorded_zap_baseline_raises():
    key = _key()
    lab = key["lab"]
    zap = parse.zap_json_v1(ZAP.read_bytes())
    raised = sorted({(r["plugin_id"], r["alert"], r["risk"]) for r in zap})
    listed = sorted((r["id"], r["name"], r["risk"]) for r in key["zap_baseline"]["rules"])
    assert listed == raised
    assert len(listed) == len(key["zap_baseline"]["rules"])
    # Every alert sits on the key's one origin, and the scheme ZAP spoke to it is the key's service word.
    assert {(r["host"], r["port"]) for r in zap} == {(lab["host"], lab["port"])}
    assert {r["scheme"] for r in zap} == {lab["service"]}


def test_the_answer_key_host_and_version_come_from_the_compose_file_and_the_example_scope():
    lab = _key()["lab"]
    scope = yaml.safe_load(SCOPE.read_text(encoding="utf-8"))["scope"]
    assert scope["targets"] == [lab["host"]]
    service = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["juice-shop"]
    assert lab["host"] in service["networks"]["lab"]["aliases"]
    tag = service["image"].split("@", 1)[0].rsplit(":", 1)[1]
    assert lab["juice_shop"] == tag
    # The tag is held as text alone: an image line here would be a second pin for scripts/pins.py to keep.
    assert "image" not in _keys_of(_key())


def test_the_answer_key_ships_with_the_lab_resource():
    assert gate.repo_root().joinpath(*demo.ANSWER_KEY).is_file()
    assert "lab/answer-key.yaml" in bundled()
    header = []
    for line in _key_path().read_text(encoding="utf-8").splitlines():
        if not line.startswith("#"):
            break
        header.append(line)
    words = " ".join(header)
    assert "pinned to recorded output" in words
    assert "regression key" in words


def test_the_answer_key_tests_read_the_key_where_demo_answer_key_names_it(tmp_path, monkeypatch):
    # One source for the key's path (pipeline row 22): these tests read the file src/knight/demo.py ANSWER_KEY names,
    # the one knight demo scores against, so a key moved there moves here too. An absolute first part replaces the
    # repository root in the join, so the patched path is this test's own file.
    moved = tmp_path / "moved-key.yaml"
    moved.write_text("# a key with no header words\nversion: 99\n", encoding="utf-8")
    monkeypatch.setattr(demo, "ANSWER_KEY", (str(tmp_path), moved.name))
    assert _key() == {"version": 99}
    with pytest.raises(AssertionError):
        test_the_answer_key_ships_with_the_lab_resource()


# The metrics of one engagement at one chain head against the answer key: src/knight/metrics.py.

HEAD = {"seq": 7, "hash": "a" * 64}
HOST = "juice-shop.lab.test"


def _finding(fid: str, status: str, rule: int = 10038, host: str = HOST, port: int = 3000, profile: str = "baseline") -> dict:
    """The fields of a knight.finding/2 document the scorer reads, as findings.candidate writes them."""
    return {"id": fid, "status": status, "target": host, "location": {"host": host, "port": port}, "standards": {"zap_plugin_id": rule},
            "found_by": {"lane": "web", "tool": "zap", "profile": profile}}


def _service(port: int, state: str = "open", host: str = HOST, protocol: str = "tcp") -> dict:
    """A service node as graph.build writes it."""
    address = "192.0.2.10"
    return {"id": f"service:{host}@{address}:{port}/{protocol}", "kind": "service", "host": f"host:{host}", "address": address,
            "port": port, "protocol": protocol, "state": state}


def _leaves(value):
    """Every value in a document that is neither a mapping nor a list."""
    if isinstance(value, dict):
        return [leaf for v in value.values() for leaf in _leaves(v)]
    if isinstance(value, list):
        return [leaf for v in value for leaf in _leaves(v)]
    return [value]


def _write_key(tmp_path: Path, change) -> Path:  # noqa: ANN001 - a function that edits the loaded key in place
    doc = _key()
    change(doc)
    path = tmp_path / "answer-key.yaml"
    path.write_text(yaml.safe_dump(doc), encoding="utf-8")
    return path


def test_load_key_refuses_an_unknown_key_a_wrong_type_an_empty_list_and_another_version(tmp_path):
    key = metrics.load_key(_key_path())
    assert key.data == _key()
    assert key.sha256 == hashlib.sha256(_key_path().read_bytes()).hexdigest()
    cases = [
        (lambda d: d.update({"surprise": 1}), "holds a field version 1 does not define"),
        (lambda d: d["lab"].update({"surprise": "x"}), "holds a field version 1 does not define"),
        (lambda d: d["zap_baseline"]["rules"][1].update({"surprise": "x"}), "holds a field version 1 does not define"),
        (lambda d: d["lab"].pop("host"), "lacks a field version 1 needs"),
        (lambda d: d["lab"].update({"port": "3000"}), "lab.port must be a whole number"),
        (lambda d: d["lab"].update({"port": True}), "lab.port must be a whole number"),
        (lambda d: d["lab"].update({"host": 7}), "lab.host must be text"),
        (lambda d: d["lab"].update({"protocol": "icmp"}), "lab.protocol must be one of"),
        (lambda d: d["ports"].update({"open": 3000}), "ports.open must be a list"),
        (lambda d: d["ports"].update({"open": []}), "ports.open must be a list with at least one item"),
        (lambda d: d["ports"].update({"open": [3000, 3000]}), "ports.open repeats an item"),
        (lambda d: d["ports"].update({"open": [70000]}), "ports.open[0] must be a whole number"),
        (lambda d: d["zap_baseline"].update({"rules": []}), "zap_baseline.rules must be a list with at least one item"),
        (lambda d: d["zap_baseline"]["rules"][2].update({"id": 10038}), "zap_baseline.rules repeats a rule id"),
        (lambda d: d["zap_baseline"]["rules"][0].update({"id": "10038"}), "zap_baseline.rules[0].id must be a whole number"),
        (lambda d: d["zap_baseline"].update({"rules": {"id": 1}}), "zap_baseline.rules must be a list"),
        (lambda d: d.update({"lab": ["x"]}), "lab must be a mapping"),
        (lambda d: d.update({"version": 2}), "version 1 only"),
        (lambda d: d.update({"version": True}), "version 1 only"),
    ]
    for change, words in cases:
        with pytest.raises(metrics.MetricsError, match=re.escape(words)) as caught:
            metrics.load_key(_write_key(tmp_path, change))
        # Fixed words: no refusal quotes what the file holds.
        assert "surprise" not in str(caught.value) and "icmp" not in str(caught.value), str(caught.value)
    for raw, words in ((b"- a list\n", "must be a mapping"), (b"version: [\n", "is not YAML"), (b"\xff\xfe", "is not UTF-8")):
        (tmp_path / "answer-key.yaml").write_bytes(raw)
        with pytest.raises(metrics.MetricsError, match=re.escape(words)):
            metrics.load_key(tmp_path / "answer-key.yaml")
    with pytest.raises(metrics.MetricsError, match="cannot be read"):
        metrics.load_key(tmp_path / "missing.yaml")


def test_score_counts_verified_dropped_and_candidates_by_the_rules_report_sign_uses():
    key = metrics.load_key(_key_path())
    found = [_finding("F-1", "verified"), _finding("F-2", "verified", 10098), _finding("F-3", "dropped", 10109),
             _finding("F-4", "candidate"), _finding("F-5", "candidate", 10109)]
    # F-2 is verified, and a finding_rejected entry names it: report.sign lists it as dropped, and so does the scorer.
    doc = metrics.score(found, [_service(3000)], key, HEAD, rejected={"F-2"})
    assert doc["findings"] == {"verified": 1, "dropped": 2, "candidate": 2}
    assert metrics.score(found, [_service(3000)], key, HEAD)["findings"] == {"verified": 2, "dropped": 1, "candidate": 2}
    # A rejection names a finding by id; one naming a candidate moves nothing, as in report.sign.
    assert metrics.score(found, [], key, HEAD, rejected={"F-4", "F-9"})["findings"] == {"verified": 2, "dropped": 1, "candidate": 2}
    assert metrics.REJECTED == report.REJECTED == findings.REJECTED
    with pytest.raises(metrics.MetricsError, match="a status the scorer does not know"):
        metrics.score([_finding("F-1", "maybe")], [], key, HEAD)


def _probe(path: str = "/fetch", **blocks) -> dict:
    """A blind probe as Knight makes one: the parser's record of what an out-of-band scan sent, and findings.candidate."""
    doc = {"@programName": "ZAP", "site": [], parse.ZAP_PROBES: {"pluginid": "40046", "sent": [
        {"method": "GET", "uri": f"http://{HOST}:3000{path}", "param": "url", "token": "cafecafe-cafe-cafe-cafe-cafecafecafe"}]}}  # gitleaks:allow
    (alert,) = parse.parse("zap_json_v1", json.dumps(doc).encode())
    source = {"run_id": "o1", "chain_seq": 0, "record": "20260101T000000000000Z-zap-done.json", "record_sha256": "0" * 64, "evidence_sha256": "0" * 64,
              "resolved_address": None}
    return {**findings.candidate("lab-001", {"lane": "web", "tool": "zap", "profile": "active", "target": HOST}, alert, source), **blocks}


def test_score_counts_no_blind_probe_a_callback_did_not_confirm_and_counts_a_confirmed_one():
    # A probe that is not confirmed is a request a scan sent, never a finding. Before, the scorer counted
    # it by its status: a candidate until knight verify ran, dropped after a read of the listener found no callback.
    key = metrics.load_key(_key_path())
    read = {"callback": {"source_entry": 0, "read_entry": 1, "interaction_index": None, "interaction_sha256": None}}
    hit = {"callback": {"source_entry": 0, "read_entry": 1, "interaction_index": 3, "interaction_sha256": "c" * 64}}
    pending = _probe("/a")
    dropped = _probe("/b", status="dropped", reproduce=read, verification={"result": "not_reproduced"})
    rejected = _probe("/c", status="dropped", verification={"result": "rejected"})
    confirmed = _probe("/d", status="verified", reproduce=hit, verification={"result": "reproduced"})
    assert len({f["id"] for f in (pending, dropped, rejected, confirmed)}) == 4 and pending["status"] == "candidate"
    plain = [_finding("F-1", "verified"), _finding("F-4", "candidate")]
    base = metrics.score(plain, [_service(3000)], key, HEAD)
    assert base["findings"] == {"verified": 1, "dropped": 0, "candidate": 1}
    for probes in ([pending], [dropped], [rejected], [pending, dropped, rejected]):
        assert metrics.score([*plain, *probes], [_service(3000)], key, HEAD) == base, [p["status"] for p in probes]
    doc = metrics.score([*plain, pending, confirmed], [_service(3000)], key, HEAD)
    assert doc["findings"] == {"verified": 2, "dropped": 0, "candidate": 1}
    # A confirmed probe the tester then rejected is a finding, dropped, as report.sign and section 6 hold it.
    assert metrics.score([confirmed], [], key, HEAD, rejected={confirmed["id"]})["findings"] == {"verified": 0, "dropped": 1, "candidate": 0}
    # Neither is a false positive or coverage: the key lists the baseline's rules alone.
    assert doc["false_positives"] == base["false_positives"] and doc["coverage"] == base["coverage"]


def test_score_counts_a_finding_the_key_does_not_list_as_a_false_positive_and_an_unlisted_open_port_too():
    key = metrics.load_key(_key_path())
    found = [
        _finding("F-ok", "verified"),
        _finding("F-rule", "verified", 99999),  # a rule the key does not list
        _finding("F-port", "candidate", 10098, port=8080),  # the key's rule, at an origin it does not list
        _finding("F-host", "candidate", 10098, host="other.lab.test"),
        _finding("F-dropped", "dropped", 99999),  # dropped, so no false positive
        _finding("F-rejected", "verified", 99999),  # verified and rejected: dropped too
    ]
    services = [_service(3000), _service(8080), _service(22, "closed"), _service(3000, host="other.lab.test"),
                _service(3000, protocol="udp"), _service(3001, "filtered")]
    doc = metrics.score(found, services, key, HEAD, rejected={"F-rejected"})
    assert doc["false_positives"] == {
        "findings": {"count": 3, "ids": ["F-host", "F-port", "F-rule"]},
        "ports": {"count": 3, "ids": sorted(s["id"] for s in (services[1], services[3], services[4]))},
    }
    clean = metrics.score(found[:1], services[:1], key, HEAD)
    assert clean["false_positives"] == {"findings": {"count": 0, "ids": []}, "ports": {"count": 0, "ids": []}}


def test_score_coverage_is_found_over_expected_for_services_and_rules_and_is_whole_numbers_only():
    key = metrics.load_key(_key_path())
    # A dropped finding still shows the scan raised its rule; a closed port and another host's port cover nothing.
    found = [_finding("F-1", "candidate", 10038), _finding("F-2", "dropped", 10098), _finding("F-3", "verified", 99999)]
    doc = metrics.score(found, [_service(3000, "closed"), _service(3000, host="other.lab.test")], key, HEAD)
    assert doc["coverage"] == {"open_services": {"found": 0, "expected": 1}, "zap_rules": {"found": 2, "expected": 3}}
    doc = metrics.score(found, [_service(3000)], key, HEAD)
    assert doc["coverage"]["open_services"] == {"found": 1, "expected": 1}
    assert all(type(leaf) in (int, str) or leaf is None for leaf in _leaves(doc)), _leaves(doc)
    # A null is only ever a Joust count's highest priority, for a count of 0.
    assert [leaf for leaf in _leaves(doc) if leaf is None] == [
        held[key]["highest_priority"] for held in doc["joust"]["hidden"].values() for key in ("unattributed", "one_address")]
    # A key that expects nothing, which load_key refuses, still scores 0 of 0 and never divides.
    empty = copy.deepcopy(key.data)
    empty["ports"]["open"], empty["zap_baseline"]["rules"] = [], []
    doc = metrics.score(found, [_service(3000)], metrics.Key(data=empty, sha256=key.sha256), HEAD)
    assert doc["coverage"] == {"open_services": {"found": 0, "expected": 0}, "zap_rules": {"found": 0, "expected": 0}}
    with pytest.raises(metrics.MetricsError, match="whole numbers"):
        metrics.render({**doc, "rate": 0.5})
    # Null is taken only as a highest priority, the one the Joust block gives a count of 0.
    with pytest.raises(metrics.MetricsError, match="whole numbers and text only"):
        metrics.render({**doc, "rate": None})
    assert b'"highest_priority": null' in metrics.render(doc)


def test_score_judges_only_zap_baseline_findings_against_the_key():
    # The key lists ZAP baseline rules alone, so a finding
    # ZAP's active scan reported (rule 40018, SQL injection) was a false positive, and an active finding of a baseline
    # rule counted as that rule's coverage. Such findings are counted by status and judged against no key row.
    key = metrics.load_key(_key_path())
    found = [_finding("F-1", "verified"), _finding("F-2", "candidate", 10098)]
    before = metrics.score(found, [_service(3000)], key, HEAD)
    active = [_finding("F-sqli", "candidate", 40018, profile="active"), _finding("F-csp", "verified", 10109, profile="active")]
    after = metrics.score(found + active, [_service(3000)], key, HEAD)
    assert after["false_positives"]["findings"] == before["false_positives"]["findings"] == {"count": 0, "ids": []}
    assert after["coverage"]["zap_rules"] == before["coverage"]["zap_rules"] == {"found": 2, "expected": 3}
    assert after["findings"] == {"verified": 2, "dropped": 0, "candidate": 2}
    # The same rule from the baseline still counts and is still judged.
    assert metrics.score(found + [_finding("F-3", "candidate", 10109)], [], key, HEAD)["coverage"]["zap_rules"]["found"] == 3
    # Nor is an active finding at an origin the key does not list.
    elsewhere = _finding("F-5", "candidate", 40018, port=8080, profile="active")
    assert metrics.score([elsewhere], [], key, HEAD)["false_positives"]["findings"] == {"count": 0, "ids": []}
    assert metrics.score([_finding("F-4", "candidate", 40018)], [], key, HEAD)["false_positives"]["findings"]["ids"] == ["F-4"]


def _installed(home: Path) -> dict:
    """Install the committed demo bundle in the test's Knight home; its manifest."""
    demo_build.install(demo_build.DEMO, home)
    return json.loads((demo_build.DEMO / demo_build.MANIFEST).read_bytes())


def _signed_scope(tmp_path: Path) -> tuple[Path, Path, Path]:
    """The demo's scope, signed with a throwaway key made in the test's folder: the scope, the private and the public key."""
    private, pub = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, pub)
    path = tmp_path / "scope.yaml"
    shutil.copyfile(demo_build.DEMO / demo.SCOPE, path)
    scope.sign(path, private)
    return path, private, pub


def test_the_committed_chain_scores_verified_10_dropped_0_candidates_5_no_false_positives_full_coverage(home):  # noqa: F811 - a fixture
    doc = _installed(home)
    scored = metrics.compute(demo_build.ENGAGEMENT, metrics.load_key(_key_path()), doc["head"]["seq"])
    assert scored == {
        "schema": metrics.SCHEMA,
        "engagement": demo_build.ENGAGEMENT,
        "chain_head": doc["head"],
        "answer_key": {"sha256": hashlib.sha256(_key_path().read_bytes()).hexdigest(), "version": 1},
        "findings": {"verified": 10, "dropped": 0, "candidate": 5},
        "false_positives": {"findings": {"count": 0, "ids": []}, "ports": {"count": 0, "ids": []}},
        "coverage": {"open_services": {"found": 1, "expected": 1}, "zap_rules": {"found": 3, "expected": 3}},
        "joust": {"steps": 27, "by_fidelity": {"tool_signature": {"alerted": 1, "logged_silent": 1, "invisible": 25},
                                               "behavior": ZERO, "emulated": ZERO},
                  "hidden": dict.fromkeys(joust.FIDELITIES, NONE_HIDDEN)},
        "model_use": {"advisor_calls": 0, "models": [], "model_pipe": {"calls": 0, "models": []}},
        "note": metrics.NOTE,
    }


def test_the_metrics_counts_equal_the_lists_a_report_signature_signs(home, tmp_path):  # noqa: F811 - a fixture
    from test_report import render_sign_lint

    doc = _installed(home)
    path, private, pub = _signed_scope(tmp_path)
    render_sign_lint(demo_build.ENGAGEMENT, path, private, pub, tmp_path / "out", notes=demo_build.DEMO / demo.NOTES)
    # The recorded chain holds no signature; the one signature is this test's, over the head the manifest names.
    (signed,) = [e for e in audit.entries(demo_build.ENGAGEMENT) if e["kind"] == report.SIGNED]
    said = json.loads(signed["data"]["statement"])
    assert said["at"] == doc["head"] and signed["seq"] > doc["head"]["seq"]
    scored = metrics.compute(demo_build.ENGAGEMENT, metrics.load_key(_key_path()), said["at"]["seq"])
    assert scored["chain_head"] == said["at"]
    assert scored["findings"] == {"verified": len(said["verified"]), "dropped": len(said["dropped"]), "candidate": len(said["candidates"])}


def test_metrics_bytes_are_canonical_and_name_the_head_and_the_key_hash():
    key = metrics.load_key(_key_path())
    doc = metrics.score([_finding("F-1", "verified")], [_service(3000)], key, HEAD)
    raw = metrics.render(doc)
    assert raw == (json.dumps(doc, sort_keys=True, indent=2) + "\n").encode("ascii")
    assert json.loads(raw) == doc
    # The same document built in another key order gives the same bytes.
    assert metrics.render(dict(reversed(list(doc.items())))) == raw
    assert doc["schema"] == "knight.metrics/3" and doc["chain_head"] == HEAD
    assert doc["answer_key"] == {"sha256": hashlib.sha256(_key_path().read_bytes()).hexdigest(), "version": 1}
    assert HEAD["hash"].encode() in raw and key.sha256.encode() in raw
    assert "recorded" in doc["note"] and doc["note"] == metrics.NOTE
    with pytest.raises(metrics.MetricsError, match="names no chain head"):
        metrics.score([], [], key, {"seq": "7", "hash": "a" * 64})


def test_metrics_reads_the_chain_only_up_to_the_head_it_is_given(home, tmp_path):  # noqa: F811 - a fixture
    doc = _installed(home)
    key = metrics.load_key(_key_path())
    at = doc["head"]["seq"]
    before = metrics.compute(demo_build.ENGAGEMENT, key, at)
    path, private, pub = _signed_scope(tmp_path)
    verified = scope.verify(path, pub)
    (first,) = [f for f in findings.collect(demo_build.ENGAGEMENT) if f["status"] == "verified"][:1]
    findings.reject(demo_build.ENGAGEMENT, first["id"], "a demo rejection, made by the test", verified["operator"], private, pub,
                    verified_scope=verified)
    head = audit.entries(demo_build.ENGAGEMENT)[-1]
    assert head["seq"] > at
    # The entry after the head moves nothing at that head, and it moves the numbers at its own.
    assert metrics.compute(demo_build.ENGAGEMENT, key, at, public_key=pub) == before
    # The rejection moves the finding when it is read with the operator's key.
    after = metrics.compute(demo_build.ENGAGEMENT, key, head["seq"], public_key=pub)
    assert after["findings"] == {**before["findings"], "verified": before["findings"]["verified"] - 1, "dropped": before["findings"]["dropped"] + 1}
    assert after["chain_head"] == {"seq": head["seq"], "hash": head["hash"]}
    # Under a scope that takes passkeys alone it hides nothing, so the finding is still counted as verified.
    pinned = {**verified, "approvers": [{"name": "laptop", "credential_id": "c", "public_key": "x"}]}
    assert metrics.compute(demo_build.ENGAGEMENT, key, head["seq"], public_key=pub, verified_scope=pinned)["findings"] == before["findings"]
    with pytest.raises(metrics.MetricsError, match="has no entry"):
        metrics.compute(demo_build.ENGAGEMENT, key, head["seq"] + 1)


# Every status at 0, the count a fidelity with no step gives.
ZERO = {"alerted": 0, "logged_silent": 0, "invisible": 0}


def _bundle_digest() -> str:
    """The SHA-256 of the alert file the committed bundle carries, which its verdict entries name."""
    return hashlib.sha256(demo.read_bundle(demo_build.DEMO).files[demo.ALERTS]).hexdigest()


def test_the_joust_block_counts_the_newest_verdict_of_each_step_by_status_for_each_fidelity(home):  # noqa: F811 - a fixture
    doc = _installed(home)
    newest = joust.newest(audit.entries(demo_build.ENGAGEMENT)[: doc["head"]["seq"] + 1])
    scored = metrics.compute(demo_build.ENGAGEMENT, metrics.load_key(_key_path()), doc["head"]["seq"])
    statuses = [e["data"]["status"] for e in newest]
    assert scored["joust"]["steps"] == len(newest) == 27
    assert scored["joust"]["by_fidelity"]["tool_signature"] == {s: statuses.count(s) for s in joust.STATUSES}
    assert scored["joust"]["by_fidelity"]["behavior"] == scored["joust"]["by_fidelity"]["emulated"] == ZERO


def test_a_superseded_verdict_is_not_counted_and_its_successor_is(home):  # noqa: F811 - a fixture
    from test_demo import _judged_again

    doc = _installed(home)
    key = metrics.load_key(_key_path())
    steps, _unjudged = joust.steps(audit.entries(demo_build.ENGAGEMENT))
    (alerted,) = [e for e in joust.newest(audit.entries(demo_build.ENGAGEMENT)) if e["data"]["status"] == "alerted"]
    step = next(s for s in steps if s["call_entry"] == alerted["data"]["call_entry"])
    again = _judged_again(step, _bundle_digest(), fidelity="emulated")
    assert again["data"]["supersedes"] == alerted["seq"]
    scored = metrics.compute(demo_build.ENGAGEMENT, key, again["seq"])["joust"]
    # The alerted verdict is replaced: it counts nowhere, and its successor counts once, under its own fidelity.
    assert scored["steps"] == 27
    assert scored["by_fidelity"]["tool_signature"] == {"alerted": 0, "logged_silent": 1, "invisible": 25}
    assert scored["by_fidelity"]["emulated"] == {"alerted": 0, "logged_silent": 0, "invisible": 1}
    assert metrics.compute(demo_build.ENGAGEMENT, key, doc["head"]["seq"])["joust"]["by_fidelity"]["tool_signature"]["alerted"] == 1


def test_a_chain_with_no_verdict_scores_zero_steps_and_zero_in_every_count():
    doc = metrics.score([], [], metrics.load_key(_key_path()), HEAD)
    assert doc["joust"] == {"steps": 0, "by_fidelity": dict.fromkeys(joust.FIDELITIES, ZERO), "hidden": dict.fromkeys(joust.FIDELITIES, NONE_HIDDEN)}
    assert doc["model_use"] == {"advisor_calls": 0, "models": [], "model_pipe": {"calls": 0, "models": []}}
    assert metrics.score([], [], metrics.load_key(_key_path()), HEAD, entries=[{"seq": 1, "kind": "call", "data": {}}])["joust"]["steps"] == 0


@pytest.mark.parametrize("field, value", [("status", "seen-CANARY"), ("fidelity", "rumour-CANARY"), ("status", None)])
def test_a_verdict_with_a_status_or_fidelity_outside_the_closed_sets_refuses_in_fixed_words(field, value):
    verdict = {"seq": 9, "kind": joust.VERDICT, "data": {"call_entry": 3, "status": "alerted", "fidelity": joust.FIDELITY, field: value}}
    with pytest.raises(metrics.MetricsError, match="a status or a fidelity the Joust does not write") as caught:
        metrics.score([], [], metrics.load_key(_key_path()), HEAD, entries=[verdict])
    assert "CANARY" not in str(caught.value)


def _bundle_chain() -> list[dict]:
    """The committed demo bundle's audit chain, entry by entry, as the scorer is given a chain up to its head."""
    path = demo_build.DEMO / demo.HOME / "audit" / f"{demo_build.ENGAGEMENT}.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def _refused(entries: list[dict], said: str) -> None:
    with pytest.raises(metrics.MetricsError, match=re.escape(said)):
        metrics.score([], [], metrics.load_key(_key_path()), HEAD, entries=entries)


NOT_JUDGED = "names no step the Joust judges in this chain, or holds data the Joust does not write"


def test_a_verdict_naming_a_call_the_joust_does_not_judge_or_an_entry_that_is_no_call_stops_the_scoring():
    # Failed before its fix: the Joust block counted any newest verdict, so a verdict naming an
    # abandoned call or an entry that is no call counted as a step, on a chain section 5 of the report refuses.
    chain = _bundle_chain()
    real = next(e for e in chain if e["kind"] == joust.VERDICT)
    assert metrics.score([], [], metrics.load_key(_key_path()), HEAD, entries=chain)["joust"]["steps"] == 27
    # An abandoned call: its start and its call entry, which joust.steps lists as not judged.
    start = {"seq": 2, "kind": "call_started", "data": {"call_id": "c" * 32, "run_id": "r9", "lane": "scout", "tool": "nmap"}}
    call = {"seq": 3, "kind": "call", "data": {"call_id": "c" * 32, "run_id": "r9", "start_entry": 2, "status": "abandoned"}}
    verdict = {"seq": 9, "kind": joust.VERDICT, "data": {**real["data"], "call_entry": 3}}
    assert [s["call_entry"] for s in joust.steps([start, call, verdict])[0]] == []
    _refused([start, call, verdict], NOT_JUDGED)
    # An entry that is no call: the bundle's first entry.
    _refused([*chain, {"seq": len(chain), "kind": joust.VERDICT, "data": {**real["data"], "call_entry": chain[0]["seq"]}}], NOT_JUDGED)
    # A verdict whose data joust.write would not write: its match count disagrees with its status.
    _refused([*chain, {"seq": len(chain), "kind": joust.VERDICT, "data": {**real["data"], "matched": -1}}], NOT_JUDGED)


def test_a_superseded_verdict_with_a_status_the_joust_does_not_write_stops_the_scoring_even_under_a_good_successor():
    # Failed before its fix: only the newest verdict of each step was checked, so a bad one a good
    # successor replaced was never refused.
    chain = _bundle_chain()
    real = next(e for e in chain if e["kind"] == joust.VERDICT)
    bad = {"seq": len(chain), "kind": joust.VERDICT, "data": {**real["data"], "status": "seen-CANARY"}}
    good = {"seq": len(chain) + 1, "kind": joust.VERDICT, "data": {**real["data"], "supersedes": bad["seq"]}}
    newest = [e["seq"] for e in joust.newest([*chain, bad, good])]
    assert good["seq"] in newest and bad["seq"] not in newest and real["seq"] not in newest
    with pytest.raises(metrics.MetricsError, match="a status or a fidelity the Joust does not write") as caught:
        metrics.score([], [], metrics.load_key(_key_path()), HEAD, entries=[*chain, bad, good])
    assert "CANARY" not in str(caught.value)


def test_the_status_and_fidelity_keys_equal_joust_statuses_and_joust_fidelities():
    block = metrics.score([], [], metrics.load_key(_key_path()), HEAD)["joust"]
    assert tuple(block["by_fidelity"]) == joust.FIDELITIES
    assert all(tuple(counts) == joust.STATUSES for counts in block["by_fidelity"].values())
    assert tuple(block["hidden"]) == joust.FIDELITIES


# The counts a status alone would hide, for a fidelity with no step or none of these alerts.
NONE_HIDDEN = {"shared": 0, "unattributed": {"count": 0, "highest_priority": None}, "one_address": {"count": 0, "highest_priority": None}}


def _rejudged(chain: list[dict], step: dict, lines: list[dict], fidelity: str, seq: int, shared: int = 0) -> dict:
    """A newer verdict entry for `step` that the core judges from `lines` (joust.judge), under `fidelity`, with `shared`
    of its matched alerts matched by another step too (which joust.ingest counts across a pull's steps), superseding
    the step's newest verdict in `chain` and naming that verdict's pull."""
    from test_joust_match import alerts

    old = next(e for e in joust.newest(chain) if e["data"]["call_entry"] == step["call_entry"])
    judged = joust.judge(step, alerts(*lines), demo_build.JOUST["alert_priority"])
    data = {**joust._data({**judged, "fidelity": fidelity, "shared": shared}), "pull": old["data"]["pull"], "supersedes": old["seq"]}
    return {"seq": seq, "kind": joust.VERDICT, "data": data}


def test_the_joust_block_counts_the_alerts_a_status_alone_would_hide_for_each_fidelity():
    # Failed before: the block counted statuses only, so a step during which a Critical alert with no usable
    # address fired read as plainly invisible in the metrics, as section 5 of the report no longer lets it read.
    from test_joust_match import inside, line

    chain = _bundle_chain()
    one, two, three = joust.steps(chain)[0][:3]
    n = len(chain)
    hiding = [
        # nmap's step: nothing matches; one alert names no address (Critical), one names its address with another source (Error).
        _rejudged(chain, one, [line(inside(one), "Critical", cip=None, sip=None), line(inside(one), "Error", cip="10.9.9.9", sip=one["address"])],
                  joust.FIDELITY, n),
        # The next step: its one matched alert another step also matched, and an alert with no address (Notice).
        _rejudged(chain, two, [line(inside(two), "Warning", cip=two["source_address"], sip=two["address"]),
                               line(inside(two), "Notice", cip=None, sip=None)], joust.FIDELITY, n + 1, shared=1),
        # A third, under another fidelity: two alerts naming its address with another source (Warning, Debug).
        _rejudged(chain, three, [line(inside(three), "Debug", cip="10.9.9.8", sip=three["address"]),
                                 line(inside(three), "Warning", cip="10.9.9.9", sip=three["address"])], "emulated", n + 2),
    ]
    assert [(v["data"]["status"], v["data"]["shared"], v["data"]["unattributed"], v["data"]["one_address"]) for v in hiding] == [
        ("invisible", 0, {"count": 1, "highest_priority": "Critical"}, {"count": 1, "highest_priority": "Error"}),
        ("alerted", 1, {"count": 1, "highest_priority": "Notice"}, {"count": 0, "highest_priority": None}),
        ("invisible", 0, {"count": 0, "highest_priority": None}, {"count": 2, "highest_priority": "Warning"}),
    ]
    block = metrics.score([], [], metrics.load_key(_key_path()), HEAD, entries=[*chain, *hiding])["joust"]
    assert block["steps"] == 27
    assert block["hidden"] == {
        "tool_signature": {"shared": 1, "unattributed": {"count": 2, "highest_priority": "Critical"},
                           "one_address": {"count": 1, "highest_priority": "Error"}},
        "behavior": NONE_HIDDEN,
        "emulated": {"shared": 0, "unattributed": {"count": 0, "highest_priority": None}, "one_address": {"count": 2, "highest_priority": "Warning"}},
    }
    # The superseded verdicts count nowhere: the bundle's own counts are all 0, so the chain alone hides nothing.
    assert metrics.score([], [], metrics.load_key(_key_path()), HEAD, entries=chain)["joust"]["hidden"] == dict.fromkeys(joust.FIDELITIES, NONE_HIDDEN)


def _advisor_call(provider, model) -> dict:  # noqa: ANN001 - any value, the refusals included
    """An advisor_call entry as tests/test_advisor_plan.py appends one: the provider, the model and the worst case."""
    return audit.append(demo_build.ENGAGEMENT, report.ADVISOR_CALL,
                        {"provider": provider, "model": model, "worst": {"input_tokens": 5000, "output_tokens": 1024, "usd": None, "seconds": 120}})


def test_advisor_calls_are_counted_by_provider_and_model_from_advisor_call_entries(home):  # noqa: F811 - a fixture
    _installed(home)
    for provider, model in (("ollama", "gemma4:e4b"), ("anthropic", "claude-opus-5-5"), ("ollama", "gemma4:e4b")):
        last = _advisor_call(provider, model)
    scored = metrics.compute(demo_build.ENGAGEMENT, metrics.load_key(_key_path()), last["seq"])
    assert scored["model_use"] == {"advisor_calls": 3, "models": [{"provider": "anthropic", "model": "claude-opus-5-5", "calls": 1},
                                                                   {"provider": "ollama", "model": "gemma4:e4b", "calls": 2}],
                                   "model_pipe": {"calls": 0, "models": []}}
    assert report.ADVISOR_CALL == "advisor_call"


@pytest.mark.parametrize("provider, model", [("ollama", "gemma CANARY"), ("<CANARY>", "m"), ("ollama", "C" * 129 + "ANARY"),
                                             ("ollama", None), (7, "m"), ("ollama", "")])
def test_a_provider_or_model_string_outside_the_name_pattern_is_refused_and_quoted_nowhere(provider, model):
    call = {"seq": 9, "kind": report.ADVISOR_CALL, "data": {"provider": provider, "model": model}}
    with pytest.raises(metrics.MetricsError, match="names a provider or a model that is not a short name") as caught:
        metrics.score([], [], metrics.load_key(_key_path()), HEAD, entries=[call])
    assert "CANARY" not in str(caught.value) and "ANARY" not in str(caught.value)


def test_the_relays_calls_are_counted_by_provider_model_and_digest_in_a_metrics_3_document(home, monkeypatch):  # noqa: F811 - a fixture
    # knight.metrics/3 counts the model relay's calls (model_pipe_call entries, as the harness
    # writes them through modelpipe.Pipe) by provider, model and digest, beside the advisor calls, sorted. Its replies
    # are not read, so a call whose model was not called counts all the same.
    from test_modelpipe import PIN
    from test_report import relay_calls

    _installed(home)
    relay_calls(monkeypatch, 2, engagement=demo_build.ENGAGEMENT)
    (last,) = relay_calls(monkeypatch, 1, engagement=demo_build.ENGAGEMENT, model="qwen3:8b", digest="b" * 64)
    scored = metrics.compute(demo_build.ENGAGEMENT, metrics.load_key(_key_path()), last["seq"])
    assert scored["schema"] == "knight.metrics/3"
    assert scored["model_use"] == {"advisor_calls": 0, "models": [], "model_pipe": {"calls": 3, "models": [
        {"provider": "ollama", "model": "gemma4:e4b", "digest": PIN, "calls": 2},
        {"provider": "ollama", "model": "qwen3:8b", "digest": "b" * 64, "calls": 1}]}}


@pytest.mark.parametrize("field, value", [("provider", "<CANARY>"), ("model", "gemma CANARY"), ("model", None), ("digest", "CANARY" + "a" * 58),
                                          ("digest", "A" * 64), ("digest", 7)])
def test_a_relay_call_whose_provider_model_or_digest_is_out_of_shape_is_refused_and_quoted_nowhere(field, value):
    good = {"call_id": "c" * 32, "provider": "ollama", "model": "gemma4:e4b", "digest": "a" * 64}
    call = {"seq": 9, "kind": "model_pipe_call", "data": {**good, field: value}}
    with pytest.raises(metrics.MetricsError, match="a model relay call entry names a provider, a model or a digest out of shape") as caught:
        metrics.score([], [], metrics.load_key(_key_path()), HEAD, entries=[call])
    assert "CANARY" not in str(caught.value) and "AAAA" not in str(caught.value)


def test_the_metrics_read_the_chain_only_up_to_the_head_they_are_given_for_verdicts_and_advisor_calls(home):  # noqa: F811 - a fixture
    from test_demo import _judged_again

    doc = _installed(home)
    key = metrics.load_key(_key_path())
    at = doc["head"]["seq"]
    before = metrics.compute(demo_build.ENGAGEMENT, key, at)
    steps, _unjudged = joust.steps(audit.entries(demo_build.ENGAGEMENT))
    _judged_again(steps[-1], _bundle_digest(), fidelity="behavior")
    later = _advisor_call("ollama", "gemma4:e4b")
    # The entries after the head move nothing at that head, and they move the counts at their own.
    assert metrics.compute(demo_build.ENGAGEMENT, key, at) == before
    after = metrics.compute(demo_build.ENGAGEMENT, key, later["seq"])
    assert after["model_use"]["advisor_calls"] == before["model_use"]["advisor_calls"] + 1
    assert after["joust"]["by_fidelity"]["behavior"]["invisible"] == before["joust"]["by_fidelity"]["behavior"]["invisible"] + 1


@pytest.mark.parametrize("renderer", ["knight.report/1", "knight.report/2", "knight.report/3", "knight.report/4", "knight.report/5", "knight.report/6",
                                      "knight.report/7", "knight.report/8", "knight.report/9", "knight.report/10", "knight.report/11", "knight.report/12", "knight.report/13", "knight.report/14", "knight.report/15", "knight.report/16", "knight.report/17", "knight.report/18", "knight.report/19", "knight.report/20"])
def test_compute_reads_a_drop_a_later_scan_reported_again_as_the_renderer_it_is_given_does(home, renderer):  # noqa: F811 - a fixture
    from test_findings import ENGAGEMENT, csp_at_root, replay, scan, verdict

    # report.sign reads findings with the reopen off under a renderer of report.DROPS_FINAL, so a drop a later scan
    # reported again stays dropped in a knight.report/1 or /2 signature and is a candidate once more in a /3 or /4 one. The
    # metrics at that head count as the signature of the renderer they are given counts, knight.report/4 by default.
    scan()
    f = csp_at_root()
    verdict("finding_dropped", f, replay(f, "10038-negative.jsonl"))
    scan("z2")
    at = audit.entries(ENGAGEMENT)[-1]["seq"]
    key = metrics.load_key(_key_path())
    found = findings.collect(ENGAGEMENT, at, reopen=renderer not in report.DROPS_FINAL)
    (status,) = [g["status"] for g in found if g["id"] == f["id"]]
    assert status == ("dropped" if renderer in report.DROPS_FINAL else "candidate")
    counted = metrics.compute(ENGAGEMENT, key, at, renderer=renderer)["findings"]
    assert counted == {"verified": sum(g["status"] == "verified" for g in found), "dropped": sum(g["status"] == "dropped" for g in found),
                       "candidate": sum(g["status"] not in ("verified", "dropped") for g in found)}
    if renderer == report.RENDERER:
        assert metrics.compute(ENGAGEMENT, key, at) == metrics.compute(ENGAGEMENT, key, at, renderer=renderer)


# --- The metrics score a web finding against the ZAP answer key, and refuse a finding of any other lane by name ---


def test_compute_refuses_a_finding_of_another_lane_by_name_before_it_reads_a_web_field(home, monkeypatch):  # noqa: F811 - a fixture
    from test_findings import ENGAGEMENT, scan

    scan()
    at = audit.entries(ENGAGEMENT)[-1]["seq"]
    key = metrics.load_key(_key_path())
    assert metrics.compute(ENGAGEMENT, key, at)["findings"]["candidate"] > 0
    collect = findings.collect

    def relaned(*args, **kwargs):
        # The last finding as a lane no row can ever hold would give it: none of the ZAP rule id and port a web finding has.
        found = collect(*args, **kwargs)
        found[-1]["lane"] = "no-such-lane"
        del found[-1]["standards"]["zap_plugin_id"], found[-1]["location"]["port"]
        return found

    monkeypatch.setattr(findings, "collect", relaned)
    with pytest.raises(metrics.MetricsError) as err:
        metrics.compute(ENGAGEMENT, key, at)
    assert str(err.value) == (f"the metrics of {ENGAGEMENT} score only findings of lane 'web' against the ZAP answer key, "
                              "and the engagement holds findings of lane 'no-such-lane'")


# metrics.compute reads the findings as report.sign reads them
# for the renderer it is given, so under knight.report/5 a garak candidate is not read at all and under /6 it is, and the
# metrics refuse it by lane, as they refuse any finding the ZAP answer key cannot score. Dropping the ai flag at
# metrics.compute fails this test: the /5 read would list the garak candidate and refuse it too.
def test_compute_reads_a_garak_candidate_under_report_6_alone(home):  # noqa: F811  # a fixture
    from test_findings import ENGAGEMENT, garak_scan, scan

    scan()
    garak_scan()
    at = audit.entries(ENGAGEMENT)[-1]["seq"]
    key = metrics.load_key(_key_path())
    assert {f["lane"] for f in findings.collect(ENGAGEMENT, at)} == {"web", "ai"}
    five = metrics.compute(ENGAGEMENT, key, at, renderer="knight.report/5")
    assert five["findings"]["candidate"] == len(findings.collect(ENGAGEMENT, at, ai=False))
    with pytest.raises(metrics.MetricsError) as err:
        metrics.compute(ENGAGEMENT, key, at, renderer="knight.report/6")
    assert str(err.value) == (f"the metrics of {ENGAGEMENT} score only findings of lane 'web' against the ZAP answer key, "
                              "and the engagement holds findings of lane 'ai'")
