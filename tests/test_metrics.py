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

from knight import audit, demo, findings, gate, metrics, parse, report, scope
from test_packaging import _resources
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
    assert "lab" in _resources()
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


def _finding(fid: str, status: str, rule: int = 10038, host: str = HOST, port: int = 3000) -> dict:
    """The fields of a knight.finding/2 document the scorer reads, as findings.candidate writes them."""
    return {"id": fid, "status": status, "target": host, "location": {"host": host, "port": port}, "standards": {"zap_plugin_id": rule}}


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
    assert all(type(leaf) in (int, str) for leaf in _leaves(doc)), _leaves(doc)
    # A key that expects nothing, which load_key refuses, still scores 0 of 0 and never divides.
    empty = copy.deepcopy(key.data)
    empty["ports"]["open"], empty["zap_baseline"]["rules"] = [], []
    doc = metrics.score(found, [_service(3000)], metrics.Key(data=empty, sha256=key.sha256), HEAD)
    assert doc["coverage"] == {"open_services": {"found": 0, "expected": 0}, "zap_rules": {"found": 0, "expected": 0}}
    with pytest.raises(metrics.MetricsError, match="whole numbers"):
        metrics.render({**doc, "rate": 0.5})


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
    assert doc["schema"] == "knight.metrics/1" and doc["chain_head"] == HEAD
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
    assert metrics.compute(demo_build.ENGAGEMENT, key, at) == before
    after = metrics.compute(demo_build.ENGAGEMENT, key, head["seq"])
    assert after["findings"] == {**before["findings"], "verified": before["findings"]["verified"] - 1, "dropped": before["findings"]["dropped"] + 1}
    assert after["chain_head"] == {"seq": head["seq"], "hash": head["hash"]}
    with pytest.raises(metrics.MetricsError, match="has no entry"):
        metrics.compute(demo_build.ENGAGEMENT, key, head["seq"] + 1)


@pytest.mark.parametrize("renderer", ["knight.report/1", "knight.report/2", "knight.report/3"])
def test_compute_reads_a_drop_a_later_scan_reported_again_as_the_renderer_it_is_given_does(home, renderer):  # noqa: F811 - a fixture
    from test_findings import ENGAGEMENT, csp_at_root, replay, scan, verdict

    # report.sign reads findings with the reopen off under a renderer of report.DROPS_FINAL, so a drop a later scan
    # reported again stays dropped in a knight.report/1 or /2 signature and is a candidate once more in a /3 one. The
    # metrics at that head count as the signature of the renderer they are given counts, knight.report/3 by default.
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
