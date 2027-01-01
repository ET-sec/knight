"""The list of the nuclei image's templates: one file beside the image, one copy Knight reads, and which of them a call runs.

The image's build holds each line of containers/nuclei/templates.lock to the template's own file (containers/nuclei/screen/lay.go, whose
cases are Go tests). Here the copy in src/knight/nuclei_rows.py is held to that file, and the pick Knight works out before the gate is
asked to the one the image's wrapper works out again.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
import types
from collections import Counter
from pathlib import Path

import pytest
import yaml

from knight import nuclei_list, nuclei_rows, parse, profile, wire

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/nuclei"


@pytest.fixture
def scan(monkeypatch) -> types.ModuleType:
    """The image's wrapper, reading the repository's own list."""
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    spec = importlib.util.spec_from_file_location("nuclei_scan_list", FOLDER / "scan.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "LIST", str(FOLDER / "templates.lock"))
    return mod


def test_the_copy_knight_reads_is_the_images_list_line_for_line():
    lines = (FOLDER / "templates.lock").read_text(encoding="ascii").splitlines()
    rows = [line for line in lines if not line.startswith("#")]
    assert nuclei_rows.ROWS.splitlines() == rows == sorted(rows) and len(rows) > 4000


def test_the_list_holds_what_the_pages_say():
    held = nuclei_list.sets()
    assert sorted(held) == sorted(profile.NUCLEI_SETS)
    own = [one for one in held["detect"].values() if one.path.startswith("knight/")]
    assert len(own) == 6 and all(one.path.startswith(("http/", "knight/")) for one in held["detect"].values())
    # One template stands in two sets, by the same line.
    assert sum(map(len, held.values())) == len(nuclei_list.every()) + 1 and held["kev-verify"] == {"CVE-2021-43798": held["file-read"]["CVE-2021-43798"]}
    assert {name: len(templates) for name, templates in held.items()} == {"detect": 4343, "default-logins": 25, "file-read": 255, "kev-verify": 1, "services": 215}
    assert all(re.fullmatch(r"[0-9a-f]{64}", one.sum) and one.requests >= 1 and 0 <= one.hops <= 10 for one in nuclei_list.every().values())


def test_knights_own_templates_are_the_files_of_its_folder():
    import hashlib

    files = {path.relative_to(FOLDER / "templates" / "detect").as_posix(): path.read_bytes() for path in (FOLDER / "templates" / "detect").rglob("*") if path.is_file()}
    own = {one.path: one for one in nuclei_list.sets()["detect"].values() if one.path.startswith("knight/")}
    assert set(files) == set(own)
    for path, data in files.items():
        doc = yaml.safe_load(data)
        assert (own[path].sum, own[path].id, own[path].severity) == (hashlib.sha256(data).hexdigest(), doc["id"], doc["info"]["severity"])
        assert own[path].requests == sum(len(request["path"]) for request in doc["http"])


PICKS = [(name, checks) for name in profile.NUCLEI_SETS for checks in profile.load("infra", "nuclei", catalog_profile=name).data["inputs"]["checks"]["values"]]


def test_a_profile_offers_each_pick_that_holds_a_template_and_no_empty_one():
    """A call of an empty pick would ask nothing and could only end as a failure of the tool's."""
    assert PICKS == [(name, checks) for name in profile.NUCLEI_SETS for checks in nuclei_list.offered(name)] and all(nuclei_list.picked(*pick, 21) for pick in PICKS)
    assert ("kev-verify", "critical") not in PICKS and len(PICKS) == 20


@pytest.mark.parametrize(("name", "checks"), PICKS)
def test_knight_and_the_image_pick_the_same_templates_and_name_them_by_the_same_sum(scan, name, checks):
    for port in (21, 25, 3000):
        same_pick(scan, name, checks, port)


def same_pick(scan, name: str, checks: str, port: int) -> None:
    mine = nuclei_list.picked(name, checks, port)
    theirs = scan.picked(scan.listed(name), checks, port)
    assert [(one.path, one.sum, one.id, one.severity, one.requests, one.hops) for one in mine.values()] == [tuple(one)[:6] for one in theirs]
    assert [one.ports for one in mine.values()] == [one.ports for one in theirs]
    assert nuclei_list.list_sum(mine) == scan.list_sum(theirs) and mine and scan.CHECKS == nuclei_list.CHECKS


def test_each_pick_holds_the_one_above_it_and_has_a_sum_of_its_own():
    picks = [nuclei_list.picked("detect", checks) for checks in nuclei_list.CHECKS]
    for wider, narrower in zip(picks, picks[1:], strict=False):
        assert set(narrower) < set(wider)
    assert len({nuclei_list.list_sum(pick) for pick in picks}) == len(picks)
    assert Counter(one.severity for one in picks[-1].values()).keys() == {"critical"}
    for wrong in ("info", "unknown", "", "All"):
        with pytest.raises(ValueError, match="checks is not one of"):
            nuclei_list.picked("detect", wrong)


def test_a_call_may_list_templates_by_their_ids_and_the_image_picks_the_same(scan):
    """What a fresh call of knight verify asks. Failed before: the pick was a word of severity alone."""
    for name in (name for name in profile.NUCLEI_SETS if name != nuclei_list.SERVICES):
        ids = list(nuclei_list.sets()[name])
        for some in (ids[:1], ids[-1:], list(reversed(ids[:3])), ids[:3000]):
            checks = ",".join(some)
            same_pick(scan, name, checks, 3000)
            assert set(nuclei_list.picked(name, checks)) == set(some) and nuclei_list.takes(name, checks) and nuclei_list.by_id(checks)
            # In the list's order, whatever order the call names them in, so one pick has one sum.
            assert list(nuclei_list.picked(name, checks)) == [id_ for id_ in ids if id_ in some]
            assert scan.IDS.fullmatch(checks)
    assert not set(nuclei_list.CHECKS) & set(nuclei_list.every())


def test_a_list_of_ids_longer_than_one_argument_of_the_wire_is_refused_before_anything_runs():
    """Failed before: the whole detect set by its ids, 83,175 characters, passed the profile, and the wire then refused the argument with an error
    no call expects."""
    ids = list(nuclei_list.sets()["detect"])
    n = next(k for k in range(1, len(ids)) if len(",".join(ids[:k + 1])) > wire.MAX_ARG)
    text = ",".join(ids[:n])
    assert nuclei_list.MAX_IDS == wire.MAX_ARG and 3000 < n < len(ids) and nuclei_list.takes("detect", text) and not nuclei_list.takes("detect", f"{text},{ids[n]}")
    prof = profile.load("infra", "nuclei", catalog_profile="detect")
    wire.header(prof.binary, prof.argv({"scheme": "http", "port": 3000, "checks": text}, SLOTS)[1:], 1, [("stdout", 1)])
    with pytest.raises(profile.ProfileError, match="65536 characters at most"):
        prof.argv({"scheme": "http", "port": 3000, "checks": ",".join(ids)}, SLOTS)


def test_ids_the_set_does_not_hold_pick_nothing_in_knight_and_in_the_image(scan):
    web, other = "grafana-detect", next(iter(nuclei_list.sets()["default-logins"]))
    for name, checks in (("detect", "no-such-check"), ("detect", f"{web},no-such-check"), ("detect", f"{web},{web}"), ("detect", other), ("detect", f"{web},"),
                         ("detect", f"{web}, knight-agent-ollama"), ("detect", "all,low"), ("detect", f"all,{web}"), ("services", "ftp-detect")):
        assert not nuclei_list.takes(name, checks), (name, checks)
        with pytest.raises(ValueError, match="nor ids of the set's templates, each once"):
            nuclei_list.picked(name, checks, 21)
        if name != "services":
            with pytest.raises(scan.Refused):
                scan.picked(scan.listed(name), checks, 3000)
    for wrong in (None, 7, ["all"], "critical"):
        assert not nuclei_list.takes("kev-verify", wrong), wrong


def test_the_sum_moves_with_a_templates_bytes_its_id_and_its_place():
    pick = dict(list(nuclei_list.picked("detect", "critical").items())[:3])
    first = next(iter(pick))
    changed = [pick | {first: pick[first]._replace(sum="0" * 64)}, pick | {first: pick[first]._replace(id="x")}, dict(reversed(pick.items())),
               {id_: one for id_, one in pick.items() if id_ != first}]
    assert len({nuclei_list.list_sum(p) for p in (pick, *changed)}) == 5


TWO = "knight-agent-ollama,grafana-detect"
SLOTS = {"resolved_ip": "172.18.0.2", "target": "grafana.lab.test", "limits.requests_per_second_per_target": "50"}


def test_the_command_line_carries_the_sum_of_what_the_call_picked():
    prof = profile.load("infra", "nuclei", catalog_profile="detect")
    for given, checks in (({}, "all"), ({"checks": "high"}, "high"), ({"checks": TWO}, TWO)):
        argv = prof.argv({"scheme": "http", "port": 3000} | given, SLOTS)
        assert argv[argv.index("--checks") + 1] == checks
        assert argv[argv.index("--sum") + 1] == nuclei_list.list_sum(nuclei_list.picked("detect", checks))
    # Neither a slot of the caller's nor an input can put another sum there.
    argv = prof.argv({"scheme": "http", "port": 3000}, SLOTS | {"nuclei.list": "0" * 64})
    assert argv[argv.index("--sum") + 1] == nuclei_list.list_sum(nuclei_list.picked("detect", "all"))
    for wrong in ("info", "grafana-detect,lab-canary-5d1c", "grafana-detect,grafana-detect", "", None):
        with pytest.raises(profile.ProfileError, match="or ids of checks the set holds, each once") as refused:
            prof.argv({"scheme": "http", "port": 3000, "checks": wrong}, SLOTS)
        # Any text a caller wrote could stand there, so none of it is quoted.
        assert "lab-canary" not in str(refused.value)


@pytest.mark.parametrize(("change", "words"), [
    (lambda d: d["argv_by_profile"]["http"].remove("--sum"), "names --sum once"),
    (lambda d: d["argv_by_profile"]["https"].extend(["--sum", "{nuclei.list}"]), "names --sum once"),
    (lambda d: d["argv_by_profile"]["http"].__setitem__(d["argv_by_profile"]["http"].index("{inputs.checks}"), "all"), "names --checks once"),
    (lambda d: d["inputs"]["checks"]["values"].remove("critical"), "profile is of type nuclei_checks with"),
    (lambda d: d["inputs"]["checks"].update(default="high"), "profile is of type nuclei_checks with"),
    (lambda d: d["inputs"]["checks"].update(type="enum"), "profile is of type nuclei_checks with"),
])
def test_a_nuclei_profile_that_hides_what_it_picks_is_refused(change, words):
    data = yaml.safe_load((ROOT / "profiles/infra/nuclei.detect.yaml").read_text(encoding="utf-8"))
    change(data)
    with pytest.raises(profile.ProfileError, match=words):
        profile._validate_nuclei(data, "infra", "nuclei")


def test_the_matchers_name_a_line_gives_reaches_the_record_through_the_wrapper(scan):
    """One template knows thousands of themes, so without the matcher's name a record says that a theme is there and never which."""
    known = nuclei_list.every()["wordpress-theme-detect"]
    line = {"template-id": "wordpress-theme-detect", "type": "http", "matcher-status": True, "matcher-name": min(known.names), "matched-at": "http://a.test:80/",
            "info": {"severity": known.severity, "classification": {"cve-id": None, "cwe-id": list(known.cwe) or None}}}
    (record,) = parse.nuclei_jsonl_v1(scan.withheld(json.dumps(line)).encode() + b"\n")
    assert record["matcher"] == min(known.names)
    # A name the list does not know is no template's word, so it stops at the parser.
    (record,) = parse.nuclei_jsonl_v1(scan.withheld(json.dumps(line | {"matcher-name": "said-by-the-target"})).encode() + b"\n")
    assert record["matcher"] is None


SECRET_PAGES = ("CVE-2017-8229", "axiom-digitalocean-key-exposure", "vscode-sftp", "infinitt-pacs-info-disclosure", "unauthenticated-mongo-express", "CVE-2026-27944",
                "nacos-info-leak", "CVE-2021-45232", "CVE-2020-36723", "CVE-2022-1054", "zhiyuan-oa-info-leak", "CVE-2018-0127", "CVE-2020-2733", "collibra-properties",
                "elasticsearch", "springboot-httptrace")


def test_the_unsigned_set_holds_no_template_that_brings_home_a_secret_or_data_of_people():
    assert not set(SECRET_PAGES) & set(nuclei_list.sets()["detect"])
