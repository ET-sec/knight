"""scripts/check_repo.py holds the parser registry to its corpus and to the tables that name parsers.

`check_parsers` fails when a registry entry names no injection corpus family,
when a family's file under tests/injection/corpus/ is not tracked,
when findings.ALERT_PARSERS or loot.FIELDS names a parser that is not a
registered tool parser, when a profile names a parser that is not a registered one of
its lane's kind: osint for profiles/osint/, tool for every other lane, and when a tool
parser's record field is in neither or both of run.ROUTED_FIELDS and run.REFUSED_FIELDS,
or either table names a field no tool parser has, and when a profile names a tool parser
whose record field is not in run.ROUTED_FIELDS. A profile in any lane naming a sensor
parser fails in the words profile.validate uses.
"""

import dataclasses
import importlib.util
from pathlib import Path

import gitrepo
import pytest

from knight import findings, loot, parsers, run

REPO = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def check(mod) -> list[str]:
    errors: list[str] = []
    mod.check_parsers(errors)
    return errors


@pytest.fixture
def tree(tmp_path, monkeypatch):
    mod = load()
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    gitrepo.init(tmp_path)

    def write(files: dict[str, str]):
        for name, text in files.items():
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text(text)
            gitrepo.stage(tmp_path, name)
        return mod

    return write


# A tracked corpus file for every family the registry names, read from the registry, so a tree test holds as each
# commit gives a parser its family.
ENTRIES = parsers.REGISTRY.values()
FAMILIES = sorted({entry.family for entry in ENTRIES if entry.family is not None})
CORPUS = {f"tests/injection/corpus/{f}.yaml": "[]\n" for f in FAMILIES}
# Every family's file but the one for pages.
NO_PAGES = {name: text for name, text in CORPUS.items() if "/pages." not in name}


def plant(monkeypatch, name: str, family: str | None) -> None:
    entry = dataclasses.replace(parsers.REGISTRY["nmap_xml_v1"], name=name, family=family)
    monkeypatch.setitem(parsers.REGISTRY, name, entry)


# Each test below failed before its fix: check_repo.py had no check_parsers.


def test_the_real_tree_passes():
    assert check(load()) == []


# Failed before its fix: check_repo.py still held the exception list NO_FAMILY_YET.
def test_the_exception_list_is_gone_and_a_parser_with_no_family_always_fails(
    monkeypatch,
):
    mod = load()
    assert not hasattr(mod, "NO_FAMILY_YET")
    plant(monkeypatch, "planted_v1", None)
    assert check(mod) == ["parsers: planted_v1 names no injection corpus family"]


def test_a_family_with_no_tracked_corpus_file_fails(tree):
    mod = tree(NO_PAGES)
    errors = check(mod)
    assert errors == ["parsers: scrapling_crawl_v1 names the family pages, but tests/injection/corpus/pages.yaml is not tracked"]


def test_a_corpus_file_on_disk_that_is_not_tracked_fails(tree, tmp_path):
    mod = tree(NO_PAGES)
    (tmp_path / "tests/injection/corpus/pages.yaml").write_text("[]\n")
    errors = check(mod)
    assert errors == ["parsers: scrapling_crawl_v1 names the family pages, but tests/injection/corpus/pages.yaml is not tracked"]


def test_a_tracked_corpus_family_that_no_parser_names_passes(tree):
    # A channel family such as manifest, hostile frame streams at src/knight/frames.py, feeds a reader that is no
    # registered parser, so no parser names it and the check has nothing to refuse.
    mod = tree(CORPUS | {"tests/injection/corpus/manifest.yaml": "[]\n"})
    assert check(mod) == []
    assert not [entry for entry in parsers.REGISTRY.values() if entry.family == "manifest"]


@pytest.mark.parametrize("table", ["alert", "loot"])
def test_alert_and_loot_tables_name_only_registered_parsers(monkeypatch, table):
    if table == "alert":
        monkeypatch.setitem(findings.ALERT_PARSERS, "stray", "stray_json_v1")
    else:
        monkeypatch.setitem(loot.FIELDS, "stray_json_v1", {"path": 10})
    errors = check(load())
    assert len(errors) == 1 and "stray_json_v1" in errors[0] and "not a registered tool parser" in errors[0]


# Failed before its fix: with the open source intelligence (OSINT) parsers in the registry, a name in
# it was no longer a tool parser's, and these two tables were checked only for the name.
def test_alert_and_loot_tables_refuse_an_osint_parser(monkeypatch):
    monkeypatch.setitem(findings.ALERT_PARSERS, "zap", "crtsh_json_v1")
    monkeypatch.setitem(loot.FIELDS, "rdap_json_v1", {"path": 10})
    assert check(load()) == [
        "src/knight/findings.py: ALERT_PARSERS maps zap to crtsh_json_v1, which is not a registered tool parser",
        "src/knight/loot.py: FIELDS names rdap_json_v1, which is not a registered tool parser",
    ]


def test_a_tool_profile_naming_an_unregistered_parser_fails(tree):
    # An osint profile naming a registered osint parser passes.
    profiles = {"profiles/web/stray.yaml": "tool: stray\nparser: stray_json_v1\n", "profiles/osint/rdap.yaml": "tool: rdap\nparser: rdap_json_v1\n", "profiles/web/listed.yaml": "tool: listed\nparser: [nmap_xml_v1]\n"}
    mod = tree(CORPUS | profiles)
    assert check(mod) == [
        "profiles/web/listed.yaml: parser ['nmap_xml_v1'] is not a registered tool parser",
        "profiles/web/stray.yaml: parser 'stray_json_v1' is not a registered tool parser",
    ]


def test_a_tool_profile_naming_an_osint_kind_parser_fails(tree, monkeypatch):
    planted = dataclasses.replace(parsers.REGISTRY["nmap_xml_v1"], name="osint_planted_v1", kind="osint")
    monkeypatch.setitem(parsers.REGISTRY, "osint_planted_v1", planted)
    profile = "tool: planted\nparser: osint_planted_v1\n"
    mod = tree(CORPUS | {"profiles/scout/planted.yaml": profile})
    assert check(mod) == ["profiles/scout/planted.yaml: parser 'osint_planted_v1' is not a registered tool parser"]


# --- The osint lane's profiles are checked too ------------------
# Each test below failed before its fix: check_parsers skipped every profile under profiles/osint/.


def test_an_osint_profile_naming_an_unregistered_parser_fails(tree):
    profiles = {
        "profiles/osint/stray.yaml": "tool: stray\nparser: stray_json_v1\n",
        "profiles/osint/typo.yaml": "tool: typo\nparser: crtsh_json_vq\n",
        "profiles/osint/crtsh.yaml": "tool: crtsh\nparser: crtsh_json_v1\n",
    }
    mod = tree(CORPUS | profiles)
    assert check(mod) == [
        "profiles/osint/stray.yaml: parser 'stray_json_v1' is not a registered osint parser",
        "profiles/osint/typo.yaml: parser 'crtsh_json_vq' is not a registered osint parser",
    ]


def test_a_profile_naming_a_parser_of_the_other_kind_fails(tree):
    profiles = {
        "profiles/scout/planted.yaml": "tool: planted\nparser: crtsh_json_v1\n",
        "profiles/osint/planted.yaml": "tool: planted\nparser: nmap_xml_v1\n",
    }
    mod = tree(CORPUS | profiles)
    assert check(mod) == [
        "profiles/osint/planted.yaml: parser 'nmap_xml_v1' is not a registered osint parser",
        "profiles/scout/planted.yaml: parser 'crtsh_json_v1' is not a registered tool parser",
    ]


# Failed before its fix: falco_json_v1 had kind tool, so a tracked
# profile outside profiles/osint/ could name it, and one under it was refused in other words than profile.validate's.
def test_a_tracked_profile_naming_the_sensor_parser_fails_in_any_lane(tree):
    profiles = {f"profiles/{lane}/planted.yaml": "tool: planted\nparser: falco_json_v1\n" for lane in ("osint", "scout", "web")}
    mod = tree(CORPUS | profiles)
    said = "its parser is a sensor parser, which reads a sensor's output, and no tool profile may name one"
    assert check(mod) == [f"profiles/{lane}/planted.yaml: {said}" for lane in ("osint", "scout", "web")]


# Each test below failed before its fix: check_parsers read no parser from the catalog's osint maps.

OSINT_PROFILES = {
    f"profiles/osint/{tool}.yaml": f"tool: {tool}\nparser: {name}\n"
    for tool, name in (
        ("crtsh", "crtsh_json_v1"),
        ("rdap", "rdap_json_v1"),
        ("censys", "censys_host_v1"),
    )
}


def catalog(**parser) -> str:
    """A catalog whose osint sources name the parsers given, by source."""
    tools = (
        f"    {tool}:\n      lanes: [osint]\n      osint:\n        parser: {name}\n"
        for tool, name in parser.items()
    )
    return "catalog:\n  tools:\n" + "".join(tools)


def test_a_catalog_parser_that_is_unregistered_or_not_osint_fails(tree):
    files = {
        "catalog/tools.yaml": catalog(
            crtsh="crtsh_json_vq", rdap="nmap_xml_v1", censys=3
        )
    }
    mod = tree(CORPUS | OSINT_PROFILES | files)
    assert check(mod) == [
        "catalog: crtsh osint parser 'crtsh_json_vq' is not a registered osint parser",
        "catalog: rdap osint parser 'nmap_xml_v1' is not a registered osint parser",
        "catalog: censys osint parser 3 is not a registered osint parser",
    ]


def test_a_catalog_parser_that_disagrees_with_its_profile_fails(tree):
    files = {
        "catalog/tools.yaml": catalog(
            crtsh="rdap_json_v1", rdap="rdap_json_v1", shodan="shodan_host_v1"
        )
    }
    mod = tree(CORPUS | OSINT_PROFILES | files)
    assert check(mod) == [
        "catalog: crtsh osint parser 'rdap_json_v1' is not the one profiles/osint/crtsh.yaml names, 'crtsh_json_v1'",
        "catalog: shodan osint parser 'shodan_host_v1' is not the one profiles/osint/shodan.yaml names, None",
    ]


# --- M5 prep: every tool parser's record field is routed or refused ----------------------
# Each test below failed before its fix: check_parsers read neither table in src/knight/run.py, so a tool parser could
# name a field no branch of execute's parse routes and only the call would find it.


def test_a_tool_parser_whose_record_field_is_neither_routed_nor_refused_fails(monkeypatch):
    planted = dataclasses.replace(parsers.REGISTRY["nmap_xml_v1"], name="planted_v1", record_field="ledger")
    monkeypatch.setitem(parsers.REGISTRY, "planted_v1", planted)
    # The OSINT parsers' field, facts, is in neither table and passes: osint.py reads those records, never this branch.
    assert check(load()) == [
        "parsers: planted_v1 has the record field ledger, which src/knight/run.py names in neither ROUTED_FIELDS nor REFUSED_FIELDS"
    ]


def test_a_field_in_both_tables_fails(monkeypatch):
    monkeypatch.setattr(run, "REFUSED_FIELDS", (*run.REFUSED_FIELDS, "assets"))
    assert check(load()) == ["src/knight/run.py: assets is in both ROUTED_FIELDS and REFUSED_FIELDS"]


def test_a_table_that_names_a_field_no_tool_parser_uses_fails(monkeypatch):
    # facts is a field only OSINT parsers have, so it counts as unused here too.
    monkeypatch.setattr(run, "ROUTED_FIELDS", (*run.ROUTED_FIELDS, "ledger"))
    monkeypatch.setattr(run, "REFUSED_FIELDS", (*run.REFUSED_FIELDS, "facts"))
    assert check(load()) == [
        "src/knight/run.py: ROUTED_FIELDS names ledger, which is no registered tool parser's record field",
        "src/knight/run.py: REFUSED_FIELDS names facts, which is no registered tool parser's record field",
    ]


# --- no profile or catalog entry names a parser whose record field has no branch -------------
# Failed before its fix: check_parsers passed a profile naming the HTTP Archive (HAR) parser, whose field run.py
# refuses, so the call would have run the tool and then been refused. The rule reads ROUTED_FIELDS, which tests/test_run.py
# test_every_routed_field_has_a_branch_of_its_own holds to execute's real branches; tests/test_run.py
# test_no_shipped_profile_or_catalog_entry_names_a_parser_whose_field_has_no_branch holds the same rule by those branches.


def test_a_profile_or_catalog_entry_naming_a_parser_whose_field_has_no_branch_fails(tree):
    profiles = {
        "profiles/web/browser.yaml": "tool: browser\nparser: playwright_har_v1\n",
        "profiles/web/zap.websocket.yaml": "tool: zap\nparser: zap_websocket_v1\n",
        "profiles/scout/nmap.yaml": "tool: nmap\nparser: nmap_xml_v1\n",
    }
    # The catalog names a parser only in an osint source's map, so one naming a tool parser is refused by kind.
    files = {"catalog/tools.yaml": catalog(browser="playwright_har_v1")}
    mod = tree(CORPUS | profiles | files)
    # run.py routes the HAR parser's exchanges, so its profile passes as nmap's does.
    assert check(mod) == [
        "catalog: browser osint parser 'playwright_har_v1' is not a registered osint parser",
        "profiles/web/zap.websocket.yaml: parser 'zap_websocket_v1' has the record field frames, which no branch of "
        "src/knight/run.py routes (ROUTED_FIELDS)",
    ]


# --- A disguised parser reads only a profile the catalog marks disguised --------------------------
# Each test below failed before the fix: check_repo.py had no check_disguised_parsers and parsers.py no
# DISGUISED_PARSERS.

STEALTH_ROW = {"stealth": {"disguised_profiles": ["crawl"]}, "playwright": {"browser_profiles": ["browse"]}}


def disguised(tree, files: dict[str, str], tools=None) -> list[str]:
    mod = tree(files)
    errors: list[str] = []
    mod.check_disguised_parsers(errors, parsers.DISGUISED_PARSERS, STEALTH_ROW if tools is None else tools)
    return errors


def test_the_disguised_parsers_are_the_stealth_crawls_alone():
    assert parsers.DISGUISED_PARSERS == ("stealth_crawl_v1",)
    assert all(parsers.REGISTRY[name].kind == "tool" for name in parsers.DISGUISED_PARSERS)


def test_a_marked_profile_naming_the_disguised_parser_passes(tree):
    files = {"profiles/web/stealth.crawl.yaml": "tool: stealth\ncatalog_profile: crawl\nparser: stealth_crawl_v1\n"}
    assert disguised(tree, files) == []


def test_a_profile_the_catalog_does_not_mark_may_not_name_the_disguised_parser(tree):
    files = {"profiles/web/playwright.browse.yaml": "tool: playwright\ncatalog_profile: browse\nparser: stealth_crawl_v1\n"}
    assert disguised(tree, files) == [
        "profiles/web/playwright.browse.yaml: parser 'stealth_crawl_v1' writes every record disguised, so it reads only a "
        "profile the catalog lists under its tool's disguised_profiles"]
    # A tool the catalog does not hold, or a mark of the wrong shape, marks nothing either.
    files = {"profiles/web/stray.crawl.yaml": "tool: stray\ncatalog_profile: crawl\nparser: stealth_crawl_v1\n"}
    errors = disguised(tree, files, {"stray": {"disguised_profiles": "crawl"}})
    assert [e.split(":", 1)[0] for e in errors] == ["profiles/web/playwright.browse.yaml", "profiles/web/stray.crawl.yaml"]


def test_a_marked_profile_must_name_a_disguised_parser(tree):
    files = {"profiles/web/stealth.crawl.yaml": "tool: stealth\ncatalog_profile: crawl\nparser: playwright_har_v1\n"}
    assert disguised(tree, files) == [
        "profiles/web/stealth.crawl.yaml: the catalog lists this profile under its tool's disguised_profiles, so its parser "
        "is one that writes every record disguised (stealth_crawl_v1)"]


def test_check_parsers_runs_the_disguised_check(monkeypatch):
    mod = load()
    seen = []
    monkeypatch.setattr(mod, "check_disguised_parsers", lambda errors, names, tools: seen.append((names, sorted(tools))))
    assert check(mod) == []
    assert seen and seen[0][0] == ("stealth_crawl_v1",) and "stealth" in seen[0][1]


# M7 2.5's arm: the run loop files a binary's record for a call on an artifact alone, and lane re holds every such call.
# Failed before the arm: any lane's profile could name any routed parser.
def test_a_binarys_parser_belongs_to_lane_re_and_a_targets_parser_does_not(tree):
    profiles = {
        "profiles/re/ok.yaml": "tool: ok\nparser: re_identify_v1\n",
        "profiles/re/scan.yaml": "tool: scan\nparser: nmap_xml_v1\n",
        "profiles/web/identify.yaml": "tool: identify\nparser: re_identify_v1\n",
        "profiles/scout/nmap.yaml": "tool: nmap\nparser: nmap_xml_v1\n",
    }
    assert check(tree(CORPUS | profiles)) == [
        "profiles/re/scan.yaml: parser 'nmap_xml_v1' has the record field assets, which src/knight/run.py files for a call on a target alone (ARTIFACT_FIELDS)",
        "profiles/web/identify.yaml: parser 're_identify_v1' has the record field re_identities, which src/knight/run.py files for a call on an artifact alone (ARTIFACT_FIELDS)",
    ]
