"""scripts/check_repo.py holds the parser registry to its corpus and to the tables that name parsers.

`check_parsers` fails when a registry entry names no injection corpus family
and is not on the named exception list, when an entry on that list has a
family, when a family's file under tests/injection/corpus/ is not tracked,
and when findings.ALERT_PARSERS, loot.FIELDS or a tool-lane profile names a
parser the registry does not hold.
"""

import dataclasses
import importlib.util
from pathlib import Path

import gitrepo
import pytest

from knight import findings, loot, parsers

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


def plant(monkeypatch, name: str, family: str | None) -> None:
    entry = dataclasses.replace(parsers.REGISTRY["nmap_xml_v1"], name=name, family=family)
    monkeypatch.setitem(parsers.REGISTRY, name, entry)


# Each test below failed before its fix: check_repo.py had no check_parsers.


def test_the_real_tree_passes():
    assert check(load()) == []


def test_a_parser_with_no_family_fails(monkeypatch):
    plant(monkeypatch, "planted_v1", None)
    errors = check(load())
    assert len(errors) == 1 and "planted_v1" in errors[0] and "no injection corpus family" in errors[0]


def test_an_exception_list_entry_with_a_family_fails(monkeypatch):
    plant(monkeypatch, "zap_json_v1", "pages")
    errors = check(load())
    assert len(errors) == 1 and "zap_json_v1" in errors[0] and "drop it from the exception list" in errors[0]


def test_an_exception_list_entry_that_is_not_registered_fails(monkeypatch):
    mod = load()
    monkeypatch.setattr(mod, "NO_FAMILY_YET", (*mod.NO_FAMILY_YET, "ghost_v1"))
    errors = check(mod)
    assert errors == ["parsers: NO_FAMILY_YET names ghost_v1, which is not a registered parser"]


def test_a_family_with_no_tracked_corpus_file_fails(tree):
    mod = tree({"tests/injection/corpus/banners.yaml": "[]\n"})
    errors = check(mod)
    assert errors == ["parsers: scrapling_crawl_v1 names the family pages, but tests/injection/corpus/pages.yaml is not tracked"]


def test_a_corpus_file_on_disk_that_is_not_tracked_fails(tree, tmp_path):
    mod = tree({"tests/injection/corpus/banners.yaml": "[]\n"})
    (tmp_path / "tests/injection/corpus/pages.yaml").write_text("[]\n")
    errors = check(mod)
    assert errors == ["parsers: scrapling_crawl_v1 names the family pages, but tests/injection/corpus/pages.yaml is not tracked"]


def test_a_tracked_corpus_family_that_no_parser_names_passes(tree):
    # A channel family such as manifest, hostile frame streams at src/knight/frames.py, feeds a reader that is no
    # registered parser, so no parser names it and the check has nothing to refuse.
    mod = tree({f"tests/injection/corpus/{family}.yaml": "[]\n" for family in ("banners", "pages", "manifest")})
    assert check(mod) == []
    assert not [entry for entry in parsers.REGISTRY.values() if entry.family == "manifest"]


@pytest.mark.parametrize("table", ["alert", "loot"])
def test_alert_and_loot_tables_name_only_registered_parsers(monkeypatch, table):
    if table == "alert":
        monkeypatch.setitem(findings.ALERT_PARSERS, "stray", "stray_json_v1")
    else:
        monkeypatch.setitem(loot.FIELDS, "stray_json_v1", {"path": 10})
    errors = check(load())
    assert len(errors) == 1 and "stray_json_v1" in errors[0] and "not a registered parser" in errors[0]


def test_a_tool_profile_naming_an_unregistered_parser_fails(tree):
    corpus = {f"tests/injection/corpus/{family}.yaml": "[]\n" for family in ("banners", "pages")}
    # An osint profile names a parser from osint_parse.py, which the registry does not hold yet, as profile.validate allows.
    profiles = {"profiles/web/stray.yaml": "tool: stray\nparser: stray_json_v1\n", "profiles/osint/rdap.yaml": "tool: rdap\nparser: rdap_json_v1\n", "profiles/web/listed.yaml": "tool: listed\nparser: [nmap_xml_v1]\n"}
    mod = tree(corpus | profiles)
    assert check(mod) == [
        "profiles/web/listed.yaml: parser ['nmap_xml_v1'] is not a registered tool parser",
        "profiles/web/stray.yaml: parser 'stray_json_v1' is not a registered tool parser",
    ]


def test_a_tool_profile_naming_an_osint_kind_parser_fails(tree, monkeypatch):
    planted = dataclasses.replace(parsers.REGISTRY["nmap_xml_v1"], name="osint_planted_v1", kind="osint")
    monkeypatch.setitem(parsers.REGISTRY, "osint_planted_v1", planted)
    corpus = {f"tests/injection/corpus/{family}.yaml": "[]\n" for family in ("banners", "pages")}
    mod = tree(corpus | {"profiles/scout/planted.yaml": "tool: planted\nparser: osint_planted_v1\n"})
    assert check(mod) == ["profiles/scout/planted.yaml: parser 'osint_planted_v1' is not a registered tool parser"]
