"""scripts/check_repo.py requires a valid list of MITRE ATT&CK technique ids on every profile.

`check_attack_ids` fails, with one error naming the file, on a tracked profile
whose `attack` key is missing, is not a list of 1 to 16 strings, holds an id
that is not a technique or sub-technique id such as T1046 or T1595.002, or
names one id twice. The profile loader takes a profile with no `attack` key,
so this check is what holds every shipped profile to it.
"""

import importlib.util
import shutil
from pathlib import Path

import gitrepo
import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
NMAP = "profiles/scout/nmap.yaml"


def load():
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def errors_of(mod) -> list[str]:
    errors: list[str] = []
    mod.check_attack_ids(errors)
    return errors


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """A tracked copy of the shipped profiles; `plant(attack)` rewrites nmap's `attack` key, or drops it for MISSING."""
    mod = load()
    shutil.copytree(REPO / "profiles", tmp_path / "profiles")
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")
    monkeypatch.setattr(mod, "ROOT", tmp_path)

    def plant(attack):
        path = tmp_path / NMAP
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        data.pop("attack")
        if attack is not MISSING:
            data["attack"] = attack
        path.write_text(yaml.safe_dump(data), encoding="utf-8")
        gitrepo.stage(tmp_path, NMAP)
        return errors_of(mod)

    plant.mod = mod
    return plant


MISSING = object()


def test_the_checker_names_a_profile_with_no_attack_ids(tree):
    assert errors_of(tree.mod) == []
    assert tree(MISSING) == [f"profiles: {NMAP} names no attack ids; list the MITRE ATT&CK technique ids its tool tries under attack"]


@pytest.mark.parametrize("attack", [[], None, "T1046", {"T1046": 1}, [f"T{1000 + n}" for n in range(17)]],
                         ids=["empty", "null", "a_string", "a_mapping", "seventeen"])
def test_the_checker_names_a_profile_with_an_empty_list(tree, attack):
    assert tree(attack) == [f"profiles: {NMAP} attack must be a list of 1 to 16 technique ids"]


@pytest.mark.parametrize("bad", ["t1046", "T104", "T10466", "T1046.1", "T1046.0021", "T1046.", "TA0043", " T1046", "T1046\n", 1046, None])
def test_the_checker_names_a_profile_with_a_malformed_id(tree, bad):
    errors = tree(["T1046", bad])
    assert errors == [f"profiles: {NMAP} attack holds {bad!r}, which is not a technique id such as T1046 or T1595.002"]


def test_the_checker_names_a_profile_with_a_duplicate(tree):
    assert tree(["T1046", "T1595.001", "T1046"]) == [f"profiles: {NMAP} attack names T1046 twice"]


def test_the_shipped_profiles_pass():
    mod = load()
    assert errors_of(mod) == []
    # Ten profiles, each held to the rule: none is skipped for a shape the checker does not read.
    assert len(mod.under(mod.ROOT / "profiles", "*/*.yaml")) == 10


def test_the_checker_and_the_loader_hold_one_pattern_and_one_cap():
    # scripts/check_repo.py cannot import knight.profile, whose imports need packages the repo-checks job does not
    # install, so it keeps its own copy; this holds the two equal.
    from knight import profile

    mod = load()
    assert (mod.ATTACK_ID.pattern, mod.ATTACK_ID.flags) == (profile.ATTACK_ID.pattern, profile.ATTACK_ID.flags)
    assert mod.MAX_ATTACK_IDS == profile.MAX_ATTACK_IDS == 16
