"""scripts/check_repo.py requires a valid list of technique ids on every profile, by the lane of its folder.

Outside the ai and mcp lanes, `check_attack_ids` fails, with one error naming the
file, on a tracked profile whose `attack` key is missing, is not a list of 1 to
16 strings, holds an id that is not a technique or sub-technique id such as
T1046 or T1595.002, or names one id twice, and on one that names an `atlas`
list at all. An ai or mcp profile names a valid `attack` list, a valid `atlas`
list of MITRE ATLAS ids, or both, and is failed with neither. The profile loader
takes a profile with neither list, so this check is what holds every shipped
profile to the rule.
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
    plant.root = tmp_path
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


# An analyze profile reads what was already run (caldera-import's, the client's own
# Caldera operation) and tries no technique, so it may leave `attack` out; one that names a list is still held to its
# shape, and another class leaving it out is still refused, as is another analyze profile no one named. Failed before
# the commit: every profile outside the ai and mcp lanes needed the list.
CALDERA = "profiles/emulate/caldera-import.import.yaml"


def test_an_analyze_profile_may_name_no_attack_ids_and_one_that_names_some_is_held_to_their_shape(tree):
    assert "attack" not in yaml.safe_load((tree.root / CALDERA).read_text(encoding="utf-8"))
    assert errors_of(tree.mod) == []
    for attack, why in (([], "attack must be a list of 1 to 16 technique ids"), (["t1046"], "attack holds 't1046', which is not a technique id such as T1046 or T1595.002")):
        path = tree.root / CALDERA
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        path.write_text(yaml.safe_dump({**data, "attack": attack}), encoding="utf-8")
        gitrepo.stage(tree.root, CALDERA)
        assert errors_of(tree.mod) == [f"profiles: {CALDERA} {why}"]
    data["class"] = "exploit"
    data.pop("attack")
    (tree.root / CALDERA).write_text(yaml.safe_dump(data), encoding="utf-8")
    gitrepo.stage(tree.root, CALDERA)
    assert errors_of(tree.mod) == [f"profiles: {CALDERA} names no attack ids; list the MITRE ATT&CK technique ids its tool tries under attack"]
    # Back to analyze, and a copy at another path, of the same class, is refused: the exemption is the named file's.
    (tree.root / CALDERA).write_text(yaml.safe_dump({**data, "class": "analyze"}), encoding="utf-8")
    gitrepo.stage(tree.root, CALDERA)
    other = "profiles/emulate/caldera-import.other.yaml"
    (tree.root / other).write_text(yaml.safe_dump({**data, "class": "analyze"}), encoding="utf-8")
    gitrepo.stage(tree.root, other)
    assert tree.mod.NO_ATTACK_PROFILES == ("profiles/cloud-audit/github-org.repositories.yaml", "profiles/cloud-audit/github-org.settings.yaml", CALDERA)
    assert errors_of(tree.mod) == [f"profiles: {other} names no attack ids; list the MITRE ATT&CK technique ids its tool tries under attack"]


def test_the_shipped_profiles_pass():
    mod = load()
    assert errors_of(mod) == []
    # Sixty-seven profiles, each held to the rule: none is skipped for a shape the checker does not read. The ai and
    # mcp lanes' sixteen (garak's fixed-probes and harmful-content, Snyk Agent Scan, mcp-fuzz's authorization,
    # definitions, protocol, audience and origin, mcp-call's call and call_token, canary-plant's plant and remove, and
    # PyRIT's red_teaming, crescendo, pair and suggest) name ATLAS ids under atlas, which the checker reads as well.
    # The agent probe's is a scout profile with ATT&CK ids; zap.active and replay.active
    # are the web lane's exploit profiles, replay.send the replay that changes state, replay.race its burst,
    # zap.api ZAP's API scan, and playwright.browse the browser job. The sign-in profile, its swap and its
    # upgrade name replay's ATT&CK id, and the proposed confirm bearer attempt names T1550.001, and the static API map
    # profile the crawl's. The smugglex scan and the Web Cache Vulnerability Scanner scan are
    # the web lane's staging-only exploit profiles, each naming T1190. The seeded read names
    # replay's, as the swap does. jwt_tool's live profile is the identity lane's first, and names T1550.001.
    # invoke-atomic's run is the emulate lane's, and names T1082, the technique of the
    # one test its image held then. caldera-import's import is the emulate lane's analyze
    # profile, which reads what was already run, tries no technique and names no id, as the rule lets an analyze profile.
    # nuclei's five are the infra lane's: detect names T1595.002, services T1046, default-logins
    # T1078.001, file-read and kev-verify T1190. jwt_tool's live is the identity lane's, and its offline
    # profile names T1110.002. The capture lane's two profiles, tshark's capture
    # and Zeek's parse of the recording, name T1040, network sniffing, and
    # the browser API map profile, the disguised crawl, the signed-in workflow map and its variant name the crawl's technique, the last two
    # T1078.001 as well, the swap's list what the swap names, and the parameter finder T1595.003, a scan with a word list. subfinder's and S3Scanner's name T1596,
    # and dnsx's T1590.002, a victim's names in the DNS. The github-org settings
    # profile is the cloud-audit lane's first: it is of the analyze class, reads settings and names no id.
    # Its repositories profile reads what protects each default branch and names none either. Knight's
    # reader of a collected Windows directory and its sign-in walk (4.6), which names T1528, are
    # the identity lane's. kubescape is the cluster-audit lane's one, and reads a recorded file. re-identify's identify, Ghidra's export and REA's static
    # and unpack are the profiles of lane re, which read a file and name no technique.
    # nmap's look scripts are three scout scans, and the profile that tries the Windows guest account is a fourth and names T1078.001.
    assert len(mod.under(mod.ROOT / "profiles", "*/*.yaml")) == 81


def test_the_checker_and_the_loader_hold_one_pattern_and_one_cap():
    # scripts/check_repo.py cannot import knight.profile, whose imports need packages the repo-checks job does not
    # install, so it keeps its own copy; this holds the two equal.
    from knight import profile

    mod = load()
    assert (mod.ATTACK_ID.pattern, mod.ATTACK_ID.flags) == (profile.ATTACK_ID.pattern, profile.ATTACK_ID.flags)
    assert mod.MAX_ATTACK_IDS == profile.MAX_ATTACK_IDS == 16


# --- MITRE ATLAS ids: an ai or mcp profile names ATT&CK ids or ATLAS ids; every other lane ATT&CK ids --------
# The tests below failed before their fix: check_attack_ids read no `atlas` key and held every lane to `attack` alone,
# so a scout profile could carry ATLAS ids and an ai profile with ATLAS ids alone was refused (the lane rule).
# The folder a profile sits in is the lane it loads under. The atlas refusals quote nothing from the list.
NONE_AI = "names no technique ids; list the MITRE ATT&CK ids its tool tries under attack, or its MITRE ATLAS ids under atlas"
ATLAS_LANE = "names atlas ids, which only an ai or mcp profile may carry; list its MITRE ATT&CK ids under attack"
ATLAS_SHAPE = "atlas must be a list of 1 to 16 ATLAS technique ids"
ATLAS_BAD = "atlas holds an id that is not an ATLAS technique id such as AML.T0051 or AML.T0051.001"
ATLAS_TWICE = "atlas names one id twice"


def put(tree, lane: str, keep_attack: bool = True, key_lane: str | None = None, **extra) -> tuple[str, list[str]]:
    """nmap's shipped profile written as profiles/<lane>/nmap.yaml, its lane key `key_lane` (the folder's lane when
    None), with `extra` keys; the checker's errors for the tree."""
    data = yaml.safe_load((tree.root / NMAP).read_text(encoding="utf-8"))
    if not keep_attack:
        data.pop("attack")
    data.update(lane=key_lane or lane, **extra)
    rel = f"profiles/{lane}/nmap.yaml"
    (tree.root / rel).parent.mkdir(parents=True, exist_ok=True)
    (tree.root / rel).write_text(yaml.safe_dump(data), encoding="utf-8")
    gitrepo.stage(tree.root, rel)
    return rel, errors_of(tree.mod)


def test_a_scout_profile_that_names_atlas_ids_is_refused(tree):
    rel, errors = put(tree, "scout", atlas=["AML.T0051.001"])
    assert errors == [f"profiles: {rel} {ATLAS_LANE}"]
    # With its attack list gone too, both rules speak: ATT&CK ids are still required outside ai and mcp.
    rel, errors = put(tree, "scout", keep_attack=False, atlas=["AML.T0051.001"])
    assert errors == [f"profiles: {rel} {ATLAS_LANE}",
                      f"profiles: {rel} names no attack ids; list the MITRE ATT&CK technique ids its tool tries under attack"]


def test_an_ai_profile_file_in_the_scout_folder_is_held_to_the_scout_rule(tree):
    # An ai profile with ATLAS ids alone, its own lane key still ai, copied into profiles/scout/: the checker judges it
    # by the folder it sits in, the lane it loads under, never by the lane key the file names (finding A:
    # this test planted a scout-keyed file before, so a checker that trusted the file's key passed it).
    rel, errors = put(tree, "scout", keep_attack=False, key_lane="ai", atlas=["AML.T0051.001"])
    assert yaml.safe_load((tree.root / rel).read_text(encoding="utf-8"))["lane"] == "ai"
    assert errors == [f"profiles: {rel} {ATLAS_LANE}",
                      f"profiles: {rel} names no attack ids; list the MITRE ATT&CK technique ids its tool tries under attack"]


@pytest.mark.parametrize("atlas", [[], None], ids=["empty", "null"])
def test_a_scout_profile_with_an_empty_or_null_atlas_key_is_refused(tree, atlas):
    # The loader refuses any `atlas` key outside ai and mcp, whatever it holds, and so does the checker (finding D).
    rel, errors = put(tree, "scout", atlas=atlas)
    assert errors == [f"profiles: {rel} {ATLAS_LANE}"]


def test_an_ai_profile_with_sixteen_atlas_ids_passes(tree):
    full = [f"AML.T{1000 + n}" for n in range(15)] + ["AML.T0051.001"]
    assert put(tree, "ai", keep_attack=False, atlas=full)[1] == []


@pytest.mark.parametrize("lane", ["ai", "mcp"])
def test_an_ai_or_mcp_profile_with_a_malformed_attack_list_and_no_atlas_list_is_refused(tree, lane):
    # A shipped ai profile that the loader refuses must not get through the checker either.
    rel, errors = put(tree, lane, attack=["T1046", "t1046"])
    assert errors == [f"profiles: {rel} attack holds 't1046', which is not a technique id such as T1046 or T1595.002"]


@pytest.mark.parametrize("lane", ["ai", "mcp"])
def test_an_ai_or_mcp_profile_with_valid_atlas_ids_and_a_malformed_attack_list_is_refused(tree, lane):
    # Both lists are checked when both are named: valid ATLAS ids do not excuse a bad ATT&CK list (finding C).
    rel, errors = put(tree, lane, attack=["T1046", "t1046"], atlas=["AML.T0051.001"])
    assert errors == [f"profiles: {rel} attack holds 't1046', which is not a technique id such as T1046 or T1595.002"]


@pytest.mark.parametrize("lane", ["ai", "mcp"])
def test_an_ai_or_mcp_profile_that_is_not_a_mapping_gets_the_words_that_name_both_lists(tree, lane):
    # Such a file got the ATT&CK-only words, though an ai author may have no ATT&CK id to give.
    rel = f"profiles/{lane}/nmap.yaml"
    (tree.root / rel).parent.mkdir(parents=True, exist_ok=True)
    (tree.root / rel).write_text("- not\n- a mapping\n", encoding="utf-8")
    gitrepo.stage(tree.root, rel)
    assert errors_of(tree.mod) == [f"profiles: {rel} {NONE_AI}"]


@pytest.mark.parametrize("lane", ["ai", "mcp"])
def test_an_ai_or_mcp_profile_with_atlas_ids_alone_or_attack_ids_alone_or_both_passes(tree, lane):
    assert put(tree, lane, keep_attack=False, atlas=["AML.T0051.000", "AML.T0051.001"])[1] == []
    assert put(tree, lane)[1] == []
    assert put(tree, lane, atlas=["AML.T0051.001"])[1] == []


@pytest.mark.parametrize("lane", ["ai", "mcp"])
def test_an_ai_or_mcp_profile_with_neither_list_is_refused(tree, lane):
    rel, errors = put(tree, lane, keep_attack=False)
    assert errors == [f"profiles: {rel} {NONE_AI}"]


@pytest.mark.parametrize("atlas", [[], None, "AML.T0051", {"AML.T0051": 1}, [f"AML.T{1000 + n}" for n in range(17)]],
                         ids=["empty", "null", "a_string", "a_mapping", "seventeen"])
def test_the_checker_names_an_atlas_list_out_of_shape(tree, atlas):
    rel, errors = put(tree, "ai", keep_attack=False, atlas=atlas)
    assert errors == [f"profiles: {rel} {ATLAS_SHAPE}"]


@pytest.mark.parametrize("bad", ["AML.T0051\n", "AML.T\uff10\uff10\uff15\uff11", "AML.T0051.", "AML.TA0002", "AML.T51",
                                 "AML.T0051.1", "aml.t0051", "T0051.000", " AML.T0051", 51, None])
@pytest.mark.parametrize("keep_attack", [False, True], ids=["atlas-alone", "beside-attack"])
def test_the_checker_names_a_malformed_atlas_id_and_quotes_none(tree, bad, keep_attack):
    # Beside a valid attack list too (finding C): valid ATT&CK ids do not excuse a bad ATLAS list.
    rel, errors = put(tree, "ai", keep_attack=keep_attack, atlas=["AML.T0054", bad])
    assert errors == [f"profiles: {rel} {ATLAS_BAD}"]


def test_the_checker_names_an_atlas_id_twice(tree):
    rel, errors = put(tree, "mcp", keep_attack=False, atlas=["AML.T0051", "AML.T0054", "AML.T0051"])
    assert errors == [f"profiles: {rel} {ATLAS_TWICE}"]


def test_the_checker_and_the_loader_hold_one_atlas_pattern_cap_and_lane_set():
    from knight import profile

    mod = load()
    assert (mod.ATLAS_ID.pattern, mod.ATLAS_ID.flags) == (profile.ATLAS_ID.pattern, profile.ATLAS_ID.flags)
    assert mod.MAX_ATLAS_IDS == profile.MAX_ATLAS_IDS == 16
    assert mod.ATLAS_LANES == profile.ATLAS_LANES == frozenset({"ai", "mcp"})


# A profile of lane re reads a file and tries nothing on anybody. Failed before the rule:
# the check asked every profile outside the ai and mcp lanes for an attack list, and took one from any of them.
@pytest.mark.parametrize("named", [{"attack": ["T1046"]}, {"atlas": ["AML.T0051"]}, {"attack": []}], ids=["attack", "atlas", "an empty list"])
def test_a_profile_of_a_reading_lane_that_names_a_technique_fails_and_one_that_names_none_passes(tree, named):
    rel = "profiles/re/re-identify.identify.yaml"
    assert errors_of(tree.mod) == []
    path = tree.root / rel
    path.write_text(yaml.safe_dump({**yaml.safe_load(path.read_text(encoding="utf-8")), **named}), encoding="utf-8")
    gitrepo.stage(tree.root, rel)
    assert errors_of(tree.mod) == [f"profiles: {rel} names technique ids, and a profile of lane re reads a file and tries none"]