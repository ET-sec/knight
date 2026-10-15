import copy
import shutil
from pathlib import Path

import pytest
import yaml

from knight import audit, cli, decision, notes, plan, profile
from test_plan import TARGET, home, keys, scan, signed  # noqa: F401 - fixtures

pytestmark = pytest.mark.skipif(shutil.which("opa") is None, reason="opa not installed")

ROOT = Path(__file__).resolve().parents[1]


def with_candidate(doc, rank=None, **fields):
    more = copy.deepcopy(doc)
    rank = rank or len(more["candidates"]) + 1
    c = {"rank": rank, "key": f"{fields['lane']}/{fields['tool']}/{fields.get('profile', '-')}/{TARGET}", "inputs": {}, "target": TARGET, "factors": {"tier": "standard"}} | fields
    more["candidates"] = [x for x in more["candidates"] if x["rank"] != rank] + [c]
    return more


def checks(n, side):
    return [x["check"] for x in n[side]]


METASPLOIT = {"lane": "infra", "tool": "metasploit", "profile": "check"}
JWT = {"lane": "identity", "tool": "jwt_tool", "profile": "live"}
ZAP = {"lane": "web", "tool": "zap", "profile": "active"}


def lab_plan(tmp_path, keys, **changes):
    return plan.make("lab-001", signed(tmp_path, keys, **changes), keys[1])


def test_recon_gets_no_notes(home, tmp_path, keys):
    assert notes.for_plan(lab_plan(tmp_path, keys)) == {}


def test_exploit_work_gets_the_skeptic_checks_that_apply(home, tmp_path, keys):
    n = notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **METASPLOIT))["2"]
    assert checks(n, "skeptic") == ["no_rollback", "first_contact"] and n["defender"] == []
    assert n["skeptic"][0]["says"] == "it has no profile file here, so no cleanup is declared"


def test_a_crown_jewel_and_a_never_auto_effect_are_named(home, tmp_path, keys):
    n = notes.for_plan(with_candidate(lab_plan(tmp_path, keys), factors={"tier": "crown_jewel"}, **JWT))["2"]
    assert checks(n, "skeptic") == ["crown_jewel", "no_rollback", "never_auto", "first_contact"]
    assert "credential_use" in n["skeptic"][2]["says"]


def test_a_host_known_only_by_guesses_is_called_out(home, tmp_path, keys):
    # The lab scan names port 3000 from the port table only: its service basis is inferred.
    scan("top100")
    n = notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **METASPLOIT))["2"]
    assert checks(n, "skeptic") == ["no_rollback", "inferred_only"]


def test_a_probed_service_is_not_inferred_only(home, tmp_path, keys):
    scan("top100")
    doc = with_candidate(lab_plan(tmp_path, keys), **METASPLOIT)
    for node in doc["recorded"]["graph"]["nodes"]:
        if node.get("kind") == "service":
            node["basis"] = {**node["basis"], "service": "derived"}
    assert "inferred_only" not in checks(notes.for_plan(doc)["2"], "skeptic")


def test_the_defender_names_rank_one_and_a_standing_approval(home, tmp_path, keys):
    standing = [{"lane": "infra", "tool": "metasploit", "profile": "check", "target": TARGET}]
    doc = with_candidate(lab_plan(tmp_path, keys, autonomy={"level": "standing"}, standing_approvals=standing), rank=1, **METASPLOIT)
    n = notes.for_plan(doc)["1"]
    assert checks(n, "defender") == ["ranked_first", "named_in_scope"]


@pytest.mark.parametrize(
    "entry",
    [
        "metasploit",
        {"lane": "infra", "tool": "metasploit", "profile": "check", "target": "other.lab.test"},
        {"lane": "infra", "tool": "metasploit", "target": TARGET},
        {"lane": "infra", "tool": "metasploit", "profile": "check", "target": "bücher.example"},
        {"lane": "infra", "tool": "metasploit", "profile": "check", "target": "fe80::1%eth0"},
        {"lane": "infra", "tool": "metasploit", "profile": "check", "target": 7},
    ],
)
def test_a_standing_approval_for_something_else_names_nothing(home, tmp_path, keys, entry):
    doc = with_candidate(lab_plan(tmp_path, keys), **METASPLOIT)
    doc["recorded"]["scope"]["standing_approvals"] = [entry]
    assert "named_in_scope" not in checks(notes.for_plan(doc)["2"], "defender")


def a_repo(tmp_path, catalog_change=None, cleanup=None, profile_for=METASPLOIT):
    root = tmp_path / "repo"
    shutil.copytree(ROOT / "profiles", root / "profiles")
    shutil.copytree(ROOT / "catalog", root / "catalog")
    if catalog_change:
        p = root / "catalog" / "tools.yaml"
        data = yaml.safe_load(p.read_text())
        catalog_change(data)
        p.write_text(yaml.safe_dump(data))
    if profile_for:
        lane, tool, prof = profile_for["lane"], profile_for["tool"], profile_for["profile"]
        data = {
            "tool": tool, "lane": lane, "class": "exploit", "catalog_profile": prof, "binary": f"/usr/bin/{tool}", "image": f"example/{tool}@sha256:{'a' * 64}",
            "inputs": {"mode": {"type": "enum", "values": ["one"], "default": "one"}}, "mode_input": "mode",
            "argv_by_profile": {"one": [tool, "{resolved_ip}"]}, "forbidden_flags": [],
            "estimate": {"requests_at_least": {"one": 1}},
        } | ({"cleanup": cleanup} if cleanup else {})
        (root / "profiles" / lane).mkdir(parents=True, exist_ok=True)
        (root / "profiles" / lane / f"{tool}.{prof}.yaml").write_text(yaml.safe_dump(data))
    return root


def test_a_declared_cleanup_answers_the_skeptic_and_makes_the_step_reversible(home, tmp_path, keys):
    root = a_repo(tmp_path, cleanup="the check opens a session and closes it; nothing is written")
    n = notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **METASPLOIT), root)["2"]
    assert "no_rollback" not in checks(n, "skeptic")
    assert n["defender"] == [{"check": "reversible", "says": "its profile declares a cleanup: the check opens a session and closes it; nothing is written"}]


def test_a_profile_without_a_cleanup_says_so(home, tmp_path, keys):
    n = notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **METASPLOIT), a_repo(tmp_path))["2"]
    assert n["skeptic"][0]["says"] == "its profile declares no rollback or cleanup"


def test_a_cleanup_cannot_undo_a_data_change(home, tmp_path, keys):
    root = a_repo(tmp_path, cleanup="delete what the scan created", profile_for=ZAP)
    n = notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **ZAP), root)["2"]
    assert "reversible" not in checks(n, "defender") and "never_auto" in checks(n, "skeptic")


def test_an_unreadable_catalog_is_recorded_and_stops_nothing(home, tmp_path, keys):
    root = a_repo(tmp_path)
    (root / "catalog" / "tools.yaml").write_text("catalog: {tools: [nmap]}")
    assert notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **METASPLOIT), root) == {"unavailable": "cannot read the tool catalog: the catalog holds no mapping of tools"}
    shutil.rmtree(root / "catalog")
    assert "cannot read the tool catalog" in notes.for_plan(lab_plan(tmp_path, keys), root)["unavailable"]


def test_a_catalog_entry_of_the_wrong_shape_is_recorded_for_its_rank(home, tmp_path, keys):
    root = a_repo(tmp_path, lambda d: d["catalog"]["tools"]["metasploit"].update(profile_never_auto=["x"]))
    assert "unavailable" in notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **METASPLOIT), root)["2"]


@pytest.mark.parametrize("tool, expected", [({"profiles": ["check"]}, None), ({"class": "exploit"}, None), ({"class": "exploit", "profiles": {}}, None)])
def test_the_class_is_read_as_the_gate_reads_it(tool, expected):
    assert notes._class(tool, "check") is expected
    assert notes._class({"class": "capture"}, None) == "capture"


def test_a_cleanup_must_be_words():
    data = yaml.safe_load((ROOT / "profiles" / "scout" / "nmap.yaml").read_text())
    data["cleanup"] = "  "
    with pytest.raises(profile.ProfileError, match="cleanup must say in words"):
        profile.validate(data, "scout", "nmap")


def test_notes_go_in_the_record_and_print_with_the_plan(home, tmp_path, keys, capsys, monkeypatch):
    path = signed(tmp_path, keys)
    said = {"1": {"skeptic": [{"check": "first_contact", "says": "it is the first contact with this host"}], "defender": [{"check": "ranked_first", "says": "it is planned and ranked first"}]}}
    monkeypatch.setattr(notes, "for_plan", lambda doc, root=None: said)
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    out = capsys.readouterr().out
    assert "skeptic: it is the first contact with this host" in out and "defender: it is planned and ranked first" in out
    record = [e for e in audit.read("lab-001") if e["kind"] == decision.PLAN][-1]
    assert record["data"]["notes"] == said
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    assert "skeptic: it is the first contact with this host" in capsys.readouterr().out


def test_unavailable_notes_are_said_and_the_plan_is_still_made(home, tmp_path, keys, capsys, monkeypatch):
    path = signed(tmp_path, keys)
    monkeypatch.setattr(notes, "for_plan", lambda doc, root=None: {"unavailable": "cannot read the tool catalog: gone"})
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    assert "notes unavailable: cannot read the tool catalog: gone" in capsys.readouterr().out


def test_records_of_one_plan_with_different_notes_still_agree(home, tmp_path, keys):
    doc = lab_plan(tmp_path, keys)
    decision.record_plan(doc, "a.json", {"1": {"skeptic": [], "defender": []}})
    decision.record_plan(doc, "a.json", {})
    entry, problem = decision.current_record(audit.read("lab-001"), doc["sha256"], doc["inputs"]["scope_sha256"])
    assert entry is not None, problem


def test_lines_handle_every_shape():
    assert notes.lines(None, 1) == [] and notes.lines({"2": {}}, 1) == []
    assert notes.lines({"1": {"unavailable": "x"}}, 1) == ["notes unavailable: x"]
