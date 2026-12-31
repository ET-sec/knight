import copy
import shutil
from pathlib import Path

import pytest
import yaml
from opabin import needs_opa

from knight import audit, cli, decision, notes, plan, profile
from test_plan import TARGET, home, keys, scan, signed  # noqa: F401 - fixtures

pytestmark = needs_opa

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
EXEC = "e" * 64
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
    # jwt_tool's live profile names its cleanup, so the skeptic no longer says it has no rollback.
    assert checks(n, "skeptic") == ["crown_jewel", "never_auto", "first_contact"]
    assert "credential_use" in n["skeptic"][1]["says"]


# Port 3000 named from nmap's port table only, with no fingerprint to read: its service basis is inferred.
GUESSED = (
    b'<nmaprun><host><address addr="172.18.0.2" addrtype="ipv4"/><ports>'
    b'<port protocol="tcp" portid="3000"><state state="open"/><service name="ppp" method="table" conf="3"/></port>'
    b"</ports></host></nmaprun>"
)


def last(doc):
    return str(doc["candidates"][-1]["rank"])


def test_a_host_known_only_by_guesses_is_called_out(home, tmp_path, keys):
    scan("top100", output=GUESSED)
    n = notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **METASPLOIT))["2"]
    assert checks(n, "skeptic") == ["no_rollback", "inferred_only"]


def test_a_probed_service_is_not_inferred_only(home, tmp_path, keys):
    scan("top100")
    doc = with_candidate(lab_plan(tmp_path, keys), **METASPLOIT)
    for node in doc["recorded"]["graph"]["nodes"]:
        if node.get("kind") == "service":
            node["basis"] = {**node["basis"], "service": "derived"}
    assert "inferred_only" not in checks(notes.for_plan(doc)[last(doc)], "skeptic")


def test_the_defender_names_rank_one_and_a_standing_approval(home, tmp_path, keys):
    standing = [{"lane": "infra", "tool": "metasploit", "profile": "check", "target": TARGET, "exec_sha256": EXEC, "expires": "2027-12-31T23:59:59Z"}]
    doc = with_candidate(lab_plan(tmp_path, keys, autonomy={"level": "standing"}, standing_approvals=standing), rank=1, exec_sha256=EXEC, **METASPLOIT)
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
        {"lane": "infra", "tool": "metasploit", "profile": "check", "target": TARGET},
        {"lane": "infra", "tool": "metasploit", "profile": "check", "target": TARGET, "exec_sha256": "0" * 64, "expires": "2027-12-31T23:59:59Z"},
    ],
)
def test_a_standing_approval_for_something_else_names_nothing(home, tmp_path, keys, entry):
    doc = with_candidate(lab_plan(tmp_path, keys), exec_sha256=EXEC, **METASPLOIT)
    doc["recorded"]["scope"]["autonomy"] = {"level": "standing"}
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
            "tool": tool, "lane": lane, "class": "exploit", "seccomp": "zap-active", "catalog_profile": prof, "binary": f"/usr/bin/{tool}", "image": f"example/{tool}@sha256:{'a' * 64}",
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


@pytest.mark.parametrize("profiles", [{}, None, ["check"]])
def test_a_profiles_key_of_any_other_shape_gives_no_class_as_in_the_gate(profiles):
    from knight import estimate

    tool = {"lanes": ["infra"], "status": "current", "class": "exploit", "profiles": profiles}
    got = estimate._approval({"lane": "infra", "tool": "x", "target": TARGET}, {}, {"x": tool})
    assert got["class"] is None and got["basis"] == "refused"
    assert estimate._approval({"lane": "infra", "tool": "x", "target": TARGET}, {}, {"x": tool | {"profiles": False}})["class"] == "exploit"


def test_a_standing_approval_the_gate_would_ignore_names_nothing(home, tmp_path, keys):
    standing = [{"lane": "infra", "tool": "metasploit", "profile": "check", "target": TARGET, "exec_sha256": EXEC, "expires": "2027-12-31T23:59:59Z"}]
    doc = with_candidate(lab_plan(tmp_path, keys), exec_sha256=EXEC, **METASPLOIT)
    # Level ask ignores standing approvals.
    doc["recorded"]["scope"]["standing_approvals"] = standing
    assert "named_in_scope" not in checks(notes.for_plan(doc)["2"], "defender")
    # A never-auto effect the scope does not lift is never covered by one.
    jwt = with_candidate(lab_plan(tmp_path, keys), exec_sha256=EXEC, **JWT)
    # Under a knight-net scope, the only one that runs identity exploit work; with none the estimate
    # refuses the call before its never-auto check, which this asks about.
    jwt["recorded"]["scope"] |= {"web_daemon": "knight-net", "autonomy": {"level": "standing"}, "standing_approvals": [{"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": TARGET, "exec_sha256": EXEC, "expires": "2027-12-31T23:59:59Z"}]}
    assert "named_in_scope" not in checks(notes.for_plan(jwt)["2"], "defender")


def test_any_failure_inside_a_note_is_recorded_for_its_rank(home, tmp_path, keys, monkeypatch):
    from knight import estimate

    monkeypatch.setattr(estimate, "_approval", lambda c, sc, cat: (_ for _ in ()).throw(KeyError(0)))
    # Rank 1 is recon: with no class worked out, the record says the class is the unknown, not that notes went missing.
    assert notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **METASPLOIT))["1"] == {"unavailable": "its class cannot be worked out, so whether it needs notes is unknown: KeyError: 0"}


def test_a_failure_after_the_class_is_known_is_recorded_plainly(home, tmp_path, keys, monkeypatch):
    monkeypatch.setattr(notes, "_notes", lambda *a: (_ for _ in ()).throw(KeyError(0)))
    out = notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **METASPLOIT))
    assert out["2"] == {"unavailable": "KeyError: 0"} and "1" not in out


def test_a_profile_that_fails_its_checks_is_not_called_missing(home, tmp_path, keys):
    root = a_repo(tmp_path)
    p = root / "profiles" / "infra" / "metasploit.check.yaml"
    data = yaml.safe_load(p.read_text())
    data["cleanup"] = "  "
    p.write_text(yaml.safe_dump(data))
    n = notes.for_plan(with_candidate(lab_plan(tmp_path, keys), **METASPLOIT), root)["2"]
    says = n["skeptic"][0]["says"]
    assert says.startswith("its profile cannot be read (") and "cleanup must say in words" in says and says.endswith("), so no cleanup is declared")


def test_versions_read_from_banners_are_called_out(home, tmp_path, keys):
    scan("top100")
    doc = with_candidate(lab_plan(tmp_path, keys), **METASPLOIT)
    for node in doc["recorded"]["graph"]["nodes"]:
        if node.get("kind") == "service":
            node["basis"] = {**node["basis"], "service": "derived", "version": "inferred"}
            node["version"] = "19.0.0"
    n = notes.for_plan(doc)[last(doc)]
    assert n["skeptic"][1] == {"check": "inferred_only", "says": "what is known of this host rests on inferred facts: its versions were read from banners"}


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
    import json

    path = signed(tmp_path, keys)
    monkeypatch.setattr(notes, "for_plan", lambda doc, root=None: {"unavailable": "cannot read the tool catalog: gone"})
    assert cli.main(["plan", "lab-001", "--scope", str(path), "--pub", str(keys[1])]) == 0
    assert "notes unavailable: cannot read the tool catalog: gone" in capsys.readouterr().out
    assert cli.main(["audit", "decisions", "lab-001"]) == 0
    assert "notes unavailable: cannot read the tool catalog: gone" in capsys.readouterr().out
    assert cli.main(["audit", "decisions", "lab-001", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["data"]["notes"] == {"unavailable": "cannot read the tool catalog: gone"}


def test_records_of_one_plan_with_different_notes_still_agree(home, tmp_path, keys):
    doc = lab_plan(tmp_path, keys)
    decision.record_plan(doc, "a.json", {"1": {"skeptic": [], "defender": []}})
    decision.record_plan(doc, "a.json", {})
    entry, problem = decision.current_record(audit.read("lab-001"), doc["sha256"], doc["inputs"]["scope_sha256"])
    assert entry is not None, problem


def test_lines_handle_every_shape():
    assert notes.lines(None, 1) == [] and notes.lines({"2": {}}, 1) == []
    assert notes.lines({"1": {"unavailable": "x"}}, 1) == ["notes unavailable: x"]
    assert notes.lines({"1": {"skeptic": ["x", {"says": "y"}], "defender": [3]}}, 1) == ["skeptic: y"]
    assert notes.lines({"1": {"skeptic": 5, "defender": True}}, 1) == [] and notes.lines({"1": {"skeptic": "ab", "defender": [{"says": "z"}]}}, 1) == ["defender: z"]
