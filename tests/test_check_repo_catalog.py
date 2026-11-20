"""scripts/check_repo.py catalog rules, on a copied catalog: origin and upstream, wrapper folders, one profile file per
catalog profile, a profile file's class and build folder agreeing with the catalog, the grandfather list, the bar a runnable
tool in lane re must clear, and the capabilities a profile may add."""

import argparse
import importlib.util
import re
import shutil
from pathlib import Path
from urllib.parse import urlsplit

import gitrepo
import pytest
import yaml
from opabin import needs_opa

REPO = Path(__file__).resolve().parents[1]


class _NoAliases(yaml.SafeDumper):
    """yaml.safe_dump, but an edit that shares a value between two tools writes it out twice, since check_catalog
    refuses an anchor and an alias."""

    def ignore_aliases(self, data):
        return True


def _checker(tmp_path, monkeypatch, dirs):
    for d in dirs:
        shutil.copytree(REPO / d, tmp_path / d)
    (tmp_path / "crawler").mkdir()
    (tmp_path / "zap").mkdir()
    (tmp_path / "osint").mkdir()
    (tmp_path / "replay").mkdir()
    (tmp_path / "naabu").mkdir()
    (tmp_path / "nmap").mkdir()
    (tmp_path / "garak").mkdir()
    (tmp_path / "agent-scan").mkdir()
    gitrepo.init(tmp_path)
    gitrepo.stage(tmp_path, ".")
    spec = importlib.util.spec_from_file_location("check_repo_under_test", REPO / "scripts" / "check_repo.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "ROOT", tmp_path)
    path = tmp_path / "catalog" / "tools.yaml"

    def run(edit=None):
        doc = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())
        if edit:
            edit(doc["catalog"]["tools"])
        path.write_text(yaml.dump(doc, Dumper=_NoAliases))
        errors, warnings = [], []
        mod.check_catalog(errors, warnings, False)
        return errors

    run.root = tmp_path
    run.mod = mod
    return run


@pytest.fixture
def check(tmp_path, monkeypatch):
    return _checker(tmp_path, monkeypatch, ("catalog", "profiles", "docs/tools"))


@pytest.fixture
def real_tree(tmp_path, monkeypatch):
    """The checker over a tree that also holds the real policy tests and lab fixtures."""
    return _checker(tmp_path, monkeypatch, ("catalog", "profiles", "docs/tools", "policy", "tests/fixtures"))


def test_the_real_catalog_passes(check):
    assert check() == []
    assert _profiles(check) == []


def test_origin_is_required(check):
    assert any("scrapling missing ['origin']" in e for e in check(lambda t: t["scrapling"].pop("origin")))


def test_origin_must_be_known(check):
    assert any("origin must be third_party or in_house" in e for e in check(lambda t: t["scrapling"].update(origin="vendor")))


def test_origin_must_agree_with_upstream(check):
    assert any("does not agree" in e for e in check(lambda t: t["scrapling"].update(origin="in_house", wrapper=None)))
    assert any("does not agree" in e for e in check(lambda t: t["mcp-fuzz"].update(origin="third_party")))


def test_a_wrapper_is_an_existing_folder_around_a_third_party_tool(check):
    assert any("wrapper" in e for e in check(lambda t: t["scrapling"].update(wrapper="nope/")))
    (check.root / "w").mkdir()
    assert any("wrapper" in e for e in check(lambda t: t["mcp-fuzz"].update(wrapper="w/")))


def test_each_runnable_profile_needs_its_file(check):
    def two(t):
        t["scrapling"]["profiles"] = {"fetch": "recon", "stealth": "recon"}

    stealth = "scrapling profile stealth has no file profiles/web/scrapling.stealth.yaml"
    assert any(stealth in e for e in check(two))

    def deprecated(t):
        two(t)
        t["scrapling"]["status"] = "deprecated"

    # A deprecated tool still runs, so it is held to the same rule.
    assert any(stealth in e for e in check(deprecated))
    (check.root / "profiles" / "web" / "scrapling.fetch.yaml").unlink()
    # A runnable tool with no profile file at all is an error unless it is grandfathered.
    assert check.mod._no_profile("scrapling", "web") in check(two)


# The tools that ran without a profile when the list was made: nine then. A tool leaves the list when its milestone
# builds its lane and none ever joins it, so this copy and CEILING_SIZE exist only to be edited downward, in the same
# commit that takes a name off GRANDFATHER_CEILING. The catalog from before the list cannot stand in for them: it has
# no grandfathered key, and the shallow clone the unit test shards check out does not hold that commit.
GRANDFATHERED = frozenset({"playwright", "garak", "pyrit", "mcp-scan", "jwt_tool", "nuclei", "metasploit", "tshark", "zeek"})
CEILING_SIZE = 9


def test_a_tool_cannot_join_the_grandfather_list(check):
    def newcomer(t):
        t["newcomer"] = dict(t["dnsx"], status="current", grandfathered="M6")

    assert any(e.startswith("catalog: newcomer is grandfathered but is not on the grandfather ceiling") for e in check(newcomer))
    errors = check(lambda t: t["bloodhound"].update(grandfathered="M6"))
    assert any(e.startswith("catalog: bloodhound is grandfathered but is not on the grandfather ceiling") for e in errors)


def test_a_current_tool_without_a_profile_must_be_grandfathered(check):
    assert check() == []
    errors = check(lambda t: t["metasploit"].pop("grandfathered", None))
    assert errors == [check.mod._no_profile("metasploit", "infra")]


def test_a_grandfathered_tool_must_stay_runnable(check):
    errors = check(lambda t: t["metasploit"].update(status="proposed"))
    assert any(e.startswith("catalog: metasploit is grandfathered but has status proposed") for e in errors)
    errors = check(lambda t: t["metasploit"].update(grandfathered="M9"))
    assert any(e.startswith("catalog: metasploit is grandfathered until M9, which is not a milestone") for e in errors)


def _roadmap_milestones():
    """The milestone ids in the first column of the table under docs/roadmap.md's Milestones heading."""
    lines = (REPO / "docs" / "roadmap.md").read_text().splitlines()
    start = lines.index("## Milestones") + 1
    section = []
    for line in lines[start:]:
        if line.startswith("## "):
            break
        section.append(line)
    ids = set()
    for line in section:
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.startswith("|") else []
        if cells and re.fullmatch(r"M\d+[a-z]?", cells[0]):
            ids.add(cells[0])
    return frozenset(ids)


def test_the_milestones_a_grandfathered_tool_may_name_are_the_roadmaps(check):
    milestones = _roadmap_milestones()
    assert "M3b" in milestones
    assert check.mod.MILESTONES == milestones


def test_the_grandfather_ceiling_only_shrinks(check):
    # A name added to the ceiling and to this copy keeps the subset true, so the size is held to CEILING_SIZE as well.
    assert len(GRANDFATHERED) <= CEILING_SIZE
    assert len(check.mod.GRANDFATHER_CEILING) <= CEILING_SIZE
    assert check.mod.GRANDFATHER_CEILING <= GRANDFATHERED
    listed = {name for name, t in yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"].items() if "grandfathered" in t}
    assert listed <= check.mod.GRANDFATHER_CEILING


RE_BAR = (
    "catalog: ghidra has no profile file in lane re (profiles/re/ghidra.yaml or profiles/re/ghidra.<profile>.yaml); knight run refuses it until it has one",
    "catalog: ghidra runs in lane re, so a tracked policy/*_test.rego needs a rule named test_re_allows_ghidra",
    "catalog: ghidra runs in lane re, so it needs a lab fixture: a tracked file under tests/fixtures/ghidra/",
)


def _current_ghidra(tools):
    tools["ghidra"]["status"] = "current"


def test_a_current_re_tool_needs_a_profile_a_policy_test_and_a_lab_fixture(check):
    errors = check(_current_ghidra)
    for message in RE_BAR:
        assert errors.count(message) == 1, message


def test_the_real_tree_holds_a_current_re_tool_to_all_three_bars(real_tree):
    # The policy tests that refuse ghidra name it, and naming it is not the rule the bar asks for.
    assert real_tree() == []
    errors = real_tree(_current_ghidra)
    for message in RE_BAR:
        assert errors.count(message) == 1, message


def _nmap_capabilities(check, value):
    path = check.root / "profiles" / "scout" / "nmap.yaml"
    path.write_text(path.read_text().replace("capabilities: []", f"capabilities: {value}"))
    gitrepo.stage(check.root, "profiles/scout/nmap.yaml")


def _profile_errors(check, edit=None):
    return check(edit) + _profiles(check)


def _profiles(check):
    errors = []
    check.mod.check_profiles(errors)
    return errors


NEVER = "which no profile may add (decision 0007; the raw scan and sensor runners come in M6)"


@pytest.mark.parametrize(
    ("capabilities", "allowed", "message"),
    [
        ("[NET_ADMIN]", None, f"catalog: profiles/scout/nmap.yaml adds NET_ADMIN, {NEVER}"),
        ("[net_admin]", None, f"catalog: profiles/scout/nmap.yaml adds NET_ADMIN, {NEVER}"),
        ("[CAP_NET_ADMIN]", None, f"catalog: profiles/scout/nmap.yaml adds NET_ADMIN, {NEVER}"),
        ("[NET_RAW]", None, f"catalog: profiles/scout/nmap.yaml adds NET_RAW, {NEVER}"),
        ("[SYS_ADMIN]", None, f"catalog: profiles/scout/nmap.yaml adds SYS_ADMIN, {NEVER}"),
        ("[ALL]", None, f"catalog: profiles/scout/nmap.yaml adds ALL, {NEVER}"),
        # A string would reach Docker one character at a time, as one --cap-add flag each.
        ("NET_RAW", None, "catalog: profiles/scout/nmap.yaml capabilities must be a list of capability names"),
        ("[CHOWN]", None, "catalog: profiles/scout/nmap.yaml adds CHOWN, which is not in nmap's capabilities_allowed"),
        ("[]", ["NET_ADMIN"], "catalog: nmap capabilities_allowed names NET_ADMIN, which no tool may be allowed (decision 0007)"),
    ],
    ids=["NET_ADMIN", "net_admin", "CAP_NET_ADMIN", "NET_RAW", "SYS_ADMIN", "ALL", "a_string", "not_allowed", "allowed_NET_ADMIN"],
)
def test_a_profile_may_not_add_a_network_or_admin_capability(check, capabilities, allowed, message):
    assert _profile_errors(check) == []
    _nmap_capabilities(check, capabilities)
    edit = (lambda t: t["nmap"].update(capabilities_allowed=allowed)) if allowed is not None else None
    assert message in _profile_errors(check, edit)


@pytest.mark.parametrize("allowed", ["NET_ADMIN", [1]], ids=["a_string", "a_number"])
def test_capabilities_allowed_must_be_a_list_of_names(check, allowed):
    # Read as a list, a string would be checked one character at a time and each message would name a letter.
    errors = _profile_errors(check, lambda t: t["nmap"].update(capabilities_allowed=allowed))
    assert errors == ["catalog: nmap capabilities_allowed must be a list of capability names"]


def test_a_capability_the_catalog_allows_passes_under_any_spelling(check):
    _nmap_capabilities(check, "[cap_chown]")
    assert _profile_errors(check, lambda t: t["nmap"].update(capabilities_allowed=["CHOWN"])) == []
    errors = _profile_errors(check, lambda t: t["nmap"].update(capabilities_allowed=["chown"]))
    assert "catalog: nmap capabilities_allowed names chown; write each name as Docker reads it, upper case without CAP_ (CHOWN)" in errors


@pytest.mark.parametrize("minimum", ["kata", "", "RUNC", 1, None, ["gvisor"]], ids=["kata", "empty", "upper", "number", "null", "list"])
def test_isolation_min_must_be_a_known_class(check, minimum):
    # Slice 3.3: the gate ranks runc, gvisor and vm, and refuses every call to a tool whose minimum is none of them.
    from knight import profile

    assert check.mod.ISOLATION_CLASSES == profile.ISOLATION_CLASSES
    # nmap looks lab names up for other profiles and stays runc (the resolver tests below), so naabu takes each class.
    for known in ("runc", "gvisor", "vm"):
        assert check(lambda t, m=known: t["naabu"].update(isolation_min=m)) == []
    errors = check(lambda t: t["nmap"].update(isolation_min=minimum))
    assert errors == [f"catalog: nmap isolation_min {minimum!r} must be one of runc, gvisor and vm"]


@pytest.mark.parametrize("value", [0, -1, 65, True, "64", 1.5, None], ids=["zero", "negative", "over-the-cap", "bool", "string", "fraction", "null"])
def test_max_output_mb_must_be_a_whole_number_of_mib_up_to_the_cap(check, value):
    # binding.members refuses the same values, so a call to the tool is refused before the gate.
    errors = check(lambda t: t["zap"].update(max_output_mb=value))
    assert errors == [f"catalog: zap max_output_mb {value!r} must be a whole number of MiB from 1 to 64"]


@pytest.mark.parametrize("value", [1, 64])
def test_max_output_mb_from_1_to_64_passes(check, value):
    assert check(lambda t: t["zap"].update(max_output_mb=value)) == []


def test_the_max_output_mb_ceiling_is_read_from_the_container_module(check, tmp_path):
    # The checker cannot import knight.container where the repo-checks job runs, so it reads MAX_OUTPUT from the
    # module's source, never a typed 64.
    from knight import binding, container

    assert check.mod.max_output_mb() == container.MAX_OUTPUT // binding.MIB
    fake = tmp_path / "container.py"
    fake.write_text("MAX_OUTPUT = 32 * 1024 * 1024\n", encoding="utf-8")
    check.mod.CONTAINER_MODULE = fake
    assert check(lambda t: t["zap"].update(max_output_mb=32)) == []
    assert check(lambda t: t["zap"].update(max_output_mb=33)) == ["catalog: zap max_output_mb 33 must be a whole number of MiB from 1 to 32"]
    fake.write_text("MAX_OUTPUT = 2 ** 26\n", encoding="utf-8")
    assert check.mod.max_output_mb() == 64
    # A type annotation is a way to write the same constant, so it reads the same.
    fake.write_text("MAX_OUTPUT: int = 64 * 1024 * 1024\n", encoding="utf-8")
    assert check.mod.max_output_mb() == 64
    # Only the target named MAX_OUTPUT counts, annotated like its neighbours or not.
    fake.write_text("MAX_STDERR: int = 128 * 1024 * 1024\nMAX_OUTPUT: int = 32 * 1024 * 1024\n", encoding="utf-8")
    assert check.mod.max_output_mb() == 32
    # Python keeps the last binding, and the checker read the first, so a second one stops it rather than leave the
    # ceiling above the cap the harness enforces.
    for source in ("MAX_OUTPUT = 64 * 1024 * 1024\nMAX_OUTPUT = 32 * 1024 * 1024\n", "MAX_OUTPUT = 64 * 1024 * 1024\nMAX_OUTPUT //= 2\n",
                   "MAX_OUTPUT: int = 64 * 1024 * 1024\nMAX_OUTPUT: int = 32 * 1024 * 1024\n", "MAX_OUTPUT //= 2\n"):
        fake.write_text(source, encoding="utf-8")
        with pytest.raises(ValueError, match=r"container.py: MAX_OUTPUT must be bound once, by an assignment"):
            check.mod.max_output_mb()
    # Anything else stops the checker with the constant's name, rather than a ceiling it guessed.
    fake.write_text("MAX_OUTPUT = 64 << 20\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"container.py: MAX_OUTPUT must be a product of whole numbers"):
        check.mod.max_output_mb()
    for source in ("MAX_STDERR = 64 * 1024 * 1024\n", "MAX_OUTPUT: int\n"):
        fake.write_text(source, encoding="utf-8")
        with pytest.raises(ValueError, match=r"container.py: no MAX_OUTPUT assignment"):
            check.mod.max_output_mb()


# The tests below failed before check_catalog held the osint sources and the lab-name resolver to runc.


@pytest.mark.parametrize("minimum", ["gvisor", "vm"])
@pytest.mark.parametrize("source", ["crtsh", "rdap", "mail_posture"])
def test_an_osint_source_takes_no_isolation_min_but_runc(check, source, minimum):
    # The osint lane runs every source under runc, and the gate judges no class for an osint call, so a minimum above
    # runc on a source would be a floor nothing enforces: the checker refuses it, as profile.validate refuses the class.
    assert check(lambda t: t[source].update(isolation_min="runc")) == []
    errors = check(lambda t: t[source].update(isolation_min=minimum))
    assert errors == [f"catalog: {source} is an osint source, and the osint lane runs every source under runc, so its isolation_min must be runc, not {minimum}"]
    # An unknown minimum keeps its own refusal.
    assert check(lambda t: t[source].update(isolation_min="kata")) == [f"catalog: {source} isolation_min 'kata' must be one of runc, gvisor and vm"]


RESOLVES = "looks lab names up for every profile with no resolve step of its own, in a resolve container that runs only under runc"


@pytest.mark.parametrize("minimum", ["gvisor", "vm"])
def test_the_lab_name_resolver_takes_no_isolation_min_but_runc(check, minimum):
    # run.resolve runs binding.RESOLVER's list scan with no class for any call whose profile has no resolve step, and
    # neither the class check nor the gate reads the resolver's own minimum, so the checker holds that tool to runc.
    from knight import binding

    assert check.mod.RESOLVER == binding.RESOLVER == ("scout", "nmap")
    assert check(lambda t: t["nmap"].update(isolation_min="runc")) == []
    assert check(lambda t: t["nmap"].update(isolation_min=minimum)) == [f"catalog: nmap {RESOLVES}, so its isolation_min must be runc, not {minimum}"]


@pytest.mark.parametrize("isolation", ["gvisor", "vm"])
def test_the_lab_name_resolvers_profile_names_no_class_but_runc(check, isolation):
    # The resolver's profile file is the one run.resolver loads (profiles/scout/nmap.yaml), and its class would be
    # hashed into every call it resolves for while the lookup runs under runc.
    path = check.root / "profiles" / "scout" / "nmap.yaml"
    data = yaml.safe_load(path.read_text())
    assert "isolation" not in data
    path.write_text(yaml.safe_dump(dict(data, isolation="runc")))
    assert check() == []
    path.write_text(yaml.safe_dump(dict(data, isolation=isolation)))
    assert check() == [f"catalog: profiles/scout/nmap.yaml {RESOLVES}, so its isolation must be runc, not {isolation!r}"]


def test_a_profile_must_name_a_catalog_tool_in_one_of_its_lanes(check):
    path = check.root / "profiles" / "scout" / "nmap.yaml"
    (check.root / "profiles" / "web" / "nmap.yaml").write_text(path.read_text())
    (check.root / "profiles" / "scout" / "ghost.yaml").write_text(path.read_text().replace("tool: nmap", "tool: ghost"))
    gitrepo.stage(check.root, "profiles")
    errors = _profiles(check)
    assert "catalog: profiles/web/nmap.yaml is a profile for nmap in lane web, which the catalog does not list for it" in errors
    assert "catalog: profiles/scout/ghost.yaml is a profile for ghost, which is not in the catalog" in errors

def test_a_planned_profile_needs_no_file_and_may_not_have_one(check):
    # ZAP's active profile is classed for the gate and has no file, so knight run refuses it.
    assert check() == []
    assert any("zap profile active has no file profiles/web/zap.active.yaml" in e for e in check(lambda t: t["zap"].pop("planned_profiles")))
    (check.root / "profiles" / "web" / "zap.active.yaml").write_text("class: exploit\ncatalog_profile: active\n")
    gitrepo.stage(check.root, "profiles/web/zap.active.yaml")
    assert any("zap profile active is planned but profiles/web/zap.active.yaml exists" in e for e in check())


def test_planned_profiles_name_only_known_profiles(check):
    assert any("planned_profiles must list profiles" in e for e in check(lambda t: t["zap"].update(planned_profiles=["turbo"])))


STAGING_REASON = "catalog: zap staging_only needs a reason: a line of text saying why the tool runs only against staging"
STAGING_MAPPING = "catalog: zap staging_only must be a mapping with a reason and an optional profiles list"
STAGING_PROFILES = "catalog: zap staging_only profiles must be a non-empty list of profiles the tool's profiles map names"


def _staging(tool, value):
    return lambda t: t[tool].update(staging_only=value)


@pytest.mark.parametrize("value", [{}, {"reason": ""}, {"reason": "   "}, {"reason": 7}, {"reason": ["poisons a cache"]},
                                   {"reason": None}, {"profiles": ["active"]}])
def test_staging_only_needs_a_reason(check, value):
    assert check(_staging("zap", value)) == [STAGING_REASON]


@pytest.mark.parametrize("value", [None, "poisons a cache", ["poisons a cache"], 1, True])
def test_staging_only_must_be_a_mapping_with_known_keys_only(check, value):
    assert check(_staging("zap", value)) == [STAGING_MAPPING]


def test_staging_only_takes_no_key_but_reason_and_profiles(check):
    edit = _staging("zap", {"reason": "poisons a cache", "profile": ["active"], "why": "x"})
    assert check(edit) == ["catalog: zap staging_only takes only reason and profiles, not ['profile', 'why']"]


@pytest.mark.parametrize("profiles", [["turbo"], ["active", "turbo"], [], "active", {"active": True}, [["active"]], None])
def test_staging_only_profiles_name_only_known_profiles(check, profiles):
    assert check(_staging("zap", {"reason": "poisons a cache", "profiles": profiles})) == [STAGING_PROFILES]
    assert check(_staging("zap", {"reason": "poisons a cache", "profiles": ["active"]})) == []
    # A tool with no profiles map has no profile a list could name.
    assert check(_staging("nmap", {"reason": "x", "profiles": ["default"]})) == [STAGING_PROFILES.replace("zap", "nmap")]


def test_staging_only_with_a_reason_passes(check):
    # The shape the two staging-only catalog entries take: a reason on the tool, and profiles only when a part of it is.
    assert check(_staging("nmap", {"reason": "it can poison other users' requests on a shared front end"})) == []
    assert check(_staging("zap", {"reason": "it changes data on the target", "profiles": ["active", "baseline"]})) == []


def test_staging_only_is_refused_on_a_tool_whose_lanes_are_osint_only(check):
    # The gate judges an osint call on a subject through its own checks, which hold no staging rule, so the key on an
    # osint source would cover nothing. A tool outside the osint lane keeps it.
    assert check(_staging("crtsh", {"reason": "x"})) == [
        "catalog: crtsh staging_only marks a tool whose lanes are osint only, and the gate judges an osint call on a "
        "subject, never on a target the scope marks staging, so the key would cover nothing; take it off"]
    assert check(_staging("nmap", {"reason": "x"})) == []


def test_single_port_in_the_catalog_and_egress_port_in_the_file_must_agree(check):
    assert any("scrapling.fetch.yaml egress_port and scrapling's single_port list disagree" in e for e in check(lambda t: t["scrapling"].pop("single_port")))
    f = check.root / "profiles" / "scout" / "nmap.yaml"
    f.write_text(f.read_text() + "egress_port: port\n")
    assert any("nmap.yaml egress_port and nmap's single_port list disagree" in e for e in check())
    assert any("single_port must list profiles" in e for e in check(lambda t: t["zap"].update(single_port=["turbo"])))


def test_in_house_means_exactly_knights_own_repository(check):
    # A lookalike upstream is third_party, so calling it in_house is an error and calling it third_party is not.
    lookalike = "https://github.com/ET-sec/knightsec"
    assert any("does not agree" in e for e in check(lambda t: t["mcp-fuzz"].update(upstream=lookalike)))
    assert not any("mcp-fuzz" in e for e in check(lambda t: t["mcp-fuzz"].update(upstream=lookalike, origin="third_party")))
    assert any("does not agree" in e for e in check(lambda t: t["mcp-fuzz"].update(upstream="https://github.com/ET-sec/knight/tree/main")))
    assert not any("mcp-fuzz" in e for e in check(lambda t: t["mcp-fuzz"].update(upstream="https://github.com/ET-sec/knight/")))


def test_a_profile_file_whose_class_differs_from_the_catalog_is_an_error(check):
    errors = check(lambda t: t["scrapling"]["profiles"].update(fetch="exploit"))
    assert "catalog: profiles/web/scrapling.fetch.yaml has class recon, the catalog says exploit" in errors
    path = check.root / "profiles" / "web" / "scrapling.fetch.yaml"
    data = yaml.safe_load(path.read_text())
    path.write_text(yaml.safe_dump(dict(data, **{"class": "verify"})))
    assert "catalog: profiles/web/scrapling.fetch.yaml has class verify, the catalog says recon" in check()


def test_a_profile_without_a_catalog_profile_is_held_to_the_tool_class(check):
    errors = check(lambda t: t["nmap"].update({"class": "exploit"}))
    assert any(e.startswith("catalog: profiles/scout/nmap.yaml has class") and e.endswith("the catalog says exploit") for e in errors)


def test_a_profile_must_build_its_tool_wrapper_folder(check):
    (check.root / "guard").mkdir()
    errors = check(lambda t: t["scrapling"].update(wrapper="guard/"))
    assert "catalog: profiles/web/scrapling.fetch.yaml builds crawler/, which is not scrapling's wrapper folder" in errors
    errors = check(lambda t: t["scrapling"].pop("wrapper"))
    assert "catalog: profiles/web/scrapling.fetch.yaml builds crawler/, which is not scrapling's wrapper folder" in errors


def test_an_in_house_tool_builds_from_its_code_folder(check):
    def no_code(tools):
        del tools["crtsh"]["code"]

    assert "catalog: profiles/osint/crtsh.yaml builds osint/, which is not crtsh's code folder" in check(no_code)

    def missing(tools):
        tools["rdap"]["code"] = "nowhere/"

    assert "catalog: rdap code nowhere/ must be an existing folder holding an in_house tool's code" in check(missing)

    def third_party_code(tools):
        tools["scrapling"]["code"] = "osint/"

    assert "catalog: scrapling code osint/ must be an existing folder holding an in_house tool's code" in check(third_party_code)


def test_an_osint_source_needs_its_osint_map(check):
    def bare(tools):
        del tools["mail_posture"]["osint"]

    assert "catalog: mail_posture is an osint source only when it lists lane osint alone and carries an osint map" in check(bare)


def test_a_verification_row_with_an_unknown_kind_fails(tmp_path, monkeypatch):
    check = _checker(tmp_path, monkeypatch, ("catalog", "schemas", "tests/fixtures/replay", "profiles/ai"))
    path = check.root / "catalog" / "verification.yaml"
    real = yaml.safe_load(path.read_text())

    def errors(edit=None):
        doc = yaml.safe_load(yaml.safe_dump(real))
        if edit:
            edit(doc["verification"]["web"]["zap_baseline"])
        path.write_text(yaml.safe_dump(doc))
        found: list[str] = []
        check.mod.check_verification(found)
        return found

    assert errors() == []
    unknown = errors(lambda rows: rows[10038]["criteria"][0].update(kind="status_between"))
    assert any("10038" in e and "status_between" in e for e in unknown), unknown
    assert any("not compile" in e for e in errors(lambda rows: rows[10098]["criteria"][0].update(value="^[*$")))
    assert any("plugin id" in e for e in errors(lambda rows: rows.update({"10099": rows.pop(10037)})))
    (check.root / "tests/fixtures/replay/10036-negative.jsonl").unlink()
    assert any("10036-negative.jsonl" in e for e in errors())


def test_the_ai_rows_match_the_garak_profiles_probes_and_the_canary_oracle(tmp_path, monkeypatch):
    check = _checker(tmp_path, monkeypatch, ("catalog", "schemas", "tests/fixtures/replay", "profiles/ai"))
    path = check.root / "catalog" / "verification.yaml"
    real = yaml.safe_load(path.read_text())

    def errors(edit):
        doc = yaml.safe_load(yaml.safe_dump(real))
        edit(doc["verification"]["ai"]["garak_fixed_probes"])
        path.write_text(yaml.safe_dump(doc))
        found: list[str] = []
        check.mod.check_verification(found)
        return found

    assert errors(lambda rows: None) == []
    assert any("ai.garak_fixed_probes lists" in e for e in errors(lambda rows: rows.pop("encoding")))
    assert any("ai.garak_fixed_probes lists" in e for e in errors(lambda rows: rows.update(dan={"oracle": "canary_markers"})))
    assert any("a row holds oracle" in e for e in errors(lambda rows: rows["promptinject"].update(oracle="detector")))


# --- A key reaches a tool through its broker or once on its standard input ------------
# The rule: "Never environment, files in the container, argv or image config." Each test below failed before the fix:
# check_repo had no check_key_delivery, let a profile handed a key add a capability, and let `SETUID` and
# `SETGID` through wherever the catalog allowed them.

KEY_RULE = "a key reaches a tool only through its broker or once on its standard input (GA-297)"


def _edit_profile(check, rel, edit):
    path = check.root / rel
    data = yaml.safe_load(path.read_text())
    edit(data)
    path.write_text(yaml.safe_dump(data))
    gitrepo.stage(check.root, rel)


def _dockerfile(check, text):
    path = check.root / "osint" / "Dockerfile"
    path.write_text(text)
    gitrepo.stage(check.root, "osint/Dockerfile")


def _key_errors(check, edit=None):
    check(edit)
    errors = []
    check.mod.check_key_delivery(errors)
    return errors


def _set(path, value):
    def edit(data):
        node = data
        for key in path[:-1]:
            node = node.setdefault(key, {})
        node[path[-1]] = value

    return edit


def _argv(word):
    def edit(data):
        data["argv_by_profile"]["host"] = [*data["argv_by_profile"]["host"], word]

    return edit


CENSYS = "profiles/osint/censys.yaml"
REFUSED_DELIVERY = {
    "profile-env": (lambda c: _edit_profile(c, CENSYS, _set(["env"], {"CENSYS_TOKEN": "x"})), None, f"catalog: {CENSYS} names env at env; {KEY_RULE}"),
    "profile-environment": (lambda c: _edit_profile(c, CENSYS, _set(["Environment"], ["CENSYS_TOKEN"])), None, f"catalog: {CENSYS} names Environment at Environment; {KEY_RULE}"),
    "profile-key-file": (lambda c: _edit_profile(c, CENSYS, _set(["key_file"], "/run/key")), None, f"catalog: {CENSYS} names key_file at key_file; {KEY_RULE}"),
    "profile-nested": (lambda c: _edit_profile(c, CENSYS, _set(["broker", "credential", "environment"], "KEY")), None, f"catalog: {CENSYS} names environment at broker.credential.environment; {KEY_RULE}"),
    "catalog-env": (None, lambda t: t["censys"].update(env={"CENSYS_TOKEN": "x"}), f"catalog: censys names env at env; {KEY_RULE}"),
    "catalog-key-file": (None, lambda t: t["censys"].setdefault("osint", {}).update(key_file="/run/key"), f"catalog: censys names key_file at osint.key_file; {KEY_RULE}"),
    "key-slot": (lambda c: _edit_profile(c, CENSYS, _argv("{key}")), None, f"catalog: {CENSYS} passes the slot {{key}} in argv_by_profile.host; {KEY_RULE}"),
    "token-slot": (lambda c: _edit_profile(c, CENSYS, _argv("--token={broker.api_token}")), None, f"catalog: {CENSYS} passes the slot {{broker.api_token}} in argv_by_profile.host; {KEY_RULE}"),
    "image-env": (lambda c: _dockerfile(c, "FROM scratch\nENV HOME=/tmp CENSYS_API_KEY=abc\n"), None, f"osint/Dockerfile:2: ENV names CENSYS_API_KEY, a key; {KEY_RULE}"),
    "image-env-old-form": (lambda c: _dockerfile(c, "FROM scratch\n# a comment\nENV shodan_token \\\n  abc\n"), None, f"osint/Dockerfile:3: ENV names shodan_token, a key; {KEY_RULE}"),
    "image-env-secret": (lambda c: _dockerfile(c, "FROM scratch\nENV API_SECRET=x\n"), None, f"osint/Dockerfile:2: ENV names API_SECRET, a key; {KEY_RULE}"),
}


def test_the_real_tree_delivers_no_key_another_way(check):
    assert _key_errors(check) == []
    # The image ENV the tracked Dockerfiles set name no key, the Go build's `GOFLAGS` among them.
    _dockerfile(check, "FROM scratch\nENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 HOME=/tmp\nENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=off\n")
    assert _key_errors(check) == []


@pytest.mark.parametrize("case", sorted(REFUSED_DELIVERY))
def test_check_repo_refuses_every_other_key_delivery(check, case):
    tree_edit, catalog_edit, message = REFUSED_DELIVERY[case]
    if tree_edit:
        tree_edit(check)
    assert _key_errors(check, catalog_edit) == [message]


@pytest.mark.parametrize("delivery", ["broker", "stdin"])
def test_check_repo_refuses_a_capability_on_a_profile_handed_a_key(check, delivery):
    # A capability such as `SETUID` would let the tool become the broker's user, so a profile handed a key adds none,
    # even one its catalog entry allows; the same capability on a profile handed none passes.
    allow = lambda t: t[name].update(capabilities_allowed=["CHOWN"])  # noqa: E731
    name, rel = ("censys", CENSYS) if delivery == "broker" else ("rdap", "profiles/osint/rdap.yaml")
    if delivery == "stdin":
        _edit_profile(check, rel, _set(["capabilities"], ["CHOWN"]))
        assert _profile_errors(check, allow) == []
        _edit_profile(check, rel, lambda d: d.update(credential_delivery="stdin", reads_key_once=True))
    else:
        _edit_profile(check, rel, _set(["capabilities"], ["CHOWN"]))
    message = f"catalog: {rel} adds CHOWN, and a profile whose tool is handed a key, by a broker or on its standard input, adds no capability"
    assert message in _profile_errors(check, allow)


@pytest.mark.parametrize("cap", ["SETUID", "SETGID"])
def test_check_repo_refuses_setuid_and_setgid(check, cap):
    # A tool that may change its user could become the broker's user, whose sockets alone the guard lets out.
    assert cap in check.mod.NEVER_CAPS
    _nmap_capabilities(check, f"[{cap.lower()}]")
    errors = _profile_errors(check, lambda t: t["nmap"].update(capabilities_allowed=[cap]))
    assert f"catalog: profiles/scout/nmap.yaml adds {cap}, {NEVER}" in errors
    assert f"catalog: nmap capabilities_allowed names {cap}, which no tool may be allowed (decision 0007)" in errors


def test_check_repo_runs_the_key_delivery_check(check, monkeypatch, capsys):
    # Every other check stands down, so the one error printed is this check's.
    for name in [n for n in vars(check.mod) if n.startswith("check_") and n != "check_key_delivery"]:
        monkeypatch.setattr(check.mod, name, lambda *args, **kwargs: None)
    _edit_profile(check, CENSYS, _argv("{key}"))
    assert check.mod.run(argparse.Namespace(record_renders=False, strict_freshness=False)) == 1
    out = capsys.readouterr().out
    assert f"error: catalog: {CENSYS} passes the slot {{key}} in argv_by_profile.host; {KEY_RULE}" in out.splitlines()
    assert "1 errors, 0 warnings" in out


# M5 PR1 1.1: endpoint_bound marks a tool whose ai lane call reaches one model endpoint the signed scope lists, so the
# gate refuses its call without the endpoint id the harness sets. Only a tool with the ai lane may carry it, and only true.
def test_endpoint_bound_is_accepted_on_an_ai_lane_tool_and_refused_elsewhere(check):
    assert check() == []
    assert check(lambda t: t["pyrit"].update(endpoint_bound=True)) == []
    assert "catalog: zap endpoint_bound must be true on a tool with the ai lane, or left out" in check(lambda t: t["zap"].update(endpoint_bound=True))
    for value in (False, "true", 1, None, []):
        errors = check(lambda t, v=value: t["garak"].update(endpoint_bound=v))
        assert "catalog: garak endpoint_bound must be true on a tool with the ai lane, or left out" in errors, value


# M5 PR4 4.1: mcp-scan's one mode is inspect, a scan of one port of the target, and every lane mcp call is held to the
# signed scope's mcp_servers by the gate whatever its catalog keys, so the entry carries no endpoint_bound. Its
# grandfathered key came off with its profile file in 4.4.
def test_mcp_scan_has_one_single_port_inspect_profile_and_no_endpoint_bound(check):
    entry = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["mcp-scan"]
    assert entry["profiles"] == {"inspect": "scan"} and entry["single_port"] == ["inspect"]
    assert "endpoint_bound" not in entry and "grandfathered" not in entry and entry["lanes"] == ["mcp"]
    assert check() == []


# M5 PR4 4.4: mcp-scan's inspect profile has its file, so mcp-scan's grandfathered key is off. The ceiling keeps its
# name, as it kept garak's: it only shrinks by edit, and holding mcp-scan there lets no other tool join. The file is
# for the catalog's one profile with the catalog's class, and its egress_port agrees with single_port. Failed before:
# the entry carried grandfathered: M5 and profiles/mcp/mcp-scan.inspect.yaml did not exist.
def test_mcp_scan_keeps_the_ceiling_and_its_profile_file_matches_the_catalog(check):
    entry = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["mcp-scan"]
    assert "grandfathered" not in entry and "planned_profiles" not in entry and entry["wrapper"] == "agent-scan/"
    assert "mcp-scan" in check.mod.GRANDFATHER_CEILING and len(check.mod.GRANDFATHER_CEILING) == CEILING_SIZE
    assert check.mod.GRANDFATHER_CEILING == GRANDFATHERED
    data = yaml.safe_load((REPO / "profiles" / "mcp" / "mcp-scan.inspect.yaml").read_text())
    assert (data["tool"], data["lane"], data["catalog_profile"], data["class"]) == ("mcp-scan", "mcp", "inspect", entry["profiles"]["inspect"])
    assert data["build"] == entry["wrapper"].rstrip("/") and data["egress_port"] == "port" and entry["single_port"] == ["inspect"]
    assert check() == [] and _profiles(check) == []
    at = "profiles/mcp/mcp-scan.inspect.yaml"
    # The file's class must be the catalog's.
    assert f"catalog: {at} has class scan, the catalog says exploit" in check(lambda t: t["mcp-scan"]["profiles"].update(inspect="exploit"))
    # Off the single_port list, the file's egress_port disagrees with the catalog.
    disagree = f"catalog: {at} egress_port and mcp-scan's single_port list disagree; a one-port profile needs both, any other profile neither"
    assert disagree in check(lambda t: t["mcp-scan"].pop("single_port"))
    # A file with no egress_port disagrees the other way.
    path = check.root / at
    path.write_text(path.read_text().replace("\negress_port: port\n", "\n"))
    assert disagree in check()


# Python reads the catalog with yaml.safe_load, which follows YAML 1.1 and takes yes, no,
# on and off in any case as booleans, and OPA reads the same bytes itself (gate.RULE_FILES) with only true and false, in
# lower, title or upper case, as booleans. Spelled `endpoint_bound: yes`, the key read true to binding.projection and
# to this check, and as the text "yes" to the gate, which then stopped holding garak's ai call to a listed endpoint. The
# check now reads the catalog as OPA does and refuses every value the two readers take apart. Failed before for every
# spelling below: the check passed yes and on as true, and named off only as a value other than true.
def _catalog_text(check, spelling):
    text = (REPO / "catalog" / "tools.yaml").read_text()
    assert text.count("      endpoint_bound: true\n") == 1
    (check.root / "catalog" / "tools.yaml").write_text(text.replace("      endpoint_bound: true\n", f"      endpoint_bound: {spelling}\n"))
    errors, warnings = [], []
    check.mod.check_catalog(errors, warnings, False)
    return errors


@pytest.mark.parametrize("spelling", ["yes", "Yes", "YES", "on", "On", "off"])
def test_endpoint_bound_spelled_as_a_yaml_1_1_boolean_is_refused(check, spelling):
    errors = _catalog_text(check, spelling)
    assert f"catalog: tools.garak.endpoint_bound is written {spelling}, which Python's YAML reader takes as a boolean and OPA, which loads the catalog for the gate, takes as text; write true or false" in errors
    assert "catalog: garak endpoint_bound must be true on a tool with the ai lane, or left out" in errors


@pytest.mark.parametrize("spelling", ["true", "True", "TRUE"])
def test_endpoint_bound_spelled_as_a_boolean_both_readers_share_is_accepted(check, spelling):
    assert _catalog_text(check, spelling) == []


# A node written with an explicit tag skips the resolver both readers above share, so `!!bool yes` read
# true to Python and passed the check, while OPA refuses to load the file and the gate answers no call. The check now
# refuses any tag written in the catalog, on a value or on a collection, and names its line. Failed before: `!!bool yes`,
# `!!str x` and `!!seq [ai]` passed the check, and `!custom x` stopped it with a constructor error.
@pytest.mark.parametrize("start, tagged, tag", [
    ("      endpoint_bound: ", "      endpoint_bound: !!bool yes", "tag:yaml.org,2002:bool"),
    ("      notes: ", "      notes: !!str x", "tag:yaml.org,2002:str"),
    ("      lanes: ", "      lanes: !!seq [ai]", "tag:yaml.org,2002:seq"),
    ("      notes: ", "      notes: !custom x", "!custom"),
])
def test_a_tag_written_anywhere_in_the_catalog_is_refused_with_its_line(check, start, tagged, tag):
    lines = (REPO / "catalog" / "tools.yaml").read_text().splitlines(keepends=True)
    garak = lines.index("    garak:\n")
    end = lines.index("    pyrit:\n")
    found = [i for i in range(garak, end) if lines[i].startswith(start)]
    assert len(found) == 1
    lines[found[0]] = tagged + "\n"
    (check.root / "catalog" / "tools.yaml").write_text("".join(lines))
    errors, warnings = [], []
    check.mod.check_catalog(errors, warnings, False)
    number = found[0] + 1
    assert errors == [f"catalog: catalog/tools.yaml line {number} writes the tag {tag}; OPA, which loads the catalog for the gate, can read a tagged value otherwise than Python's YAML reader or refuse the file, so write it with no tag"]


# Two merge keys in one mapping, `<<: {endpoint_bound: false}` then
# `<<: {endpoint_bound: true}`, read true to Python's YAML reader, which keeps the last merged value, and false to OPA,
# which keeps the first. Both readers this check compared merge alike, so it passed the catalog while the gate dropped
# garak's endpoint rule. The check now refuses a merge key, an anchor, an alias, and a key written twice in one mapping,
# each with its line, as tools.CatalogReader refuses a merge key and a repeated key. Failed before: every catalog below
# passed the check with no error.
def _garak_lines(check, replace):
    lines = (REPO / "catalog" / "tools.yaml").read_text().splitlines(keepends=True)
    garak = lines.index("    garak:\n")
    found = lines.index("      endpoint_bound: true\n")
    assert lines.count("      endpoint_bound: true\n") == 1 and found > garak
    lines[found:found + 1] = replace
    (check.root / "catalog" / "tools.yaml").write_text("".join(lines))
    errors, warnings = [], []
    check.mod.check_catalog(errors, warnings, False)
    return found + 1, garak + 1, errors


MERGE_ERROR = ("catalog: catalog/tools.yaml line {line} writes a YAML merge key (<<); OPA, which loads the catalog for "
               "the gate, keeps the first of two merged values and Python's YAML reader the last, so write each key out")


@pytest.mark.parametrize("merged", [
    ["      <<: {endpoint_bound: false}\n", "      <<: {endpoint_bound: true}\n"],
    ["      <<: [{endpoint_bound: false}, {endpoint_bound: true}]\n"],
])
def test_a_merge_key_in_the_catalog_is_refused_with_its_line(check, merged):
    line, _, errors = _garak_lines(check, merged)
    assert errors == [MERGE_ERROR.format(line=n) for n in range(line, line + len(merged))]


def test_an_anchor_and_an_alias_in_the_catalog_are_each_refused_with_their_line(check):
    line, garak, errors = _garak_lines(check, ["      endpoint_bound: &bound true\n", "      notes_bound: *bound\n"])
    assert errors == [
        f"catalog: catalog/tools.yaml line {line} writes the anchor &bound; OPA, which loads the catalog for the gate, "
        "need not read an anchored node as Python's YAML reader does, so write the value out where it is used",
        f"catalog: catalog/tools.yaml line {line + 1} writes the alias *bound; OPA, which loads the catalog for the gate, "
        "need not read an anchored node as Python's YAML reader does, so write the value out where it is used",
    ]
    assert garak < line


def test_a_key_written_twice_in_one_mapping_is_refused_with_its_line(check):
    line, _, errors = _garak_lines(check, ["      endpoint_bound: false\n", "      endpoint_bound: true\n"])
    assert errors == [f"catalog: catalog/tools.yaml line {line + 1} repeats a key its mapping already holds; OPA, which "
                      "loads the catalog for the gate, and Python's YAML reader need not keep the same one, so write each key once"]


# The reader comparison walked Python's keys and looked each up in OPA's reading, so a key the two readers
# take apart was never compared. A profile named no is the key False to yaml.safe_load, which estimate.py, notes.py,
# supply.py, scripts/facts.py and this checker's other checks still use, and the text "no" to OPA and to
# tools.parse_catalog; yes and on in one mapping are one key True to yaml.safe_load and two keys to OPA. The check now
# compares every key and each mapping's key count. Failed before: both catalogs below passed the check with no error.
def _jwt_tool_text(check, old, new):
    text = (REPO / "catalog" / "tools.yaml").read_text()
    assert text.count(old) == 1
    (check.root / "catalog" / "tools.yaml").write_text(text.replace(old, new))
    errors, warnings = [], []
    check.mod.check_catalog(errors, warnings, False)
    return errors


JWT_TOOL_PROFILES = "        offline: analyze\n        live: exploit\n      profile_never_auto:\n        live: [credential_use]\n"


def test_a_key_the_two_readers_take_apart_is_refused(check):
    errors = _jwt_tool_text(check, JWT_TOOL_PROFILES,
                            "        offline: analyze\n        live: exploit\n        no: exploit\n"
                            "      profile_never_auto:\n        live: [credential_use]\n        no: [credential_use]\n")
    assert errors == [
        f"catalog: tools.jwt_tool.{where} has a key written no, which Python's YAML reader takes as False and OPA, which loads the catalog for the gate, takes as 'no'; write the key as text both read alike, quoted if need be"
        for where in ("profiles", "profile_never_auto")
    ]


def test_two_keys_one_reader_takes_as_one_are_refused(check):
    errors = _jwt_tool_text(check, JWT_TOOL_PROFILES,
                            "        offline: analyze\n        live: exploit\n        yes: analyze\n        on: exploit\n"
                            "      profile_never_auto:\n        live: [credential_use]\n")
    assert errors == [
        "catalog: tools.jwt_tool.profiles holds 4 keys to OPA, which loads the catalog for the gate, and 3 to Python's YAML reader, which takes some of them as one key; Python's reader holds none of yes, on as written; write each key as text both read alike, quoted if need be"
    ]


def test_quoted_keys_both_readers_read_as_text_are_accepted(check):
    assert _jwt_tool_text(check, JWT_TOOL_PROFILES,
                          "        offline: analyze\n        live: exploit\n        'no': exploit\n        \"yes\": analyze\n        'on': exploit\n"
                          "      profile_never_auto:\n        live: [credential_use]\n        'no': [credential_use]\n") == []


# A mapping key YAML reads as other than text
# kept its type to both Python readers here, while OPA reads every key as text, so `{1: intrusive, "1": passive}` held
# two keys to the check and to tools.parse_catalog and one to the gate. The check now refuses such a key with its line,
# as tools.CatalogReader does. Failed before: the catalogs below reached the later checks, which named the two profiles
# as profiles with no file instead.
KEY_NOT_TEXT = ("catalog: catalog/tools.yaml line {line} writes a mapping key YAML reads as other than text; OPA, which "
                "loads the catalog for the gate, reads every key as text, so the gate and Python's YAML reader need not "
                "hold the same keys; quote the key")


@pytest.mark.parametrize("profiles", ['{1: intrusive, "1": passive}', '{"1": passive, 1: intrusive}'])
def test_an_int_key_beside_its_text_is_refused_with_its_line(check, profiles):
    old = "      profiles:\n" + JWT_TOOL_PROFILES
    text = (REPO / "catalog" / "tools.yaml").read_text()
    line = text[:text.index(old)].count("\n") + 1
    errors = _jwt_tool_text(check, old, f"      profiles: {profiles}\n      profile_never_auto:\n        live: [credential_use]\n")
    assert errors == [KEY_NOT_TEXT.format(line=line)]


@pytest.mark.parametrize("key", ["1", "true", "~", "1.5", "2026-11-12"])
def test_a_key_that_is_not_text_is_refused_with_its_line(check, key):
    text = (REPO / "catalog" / "tools.yaml").read_text()
    line = text[:text.index(JWT_TOOL_PROFILES)].count("\n") + 5  # the line after the four JWT_TOOL_PROFILES holds
    errors = _jwt_tool_text(check, JWT_TOOL_PROFILES, JWT_TOOL_PROFILES + f"        {key}: [credential_use]\n")
    assert errors == [KEY_NOT_TEXT.format(line=line)]


# OPA reads a plain key as YAML resolves it and then writes that value as text, so 1e3
# is the key "1000" to the gate, 0o17 is "15" and 1.5e2 is "150", while both Python readers here keep each as the text
# written. A catalog whose profiles are `{"1000": exploit, 1e3: recon}`, each with its file, passed this check, and the
# gate classed profile "1000" as recon. The check now refuses a plain key that is not a name (a letter or _, then
# letters, digits, _ and -) with its line, as tools.CatalogReader does. Failed before: every catalog below reached the
# later checks, which named the keys as profiles with no file instead.
KEY_NOT_NAME = ("catalog: catalog/tools.yaml line {line} writes a plain mapping key that is not a name of letters, "
                "digits, _ and - starting with a letter or _; OPA, which loads the catalog for the gate, reads a plain "
                "key as YAML resolves it, a number for some that Python's YAML reader keeps as text, and then writes "
                "that value as text, so the two need not hold the same keys; quote the key")


@pytest.mark.parametrize("key", ["1e3", "1E3", "1e-3", "1.5e2", "0o17", "08", "a.b"])
def test_a_plain_key_that_is_not_a_name_is_refused_with_its_line(check, key):
    text = (REPO / "catalog" / "tools.yaml").read_text()
    line = text[:text.index(JWT_TOOL_PROFILES)].count("\n") + 5  # the line after the four JWT_TOOL_PROFILES holds
    errors = _jwt_tool_text(check, JWT_TOOL_PROFILES, JWT_TOOL_PROFILES + f"        {key}: [credential_use]\n")
    assert errors == [KEY_NOT_NAME.format(line=line)]


@pytest.mark.parametrize("pair", [('"1000"', "1e3"), ('"1000"', "1E3"), ('"0.001"', "1e-3"), ('"150"', "1.5e2"), ('"15"', "0o17")])
@pytest.mark.parametrize("order", ["twin first", "twin last"])
def test_a_plain_number_key_beside_its_formatted_twin_is_refused_with_its_line(check, pair, order):
    twin, plain = pair
    written = [f"{twin}: exploit", f"{plain}: analyze"]
    profiles = "{" + ", ".join(written if order == "twin first" else written[::-1]) + "}"
    old = "      profiles:\n" + JWT_TOOL_PROFILES
    text = (REPO / "catalog" / "tools.yaml").read_text()
    line = text[:text.index(old)].count("\n") + 1
    errors = _jwt_tool_text(check, old, f"      profiles: {profiles}\n      profile_never_auto:\n        live: [credential_use]\n")
    assert errors == [KEY_NOT_NAME.format(line=line)]


@needs_opa
def test_opa_reads_every_tool_of_the_catalog_as_python_does(tmp_path):
    # The gate loads catalog/tools.yaml itself; binding.projection and this check read it through PyYAML. Every value
    # must read the same to both, except a date, which OPA reads as its year-month-day text and no rule of the gate reads.
    import datetime
    import json
    import subprocess

    from knight import opa

    out = subprocess.run(opa.argv("eval", "--format", "json", "--data", str(REPO / "catalog" / "tools.yaml"), "data.catalog.tools"),
                         capture_output=True, check=True, env={}, timeout=60).stdout
    gate_reads = json.loads(out)["result"][0]["expressions"][0]["value"]

    def plain(value):
        if isinstance(value, dict):
            return {k: plain(v) for k, v in value.items()}
        if isinstance(value, list):
            return [plain(v) for v in value]
        return value.isoformat() if isinstance(value, datetime.date) else value

    python_reads = plain(yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"])
    assert json.dumps(gate_reads, sort_keys=True) == json.dumps(python_reads, sort_keys=True)
    assert gate_reads["garak"]["endpoint_bound"] is True


# M5 PR1 1.4: garak's fixed-probes profile has its file, so garak's grandfathered key is off; the two profiles still
# to come are listed under planned_profiles, which must not have files. The ceiling keeps its name: it only shrinks
# by edit, and holding garak there lets no other tool join.
def test_garak_keeps_the_ceiling_and_its_profile_files_match_its_planned_profiles(check):
    garak = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["garak"]
    assert "grandfathered" not in garak and garak["planned_profiles"] == ["harmful-content", "adaptive"]
    assert "garak" in check.mod.GRANDFATHER_CEILING and len(check.mod.GRANDFATHER_CEILING) == CEILING_SIZE
    assert check() == [] and _profiles(check) == []
    # Without planned_profiles, the two profiles with no file are each an error.
    errors = check(lambda t: t["garak"].pop("planned_profiles"))
    for name in ("harmful-content", "adaptive"):
        assert f"catalog: garak profile {name} has no file profiles/ai/garak.{name}.yaml; add it, or remove the profile from the catalog" in errors
    # The profile with a file cannot be listed as planned.
    errors = check(lambda t: t["garak"].update(planned_profiles=["fixed-probes", "harmful-content", "adaptive"]))
    assert "catalog: garak profile fixed-probes is planned but profiles/ai/garak.fixed-probes.yaml exists; take it off planned_profiles" in errors


# Three cloud range tools enter the catalog as proposed, in lane emulate. Each row is the id, the
# Software Package Data Exchange (SPDX) license and the upstream repository read on 2026-11-09, and the never-auto
# effects the entry carries.
CLOUD_RANGES = (
    ("stratus-red-team", "Apache-2.0", "/DataDog/stratus-red-team", ["privilege_escalation", "persistence", "data_change"]),
    ("cloudgoat", "BSD-3-Clause", "/RhinoSecurityLabs/cloudgoat", ["data_change"]),
    ("iam-vulnerable", "MIT", "/BishopFox/iam-vulnerable", ["data_change"]),
)
CLOUD_RANGE_IDS = tuple(row[0] for row in CLOUD_RANGES)
# Every key a cloud range entry carries, and no other. A profiles map would class the tool from profile files that do
# not exist. grandfathered is for a current tool the gate allows with no profile file; check_repo refuses it on a
# proposed tool, and it would put the tool on the list that only shrinks. A version, image, digest or runtime key such
# as isolation_min would be a pin or a setting ahead of the pull request that builds the image in milestone M6, and
# check_catalog refuses no unknown key, so this set is what keeps them out.
CLOUD_RANGE_KEYS = {"lanes", "class", "status", "origin", "never_auto", "license", "upstream", "last_reviewed", "notes"}


@pytest.mark.parametrize(("name", "license_id", "path", "never_auto"), CLOUD_RANGES, ids=CLOUD_RANGE_IDS)
def test_the_three_cloud_range_tools_are_catalogued_as_proposed_exploit_class_tools_in_lane_emulate(
        check, name, license_id, path, never_auto):
    assert check() == []
    t = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"][name]
    assert set(t) == CLOUD_RANGE_KEYS
    assert t["lanes"] == ["emulate"]
    assert t["class"] == "exploit"
    assert t["status"] == "proposed"
    assert t["origin"] == "third_party"
    upstream = urlsplit(t["upstream"])
    assert (upstream.scheme, upstream.netloc, upstream.path) == ("https", "github.com", path)
    assert t["license"] == license_id
    assert t["never_auto"] == never_auto
    # No version, tag or digest in the notes either, which would read as a pin.
    assert isinstance(t["notes"], str) and not re.search(r"\d\.\d|\bv\d|sha256", t["notes"])
    # The gate refuses the tool for its status alone (policy/gate.rego tool_runnable), so the notes credit the refusal
    # to the status. A missing profile, image or pin plays no part in the gate, and the scope has no cloud account target
    # kind that could list the sandbox account the notes ask for: its cloud_accounts subjects (schemas/scope.schema.json)
    # are the open source intelligence lane's, which policy/gate.rego osint_subject_ok takes for lookups only. No cloud
    # account target decision record exists yet, so the notes name the milestone and no record.
    assert "the gate refuses it because its status is proposed" in t["notes"]
    assert "the scope has no cloud account target kind yet" in t["notes"]
    assert "cloud_accounts subjects allow lookups only" in t["notes"]
    assert "until cloud account target rules are designed and built in milestone M6" in t["notes"]
    assert not re.search(r"pin exists, so the gate refuses|the scope lists|no cloud account kind|decision record",
                         t["notes"])


@pytest.mark.parametrize("name", CLOUD_RANGE_IDS)
def test_a_cloud_range_tool_set_to_current_fails_the_checker_for_want_of_a_profile_file(check, name):
    errors = check(lambda t: t[name].update(status="current"))
    assert errors == [check.mod._no_profile(name, "emulate")]
    assert errors[0].startswith(f"catalog: {name} has no profile file in lane emulate")
