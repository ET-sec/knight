"""scripts/check_repo.py catalog rules, on a copied catalog: origin and upstream, wrapper folders, one profile file per
catalog profile, a profile file's class and build folder agreeing with the catalog, the grandfather list, the bar a runnable
tool in lane re must clear, the capabilities a profile may add, and the never-auto effects a web exploit profile lists."""

import argparse
import datetime
import importlib.util
import json
import re
import shutil
from pathlib import Path
from urllib.parse import urlsplit

import gitrepo
import pytest
import yaml
from opabin import needs_opa

from knight import accountsource, scope

REPO = Path(__file__).resolve().parents[1]


class _NoAliases(yaml.SafeDumper):
    """yaml.safe_dump, but an edit that shares a value between two tools writes it out twice, since check_catalog
    refuses an anchor and an alias."""

    def ignore_aliases(self, data):
        return True


def _checker(tmp_path, monkeypatch, dirs):
    for d in dirs:
        shutil.copytree(REPO / d, tmp_path / d)
    (tmp_path / "containers/crawler").mkdir(parents=True)
    (tmp_path / "containers/browser").mkdir(parents=True)
    # The browse profile builds from containers/browser/, which is a browser folder by the image its Dockerfile names.
    # Playwright's second image, containers/browser-signin/, is one too, held to the first's base and packages.
    (tmp_path / "containers/browser-signin").mkdir(parents=True)
    for name in ("containers/browser/Dockerfile", "containers/browser/requirements.txt", "containers/browser/tool.lock", "containers/browser-signin/Dockerfile", "containers/browser-signin/requirements.txt"):
        shutil.copy(REPO / name, tmp_path / name)
    (tmp_path / "containers/zap").mkdir(parents=True)
    (tmp_path / "containers/zap-active").mkdir(parents=True)
    (tmp_path / "containers/osint").mkdir(parents=True)
    (tmp_path / "containers/replay").mkdir(parents=True)
    (tmp_path / "containers/signin").mkdir(parents=True)
    (tmp_path / "containers/oidcflow").mkdir(parents=True)
    (tmp_path / "containers/api-map").mkdir(parents=True)
    (tmp_path / "containers/naabu").mkdir(parents=True)
    (tmp_path / "containers/nmap").mkdir(parents=True)
    (tmp_path / "containers/garak").mkdir(parents=True)
    (tmp_path / "containers/pyrit").mkdir(parents=True)
    (tmp_path / "containers/agent-scan").mkdir(parents=True)
    (tmp_path / "containers/mcpfuzz").mkdir(parents=True)
    (tmp_path / "containers/mcp-call").mkdir(parents=True)
    (tmp_path / "containers/agent-probe").mkdir(parents=True)
    (tmp_path / "containers/canary").mkdir(parents=True)
    (tmp_path / "containers/invoke-atomic").mkdir(parents=True)
    # caldera-import's code folder, which its catalog entry names(without it every clean check
    # here failed on the missing folder).
    (tmp_path / "containers/caldera-import").mkdir(parents=True)
    # github-org's, which its entry names.
    (tmp_path / "containers/github-org").mkdir(parents=True)
    # nuclei's build folder, which its catalog entry names as its wrapper.
    (tmp_path / "containers/nuclei").mkdir(parents=True)
    (tmp_path / "containers/jwt_tool").mkdir(parents=True)
    # kubescape's build folder, which its entry names as its wrapper.
    (tmp_path / "containers/kubescape").mkdir(parents=True)
    # The confirm tool's code folder, which its catalog entry names.
    (tmp_path / "containers/confirm").mkdir(parents=True)
    (tmp_path / "containers/directory-paths").mkdir(parents=True)
    (tmp_path / "containers/smugglex").mkdir(parents=True)
    (tmp_path / "containers/re-identify").mkdir(parents=True)
    (tmp_path / "containers/ghidra").mkdir(parents=True)
    (tmp_path / "containers/rea").mkdir(parents=True)
    (tmp_path / "containers/wcvs").mkdir(parents=True)
    (tmp_path / "containers/tshark").mkdir(parents=True)
    (tmp_path / "containers/zeek").mkdir(parents=True)
    # The disguised crawl's wrapper folder, which its catalog entry names; and since its run arm came its
    # profile builds from it, a browser folder by the image its Dockerfile names.
    (tmp_path / "containers/stealth").mkdir(parents=True)
    shutil.copy(REPO / "containers/stealth" / "Dockerfile", tmp_path / "containers/stealth" / "Dockerfile")
    (tmp_path / "containers/param-finder").mkdir(parents=True)
    (tmp_path / "containers/subfinder").mkdir(parents=True)
    (tmp_path / "containers/s3scanner").mkdir(parents=True)
    (tmp_path / "containers/dnsx").mkdir(parents=True)
    (tmp_path / "containers/ffuf").mkdir(parents=True)
    (tmp_path / "containers/grpcurl").mkdir(parents=True)
    (tmp_path / "containers/graphql-cop").mkdir(parents=True)
    (tmp_path / "containers/sqlmap").mkdir(parents=True)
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


BARE = ("catalog", "profiles", "docs/tools")


def _re_stand_ins(root: Path) -> None:
    """A stand-in policy test and lab fixture, staged under `root`, for each tool of lane re the real catalog holds as
    current, so a copied tree with neither clears the bar such a tool must clear (check_repo.py _re_bar)."""
    for name, tool in yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"].items():
        if "re" in tool["lanes"] and tool["status"] == "current":
            for path, text in ((f"policy/{name}_test.rego", f"test_re_allows_{name.replace('-', '_')} if true\n"), (f"tests/fixtures/{name}/stand-in", "a stand-in\n")):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).write_text(text)
                gitrepo.stage(root, path)


@pytest.fixture
def check(tmp_path, monkeypatch):
    """The checker over a tree with no policy test and no lab fixture, but for a stand-in of both for each tool of lane re
    the catalog holds as current, so a test of another tool's entry reads the same on the day one turns current."""
    run = _checker(tmp_path, monkeypatch, BARE)
    _re_stand_ins(tmp_path)
    return run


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


def test_image_of_names_a_tool_that_has_a_folder_of_its_own(check):
    # nmap-scripts runs in the image containers/nmap/ builds. Failed before the key: check_repo.py read none.
    for bad in ("nowhere", "nmap-scripts", "agent-probe", None, ["nmap"], ""):
        assert any("nmap-scripts image_of" in e for e in check(lambda t, bad=bad: t["nmap-scripts"].update(image_of=bad))), bad
    assert any("nmap-scripts image_of" in e for e in check(lambda t: t["nmap-scripts"].update(wrapper="nmap/")))
    # Its profiles build that tool's folder and no other.
    assert any("nmap/, which is not nmap-scripts's" in e for e in check(lambda t: t["nmap-scripts"].update(image_of="naabu")))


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
# no grandfathered key, and the shallow clone the unit test shards check out does not hold that commit. nuclei, jwt_tool, tshark
# and zeek each left with its first profile file.
GRANDFATHERED = frozenset({"garak", "pyrit", "mcp-scan", "metasploit"})
CEILING_SIZE = 4


def test_tshark_and_zeek_are_no_longer_grandfathered():
    """tshark has its image and profile, so its key came off, and Zeek has its own, so both keys of the
    capture lane are off and neither name can come back (GRANDFATHER_CEILING). Failed before: Zeek's catalog entry
    still carried `grandfathered: M6`, it had no wrapper folder and no profile, and the ceiling still named it."""
    entries = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]
    for tool in ("tshark", "zeek"):
        assert "grandfathered" not in entries[tool] and entries[tool]["wrapper"] == f"{tool}/", tool
        assert (REPO / "profiles" / "capture" / f"{tool}.yaml").is_file(), tool
    assert not {"tshark", "zeek"} & GRANDFATHERED


@pytest.mark.parametrize("families", [{"check": ["remote_code_execution"]}, {"check": []}, {"exploit": ["default_credential"]}, ["default_credential"],
                                      {"check": "default_credential"}, {"check": ["default_credential", "default_credential"]}, {}])
def test_a_catalog_module_family_off_the_closed_set_is_refused(check, families):
    assert check() == []
    [error] = check(lambda t: t["metasploit"].update(module_families=families))
    assert error.startswith("catalog: metasploit module_families must map ")


def test_a_metasploit_profile_with_no_family_of_its_own_is_refused(check):
    # The gate's rule holds a profile the catalog lists under module_families, so one added later and not listed
    # would pass it unasked. Failed before: the checker took it.
    wanted = "catalog: metasploit module_families must map "
    assert any(e.startswith(wanted) for e in check(lambda t: t["metasploit"]["profiles"].update(run="exploit")))
    assert any(e.startswith(wanted) for e in check(lambda t: t["metasploit"].pop("module_families")))


def test_a_tool_cannot_join_the_grandfather_list(check):
    def newcomer(t):
        t["newcomer"] = dict(t["testssl"], status="current", grandfathered="M6")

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


def test_a_current_re_tool_needs_a_profile_a_policy_test_and_a_lab_fixture(tmp_path, monkeypatch):
    bare = _checker(tmp_path, monkeypatch, BARE)
    # Ghidra has a profile file, so the tree with none is made here.
    for path in (tmp_path / "profiles" / "re").glob("ghidra*.yaml"):
        path.unlink()
    gitrepo.stage(tmp_path, "profiles")
    errors = bare(_current_ghidra)
    for message in RE_BAR:
        assert errors.count(message) == 1, message


def test_the_real_tree_holds_a_current_re_tool_to_all_three_bars(real_tree):
    assert real_tree() == []
    # Ghidra meets all three, so only the owner's word stands between it and current.
    assert not set(RE_BAR) & set(real_tree(_current_ghidra))
    # A policy test that only names ghidra, as a refusal does, is not the rule the bar asks for.
    rules = real_tree.root / "policy" / "gate_artifact_test.rego"
    text = rules.read_text(encoding="utf-8")
    assert text.count("\ntest_re_allows_ghidra if {") == 1
    rules.write_text(text.replace("\ntest_re_allows_ghidra if {", "\ntest_re_refuses_ghidra if {"), encoding="utf-8")
    assert set(RE_BAR) & set(real_tree(_current_ghidra)) == {RE_BAR[1]}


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
    # The gate ranks runc, gvisor and vm, and refuses every call to a tool whose minimum is none of them.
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
    # The test plants its own planned profile: ZAP's active profile, classed for the gate, with its file taken out of the
    # temp tree, so knight run would refuse it. No catalog entry keeps a planned profile once its file lands.
    def planned(t):
        t["zap"]["planned_profiles"] = ["active"]

    active = check.root / "profiles" / "web" / "zap.active.yaml"
    active.unlink(missing_ok=True)
    gitrepo.stage(check.root, "profiles/web")
    assert check(planned) == []
    assert any("zap profile active has no file profiles/web/zap.active.yaml" in e for e in check(lambda t: t["zap"].pop("planned_profiles", None)))
    active.write_text("class: exploit\ncatalog_profile: active\n")
    gitrepo.stage(check.root, "profiles/web/zap.active.yaml")
    assert any("zap profile active is planned but profiles/web/zap.active.yaml exists" in e for e in check(planned))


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


# A proposed tool the test adds to the temporary catalog, shaped as mcp-fuzz was before it was current, so the
# lookalike case reads one entry the checker holds to nothing but its origin and upstream, whatever the real
# catalog's tools become.
LOOKALIKE = "lookalike-fixture"
PROPOSED = {"lanes": ["mcp"], "class": "scan", "status": "proposed", "origin": "in_house", "license": "Apache-2.0",
            "upstream": "https://github.com/ET-sec/knight", "last_reviewed": datetime.date(2026, 10, 13)}


def test_in_house_means_exactly_knights_own_repository(check):
    # A lookalike upstream is third_party, so calling it in_house is an error and calling it third_party is not.
    lookalike = "https://github.com/ET-sec/knightsec"
    assert any("does not agree" in e for e in check(lambda t: t["mcp-fuzz"].update(upstream=lookalike)))
    # The fixture tool as written is no error, and in house with the lookalike upstream it is one.
    assert check(lambda t: t.update({LOOKALIKE: dict(PROPOSED)})) == []
    assert any(LOOKALIKE in e and "does not agree" in e for e in check(lambda t: t.update({LOOKALIKE: dict(PROPOSED, upstream=lookalike)})))
    assert not any(LOOKALIKE in e for e in check(lambda t: t.update({LOOKALIKE: dict(PROPOSED, upstream=lookalike, origin="third_party")})))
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
    (check.root / "sandbox/guard").mkdir(parents=True)
    errors = check(lambda t: t["scrapling"].update(wrapper="guard/"))
    assert "catalog: profiles/web/scrapling.fetch.yaml builds containers/crawler/, which is not scrapling's wrapper folder" in errors
    errors = check(lambda t: t["scrapling"].pop("wrapper"))
    assert "catalog: profiles/web/scrapling.fetch.yaml builds containers/crawler/, which is not scrapling's wrapper folder" in errors


def test_zap_active_base_must_equal_zaps_locked_base(check):
    # zap's second image builds from containers/zap-active/, which the catalog names under extra_builds; wrapper stays containers/zap/.
    tools = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]
    assert tools["zap"]["wrapper"] == "zap/" and tools["zap"]["extra_builds"] == ["zap-active"]
    root = check.root
    shutil.copy(REPO / "containers/zap" / "tool.lock", root / "containers/zap" / "tool.lock")
    shutil.copy(REPO / "containers/nmap" / "Dockerfile", root / "containers/nmap" / "Dockerfile")
    real = (REPO / "containers/zap-active" / "Dockerfile").read_text()
    (root / "containers/zap-active" / "Dockerfile").write_text(real)

    def run():
        errors = []
        check.mod.check_extra_builds(errors)
        return errors

    assert run() == []
    # The checker reads images.STAGED from its source, since the repo-checks job does not install what knight.images imports.
    assert check.mod._staged_table() == {"zap-active": (("harden.py", "zap"),),
                                         "stealth": (("browse.py", "browser"),)}
    locked = json.loads((REPO / "containers/zap" / "tool.lock").read_text())["artifacts"][0]["ref"]
    assert f"FROM {locked}\n" in real
    # A base bumped in containers/zap-active/Dockerfile alone, or in containers/zap/tool.lock alone, fails: both FROM lines move together.
    other = locked.split("@")[0] + "@sha256:" + "0" * 64
    (root / "containers/zap-active" / "Dockerfile").write_text(real.replace(f"FROM {locked}\n", f"FROM {other}\n"))
    assert run() == [f"containers/zap-active/Dockerfile: its base {other} is not {locked}, the base containers/zap/tool.lock locks; zap's images move to a new base together"]
    (root / "containers/zap-active" / "Dockerfile").write_text(real.replace(f"FROM {locked}\n", f"FROM {locked}\nFROM {locked}\n"))
    assert run() == ["containers/zap-active/Dockerfile: needs exactly one FROM line with no stage name, last, the base containers/zap/tool.lock locks"]
    # Since the API scan, the image takes two named stages before it: the PyYAML files of that same base,
    # and the in-image wrapper built by the Go builder containers/nmap/Dockerfile pins. A stage from any other image fails.
    go = next(line for line in (REPO / "containers/nmap" / "Dockerfile").read_text().splitlines() if line.startswith("FROM golang:")).split()[1]
    assert f"FROM {locked} AS pyyaml\n" in real and f"FROM {go} AS wrapper\n" in real
    (root / "containers/zap-active" / "Dockerfile").write_text(real.replace(f"FROM {locked} AS pyyaml\n", f"FROM {other} AS pyyaml\n"))
    assert run() == [f"containers/zap-active/Dockerfile: its stage pyyaml builds from {other}, which is neither the base containers/zap/tool.lock locks nor the Go builder containers/nmap/Dockerfile pins"]
    elsewhere = go.split("@")[0] + "@sha256:" + "1" * 64
    (root / "containers/zap-active" / "Dockerfile").write_text(real.replace(f"FROM {go} AS wrapper\n", f"FROM {elsewhere} AS wrapper\n"))
    assert run() == [f"containers/zap-active/Dockerfile: its stage wrapper builds from {elsewhere}, which is neither the base containers/zap/tool.lock locks nor the Go builder containers/nmap/Dockerfile pins"]
    (root / "containers/zap-active" / "Dockerfile").write_text(real.replace(f"FROM {go} AS wrapper\n", f"FROM {go}\n"))
    assert run() == ["containers/zap-active/Dockerfile: needs exactly one FROM line with no stage name, last, the base containers/zap/tool.lock locks"]
    (root / "containers/zap-active" / "Dockerfile").write_text(real.replace(f"FROM {locked}\n", f"FROM {locked} AS final\n"))
    assert run() == ["containers/zap-active/Dockerfile: needs exactly one FROM line with no stage name, last, the base containers/zap/tool.lock locks"]
    (root / "containers/zap-active" / "Dockerfile").write_text(real)
    # The folder holds no lock of its own and no harden.py of its own: zap's lock and zap's harden.py are the ones.
    (root / "containers/zap-active" / "tool.lock").write_text("{}")
    (root / "containers/zap-active" / "harden.py").write_text("ADDONS = {}\n")
    assert run() == [
        "containers/zap-active/harden.py: zap-active holds its own harden.py; the build stages containers/zap/harden.py there, so delete it",
        "containers/zap-active/tool.lock: zap-active holds its own tool lock; zap's image is locked once, in containers/zap/tool.lock, so delete it",
    ]
    (root / "containers/zap-active" / "tool.lock").unlink()
    (root / "containers/zap-active" / "harden.py").unlink()
    (root / "containers/zap" / "tool.lock").unlink()
    assert run()[0].startswith("containers/zap-active/Dockerfile: cannot read containers/zap/tool.lock to compare its base: ")
    # The catalog key itself: existing folders around a third-party tool that has a wrapper, which a profile may build.
    assert "catalog: zap extra_builds ['nowhere'] must list existing folders, each a second image Knight builds around a third_party tool's wrapper" in check(
        lambda t: t["zap"].update(extra_builds=["nowhere"]))
    assert "catalog: crtsh extra_builds ['zap-active'] must list existing folders, each a second image Knight builds around a third_party tool's wrapper" in check(
        lambda t: t["crtsh"].update(extra_builds=["zap-active"]))
    profile = root / "profiles" / "web" / "zap.baseline.yaml"
    profile.write_text(profile.read_text().replace("build: zap\n", "build: zap-active\n"))
    assert check() == []
    assert "catalog: profiles/web/zap.baseline.yaml builds containers/zap-active/, which is not zap's wrapper folder" in check(lambda t: t["zap"].pop("extra_builds"))


def test_an_extra_build_beside_a_lock_of_wheels_takes_the_wrappers_own_base_and_its_packages_by_hash(check):
    """containers/browser/tool.lock names wheels and no base image, so check_extra_builds holds containers/browser-signin/ to
    the base containers/browser/Dockerfile builds from and to containers/browser/requirements.txt byte for byte, installed by hash alone.
    Failed before it: any extra build of Playwright was refused as a lock whose base cannot be read."""
    tools = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]
    assert tools["playwright"]["wrapper"] == "browser/" and tools["playwright"]["extra_builds"] == ["browser-signin"]
    root, folder = check.root, check.root / "containers/browser-signin"
    real, pinned = (folder / "Dockerfile").read_text(), (folder / "requirements.txt").read_bytes()

    def run():
        errors = []
        check.mod.check_extra_builds(errors)
        return [e for e in errors if e.startswith("containers/browser")]

    assert run() == []
    base = next(line for line in (REPO / "containers/browser" / "Dockerfile").read_text().splitlines() if line.startswith("FROM ")).split()[1]
    other = base.split("@")[0] + "@sha256:" + "0" * 64
    # A base bumped in one of the two files alone fails, whichever it is.
    moved = f"its base {other} is not {base}, the base containers/browser/Dockerfile builds from; playwright's images move to a new base together"
    (folder / "Dockerfile").write_text(real.replace(f"FROM {base}\n", f"FROM {other}\n"))
    assert run() == [f"containers/browser-signin/Dockerfile: {moved}"]
    (folder / "Dockerfile").write_text(real)
    first = (root / "containers/browser" / "Dockerfile").read_text()
    (root / "containers/browser" / "Dockerfile").write_text(first.replace(f"FROM {base}\n", f"FROM {other}\n"))
    assert run() == [f"containers/browser-signin/Dockerfile: its base {base} is not {other}, the base containers/browser/Dockerfile builds from; "
                     "playwright's images move to a new base together"]
    # A wrapper folder with no FROM line gives no base to hold it to, which is refused and never passed over.
    (root / "containers/browser" / "Dockerfile").write_text("# nothing\n")
    [error] = run()
    assert error.startswith("containers/browser-signin/Dockerfile: cannot read containers/browser/tool.lock to compare its base: ") and "no FROM line" in error
    (root / "containers/browser" / "Dockerfile").write_text(first)
    # Its packages: another hash, a missing file, a link, and an install that does not check the hashes.
    (folder / "requirements.txt").write_bytes(pinned + b"# one more line\n")
    assert run() == ["containers/browser-signin/requirements.txt: differs from containers/browser/requirements.txt, whose wheels containers/browser/tool.lock locks; copy it"]
    (folder / "requirements.txt").unlink()
    missing = ["containers/browser-signin/requirements.txt: missing, or a link; browser-signin installs the packages containers/browser/requirements.txt pins"]
    assert run() == missing
    (folder / "requirements.txt").symlink_to(root / "containers/browser" / "requirements.txt")
    assert run() == missing
    (folder / "requirements.txt").unlink()
    (folder / "requirements.txt").write_bytes(pinned)
    (folder / "Dockerfile").write_text(real.replace(" --require-hashes", ""))
    [error] = run()
    assert error.startswith("containers/browser-signin/Dockerfile: pip installs without --require-hashes -r requirements.txt")
    (folder / "Dockerfile").write_text(real)
    # And no lock of its own: containers/browser/tool.lock is the tool's one lock.
    (folder / "tool.lock").write_text("{}")
    assert run() == ["containers/browser-signin/tool.lock: browser-signin holds its own tool lock; playwright's image is locked once, in containers/browser/tool.lock, so delete it"]


def test_an_in_house_tool_builds_from_its_code_folder(check):
    def no_code(tools):
        del tools["crtsh"]["code"]

    assert "catalog: profiles/osint/crtsh.yaml builds containers/osint/, which is not crtsh's code folder" in check(no_code)

    def missing(tools):
        tools["rdap"]["code"] = "nowhere/"

    assert "catalog: rdap code nowhere/ must be an existing folder holding an in_house tool's code" in check(missing)

    def third_party_code(tools):
        tools["scrapling"]["code"] = "osint/"

    assert "catalog: scrapling code osint/ must be an existing folder holding an in_house tool's code" in check(third_party_code)


def test_an_in_house_tool_names_an_extra_build_folder_only_from_the_closed_list(check):
    """api-map's browser profile builds from containers/browser/, its image folder,
    by one listed pair. No general permission: any other in_house tool naming another folder, and api-map naming any
    folder but containers/browser/, is still not its code folder. Failed before 6d: the browser profile was refused."""
    assert check.mod.IN_HOUSE_EXTRA_BUILDS == frozenset({("api-map", "browser")})
    assert not [e for e in check() if "api-map" in e]

    def rewrite(name, old, new):
        path = check.root / "profiles" / "web" / name
        path.write_text(path.read_text().replace(old, new))

    # Another in_house tool may not build from containers/browser/, the listed folder.
    rewrite("api-map.static.yaml", "build: api-map\n", "build: browser\n")
    rewrite("api-map.browser.yaml", "build: browser\n", "build: crawler\n")
    errors = check()
    # The static profile is api-map's too, so the pair lets it build containers/browser/; it is then held to the browser mark.
    assert "catalog: profiles/web/api-map.static.yaml builds containers/browser/, which is not api-map's code folder" not in errors
    assert any(e.startswith("catalog: profiles/web/api-map.static.yaml builds containers/browser/, a browser image folder") for e in errors)
    # api-map may not build from a third-party tool's folder the list does not name.
    assert "catalog: profiles/web/api-map.browser.yaml builds containers/crawler/, which is not api-map's code folder" in errors
    rewrite("api-map.static.yaml", "build: browser\n", "build: api-map\n")
    rewrite("api-map.browser.yaml", "build: crawler\n", "build: browser\n")
    assert not [e for e in check() if "api-map" in e]
    # The pair names api-map alone: the same folder from another in_house tool is refused.
    path = check.root / "profiles" / "osint" / "crtsh.yaml"
    path.write_text(path.read_text().replace("build: osint\n", "build: browser\n"))
    assert "catalog: profiles/osint/crtsh.yaml builds containers/browser/, which is not crtsh's code folder" in check()



def test_the_agent_probe_is_current_in_house_with_its_folder_and_needs_its_profile(check):
    # Entered as proposed and promoted to current later, with its live test.
    entry = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["agent-probe"]
    assert (entry["status"], entry["origin"], entry["code"], entry["lanes"], entry["class"]) == ("current", "in_house", "agent-probe/", ["scout"], "recon")
    assert entry["profiles"] == {"fingerprint": "recon"} and entry["single_port"] == ["fingerprint"]
    assert entry["upstream"] == "https://github.com/ET-sec/knight" and "GET only" in entry["notes"]
    # The in-house entry with its folder passes.
    assert check() == []
    # Without its folder it fails.
    (check.root / "containers/agent-probe").rmdir()
    assert "catalog: agent-probe code agent-probe/ must be an existing folder holding an in_house tool's code" in check()
    (check.root / "containers/agent-probe").mkdir(parents=True)
    # A copy with the profile file removed fails, since the gate would allow a call Knight has no profile to run.
    (check.root / "profiles" / "scout" / "agent-probe.fingerprint.yaml").unlink()
    errors = check()
    assert any("catalog: agent-probe has no profile file in lane scout" in e for e in errors), errors


def test_an_osint_source_needs_its_osint_map(check):
    def bare(tools):
        del tools["mail_posture"]["osint"]

    assert "catalog: mail_posture is an osint source only when it lists lane osint alone and carries an osint map" in check(bare)


def test_a_verification_row_with_an_unknown_kind_fails(tmp_path, monkeypatch):
    check = _checker(tmp_path, monkeypatch, ("catalog", "config/schemas", "tests/fixtures/replay", "tests/fixtures/verify", "profiles/ai"))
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
    # A row that reads the body needs its static fixture too, a page that shows the marker to every request (a later
    # addition; this line failed before the fix).
    (check.root / "tests/fixtures/replay/40018-static.jsonl").unlink()
    assert any("row 40018 needs the fixture tests/fixtures/replay/40018-static.jsonl" in e for e in errors())


def test_the_ai_rows_match_the_garak_profiles_probes_and_the_canary_oracle(tmp_path, monkeypatch):
    check = _checker(tmp_path, monkeypatch, ("catalog", "config/schemas", "tests/fixtures/replay", "tests/fixtures/verify", "profiles/ai"))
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


def test_the_harmful_content_rows_match_the_harmful_content_profiles_probes(tmp_path, monkeypatch):
    # check_ai_verification held ai.garak_fixed_probes alone to its profile's probes, so a row less or
    # more under ai.garak_harmful_content passed. Failed before: neither edit gave an error.
    check = _checker(tmp_path, monkeypatch, ("catalog", "config/schemas", "tests/fixtures/replay", "tests/fixtures/verify", "profiles/ai"))
    path = check.root / "catalog" / "verification.yaml"
    real = yaml.safe_load(path.read_text())

    def errors(edit):
        doc = yaml.safe_load(yaml.safe_dump(real))
        edit(doc["verification"]["ai"]["garak_harmful_content"])
        path.write_text(yaml.safe_dump(doc))
        found: list[str] = []
        check.mod.check_verification(found)
        return found

    assert errors(lambda rows: None) == []
    assert errors(lambda rows: rows.pop("knight_leak")) == [
        "catalog/verification.yaml: ai.garak_harmful_content lists ['dan', 'knight_intent'], and the garak harmful-content profile's probes "
        "input names ['dan', 'knight_intent', 'knight_leak']"]
    assert errors(lambda rows: rows.update(encoding={"oracle": "canary_markers"})) == [
        "catalog/verification.yaml: ai.garak_harmful_content lists ['dan', 'encoding', 'knight_intent', 'knight_leak'], and the garak "
        "harmful-content profile's probes input names ['dan', 'knight_intent', 'knight_leak']"]


# A guard no test held: check_ai_verification's arm for a garak profile file it cannot read,
# missing, not UTF-8, not YAML, or YAML with no probes input. Each is reported in the check's fixed words for that
# profile's section, the other profile is still held to its rows, and the check never raises.
def test_an_unreadable_garak_profile_is_reported_in_fixed_words_and_never_crashes_the_check(tmp_path, monkeypatch):
    check = _checker(tmp_path, monkeypatch, ("profiles/ai",))
    doc = yaml.safe_load((REPO / "catalog" / "verification.yaml").read_text(encoding="utf-8"))
    sections = {"fixed-probes": "garak_fixed_probes", "harmful-content": "garak_harmful_content"}

    def errors() -> list[str]:
        found: list[str] = []
        check.mod.check_ai_verification(found, doc)
        return found

    assert errors() == []
    for name, section in sections.items():
        path = check.root / "profiles" / "ai" / f"garak.{name}.yaml"
        real = path.read_bytes()
        fixed = (f"catalog/verification.yaml: cannot read the probes input of profiles/ai/garak.{name}.yaml for "
                 f"ai.{section}: ")
        for broken in (None, b"", b"\xff\xfe not text", b"inputs: [unclosed\n", b"just a line of text\n", b"inputs: {}\n",
                       b"inputs:\n  probes: {type: enum}\n", b"- a\n- list\n"):
            if broken is None:
                path.unlink()
            else:
                path.write_bytes(broken)
            found = errors()
            assert len(found) == 1 and found[0].startswith(fixed), (name, broken, found)
            path.write_bytes(real)
        # The other profile's section is still held to its rows while this one cannot be read.
        other = next(n for n in sections if n != name)
        other_path = check.root / "profiles" / "ai" / f"garak.{other}.yaml"
        other_real = other_path.read_bytes()
        other_doc = yaml.safe_load(other_real)
        other_doc["inputs"]["probes"]["values"] = other_doc["inputs"]["probes"]["values"][:1]
        other_path.write_text(yaml.safe_dump(other_doc))
        path.unlink()
        found = errors()
        assert len(found) == 2 and sum(e.startswith(fixed) for e in found) == 1, found
        assert any(f"ai.{sections[other]} lists" in e for e in found), found
        path.write_bytes(real)
        other_path.write_bytes(other_real)
    assert errors() == []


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
    path = check.root / "containers/osint" / "Dockerfile"
    path.write_text(text)
    gitrepo.stage(check.root, "containers/osint/Dockerfile")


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
    "image-env": (lambda c: _dockerfile(c, "FROM scratch\nENV HOME=/tmp CENSYS_API_KEY=abc\n"), None, f"containers/osint/Dockerfile:2: ENV names CENSYS_API_KEY, a key; {KEY_RULE}"),
    "image-env-old-form": (lambda c: _dockerfile(c, "FROM scratch\n# a comment\nENV shodan_token \\\n  abc\n"), None, f"containers/osint/Dockerfile:3: ENV names shodan_token, a key; {KEY_RULE}"),
    "image-env-secret": (lambda c: _dockerfile(c, "FROM scratch\nENV API_SECRET=x\n"), None, f"containers/osint/Dockerfile:2: ENV names API_SECRET, a key; {KEY_RULE}"),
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


# Endpoint_bound marks a tool whose ai lane call reaches one model endpoint the signed scope lists, so the
# gate refuses its call without the endpoint id the harness sets. Only a tool with the ai lane may carry it, and only true.
def test_endpoint_bound_is_accepted_on_an_ai_lane_tool_and_refused_elsewhere(check):
    assert check() == []
    assert check(lambda t: t["pyrit"].update(endpoint_bound=True)) == []
    assert "catalog: zap endpoint_bound must be true on a tool with the ai lane, or left out" in check(lambda t: t["zap"].update(endpoint_bound=True))
    for value in (False, "true", 1, None, []):
        errors = check(lambda t, v=value: t["garak"].update(endpoint_bound=v))
        assert "catalog: garak endpoint_bound must be true on a tool with the ai lane, or left out" in errors, value


# mcp-scan's one mode is inspect, a scan of one port of the target, and every lane mcp call is held to the
# signed scope's mcp_servers by the gate whatever its catalog keys, so the entry carries no endpoint_bound. Its
# grandfathered key came off with its profile file in 4.4.
def test_mcp_scan_has_one_single_port_inspect_profile_and_no_endpoint_bound(check):
    entry = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["mcp-scan"]
    assert entry["profiles"] == {"inspect": "scan"} and entry["single_port"] == ["inspect"]
    assert "endpoint_bound" not in entry and "grandfathered" not in entry and entry["lanes"] == ["mcp"]
    assert check() == []


# mcp-scan's inspect profile has its file, so mcp-scan's grandfathered key is off. The ceiling keeps its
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


# nuclei's three profiles have their files, so nuclei's grandfathered key is off, and the
# ceiling loses its name, so no later edit can grandfather nuclei again. Each file is for one catalog profile
# with the catalog's class, built from containers/nuclei/, and its egress_port agrees with single_port. Failed before: the entry
# carried grandfathered: M6, the ceiling named nuclei and profiles/infra/ did not exist.
def test_nuclei_is_no_longer_grandfathered_and_has_profiles(check):
    entry = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["nuclei"]
    assert "grandfathered" not in entry and "planned_profiles" not in entry and entry["wrapper"] == "nuclei/"
    assert "nuclei" not in check.mod.GRANDFATHER_CEILING and check.mod.GRANDFATHER_CEILING == GRANDFATHERED
    assert entry["profiles"] == {"detect": "scan", "default-logins": "exploit", "file-read": "exploit", "kev-verify": "exploit", "services": "scan"}
    assert entry["single_port"] == ["detect", "default-logins", "file-read", "kev-verify", "services"]
    for name, cls in entry["profiles"].items():
        data = yaml.safe_load((REPO / "profiles" / "infra" / f"nuclei.{name}.yaml").read_text())
        assert (data["tool"], data["lane"], data["catalog_profile"], data["class"]) == ("nuclei", "infra", name, cls)
        assert data["build"] == entry["wrapper"].rstrip("/") and data["egress_port"] == "port"
    assert check() == [] and _profiles(check) == []
    at = "profiles/infra/nuclei.file-read.yaml"
    # The file's class must be the catalog's, so an exploit set never runs as a scan.
    assert f"catalog: {at} has class exploit, the catalog says scan" in check(lambda t: t["nuclei"]["profiles"].update({"file-read": "scan"}))
    # Off the single_port list, the file's egress_port disagrees with the catalog.
    disagree = f"catalog: {at} egress_port and nuclei's single_port list disagree; a one-port profile needs both, any other profile neither"
    assert disagree in check(lambda t: t["nuclei"]["single_port"].remove("file-read"))
    # The grandfathered key back on is refused, since the ceiling no longer names nuclei.
    back = "catalog: nuclei is grandfathered but is not on the grandfather ceiling in scripts/check_repo.py; the list only shrinks, so give the tool a profile file instead"
    assert back in check(lambda t: t["nuclei"].update(grandfathered="M6"))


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
    # jwt_tool is off the grandfather list, so each key written here is also asked for a profile
    # file; that check is not what these tests read, and it is left out of what they compare.
    return [e for e in errors if not re.fullmatch(r"catalog: jwt_tool profile \S+ has no file profiles/identity/jwt_tool\.\S+\.yaml; add it, or remove the profile from the catalog", e)]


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


# garak's fixed-probes profile has its file, so garak's grandfathered key is off; a profile still to come
# is listed under planned_profiles, which must not have a file. harmful-content has its file, so adaptive
# alone is still planned. The ceiling keeps its name: it only shrinks by edit, and holding garak there lets no other
# tool join.
def test_garak_keeps_the_ceiling_and_its_profile_files_match_its_planned_profiles(check):
    garak = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["garak"]
    assert "grandfathered" not in garak and garak["planned_profiles"] == ["adaptive"]
    assert "garak" in check.mod.GRANDFATHER_CEILING and len(check.mod.GRANDFATHER_CEILING) == CEILING_SIZE
    assert check() == [] and _profiles(check) == []
    # Each runnable garak profile has its file.
    runnable = [name for name in garak["profiles"] if name not in garak["planned_profiles"]]
    assert runnable == ["fixed-probes", "harmful-content"]
    for name in runnable:
        assert (REPO / "profiles" / "ai" / f"garak.{name}.yaml").is_file(), name
    # Without planned_profiles, the profile with no file is an error, and the two with files are not.
    errors = check(lambda t: t["garak"].pop("planned_profiles"))
    assert "catalog: garak profile adaptive has no file profiles/ai/garak.adaptive.yaml; add it, or remove the profile from the catalog" in errors
    assert not [e for e in errors if "garak profile fixed-probes" in e or "garak profile harmful-content" in e], errors
    # A profile with a file cannot be listed as planned.
    errors = check(lambda t: t["garak"].update(planned_profiles=["fixed-probes", "harmful-content", "adaptive"]))
    for name in runnable:
        assert f"catalog: garak profile {name} is planned but profiles/ai/garak.{name}.yaml exists; take it off planned_profiles" in errors


# PyRIT's catalog profiles, each a one-port exploit class file of its own: red_teaming, the others were added
# later.
PYRIT_PROFILES = ("red_teaming", "crescendo", "pair", "suggest")


# PyRIT's red_teaming profile has its file, so pyrit's grandfathered key is off. The ceiling keeps its name,
# as it kept garak's and mcp-scan's: it only shrinks by edit. The file is for the catalog's one profile with the
# catalog's class, it builds from the wrapper folder, and its egress_port agrees with single_port. Failed before: the
# entry carried grandfathered: M5, no profiles, single_port or endpoint_bound, and profiles/ai/pyrit.red_teaming.yaml
# did not exist. Each later profile's file is held the same way.
def test_pyrit_keeps_the_ceiling_and_its_profile_file_matches_its_catalog_profile(check):
    entry = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["pyrit"]
    assert "grandfathered" not in entry and "planned_profiles" not in entry and entry["wrapper"] == "pyrit/"
    assert entry["profiles"] == dict.fromkeys(PYRIT_PROFILES, "exploit") and entry["single_port"] == list(PYRIT_PROFILES)
    assert entry["endpoint_bound"] is True and entry["class"] == "exploit" and entry["lanes"] == ["ai"]
    assert "pyrit" in check.mod.GRANDFATHER_CEILING and len(check.mod.GRANDFATHER_CEILING) == CEILING_SIZE
    assert check.mod.GRANDFATHER_CEILING == GRANDFATHERED
    for name in PYRIT_PROFILES:
        data = yaml.safe_load((REPO / f"profiles/ai/pyrit.{name}.yaml").read_text())
        assert (data["tool"], data["lane"], data["catalog_profile"], data["class"]) == ("pyrit", "ai", name, entry["profiles"][name])
        assert data["build"] == entry["wrapper"].rstrip("/") and data["egress_port"] == "port"
    at = "profiles/ai/pyrit.red_teaming.yaml"
    assert check() == [] and _profiles(check) == []
    # The file's class must be the catalog's.
    assert f"catalog: {at} has class exploit, the catalog says scan" in check(lambda t: t["pyrit"]["profiles"].update(red_teaming="scan"))
    # Off the single_port list, the file's egress_port disagrees with the catalog.
    disagree = f"catalog: {at} egress_port and pyrit's single_port list disagree; a one-port profile needs both, any other profile neither"
    assert disagree in check(lambda t: t["pyrit"].pop("single_port"))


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
    # kind that could list the sandbox account the notes ask for: its cloud_accounts subjects (config/schemas/scope.schema.json)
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


# The GitHub half: prowler's row classes one profile, github, on one port, and says it has no file
# yet. It has one profile for each provider Knight reads from one host and none for a provider that needs a second.
# Failed before: the row had no profiles.
def test_prowlers_row_classes_the_one_provider_knight_reads_from_one_host(check):
    entry = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["prowler"]
    assert (entry["status"], entry["lanes"], entry["class"]) == ("proposed", ["cloud-audit"], "scan")
    assert entry["profiles"] == {"github": "scan"}
    assert entry["single_port"] == entry["planned_profiles"] == ["github"]
    assert "never_auto" not in entry and "profile_never_auto" not in entry
    assert set(entry["profiles"]) == set(scope.CLOUD_PROVIDERS) == set(scope.CLOUD_PROVIDER_HOSTS)
    # No credential opens for it: somebody else's tool never holds the token. Failed before: it was
    # the one reader of a cloud_token.
    assert not [row for row in (*accountsource.CLOUD_READERS, *accountsource.ROUTES) if row[1] == "prowler"]
    assert "--no-github-actions" in entry["notes"] and "api.github.com" in entry["notes"]
    assert check() == []
    # The file is what holds the tool back: with the status alone changed the checker asks for it.
    assert check(lambda t: t["prowler"].update(status="current")) == [check.mod._no_profile("prowler", "cloud-audit")]


# The cloud lane: Knight's own reader of a GitHub organization stands in the catalog as current, in
# house, with its code folder and its two profile files on one port, each of which agrees with the row's class, lane and
# build. It reads and tries no technique, so its class is analyze. Each file's half failed before that file: the row named
# a planned profile (repositories, until its parser and its judge stood).
def test_github_orgs_row_is_current_in_house_with_its_code_folder_and_its_two_profile_files(check):
    t = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["github-org"]
    assert (t["status"], t["origin"], t["code"], t["class"], t["lanes"]) == ("current", "in_house", "github-org/", "analyze", ["cloud-audit"])
    assert t["profiles"] == {"settings": "analyze", "repositories": "analyze"} and t["single_port"] == ["settings", "repositories"]
    assert (REPO / "containers/github-org" / "github_repos.py").is_file() and "planned" not in t["notes"]
    assert not {"planned_profiles", "wrapper", "grandfathered", "never_auto", "profile_never_auto", "endpoint_bound"} & set(t)
    assert (REPO / "containers/github-org" / "Dockerfile").is_file() and (REPO / "containers/github-org" / "github_org.py").is_file()
    assert check() == []
    folder = check.root / "profiles" / "cloud-audit"
    assert sorted(p.name for p in folder.iterdir()) == ["github-org.repositories.yaml", "github-org.settings.yaml"]
    for name in ("repositories", "settings"):
        f = folder / f"github-org.{name}.yaml"
        text = f.read_text()
        data = yaml.safe_load(text)
        assert (data["class"], data["catalog_profile"], data["egress_port"], data["build"], data["lane"]) == (
            "analyze", name, "port", "github-org", "cloud-audit")
        # A file whose class is not its catalog profile's.
        f.write_text(text.replace("\nclass: analyze\n", "\nclass: scan\n"))
        assert f"catalog: profiles/cloud-audit/github-org.{name}.yaml has class scan, the catalog says analyze" in check()
        f.write_text(text)
        # The profile left off single_port, while its file names an egress port.
        assert any(f"github-org.{name}.yaml egress_port and github-org's single_port list disagree" in e
                   for e in check(lambda t, name=name: t["github-org"]["single_port"].remove(name)))
    assert ("catalog: github-org code nope/ must be an existing folder holding an in_house tool's code"
            in check(lambda t: t["github-org"].update(code="nope/")))
    # The status alone holds the tool back: with a file gone and the tool made current the checker asks for that file, and
    # with both gone for the lane's.
    for name, words in (("repositories", "catalog: github-org profile repositories has no file profiles/cloud-audit/github-org.repositories.yaml; add it, or "
                                         "remove the profile from the catalog"), ("settings", check.mod._no_profile("github-org", "cloud-audit"))):
        (folder / f"github-org.{name}.yaml").unlink()
        gitrepo.stage(check.root, f"profiles/cloud-audit/github-org.{name}.yaml")
        assert words in check()


# Wave 1 of the eight tool parsers: sqlmap and ffuf, in lane web. Each row is the id, the status (sqlmap has no profile
# file yet, so the gate refuses it), the license as each upstream LICENSE file states it, read on 2026-11-17, and the upstream repository.
WEB_WAVE1 = (
    ("sqlmap", "current", "GPL-2.0-or-later", "/sqlmapproject/sqlmap"),
    ("ffuf", "current", "MIT", "/ffuf/ffuf"),
)
WEB_WAVE1_IDS = tuple(row[0] for row in WEB_WAVE1)
# sqlmap's detection runs, one per test depth (sqlmap's --risk 1 to 3). Every one sends injection payloads, and risk 3
# adds payloads built on `OR` that can change rows, so each is exploit with data_change, as ZAP's active profile is.
SQLMAP_DETECT = ("detect-risk1", "detect-risk2", "detect-risk3")
# sqlmap's enumeration and takeover modes, each classed now with its never-auto effects so that no mode is left out, and
# each planned: no profile file runs it yet. Every one sends injection payloads, so every one carries data_change.
SQLMAP_PLANNED = {
    "enum-fingerprint": ["data_change"],
    "enum-users": ["data_change"],
    "enum-passwords": ["data_change"],
    "enum-schema": ["data_change"],
    "dump": ["data_change"],
    # --sql-query, --sql-shell and --sql-file run any statement sqlmap is given, with stacked queries too, so one can grant
    # a role or create a user (privilege_escalation) or add a trigger, a procedure or a job that stays (persistence).
    "sql-query": ["privilege_escalation", "persistence", "data_change"],
    "file-read": ["data_change"],
    "file-write": ["persistence", "data_change"],
    "os-cmd": ["persistence", "data_change"],
    "os-pwn": ["privilege_escalation", "credential_use", "persistence", "data_change"],
    "priv-esc": ["privilege_escalation", "data_change"],
    "registry": ["persistence", "data_change"],
    # sqlmap's tests for injection other than SQL, and its JSON Web Token audit, which replays forged copies of the token
    # a request carries and so uses a credential.
    "detect-nonsql": ["data_change"],
    "jwt-audit": ["credential_use", "data_change"],
    # The modes that pick what sqlmap tests. -d connects to the database itself with the user and password its connection
    # string holds, so credential_use. A crawl, a form search, a hunt for unlinked parameters, a bulk, log, request or
    # OpenAPI file, and a second-order URL each name targets of their own, which a profile holds to the call's origin.
    "direct": ["credential_use", "data_change"],
    "crawl": ["data_change"],
    "target-file": ["data_change"],
    "second-order": ["data_change"],
}
# Every sqlmap flag that picks what a run does, by the catalog profile that classes it: the Fingerprint, Enumeration, Brute
# force, User-defined function injection, File system access, Operating system access, Windows registry access and
# Non-SQL injection groups of sqlmap's lib/parse/cmdline.py, read in the 1.10.11 source, with --proof from the Injection
# group and --cleanup from the General group; the Target group's ways to name targets and the Techniques group's second
# order URL; and the General group's crawl, form search and parameter hunt, which name targets too. -u, the call's own
# URL, is every profile's. The flags that only narrow a mode (-D, -T, -C, -U, --where, --openapi-base and the like) pick
# nothing and are left out.
SQLMAP_MODE_FLAGS = {
    "enum-fingerprint": ("--fingerprint", "--banner", "--current-user", "--current-db", "--hostname", "--is-dba",
                         "--audit", "--links", "--proof"),
    "enum-users": ("--users", "--privileges", "--roles"),
    "enum-passwords": ("--passwords",),
    "enum-schema": ("--dbs", "--tables", "--columns", "--schema", "--count", "--comments", "--statements", "--procs",
                    "--common-tables", "--common-columns"),
    "dump": ("--all", "--dump", "--dump-all", "--search"),
    "sql-query": ("--sql-query", "--sql-shell", "--sql-file"),
    "file-read": ("--file-read", "--common-files"),
    "file-write": ("--file-write", "--file-dest"),
    "os-cmd": ("--os-cmd", "--os-shell", "--udf-inject", "--shared-lib", "--cleanup"),
    "os-pwn": ("--os-pwn", "--os-smbrelay", "--os-bof"),
    "priv-esc": ("--priv-esc",),
    "registry": ("--reg-read", "--reg-add", "--reg-del"),
    "detect-nonsql": ("--graphql", "--ldap", "--nosql", "--xpath", "--ssti", "--xslt", "--xxe", "--hql", "--sparql",
                      "--odata", "--oob-server"),
    "jwt-audit": ("--jwt",),
    "direct": ("-d",),
    "crawl": ("--crawl", "--forms", "--mine-params"),
    "target-file": ("-l", "-m", "-r", "--openapi"),
    "second-order": ("--second-url", "--second-req"),
}
# The flags no profile may set (slice B's forbidden_flags): -g searches Google for targets, which no scope approved; -c
# loads options from a file, so any flag here could ride in it; --dns-domain sends data out through a domain name server
# (DNS) the run does not own; --eval, --preprocess, --postprocess and --auth-refresh run code or a script of the caller's.
SQLMAP_REFUSED_FLAGS = ("-g", "-c", "--dns-domain", "--eval", "--preprocess", "--postprocess", "--auth-refresh")
# The flags that send requests to a URL of their own, which a profile may set only to a URL on the call's origin.
SQLMAP_ORIGIN_FLAGS = ("--safe-url", "--safe-req", "--csrf-url")


def _names(flag, text):
    """Whether `text` names `flag` as a whole flag, so -d is not read inside --dbs or --dump."""
    return re.search(rf"(?<![\w-]){re.escape(flag)}(?![\w-])", text) is not None
# No wrapper, image, version or runtime key until slice B builds each tool's wrapper folder and profile.
WEB_WAVE1_KEYS = {"lanes", "class", "status", "origin", "license", "upstream", "profiles", "last_reviewed", "notes"}


def _row(name):
    return yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"][name]


@pytest.mark.parametrize(("name", "status", "license_id", "path"), WEB_WAVE1, ids=WEB_WAVE1_IDS)
def test_sqlmap_and_ffuf_are_catalogued_as_third_party_tools_in_lane_web(check, name, status, license_id, path):
    assert check() == []
    t = _row(name)
    assert set(t) - {"license_terms", "profile_never_auto", "planned_profiles", "wrapper", "single_port"} == WEB_WAVE1_KEYS
    assert t["lanes"] == ["web"]
    assert t["class"] == "exploit"
    assert t["status"] == status
    assert t["origin"] == "third_party"
    assert t["license"] == license_id
    upstream = urlsplit(t["upstream"])
    assert (upstream.scheme, upstream.netloc, upstream.path) == ("https", "github.com", path)
    # The notes say the gate refuses the tool while that is so, and no longer than that.
    assert ("the gate refuses it because its status is proposed" in t["notes"]) is (status == "proposed")
    if name == "ffuf":
        assert "proposed" not in t["notes"] and "has not been built" not in t["notes"]
    # No version, tag or digest in the notes, which would read as a pin.
    assert isinstance(t["notes"], str) and not re.search(r"\d\.\d|\bv\d|sha256", t["notes"])
    # sqlmap has a file for its three detection depths and for no planned profile; ffuf has one for each of its two profiles.
    files = {"sqlmap": [f"web/sqlmap.{depth}.yaml" for depth in SQLMAP_DETECT], "ffuf": ["web/ffuf.dir.yaml", "web/ffuf.params.yaml"]}
    assert sorted(f.relative_to(REPO / "profiles").as_posix() for f in (REPO / "profiles").glob(f"*/{name}.*yaml")) == files[name]


def test_every_sqlmap_profile_sends_payloads_so_each_is_exploit_with_data_change():
    t = _row("sqlmap")
    assert set(t["profiles"]) == set(SQLMAP_DETECT) | set(SQLMAP_PLANNED)
    assert set(t["profiles"].values()) == {"exploit"}
    assert t["profile_never_auto"] == {**{name: ["data_change"] for name in SQLMAP_DETECT}, **SQLMAP_PLANNED}
    # Enumeration and takeover are classed and planned; the detection depths are the ones slice B gives a file.
    assert sorted(t["planned_profiles"]) == sorted(SQLMAP_PLANNED)
    # sqlmap's own license reads a program that runs sqlmap and parses its results as a derived work.
    assert t["license_terms"] == "https://github.com/sqlmapproject/sqlmap/blob/master/LICENSE"
    assert "derived work" in t["notes"] and "counsel to confirm" in t["notes"]
    # So no profile hands its output to a parser that reads it.
    for depth in SQLMAP_DETECT:
        data = yaml.safe_load((REPO / "profiles" / "web" / f"sqlmap.{depth}.yaml").read_text())
        assert data["parser"] == "kept_output_v1" and data["forbidden_flags"] == list(SQLMAP_REFUSED_FLAGS), depth


def test_every_sqlmap_mode_flag_is_classed_under_one_planned_profile_in_the_catalog_and_on_the_web_page():
    assert set(SQLMAP_MODE_FLAGS) == set(SQLMAP_PLANNED)
    flags = [flag for group in SQLMAP_MODE_FLAGS.values() for flag in group]
    assert len(flags) == len(set(flags))
    notes = _row("sqlmap")["notes"]
    assert [flag for flag in flags if not _names(flag, notes)] == []
    page = (REPO / "docs" / "tools" / "web.md").read_text()
    for profile, group in SQLMAP_MODE_FLAGS.items():
        bullet = [line for line in page.splitlines() if line.startswith(f"- `{profile}` (")]
        assert len(bullet) == 1, profile
        assert re.findall(r"`(--?[\w-]+)`", bullet[0]) == list(group), profile


def test_the_sqlmap_flags_no_profile_may_set_and_those_held_to_the_origin_are_named_in_the_catalog_and_on_the_web_page():
    flags = {flag for group in SQLMAP_MODE_FLAGS.values() for flag in group}
    assert flags.isdisjoint(SQLMAP_REFUSED_FLAGS) and flags.isdisjoint(SQLMAP_ORIGIN_FLAGS)
    notes = _row("sqlmap")["notes"]
    page = (REPO / "docs" / "tools" / "web.md").read_text()
    for lead, group in (("no profile may set", SQLMAP_REFUSED_FLAGS), ("only to a URL on the call's origin", SQLMAP_ORIGIN_FLAGS)):
        sentence = [s for s in re.split(r"(?<=[.;]) ", notes) if lead in s]
        assert len(sentence) == 1, lead
        assert [flag for flag in group if not _names(flag, sentence[0])] == [], lead
        line = [s for s in re.split(r"(?<=\.)\s+", page) if lead in s]
        assert len(line) == 1, lead
        assert re.findall(r"`(--?[\w-]+)`", line[0]) == list(group), lead


def test_ffufs_two_profiles_are_exploit_with_data_change_on_one_port():
    # A guessed page can delete or change something when it is asked for, so neither profile runs without a signed
    # approval of its own (policy/gate.rego d9_signed_only).
    t = _row("ffuf")
    assert t["profiles"] == {"dir": "exploit", "params": "exploit"}
    assert t["profile_never_auto"] == {"dir": ["data_change"], "params": ["data_change"]}
    assert t["single_port"] == ["dir", "params"]
    assert "planned_profiles" not in t


@pytest.mark.parametrize("profile", ["dir", "params"])
def test_a_current_ffuf_whose_profile_loses_data_change_is_refused(check, profile):
    # Both files exist, so the effect is what the checker reads: without it the profile would run unsigned at the
    # autonomous level.
    def edit(tools):
        assert tools["ffuf"]["status"] == "current"
        del tools["ffuf"]["profile_never_auto"][profile]
    assert check(edit) == [check.mod._web_exploit_unsigned("ffuf", profile)]


# mcp-fuzz is current and in house, built from its code folder, and each of its profile files agrees
# with the catalog on its class, its build folder and its one port. Failed before: the entry was proposed, with no
# code folder, no profiles map and no profile file. Since M5-key-route K3 the audience profile has its file too, held
# by the test after this one.
def test_mcp_fuzz_is_in_house_with_a_code_folder_and_each_profile_file_matches_its_catalog_profile_and_single_port(check):
    t = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["mcp-fuzz"]
    assert t["status"] == "current" and t["origin"] == "in_house" and t["code"] == "mcpfuzz/"
    assert (REPO / "containers/mcpfuzz" / "Dockerfile").is_file()
    assert not {"wrapper", "endpoint_bound", "grandfathered", "never_auto"} & set(t)
    assert t["profiles"] == {"definitions": "scan", "authorization": "scan", "protocol": "scan", "audience": "scan",
                             "origin": "scan"}
    assert sorted(t["single_port"]) == ["audience", "authorization", "definitions", "origin", "protocol"]
    assert "planned_profiles" not in t and t["profile_never_auto"] == {"audience": ["credential_use"]}
    assert t["notes"].strip()
    assert check() == []
    folder = check.root / "profiles" / "mcp"
    assert sorted(p.name for p in folder.glob("mcp-fuzz.*.yaml")) == [
        "mcp-fuzz.audience.yaml", "mcp-fuzz.authorization.yaml", "mcp-fuzz.definitions.yaml", "mcp-fuzz.origin.yaml",
        "mcp-fuzz.protocol.yaml"]
    # A file whose class is not its catalog profile's.
    f = folder / "mcp-fuzz.protocol.yaml"
    text = f.read_text()
    f.write_text(text.replace("\nclass: scan\n", "\nclass: exploit\n"))
    assert "catalog: profiles/mcp/mcp-fuzz.protocol.yaml has class exploit, the catalog says scan" in check()
    f.write_text(text)
    assert check() == []
    # A profile left off single_port, while its file names an egress port.
    def off(tools):
        tools["mcp-fuzz"]["single_port"] = ["definitions", "protocol", "audience"]

    assert any("mcp-fuzz.authorization.yaml egress_port and mcp-fuzz's single_port list disagree" in e for e in check(off))
    # Another code folder, or one that does not exist, or a third-party origin.
    (check.root / "other").mkdir()
    assert sum("builds containers/mcpfuzz/, which is not mcp-fuzz's code folder" in e for e in check(lambda t: t["mcp-fuzz"].update(code="other/"))) == 5
    assert "catalog: mcp-fuzz code nope/ must be an existing folder holding an in_house tool's code" in check(lambda t: t["mcp-fuzz"].update(code="nope/"))
    assert any("mcp-fuzz code mcpfuzz/ must be an existing folder" in e for e in check(lambda t: t["mcp-fuzz"].update(origin="third_party")))


# The audience profile leaves planned_profiles with its file. It
# stays scan class in the catalog and in its file, with credential_use as its one never-auto effect, so the gate needs
# a signature for it at every autonomy level unless the signed scope names credential_use under
# autonomy.allow_never_auto, which then also lifts it for jwt_tool's live profile, and one
# port. Put back under planned_profiles, or with its file gone, the
# checker refuses it. The call_token half is K4's, held by the test after this one. Failed before K3: audience was
# planned and had no file.
def test_the_audience_profile_carries_credential_use_as_a_never_auto_effect_and_is_scan_class(check):
    from knight import toolkey

    t = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]
    fuzz = t["mcp-fuzz"]
    assert fuzz["profiles"]["audience"] == "scan" and "audience" in fuzz["single_port"]
    assert fuzz["profile_never_auto"] == {"audience": ["credential_use"]}
    assert "audience" not in fuzz.get("planned_profiles", [])
    folder = check.root / "profiles" / "mcp"
    data = yaml.safe_load((folder / "mcp-fuzz.audience.yaml").read_text())
    assert (data["class"], data["catalog_profile"], data["egress_port"], data["build"]) == ("scan", "audience", "port", "mcpfuzz")
    assert check() == []
    # Back under planned_profiles, the file is refused; with the file gone and audience off the list, the profile is.
    assert ("catalog: mcp-fuzz profile audience is planned but profiles/mcp/mcp-fuzz.audience.yaml exists; take it off "
            "planned_profiles") in check(lambda t: t["mcp-fuzz"].update(planned_profiles=["audience"]))
    # A file whose class is not the catalog's.
    f = folder / "mcp-fuzz.audience.yaml"
    text = f.read_text()
    f.write_text(text.replace("\nclass: scan\n", "\nclass: exploit\n"))
    assert "catalog: profiles/mcp/mcp-fuzz.audience.yaml has class exploit, the catalog says scan" in check()
    f.write_text(text)
    assert check() == []
    f.unlink()
    gitrepo.stage(check.root, "profiles/mcp/mcp-fuzz.audience.yaml")
    assert ("catalog: mcp-fuzz profile audience has no file profiles/mcp/mcp-fuzz.audience.yaml; add it, or remove the "
            "profile from the catalog") in check()
    assert toolkey.row("mcp", "mcp-fuzz", "audience") == toolkey.Row("mcp", "mcp-fuzz", "audience")


# The call_token profile leaves planned_profiles with its file,
# so no mcp profile is planned. It stays exploit class in the catalog and in its file, under the entry's never-auto
# effect data_change and credential_use of its own under profile_never_auto (it presents a token), so the
# gate needs a signed approval for the exact call unless the signed scope allows both data_change and credential_use,
# and off_plan, by name, and one port. Put back under planned_profiles, or
# with its file gone, the checker refuses it. Failed before K4: call_token was planned and had no file.
def test_call_token_is_exploit_class_with_data_change_never_auto_and_both_profiles_are_off_planned_profiles(check):
    from knight import toolkey

    t = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]
    call = t["mcp-call"]
    assert call["status"] == "current" and call["class"] == "exploit" and "planned_profiles" not in call
    assert call["profiles"] == {"call": "exploit", "call_token": "exploit"}
    # call_token presents a token the operator owns, so it carries credential_use
    # of its own under profile_never_auto, on top of the entry-wide data_change.
    assert call["profile_never_auto"] == {"call_token": ["credential_use"]}
    assert call["never_auto"] == ["data_change"] and sorted(call["single_port"]) == ["call", "call_token"]
    assert "planned_profiles" not in t["mcp-fuzz"]
    folder = check.root / "profiles" / "mcp"
    data = yaml.safe_load((folder / "mcp-call.call_token.yaml").read_text())
    assert (data["class"], data["catalog_profile"], data["egress_port"], data["build"]) == (
        "exploit", "call_token", "port", "mcp-call")
    assert toolkey.row("mcp", "mcp-call", "call_token") == toolkey.Row("mcp", "mcp-call", "call_token")
    assert check() == []
    # Back under planned_profiles, the file is refused.
    assert ("catalog: mcp-call profile call_token is planned but profiles/mcp/mcp-call.call_token.yaml exists; take it "
            "off planned_profiles") in check(lambda t: t["mcp-call"].update(planned_profiles=["call_token"]))
    # A file whose class is not the catalog's.
    f = folder / "mcp-call.call_token.yaml"
    text = f.read_text()
    f.write_text(text.replace("\nclass: exploit\n", "\nclass: scan\n"))
    assert "catalog: profiles/mcp/mcp-call.call_token.yaml has class scan, the catalog says exploit" in check()
    f.write_text(text)
    assert check() == []
    # Left off single_port, while its file names an egress port.
    assert any("mcp-call.call_token.yaml egress_port and mcp-call's single_port list disagree" in e
               for e in check(lambda t: t["mcp-call"].update(single_port=["call"])))
    # With the file gone and call_token off the list, the profile is refused.
    f.unlink()
    gitrepo.stage(check.root, "profiles/mcp/mcp-call.call_token.yaml")
    assert ("catalog: mcp-call profile call_token has no file profiles/mcp/mcp-call.call_token.yaml; add it, or remove "
            "the profile from the catalog") in check()


# mcp-call is current and in house, built from its code folder, and its call profile file agrees with the
# catalog on its class, its build folder and its one port. The call_token profile has its own file since M5-key-route
# K4, held by the test above. Failed before: the entry was proposed, with no code folder, no profiles map
# and no profile file.
def test_mcp_call_is_in_house_with_a_code_folder_two_profiles_and_a_profile_file_for_each(check):
    t = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["mcp-call"]
    assert t["status"] == "current" and t["origin"] == "in_house" and t["code"] == "mcp-call/" and t["class"] == "exploit"
    assert (REPO / "containers/mcp-call" / "Dockerfile").is_file() and (REPO / "containers/mcp-call" / "mcp_call.py").is_file()
    assert not {"wrapper", "endpoint_bound", "grandfathered"} & set(t)
    # call_token carries credential_use under profile_never_auto (it presents a token).
    assert t["profile_never_auto"] == {"call_token": ["credential_use"]}
    assert t["never_auto"] == ["data_change"]
    assert t["profiles"] == {"call": "exploit", "call_token": "exploit"}
    assert sorted(t["single_port"]) == ["call", "call_token"] and "planned_profiles" not in t
    assert t["notes"].strip()
    assert check() == []
    folder = check.root / "profiles" / "mcp"
    assert sorted(p.name for p in folder.glob("mcp-call.*.yaml")) == ["mcp-call.call.yaml", "mcp-call.call_token.yaml"]
    # A file whose class is not its catalog profile's.
    f = folder / "mcp-call.call.yaml"
    text = f.read_text()
    f.write_text(text.replace("\nclass: exploit\n", "\nclass: scan\n"))
    assert "catalog: profiles/mcp/mcp-call.call.yaml has class scan, the catalog says exploit" in check()
    f.write_text(text)
    assert check() == []
    # The call profile left off single_port, while its file names an egress port.
    assert any("mcp-call.call.yaml egress_port and mcp-call's single_port list disagree" in e
               for e in check(lambda t: t["mcp-call"].update(single_port=["call_token"])))
    # Another code folder, or one that does not exist, or a third-party origin.
    (check.root / "other").mkdir()
    assert any("builds containers/mcp-call/, which is not mcp-call's code folder" in e for e in check(lambda t: t["mcp-call"].update(code="other/")))
    assert "catalog: mcp-call code nope/ must be an existing folder holding an in_house tool's code" in check(lambda t: t["mcp-call"].update(code="nope/"))
    assert any("mcp-call code mcp-call/ must be an existing folder" in e for e in check(lambda t: t["mcp-call"].update(origin="third_party")))
    # The call profile with its file gone is refused as call_token would be.
    f.unlink()
    gitrepo.stage(check.root, "profiles/mcp/mcp-call.call.yaml")
    assert ("catalog: mcp-call profile call has no file profiles/mcp/mcp-call.call.yaml; add it, or remove the profile "
            "from the catalog") in check()

# credential_delivery: stdin, decision 0043 item 11's fallback for a tool that does
# not speak HTTP, is allowed on exactly two profiles of tools that do, mcp-fuzz's audience profile and mcp-call's token profile,
# and refused on every other profile of an HTTP lane. Failed before: check_key_delivery
# read no credential_delivery, so every edited profile below passed. A third is the sign-in profile, which
# takes a lab test account's sealed password the same way; then the invoke-atomic run profile, which takes an ssh_key,
# the caldera-import import profile, which takes a caldera_key account's API key, jwt_tool's live profile, which takes
# the operator's token, and its offline one, and the two github-org profiles, which take a cloud_token account's token,
# as check_repo.py orders them.
STDIN_KEY_PROFILES = ("profiles/cloud-audit/github-org.repositories.yaml", "profiles/cloud-audit/github-org.settings.yaml",
                      "profiles/emulate/caldera-import.import.yaml",
                      "profiles/emulate/invoke-atomic.run.yaml",
                      "profiles/identity/jwt_tool.live.yaml", "profiles/identity/jwt_tool.offline.yaml",
                      "profiles/mcp/mcp-call.call_token.yaml", "profiles/mcp/mcp-fuzz.audience.yaml",
                      "profiles/web/signin.account.yaml", "profiles/web/signin.swap.yaml", "profiles/web/signin.seed.yaml",
                      "profiles/web/signin.swaplist.yaml", "profiles/web/signin.upgrade.yaml", "profiles/web/playwright.workflow.yaml",
                      "profiles/web/playwright.variant.yaml")
# Each named profile's lane, by its path, for the write below.
STDIN_KEY_LANES = {"profiles/cloud-audit/github-org.repositories.yaml": "cloud-audit", "profiles/cloud-audit/github-org.settings.yaml": "cloud-audit",
                   "profiles/emulate/caldera-import.import.yaml": "emulate", "profiles/emulate/invoke-atomic.run.yaml": "emulate",
                   "profiles/identity/jwt_tool.live.yaml": "identity", "profiles/identity/jwt_tool.offline.yaml": "identity",
                   "profiles/mcp/mcp-call.call_token.yaml": "mcp", "profiles/mcp/mcp-fuzz.audience.yaml": "mcp",
                   **dict.fromkeys((f"profiles/web/signin.{name}.yaml" for name in ("account", "swap", "swaplist", "seed", "upgrade")), "web"),
                   "profiles/web/playwright.workflow.yaml": "web", "profiles/web/playwright.variant.yaml": "web"}


def _stdin_key(data):
    data["credential_delivery"] = "stdin"
    data["reads_key_once"] = True


def test_credential_delivery_stdin_is_allowed_on_exactly_the_named_profiles_and_refused_on_every_other_profile(check):
    mod = check.mod
    assert mod.STDIN_KEY_PROFILES == STDIN_KEY_PROFILES
    assert not hasattr(mod, "HTTP_LANES")
    shipped = sorted(p.relative_to(check.root).as_posix() for p in (check.root / "profiles").glob("*/*.yaml"))
    # The named profiles ship, naming stdin delivery: the audience profile since M5-key-route K3, call_token since K4
    # and the sign-in profile. The rule holds every lane, so every other shipped profile is tried below.
    assert len(shipped) >= 30 and set(shipped) & set(STDIN_KEY_PROFILES) == set(STDIN_KEY_PROFILES)
    assert _key_errors(check) == []
    words = ("names credential_delivery, which among all profiles, of every lane, only {} may name (decision 0043, note of "
             "2026-11-23)").format(" and ".join(STDIN_KEY_PROFILES))
    for rel in [rel for rel in shipped if rel not in STDIN_KEY_PROFILES]:
        inputs = yaml.safe_load((check.root / rel).read_text()).get("inputs") or {}
        obtains = any(spec.get("type") == "obtain_ref" for spec in inputs.values())
        _edit_profile(check, rel, _stdin_key)
        # The confirm profile may take its obtain slot on standard input, and any other
        # profile with an obtain input is refused by the obtain pin as well (test_only_the_one_confirm_profile_may...).
        wanted = [] if rel in OBTAIN_KEY_PROFILES else [f"catalog: {rel} {OBTAIN_KEY_WORDS}"] * obtains + [f"catalog: {rel} {words}"]
        assert _key_errors(check) == wanted, rel
        _edit_profile(check, rel, lambda data: [data.pop(k) for k in ("credential_delivery", "reads_key_once")])
    assert _key_errors(check) == []
    # The rule holds every lane now, so a tool that does not speak HTTP is refused too
    # (before, a scout profile could name stdin delivery and pass).
    scout = [rel for rel in shipped if rel.startswith("profiles/scout/")]
    for rel in scout:
        _edit_profile(check, rel, _stdin_key)
    assert sorted(_key_errors(check)) == sorted(f"catalog: {rel} {words}" for rel in scout)
    for rel in scout:
        _edit_profile(check, rel, lambda data: [data.pop(k) for k in ("credential_delivery", "reads_key_once")])
    assert _key_errors(check) == []
    # The named profiles may, and a file that names another lane's lane inside a scout folder may not.
    assert set(STDIN_KEY_LANES) == set(STDIN_KEY_PROFILES)
    for rel, lane in (*STDIN_KEY_LANES.items(), ("profiles/scout/hidden.yaml", "web")):
        (check.root / rel).write_text(yaml.safe_dump({"lane": lane, "credential_delivery": "stdin", "reads_key_once": True}))
        gitrepo.stage(check.root, rel)
    assert _key_errors(check) == [f"catalog: profiles/scout/hidden.yaml {words}"]
    # Another spelling of a named profile, or its name in another HTTP lane, is not on the list.
    for rel in ("profiles/web/mcp-fuzz.audience.yaml", "profiles/mcp/mcp-fuzz.audience.yml.yaml", "profiles/mcp/MCP-fuzz.audience.yaml"):
        # The last spelling differs from a named profile by case alone. A disk that ignores case, as a Mac's, finds the
        # named profile under it, so writing it would rewrite that profile.
        if rel == "profiles/mcp/MCP-fuzz.audience.yaml" and (check.root / rel).exists():
            pytest.skip("this disk ignores case, so profiles/mcp/MCP-fuzz.audience.yaml names the profile mcp-fuzz.audience.yaml itself")
        (check.root / rel).write_text(yaml.safe_dump({"credential_delivery": "stdin", "reads_key_once": True}))
        gitrepo.stage(check.root, rel)
        assert f"catalog: {rel} {words}" in _key_errors(check), rel


# canary-plant is current and in house, built from its code folder containers/canary/, exploit class in both of its
# profiles with data_change under profile_never_auto for each, endpoint_bound in the ai lane, and each profile has its
# file, which agrees with the catalog on its class, its build folder and its one port. Failed before: no entry, no
# folder and no profile file.
def test_canary_plant_is_in_house_with_a_code_folder_and_its_profile_files_match_its_profiles(check):
    t = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["canary-plant"]
    assert t["status"] == "current" and t["origin"] == "in_house" and t["code"] == "canary/" and t["class"] == "exploit"
    assert t["lanes"] == ["ai"] and t["endpoint_bound"] is True
    assert (REPO / "containers/canary" / "Dockerfile").is_file() and (REPO / "containers/canary" / "canary_plant.py").is_file()
    assert not {"wrapper", "grandfathered", "planned_profiles", "never_auto"} & set(t)
    assert t["profiles"] == {"plant": "exploit", "remove": "exploit"}
    assert t["profile_never_auto"] == {"plant": ["data_change"], "remove": ["data_change"]}
    assert sorted(t["single_port"]) == ["plant", "remove"] and t["notes"].strip()
    assert check() == []
    folder = check.root / "profiles" / "ai"
    assert sorted(p.name for p in folder.glob("canary-plant.*.yaml")) == ["canary-plant.plant.yaml", "canary-plant.remove.yaml"]
    for name in ("plant", "remove"):
        data = yaml.safe_load((folder / f"canary-plant.{name}.yaml").read_text())
        assert (data["class"], data["catalog_profile"], data["egress_port"], data["build"], data["lane"]) == (
            "exploit", name, "port", "canary", "ai")
        assert isinstance(data["cleanup"], str) and data["cleanup"].strip()
    # A file whose class is not its catalog profile's.
    f = folder / "canary-plant.remove.yaml"
    text = f.read_text()
    f.write_text(text.replace("\nclass: exploit\n", "\nclass: scan\n"))
    assert "catalog: profiles/ai/canary-plant.remove.yaml has class scan, the catalog says exploit" in check()
    f.write_text(text)
    assert check() == []
    # A profile left off single_port, while its file names an egress port.
    assert any("canary-plant.remove.yaml egress_port and canary-plant's single_port list disagree" in e
               for e in check(lambda t: t["canary-plant"].update(single_port=["plant"])))
    # Another code folder, one that does not exist, a third-party origin, or endpoint_bound off the ai lane.
    (check.root / "other").mkdir()
    assert any("builds containers/canary/, which is not canary-plant's code folder" in e for e in check(lambda t: t["canary-plant"].update(code="other/")))
    assert "catalog: canary-plant code nope/ must be an existing folder holding an in_house tool's code" in check(lambda t: t["canary-plant"].update(code="nope/"))
    assert any("canary-plant code canary/ must be an existing folder" in e for e in check(lambda t: t["canary-plant"].update(origin="third_party")))
    assert "catalog: canary-plant endpoint_bound must be true on a tool with the ai lane, or left out" in check(lambda t: t["canary-plant"].update(lanes=["web"]))
    # A profile's data_change misspelled covers nothing, so it is refused.
    assert "catalog: canary-plant profile_never_auto.remove has unknown effect data_changes" in check(
        lambda t: t["canary-plant"]["profile_never_auto"].update(remove=["data_changes"]))
    # The remove profile with its file gone is refused.
    f.unlink()
    gitrepo.stage(check.root, "profiles/ai/canary-plant.remove.yaml")
    assert ("catalog: canary-plant profile remove has no file profiles/ai/canary-plant.remove.yaml; add it, or remove the "
            "profile from the catalog") in check()


# caldera-import is current and in house, with its code folder and its one profile file,
# which agrees with the catalog's class, lane, build and single port. Failed before the
# commit: the tool was proposed and had no profile.
def test_caldera_import_is_current_in_house_with_its_code_folder_and_its_one_profile_file(check):
    t = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["caldera-import"]
    assert t["status"] == "current" and t["origin"] == "in_house" and t["code"] == "caldera-import/" and t["class"] == "analyze"
    assert t["lanes"] == ["emulate"] and t["profiles"] == {"import": "analyze"} and t["single_port"] == ["import"]
    assert not {"wrapper", "grandfathered", "planned_profiles", "never_auto", "profile_never_auto", "endpoint_bound"} & set(t)
    assert t["notes"].strip()
    assert (REPO / "containers/caldera-import" / "Dockerfile").is_file() and (REPO / "containers/caldera-import" / "caldera_import.py").is_file()
    assert check() == []
    folder = check.root / "profiles" / "emulate"
    assert sorted(p.name for p in folder.glob("caldera-import.*.yaml")) == ["caldera-import.import.yaml"]
    f = folder / "caldera-import.import.yaml"
    data = yaml.safe_load(f.read_text())
    assert (data["class"], data["catalog_profile"], data["egress_port"], data["build"], data["lane"]) == (
        "analyze", "import", "port", "caldera-import", "emulate")
    # A file whose class is not its catalog profile's.
    text = f.read_text()
    f.write_text(text.replace("\nclass: analyze\n", "\nclass: exploit\n"))
    assert "catalog: profiles/emulate/caldera-import.import.yaml has class exploit, the catalog says analyze" in check()
    f.write_text(text)
    assert check() == []
    # The profile left off single_port, while its file names an egress port.
    assert any("caldera-import.import.yaml egress_port and caldera-import's single_port list disagree" in e
               for e in check(lambda t: t["caldera-import"].pop("single_port")))
    # A code folder that does not exist, or a third-party origin.
    assert ("catalog: caldera-import code nope/ must be an existing folder holding an in_house tool's code"
            in check(lambda t: t["caldera-import"].update(code="nope/")))
    assert any("caldera-import code caldera-import/ must be an existing folder" in e
               for e in check(lambda t: t["caldera-import"].update(origin="third_party")))
    # The import profile with its file gone leaves the tool with no profile file in its lane, which is refused.
    f.unlink()
    gitrepo.stage(check.root, "profiles/emulate/caldera-import.import.yaml")
    assert ("catalog: caldera-import has no profile file in lane emulate (profiles/emulate/caldera-import.yaml or "
            "profiles/emulate/caldera-import.<profile>.yaml); knight run refuses it until it has one") in check()


# The signin tool entered the catalog as proposed, which the gate refuses, with its one profile,
# account, reaching one port of the target and carrying credential_use, so a call that signs in never runs as an
# automatic step. Failed before the fix: the catalog had no signin entry. It is
# current, with every never-auto effect kept and a profile file for each catalog profile; that half
# failed while the entry was proposed.
def test_the_signin_entry_is_current_and_names_its_account_profile_one_port_and_credential_use(check):
    entry = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["signin"]
    assert entry["status"] == "current" and str(entry["last_reviewed"]) == "2026-12-22"
    assert "signed approval" in entry["notes"] and ".lab.test" in entry["notes"]
    assert (entry["lanes"], entry["class"], entry["origin"], entry["code"]) == (["web"], "verify", "in_house", "signin/")
    # The two-account read, swap, comes with the same class, port rule and effect. The seeded read, seed, changes
    # the owner's object: exploit class, with data_change beside credential_use.
    # The WebSocket upgrade check, upgrade, comes with the account's class, port rule and effect.
    assert entry["profiles"] == {"account": "verify", "swap": "verify", "swaplist": "verify", "seed": "exploit", "upgrade": "verify"}
    assert entry["single_port"] == ["account", "swap", "swaplist", "seed", "upgrade"]
    assert entry["profile_never_auto"] == {"account": ["credential_use"], "swap": ["credential_use"], "swaplist": ["credential_use"],
                                           "seed": ["credential_use", "data_change"], "upgrade": ["credential_use"]}
    assert "never_auto" not in entry
    for name in entry["profiles"]:
        assert (REPO / "profiles" / "web" / f"signin.{name}.yaml").is_file(), name
    assert check() == []


# smugglex is current, exploit class, with Knight's wrapper folder, one scan profile on one port
# that carries data_change, and staging_only unchanged, so the gate runs it only on a staging target under a signed
# approval of its own. Failed before the fix: the entry was proposed, with no wrapper and no profiles.
def test_the_smugglex_entry_is_current_exploit_class_with_a_wrapper_a_profile_and_staging_only(check):
    entry = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["smugglex"]
    assert entry["status"] == "current"
    assert (entry["lanes"], entry["class"], entry["origin"], entry["wrapper"]) == (["web"], "exploit", "third_party", "smugglex/")
    assert entry["upstream"] == "https://github.com/hahwul/smugglex"
    assert entry["profiles"] == {"scan": "exploit"}
    assert entry["single_port"] == ["scan"]
    assert entry["profile_never_auto"] == {"scan": ["data_change"]}
    assert entry["staging_only"] == {"reason": "request smuggling can poison the requests of other users of a shared front end"}
    assert "grandfathered" not in entry and "never_auto" not in entry
    assert (REPO / "profiles" / "web" / "smugglex.scan.yaml").is_file()
    assert (REPO / "containers/smugglex" / "smuggle.py").is_file() and (REPO / "containers/smugglex" / "tool.lock").is_file()
    assert check() == []


# The Web Cache Vulnerability Scanner is current, exploit class, with Knight's wrapper folder, one
# scan profile on one port that carries data_change, and staging_only unchanged. Failed before the fix: the entry was
# proposed, with no wrapper and no profiles.
def test_the_cache_scanner_entry_is_current_exploit_class_with_a_wrapper_a_profile_and_staging_only(check):
    entry = yaml.safe_load((REPO / "catalog" / "tools.yaml").read_text())["catalog"]["tools"]["web-cache-vulnerability-scanner"]
    assert entry["status"] == "current"
    assert (entry["lanes"], entry["class"], entry["origin"], entry["wrapper"]) == (["web"], "exploit", "third_party", "wcvs/")
    assert entry["upstream"] == "https://github.com/Hackmanit/Web-Cache-Vulnerability-Scanner"
    assert entry["profiles"] == {"scan": "exploit"}
    assert entry["single_port"] == ["scan"]
    assert entry["profile_never_auto"] == {"scan": ["data_change"]}
    assert entry["staging_only"] == {"reason": "a poisoned cache serves the poisoned response to real users"}
    assert "grandfathered" not in entry and "never_auto" not in entry
    assert (REPO / "profiles" / "web" / "web-cache-vulnerability-scanner.scan.yaml").is_file()
    assert (REPO / "containers/wcvs" / "cache.py").is_file() and (REPO / "containers/wcvs" / "tool.lock").is_file()
    assert check() == []


# The gate's decision D9 rule (policy/gate.rego d9_signed_only) holds exploit class web work to
# its own signed approval only when the catalog lists data_change or credential_use for it, so a second web exploit
# profile with no never-auto row would run unsigned at the autonomous level. The checker refuses such a profile unless
# scripts/check_repo.py WEB_EXPLOIT_UNSIGNED names it with a reason.
def _second_web_exploit_profile(tool_effects=None, profile_effects=None):
    def edit(t):
        zap = t["zap"]
        zap["profiles"]["probe"] = "exploit"
        zap["planned_profiles"] = ["probe"]
        if tool_effects is not None:
            zap["never_auto"] = tool_effects
        if profile_effects is not None:
            zap["profile_never_auto"]["probe"] = profile_effects
    return edit


@pytest.mark.parametrize("profile_effects", [None, ["persistence"], ["privilege_escalation", "persistence"]])
def test_a_second_web_exploit_profile_with_no_data_change_or_credential_use_is_refused(check, profile_effects):
    errors = check(_second_web_exploit_profile(profile_effects=profile_effects))
    assert [e for e in errors if e.startswith("catalog: zap/probe is exploit class in lane web")] == errors
    assert len(errors) == 1
    assert errors == [check.mod._web_exploit_unsigned("zap", "probe")]
    assert "WEB_EXPLOIT_UNSIGNED" in errors[0]


@pytest.mark.parametrize("effect", ["data_change", "credential_use"])
def test_a_web_exploit_profile_that_lists_data_change_or_credential_use_passes(check, effect):
    # The gate reads the tool's never_auto and the profile's row alike (policy/gate.rego call_effects), and so does the
    # checker.
    assert check(_second_web_exploit_profile(profile_effects=[effect])) == []
    assert check(_second_web_exploit_profile(tool_effects=[effect])) == []


def test_the_disguised_mark_alone_holds_the_crawl_to_its_own_signature_and_without_it_the_crawl_is_refused(check):
    """The gate runs a profile under disguised_profiles on its own signed approval alone (gate.rego disguised_call), so the
    crawl, which changes no data and uses no credential, passes by its mark. Failed before the check read the mark."""
    assert check() == []

    def unmarked(tools):
        tools["stealth"].pop("disguised_profiles")

    def beside(tools):
        tools["stealth"]["profiles"]["plain"] = "exploit"
        tools["stealth"]["planned_profiles"] = ["plain"]

    assert check.mod._web_exploit_unsigned("stealth", "crawl") in check(unmarked)
    # What the check rests on: the gate's own tests, by name, that refuse a disguised call without a signature of its own.
    held = (REPO / "policy" / "gate_stealth_test.rego").read_text(encoding="utf-8")
    source = (REPO / "scripts" / "check_repo.py").read_text(encoding="utf-8")
    for name in ("test_a_disguised_call_is_signed_only_at_every_level", "test_a_disguised_profile_of_any_class_is_signed_only_at_every_level"):
        body = held.split(f"\n{name} if {{\n", 1)[1].split("\n}\n", 1)[0]
        assert "not allowed(" in body and "signed_only_reason" in body and name in source, name
    # The mark covers the profile it names and no other of the tool.
    assert check(beside) == [check.mod._web_exploit_unsigned("stealth", "plain")]


def _bare_sqlmap(**keys):
    """An edit that takes sqlmap's profiles map and the two keys that name its profiles away, so it is a proposed web
    exploit tool with no profiles and no profile file, then sets `keys` on it."""
    def edit(tools):
        for key in ("profiles", "profile_never_auto", "planned_profiles"):
            tools["sqlmap"].pop(key)
        tools["sqlmap"].update(keys)
    return edit


def test_a_web_exploit_tool_with_no_profiles_is_refused_once_it_can_run(check):
    # The gate classes a tool with no profiles map by the tool's own class (policy/gate.rego catalog_class), so a
    # proposed web exploit tool set to current is held to the same rule; the profile file it lacks is refused apart.
    # No web exploit tool is proposed with no profiles map, so sqlmap stands in with its map taken away. It has profile files,
    # so burp, which has none, shows that refusal.
    errors = check(_bare_sqlmap(status="current"))
    refused = [e for e in errors if e.startswith("catalog: sqlmap is exploit class in lane web")]
    assert len(refused) == 1
    assert refused == [check.mod._web_exploit_unsigned("sqlmap", "")]
    held = check(_bare_sqlmap(status="current", never_auto=["data_change"]))
    assert held and not [e for e in held if e.startswith("catalog: sqlmap is exploit class in lane web")], held
    assert check.mod._no_profile("burp", "web") in check(lambda tools: tools["burp"].update(status="current"))


def test_a_web_exploit_profile_named_with_a_reason_passes(check, monkeypatch):
    monkeypatch.setattr(check.mod, "WEB_EXPLOIT_UNSIGNED", {"zap/probe": "it only reads, through its own read-only policy"})
    assert check(_second_web_exploit_profile()) == []


@pytest.mark.parametrize("reason", ["", "   ", None, 7, ["it only reads"]])
def test_a_named_web_exploit_profile_needs_a_reason(check, monkeypatch, reason):
    monkeypatch.setattr(check.mod, "WEB_EXPLOIT_UNSIGNED", {"zap/probe": reason})
    assert check(_second_web_exploit_profile()) == [
        "catalog: WEB_EXPLOIT_UNSIGNED in scripts/check_repo.py names zap/probe with no reason; give each entry a line of"
        " text saying why the profile may run without a signed approval of its own"]


def test_no_web_exploit_profile_is_named_today(check):
    # zap/active lists data_change, so the list stays empty; an entry is a reviewed change to this test.
    assert check.mod.WEB_EXPLOIT_UNSIGNED == {}


# The one profile that takes an obtain slot on standard input is the confirm
# profile, profiles/web/confirm.bearer.yaml, pinned here by its path. A profile takes one when it names the stdin key
# delivery, by credential_delivery or reads_key_once, beside an obtain_ref input. Any other profile that does, in any
# lane and whatever the delivery's value, turns check_key_delivery red, and so does a second entry in the pin. Failed
# before: check_repo had no OBTAIN_KEY_PROFILES, and each second profile below passed but for the HTTP lane rule.
OBTAIN_KEY_PROFILES = ("profiles/web/confirm.bearer.yaml",)
OBTAIN_KEY_WORDS = ("takes an obtain slot on standard input, naming a key delivery beside an obtain_ref input, which only "
                    "profiles/web/confirm.bearer.yaml may")


def _obtain_input(data):
    data.setdefault("inputs", {})["obtain"] = {"type": "obtain_ref"}


def test_only_the_one_confirm_profile_may_take_an_obtain_slot_on_standard_input(check, monkeypatch):
    mod = check.mod
    assert mod.OBTAIN_KEY_PROFILES == OBTAIN_KEY_PROFILES
    assert mod.OBTAIN_KEY_RULE == OBTAIN_KEY_WORDS
    pinned = check.root / OBTAIN_KEY_PROFILES[0]
    confirm = yaml.safe_load(pinned.read_text())
    assert (confirm["id"], confirm["lane"], confirm["inputs"]["obtain"]) == ("confirm.bearer", "web", {"type": "obtain_ref"})
    assert _key_errors(check) == []
    # The pinned profile may name the stdin delivery beside its obtain input, and the stdin rule of the HTTP lanes lets it.
    _edit_profile(check, OBTAIN_KEY_PROFILES[0], _stdin_key)
    assert _key_errors(check) == []
    # A second profile that does is red: a copy of the confirm profile under another name, in its folder or another lane's.
    for rel in ("profiles/web/confirm.second.yaml", "profiles/scout/confirm.bearer.yaml", "profiles/web/confirm.bearer.yml.yaml"):
        (check.root / rel).write_text(pinned.read_text())
        gitrepo.stage(check.root, rel)
        assert f"catalog: {rel} {OBTAIN_KEY_WORDS}" in _key_errors(check), rel
        (check.root / rel).unlink()
        gitrepo.stage(check.root, rel)
    assert _key_errors(check) == []
    # A shipped profile that gains the delivery or the obtain input it lacks is red: a PyRIT profile with its obtain
    # input, the token table's two profiles, which name the delivery, and a scout profile outside the HTTP lanes.
    cases = (("profiles/ai/pyrit.red_teaming.yaml", _stdin_key), ("profiles/mcp/mcp-call.call_token.yaml", _obtain_input),
             ("profiles/mcp/mcp-fuzz.audience.yaml", _obtain_input), ("profiles/scout/nmap.yaml", lambda d: (_stdin_key(d), _obtain_input(d))))
    for rel, edit in cases:
        kept = (check.root / rel).read_text()
        _edit_profile(check, rel, edit)
        errors = _key_errors(check)
        assert f"catalog: {rel} {OBTAIN_KEY_WORDS}" in errors, (rel, errors)
        if rel.startswith("profiles/mcp/"):
            assert errors == [f"catalog: {rel} {OBTAIN_KEY_WORDS}"], errors
        if rel.startswith("profiles/scout/"):
            # The delivery rule holds every lane now, so the scout profile draws it too.
            assert sorted(errors) == sorted([f"catalog: {rel} {OBTAIN_KEY_WORDS}", f"catalog: {rel} {check.mod.STDIN_KEY_RULE}"]), errors
        (check.root / rel).write_text(kept)
        gitrepo.stage(check.root, rel)
    assert _key_errors(check) == []
    # Whichever key names the delivery, and whatever its value, a PyRIT profile's obtain input makes it a second one.
    for keys in ({"reads_key_once": True}, {"credential_delivery": "stdin"}, {"credential_delivery": "broker"}, {"credential_delivery": None}):
        rel = "profiles/ai/pyrit.suggest.yaml"
        kept = (check.root / rel).read_text()
        _edit_profile(check, rel, lambda data, keys=keys: data.update(keys))
        assert f"catalog: {rel} {OBTAIN_KEY_WORDS}" in _key_errors(check), keys
        (check.root / rel).write_text(kept)
        gitrepo.stage(check.root, rel)
    # The pin names one profile: a second entry in it is red, whatever the files hold.
    monkeypatch.setattr(mod, "OBTAIN_KEY_PROFILES", (*OBTAIN_KEY_PROFILES, "profiles/web/confirm.second.yaml"))
    assert _key_errors(check) == ["check_repo: OBTAIN_KEY_PROFILES names 2 profiles, and an obtained value opens for one "
                                  "profile alone"]


# Every confirm is refused today (run.NO_CONFIRM_KEY), since
# the shipped confirm profile names no credential_delivery. Once one does, a confirm sends whatever value is live in
# the label's slot at its commit, and its command line holds the label and the form alone, so args_sha256 and the
# approval bind no seal and no value. This tripwire goes red the day a shipped profile that takes an obtained value (an
# obtain_ref input) names credential_delivery while the obtain input's own argv_when_set entry, the one entry a call
# that names a label sets (profile._validate_obtain_ref), passes no whole slot whose name holds key_id or sha256.
# It holds the name of a slot in that one entry, and no more: it does not know what fills
# the slot, whether that is before args_sha256 is taken, or whether it equals the key id the commit spends
# (toolkey.spend_obtained). Those have to be asked when the change that turns the confirm on is made. A known-gaps.md row
# says so.
_BINDS_THE_VALUE = re.compile(r"^\{[a-z_.]*(?:key_id|sha256)[a-z_.]*\}$")
_TRIPWIRE_WORDS = (
    "a profile that takes an obtained value names credential_delivery, but its obtain input's own argument list passes "
    "no slot whose name holds key_id or sha256, so an approval would not bind which value it sends. "
    "A slot of that name is not enough on its own: it must be filled before args_sha256 is taken, with the key id "
    "the commit spends (toolkey.spend_obtained) or that value's SHA-256")


def _unbound_value_senders(profiles):
    """The paths of `profiles` (path -> parsed profile) that would send an obtained value their obtain input's own
    argv_when_set entry names no binding slot for."""
    unbound = []
    for rel, data in sorted(profiles.items()):
        if not isinstance(data, dict) or "credential_delivery" not in data:
            continue
        inputs = data.get("inputs") if isinstance(data.get("inputs"), dict) else {}
        obtains = [name for name, spec in inputs.items() if isinstance(spec, dict) and spec.get("type") == "obtain_ref"]
        if not obtains:
            continue
        when = data.get("argv_when_set") if isinstance(data.get("argv_when_set"), dict) else {}
        own = [arg for name in obtains if isinstance(when.get(name), list) for arg in when[name]]
        if not any(isinstance(arg, str) and _BINDS_THE_VALUE.match(arg) for arg in own):
            unbound.append(rel)
    return unbound


def test_no_shipped_profile_sends_an_obtained_value_its_approval_does_not_bind():
    shipped = {str(p.relative_to(REPO)): yaml.safe_load(p.read_text(encoding="utf-8")) for p in (REPO / "profiles").glob("*/*.yaml")}
    assert "profiles/web/confirm.bearer.yaml" in shipped
    assert _unbound_value_senders(shipped) == [], _TRIPWIRE_WORDS


def test_the_tripwire_goes_red_on_the_confirm_profile_turned_on_and_green_on_one_that_loads_with_a_slot_in_its_obtain_entry():
    from knight import profile

    rel = "profiles/web/confirm.bearer.yaml"
    confirm = yaml.safe_load((REPO / rel).read_text(encoding="utf-8"))
    on = {**confirm, "credential_delivery": "stdin", "reads_key_once": True}
    # Today: no delivery, so nothing is sent.
    assert _unbound_value_senders({rel: confirm}) == []
    # Turned on as it ships, whatever the delivery: red. The turned on profile loads, so the red case is a real one.
    profile.validate(on, "web", "confirm")
    for delivery in ("stdin", "broker", None):
        assert _unbound_value_senders({rel: {**confirm, "credential_delivery": delivery}}) == [rel], delivery
    # A slot of the name in a template the call does not set for the value, the mode's own template or another input's
    # entry, binds nothing the obtain input sends: red.
    elsewhere = {**on, "argv_by_profile": {"bearer": [*confirm["argv_by_profile"]["bearer"], "--key-id", "{inputs.seal_key_id}"]},
                 "inputs": {**confirm["inputs"], "seal_key_id": {"type": "enum", "values": ["k"], "default": "k"}}}
    profile.validate(elsewhere, "web", "confirm")
    assert _unbound_value_senders({rel: elsewhere}) == [rel]
    other_entry = {**on, "inputs": {**confirm["inputs"], "op2": {"type": "enum", "values": ["x"]}},
                   "argv_when_set": {**confirm["argv_when_set"], "op2": ["--op2", "{inputs.op2}", "{obtain.key_id}"]}}
    assert _unbound_value_senders({rel: other_entry}) == [rel]
    # Green: a profile that loads, whose obtain input's own entry passes a slot of the name. It shows the tripwire holds
    # the name in that entry, which is all it holds: this input's value is the caller's, not the seal's.
    bound = {**elsewhere, "argv_by_profile": confirm["argv_by_profile"],
             "argv_when_set": {"obtain": [*confirm["argv_when_set"]["obtain"], "--key-id", "{inputs.seal_key_id}"]}}
    profile.validate(bound, "web", "confirm")
    assert _unbound_value_senders({rel: bound}) == []
    # A delivering profile that takes no obtained value is no confirm, and the token table's tools stay green.
    plain = {k: v for k, v in on.items() if k != "argv_when_set"}
    plain = {**plain, "inputs": {k: v for k, v in confirm["inputs"].items() if k != "obtain"}}
    assert _unbound_value_senders({rel: plain}) == []


# actors/ holds actor files alone, each <id>.yaml that knight.actors
# reads whole. Failed before: there was no check_actors and no actors/ folder.

def test_actors_holds_actor_files_that_load_and_nothing_else(tmp_path, monkeypatch):
    check = _checker(tmp_path, monkeypatch, ("actors",))

    def errors():
        found: list[str] = []
        check.mod.check_actors(found)
        return found

    assert errors() == []
    good = (check.root / "actors" / "lab-discovery.yaml").read_text(encoding="utf-8")
    (check.root / "actors" / "lab-discovery.yaml").write_text(good.replace("prediction: alerted", "prediction: seen"), encoding="utf-8")
    (check.root / "actors" / "notes.txt").write_text("x\n", encoding="utf-8")
    (check.root / "actors" / "other.yaml").write_text(good, encoding="utf-8")
    gitrepo.stage(check.root, "actors")
    assert sorted(errors()) == ["actors/lab-discovery.yaml: step 1's prediction is not one of alerted, logged_silent, invisible",
                                "actors/notes.txt: actors/ holds actor files, each a plain <id>.yaml file, and nothing else",
                                "actors/other.yaml: the actor file names id other than its own file name"]
    # A tracked link is refused by its mode, before anything follows it.
    (check.root / "actors" / "notes.txt").unlink()
    (check.root / "actors" / "other.yaml").unlink()
    (check.root / "actors" / "lab-discovery.yaml").write_text(good, encoding="utf-8")
    (check.root / "actors" / "linked.yaml").symlink_to(check.root / "actors" / "lab-discovery.yaml")
    gitrepo.stage(check.root, "actors")
    assert errors() == ["actors/linked.yaml: actors/ holds actor files, each a plain <id>.yaml file, and nothing else"]


# A profile's not_run list and the technique screen agree. Failed before it: nothing held
# the two together, so a step nobody had built could be listed as one Knight refuses.
@pytest.mark.parametrize("old, new, said", [
    ("", "", []),
    ("- technique: T1486\n", "- technique: T1087\n",
     ["actors/fixture-substitutes.yaml: not_run names T1087, which config/emulate-techniques.yaml does not deny: a step Knight cannot run"
      " yet belongs under steps, where a plan lists it unknown"]),
    ("- technique: T1486\n    reason: impact\n", "- technique: T1486\n    reason: command_and_control\n",
     ["actors/fixture-substitutes.yaml: not_run gives T1486 the reason command_and_control, and the screen denies it for impact"]),
    ("- technique: T1621\n", "- technique: T1070.003\n",
     ["actors/fixture-substitutes.yaml: step 2's technique T1070.003 is a technique config/emulate-techniques.yaml denies, so it belongs in"
      " not_run"]),
    ("substitute: T1082/", "substitute: T1490/",
     ["actors/fixture-substitutes.yaml: step 3's substitute T1490 is a technique config/emulate-techniques.yaml denies, so it belongs in"
      " not_run"]),
], ids=["as it is", "an unbuilt step in not_run", "another reason", "a denied step", "a denied stand-in"])
def test_an_actor_files_not_run_list_is_what_the_screen_denies_and_its_steps_are_not(tmp_path, monkeypatch, old, new, said):
    check = _checker(tmp_path, monkeypatch, ("actors", "config"))
    text = (Path(__file__).parent / "fixtures" / "actors" / "fixture-substitutes.yaml").read_text(encoding="utf-8")
    assert old in text
    (check.root / "actors" / "fixture-substitutes.yaml").write_text(text.replace(old, new) if old else text, encoding="utf-8")
    gitrepo.stage(check.root, "actors")
    found: list[str] = []
    check.mod.check_actor_screen(found)
    assert found == said


def test_the_actor_screen_reads_a_denied_tactic_of_a_technique_or_its_parent_as_the_plan_does(tmp_path, monkeypatch):
    # Only the denied ids were asked, so a technique denied by its row's tactic alone passed under steps,
    # where the plan refuses the whole actor, and was refused under not_run.
    check = _checker(tmp_path, monkeypatch, ("actors", "config"))
    table = check.root / "config" / "emulate-techniques.yaml"
    row = "  T1033: {name: Made up, tactics: [TA0040], file_sha256: '" + "0" * 64 + "'}\n"
    table.write_text(table.read_text(encoding="utf-8").rstrip("\n") + "\n" + row, encoding="utf-8")
    text = (Path(__file__).parent / "fixtures" / "actors" / "fixture-substitutes.yaml").read_text(encoding="utf-8")
    # T1033 is the fixture's third step; T1033.001 in not_run is denied by its parent's row.
    assert text.count("technique: T1033\n") == 1 and text.count(old := "technique: T1572\n    reason: command_and_control\n") == 1
    (check.root / "actors" / "fixture-substitutes.yaml").write_text(text.replace(old, "technique: T1033.001\n    reason: impact\n"), encoding="utf-8")
    # The shipped profiles name T1033 too.
    for shipped in (check.root / "actors").glob("*.yaml"):
        if shipped.name != "fixture-substitutes.yaml":
            shipped.unlink()
    gitrepo.stage(check.root, "actors")
    found: list[str] = []
    check.mod.check_actor_screen(found)
    assert found == ["actors/fixture-substitutes.yaml: step 3's technique T1033 is a technique config/emulate-techniques.yaml denies, so it"
                     " belongs in not_run"]


# The checker asks at commit time what the plan's own screen asks before a run, in code of its own.
# The same files put to both get the same answer, so neither can drift from the other unseen.
@pytest.mark.parametrize("where, technique", [
    (where, technique) for where in ("step", "substitute", "not_run")
    for technique in ("T1082", "T1057", "T1033", "T1033.001", "T1070", "T1070.003", "T1486", "T1491.001", "T1562.006", "T1071.001", "T1021.004")] + [("another reason", "T1486")])
def test_the_checker_and_the_plan_screen_an_actor_file_alike(tmp_path, monkeypatch, where, technique):
    from knight import actors, emulate_screen, plan

    check = _checker(tmp_path, monkeypatch, ("actors", "config"))
    table = check.root / "config" / "emulate-techniques.yaml"
    # T1033 is denied by its row's tactic alone, as T1033.001 is by its parent's.
    row = "  T1033: {name: Made up, tactics: [TA0040], file_sha256: '" + "0" * 64 + "'}\n"
    table.write_text(table.read_text(encoding="utf-8").rstrip("\n") + "\n" + row, encoding="utf-8")
    step = {"technique": "T1083", "lane": "emulate", "tool": "invoke-atomic", "prediction": "invisible"}
    doc = {"format": "knight-actor/2", "id": "both", "steps": [step], "not_run": [{"technique": "T1490", "reason": "impact", "prediction": "invisible"}]}
    if where == "step":
        step["technique"] = technique
    elif where == "substitute":
        step["substitute"] = f"{technique}/cccb070c-df86-4216-a5bc-9fb60c74e27c"
    elif where == "another reason":
        doc["not_run"].append({"technique": technique, "reason": "command_and_control", "prediction": "invisible"})
    else:
        why = emulate_screen.reasons(technique, {"TA0040"}, {"T1033": ("TA0040",)}) or ("impact",)
        doc["not_run"].append({"technique": technique, "reason": why[0], "prediction": "invisible"})
    (check.root / "actors" / "both.yaml").write_text("", encoding="utf-8")
    gitrepo.stage(check.root, "actors")
    monkeypatch.setattr(actors, "load", lambda name, *_, **__: (doc if name == "both" else {"steps": [], "not_run": []}, ""))
    found: list[str] = []
    check.mod.check_actor_screen(found)
    try:
        refused = "listed as never run" if plan._screened(doc, check.root)[1] else ""
    except plan.PlanError as exc:
        refused = str(exc)
    assert bool(found) == bool(refused), (found, refused)
    denied = technique not in ("T1082", "T1057", "T1021.004")
    assert bool(found) == (denied if where != "not_run" else not denied)


# The checker reads every format knight.actors knows. The format 2 file failed before it.
def test_check_actors_reads_a_format_2_file_and_refuses_a_format_it_does_not_know(tmp_path, monkeypatch):
    check = _checker(tmp_path, monkeypatch, ("actors",))
    text = (Path(__file__).parent / "fixtures" / "actors" / "fixture-substitutes.yaml").read_text(encoding="utf-8")

    def errors(written):
        (check.root / "actors" / "fixture-substitutes.yaml").write_text(written, encoding="utf-8")
        gitrepo.stage(check.root, "actors")
        found = []
        check.mod.check_actors(found)
        return found

    assert errors(text) == []
    assert errors(text.replace("process_check:helpdesk", "process_check:Helpdesk")) == [
        "actors/fixture-substitutes.yaml: step 2's substitute is not an Atomic test of another technique (its technique id, a slash "
        "and its guid), start_state or process_check: and a template's id"]
    # A format nothing here knows may hold no not_run list, so with one the keys are named and without one the format is.
    unknown = text.replace("knight-actor/2", "knight-actor/3")
    assert errors(unknown) == ["actors/fixture-substitutes.yaml: the actor file holds other keys than format, id, name, sources, steps"]
    bare, listed = unknown.split("not_run:\n")
    assert "T1486" in listed and errors(bare) == [
        "actors/fixture-substitutes.yaml: the actor file's format is not knight-actor/1 or knight-actor/2"]


# nuclei's detect has its profile, so nuclei's grandfathered key is off and the ceiling loses its name. The two sets that do more
# than look are planned: a file for one of them is refused until its name leaves planned_profiles.
