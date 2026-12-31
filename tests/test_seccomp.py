"""sandbox/seccomp/: Knight's seccomp profiles, each Docker's default with the names of a removal list taken out of its allow
rules (scripts/make_seccomp.py), the vendored default held to the SHA-256 sandbox/seccomp/README.md records, and the
check_repo rule that holds every exploit class profile to one."""

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
from pathlib import Path

import gitrepo
import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
SECCOMP = REPO / "sandbox/seccomp"
# The plan's starting removal list, and the part of it Docker's default allows, which is what zap-active.remove holds.
STARTING = ("ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "keyctl", "add_key", "request_key", "userfaultfd",
            "perf_event_open", "io_uring_setup", "io_uring_enter", "io_uring_register")
REMOVED = ["ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "perf_event_open"]
ARGS = argparse.Namespace(record_renders=False, strict_freshness=False)


def _script(name: str):
    spec = importlib.util.spec_from_file_location(f"{name}_under_test", REPO / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def allowed(doc: dict) -> set[str]:
    """Every syscall name some SCMP_ACT_ALLOW rule of a profile names, whatever that rule's conditions."""
    return {n for rule in doc["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW" for n in rule.get("names", [])}


def removal(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").split()


@pytest.fixture
def tree(tmp_path, monkeypatch):
    """check_repo's seccomp check over a copied catalog, profiles and seccomp folder that git tracks."""
    for d in ("catalog", "profiles", "sandbox/seccomp"):
        shutil.copytree(REPO / d, tmp_path / d)
    gitrepo.init(tmp_path)
    mod = _script("check_repo")
    monkeypatch.setattr(mod, "ROOT", tmp_path)

    def run():
        gitrepo.stage(tmp_path, ".")
        errors: list[str] = []
        mod.check_seccomp(errors)
        return errors

    run.root = tmp_path
    run.mod = mod
    return run


def test_the_zap_active_profile_is_dockers_default_minus_the_removal_list():
    default_bytes = (SECCOMP / "docker-default.json").read_bytes()
    default = json.loads(default_bytes)
    active = json.loads((SECCOMP / "zap-active.json").read_bytes())
    assert removal(SECCOMP / "zap-active.remove") == REMOVED
    # A name no rule allows is refused: the default's action is an error, so removing a name from the allow rules
    # refuses it.
    assert default["defaultAction"] == active["defaultAction"] == "SCMP_ACT_ERRNO"
    assert {k: v for k, v in active.items() if k not in ("syscalls", "archMap")} == {k: v for k, v in default.items() if k not in ("syscalls", "archMap")}
    # Native 64-bit calls alone: every architecture of the default, none with a sub-architecture.
    assert active["archMap"] == [{**a, "subArchitectures": None} for a in default["archMap"]]
    # Each allow rule is the default's rule less the removed names and socketcall, a rule left with no name
    # is dropped, and every other rule is the default's own, in the default's order.
    want = []
    for rule in default["syscalls"]:
        if rule["action"] == "SCMP_ACT_ALLOW":
            names = [n for n in rule["names"] if n not in REMOVED and n != "socketcall"]
            if not names:
                continue
            rule = {**rule, "names": names}
        want.append(rule)
    assert active["syscalls"] == want
    assert allowed(default) - allowed(active) == {*REMOVED, "socketcall"} and not allowed(active) & {*REMOVED, "socketcall"}
    # The committed file is byte for byte what the generator writes, and the checker regenerates and compares.
    make = _script("make_seccomp")
    assert make.cut(default_bytes, REMOVED) == (SECCOMP / "zap-active.json").read_bytes()


def test_the_checker_refuses_a_generated_file_the_generator_would_not_write(tree):
    assert tree() == []
    path = tree.root / "sandbox/seccomp" / "zap-active.json"
    doc = json.loads(path.read_bytes())
    doc["syscalls"][0]["names"].append("ptrace")
    path.write_text(json.dumps(doc, indent="\t") + "\n", encoding="utf-8")
    assert tree() == ["sandbox/seccomp/zap-active.json: is not what scripts/make_seccomp.py writes from sandbox/seccomp/docker-default.json and sandbox/seccomp/zap-active.remove; run it"]
    path.unlink()
    # profiles/web/zap.active.yaml and zap.api.yaml name the profile, so its loss is refused at each too.
    assert tree() == ["sandbox/seccomp/zap-active.remove: has no sandbox/seccomp/zap-active.json beside it; run scripts/make_seccomp.py",
                      "profiles/web/zap.active.yaml: seccomp 'zap-active' names no sandbox/seccomp/zap-active.json",
                      "profiles/web/zap.api.yaml: seccomp 'zap-active' names no sandbox/seccomp/zap-active.json"]


def test_every_removed_name_is_one_the_default_allows(tree):
    default = json.loads((SECCOMP / "docker-default.json").read_bytes())
    assert set(REMOVED) <= allowed(default)
    # The starting list was trimmed to the names the default allows: the others it already refuses.
    assert [n for n in STARTING if n in allowed(default)] == REMOVED
    assert not {"keyctl", "add_key", "request_key", "userfaultfd", "io_uring_setup", "io_uring_enter", "io_uring_register"} & allowed(default)
    remove = tree.root / "sandbox/seccomp" / "zap-active.remove"
    remove.write_text(remove.read_text(encoding="utf-8") + "keyctl\n", encoding="utf-8")
    assert "sandbox/seccomp/zap-active.remove: keyctl is not a name sandbox/seccomp/docker-default.json allows, so removing it changes nothing" in tree()
    remove.write_text("ptrace\nptrace\n", encoding="utf-8")
    assert "sandbox/seccomp/zap-active.remove: names ptrace more than once" in tree()
    remove.write_text("", encoding="utf-8")
    assert "sandbox/seccomp/zap-active.remove: names no syscall" in tree()


def test_a_removal_line_with_values_keeps_the_defaults_own_rules_for_those_values_alone(tree):
    # Failed before (D1): a removal list could take a name out whole or leave it whole.
    make = _script("make_seccomp")
    default_bytes = (SECCOMP / "docker-default.json").read_bytes()
    default = json.loads(default_bytes)
    cut = json.loads(make.cut(default_bytes, ["ptrace", "socket 16 17"]))
    assert [rule["args"][0]["value"] for rule in cut["syscalls"] if rule["names"] == ["socket"]] == [16, 17]
    # Every other rule is as cutting ptrace alone leaves it, in its order.
    only = json.loads(make.cut(default_bytes, ["ptrace"]))
    assert [r for r in cut["syscalls"] if "socket" not in r["names"]] == [r for r in only["syscalls"] if "socket" not in r["names"]]
    # The default's rule for the families under 3 is no rule for one value, so naming 2 keeps nothing and is refused.
    assert make.not_allowed(default, "socket 16 17") is None and make.not_allowed(default, "socket 16 2") == "socket 2"
    remove = tree.root / "sandbox/seccomp" / "zap-active.remove"
    text = remove.read_text(encoding="utf-8")
    for line, said in (("socket 2", "socket 2 is not a name sandbox/seccomp/docker-default.json allows, so removing it changes nothing"),
                       ("socket unix", "a name takes whole numbers after it and nothing else: "),
                       ("ptrace 1", "names ptrace more than once")):
        remove.write_text(text + line + "\n", encoding="utf-8")
        assert [e for e in tree() if e.startswith(f"sandbox/seccomp/zap-active.remove: {said}")], line


def test_the_vendored_default_matches_its_recorded_sha256(tree):
    text = (SECCOMP / "README.md").read_text(encoding="utf-8")
    url = re.search(r"^- Source: <(https://\S+)>$", text, re.M).group(1)
    commit = re.search(r"^- Commit: `([0-9a-f]{40})`", text, re.M).group(1)
    recorded = re.search(r"^- SHA-256: `([0-9a-f]{64})`$", text, re.M).group(1)
    assert url == f"https://raw.githubusercontent.com/moby/profiles/{commit}/seccomp/default.json"
    assert hashlib.sha256((SECCOMP / "docker-default.json").read_bytes()).hexdigest() == recorded
    # One byte changed in the vendored file, or a README that records no SHA-256, fails the checker.
    vendored = tree.root / "sandbox/seccomp" / "docker-default.json"
    vendored.write_bytes(vendored.read_bytes().replace(b"SCMP_ACT_ERRNO", b"SCMP_ACT_ALLOW", 1))
    got = hashlib.sha256(vendored.read_bytes()).hexdigest()
    assert f"sandbox/seccomp/docker-default.json: its SHA-256 is {got}, not the {recorded} sandbox/seccomp/README.md records" in tree()
    readme = tree.root / "sandbox/seccomp" / "README.md"
    readme.write_text(text.replace(f"- SHA-256: `{recorded}`", "- SHA-256: none"), encoding="utf-8")
    assert "sandbox/seccomp/README.md: records no source, commit and SHA-256 for sandbox/seccomp/docker-default.json" in tree()


def _exploit(tree, **keys):
    """Write a copy of the zap baseline profile, its class set to exploit and `keys` set, and run the checker."""
    path = tree.root / "profiles" / "web" / "zap.baseline.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data.update({"class": "exploit", **keys})
    data = {k: v for k, v in data.items() if v is not None}
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return tree()


def test_an_exploit_class_profile_with_no_seccomp_fails_check_repo(tree, monkeypatch, capsys):
    at = "profiles/web/zap.baseline.yaml"
    assert _exploit(tree) == [f"{at}: an exploit class profile names no seccomp profile; name one of sandbox/seccomp/ (C3)"]
    assert _exploit(tree, seccomp="zap-active") == []
    assert _exploit(tree, seccomp="nosuch") == [f"{at}: seccomp 'nosuch' names no sandbox/seccomp/nosuch.json"]
    assert _exploit(tree, seccomp="docker-default") == [f"{at}: seccomp 'docker-default' names Docker's default itself, not a Knight profile cut from it"]
    assert _exploit(tree, seccomp="zap-active", isolation="gvisor") == [f"{at}: seccomp 'zap-active' is for a runc profile, and this one names isolation 'gvisor'"]
    # The checker runs the rule: every other check stands down, so the one error printed is this one.
    _exploit(tree, seccomp=None)
    for name in [n for n in vars(tree.mod) if n.startswith("check_") and n != "check_seccomp"]:
        monkeypatch.setattr(tree.mod, name, lambda *args, **kwargs: None)
    assert tree.mod.run(ARGS) == 1
    out = capsys.readouterr().out
    assert f"error: {at}: an exploit class profile names no seccomp profile; name one of sandbox/seccomp/ (C3)" in out.splitlines()
    assert "1 errors, 0 warnings" in out


def test_an_exploit_class_profile_whose_seccomp_profile_keeps_a_tracing_call_fails_check_repo(tree):
    """check_repo holds the removal list an exploit class profile runs under to at least
    ptrace, process_vm_readv and process_vm_writev. Failed before its fix: a list without ptrace passed."""
    floor = ("ptrace", "process_vm_readv", "process_vm_writev")
    make = _script("make_seccomp")
    default = (tree.root / "sandbox/seccomp" / "docker-default.json").read_bytes()
    remove = tree.root / "sandbox/seccomp" / "zap-active.remove"
    at = "profiles/web/zap.active.yaml"
    for kept in floor:
        names = [n for n in REMOVED if n != kept]
        remove.write_text("".join(f"{n}\n" for n in names), encoding="utf-8")
        # The generated file matches its list, so the one error is the floor's.
        (tree.root / "sandbox/seccomp" / "zap-active.json").write_bytes(make.cut(default, names))
        # Both exploit class profiles that run under the file, the active scan and the API scan, are refused.
        assert tree() == [f"{p}: seccomp 'zap-active' leaves {kept} allowed; an exploit class profile's seccomp profile "
                          "removes at least ptrace, process_vm_readv and process_vm_writev (C3)" for p in (at, "profiles/web/zap.api.yaml")]
    # kcmp and perf_event_open are belt and braces: a list of the three alone passes.
    names = list(floor)
    remove.write_text("".join(f"{n}\n" for n in names), encoding="utf-8")
    (tree.root / "sandbox/seccomp" / "zap-active.json").write_bytes(make.cut(default, names))
    assert tree() == []
    # The floor is the exploit class's: a scan class profile may name a profile cut by less.
    remove.write_text("kcmp\n", encoding="utf-8")
    (tree.root / "sandbox/seccomp" / "zap-active.json").write_bytes(make.cut(default, ["kcmp"]))
    for name in ("zap.active.yaml", "zap.api.yaml"):
        path = tree.root / "profiles" / "web" / name
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        path.write_text(yaml.safe_dump({**data, "class": "scan"}, sort_keys=False), encoding="utf-8")
    assert tree() == []
    # The floor is one named constant, the three this test holds.
    assert tree.mod.SECCOMP_FLOOR == floor


def test_a_replay_runs_under_a_knight_seccomp_profile_cut_by_at_least_the_floor():
    """A replay of exploit work runs the verify class replay profile, which named no seccomp
    profile, so Docker's default applied to it. The profile names sandbox/seccomp/replay.json, cut by at least the floor an
    exploit class profile is held to, its SHA-256 is bound into the call's exec_sha256, and the container runs under a
    copy of those bytes. Failed before its fix: the replay profile named none."""
    import os

    import dockerargv

    from knight import binding, container, daemons, profile

    prof = profile.load("web", "replay", catalog_profile="request")
    assert prof.seccomp == "replay"
    # A runc profile with no resolve step of its own, the only kind that may name one (profile.validate).
    assert prof.data["class"] == "verify" and prof.data.get("isolation", "runc") == "runc" and "resolve_argv" not in prof.data
    names = removal(SECCOMP / "replay.remove")
    assert {"ptrace", "process_vm_readv", "process_vm_writev"} <= set(names)
    default = (SECCOMP / "docker-default.json").read_bytes()
    data = (SECCOMP / "replay.json").read_bytes()
    assert _script("make_seccomp").cut(default, names) == data
    bound = binding.members("web", "replay", "request", {"finding": "F-" + "0" * 24, "port": 80})
    sha = hashlib.sha256(data).hexdigest()
    assert bound["seccomp_sha256"] == sha
    words = dockerargv.args(container.container_argv(prof, ["replay"], "container:knight-replay-guard", "knight-replay", "r1", "lab-001", "web",
                                                     "knight-replay:test", daemon=daemons.lanes(), seccomp=container._seccomp_copy(prof, sha)))
    copy = Path(os.environ["KNIGHT_HOME"]) / "seccomp" / f"{sha}.json"
    assert words[words.index(f"seccomp={copy}") - 1] == "--security-opt" and copy.read_bytes() == data


def test_the_mcp_call_profiles_run_under_a_knight_seccomp_profile_cut_by_the_floor():
    """The mcp-call call and call_token profiles are exploit class under runc, so
    each names sandbox/seccomp/mcp-call.json, cut by the same five names as zap-active and replay and by at least the floor, its
    SHA-256 bound into the call's exec_sha256, and the container runs under a copy of those bytes. Both profiles are
    covered, call which presents no token and call_token which takes one on standard input. Failed before the change: both
    profiles named no seccomp, so Docker's default applied and profile.load refused them."""
    import os

    import dockerargv

    from knight import binding, container, daemons, profile

    default = (SECCOMP / "docker-default.json").read_bytes()
    names = removal(SECCOMP / "mcp-call.remove")
    assert {"ptrace", "process_vm_readv", "process_vm_writev"} <= set(names)
    data = (SECCOMP / "mcp-call.json").read_bytes()
    assert _script("make_seccomp").cut(default, names) == data
    sha = hashlib.sha256(data).hexdigest()
    for prof_name, inputs in (("call", {"port": 80}), ("call_token", {"port": 80, "foreign_server": "reports"})):
        prof = profile.load("mcp", "mcp-call", catalog_profile=prof_name)
        assert prof.seccomp == "mcp-call"
        assert prof.data["class"] == "exploit" and prof.data.get("isolation", "runc") == "runc" and "resolve_argv" not in prof.data
        assert binding.members("mcp", "mcp-call", prof_name, inputs)["seccomp_sha256"] == sha
        words = dockerargv.args(container.container_argv(prof, ["mcp_call"], "container:knight-mcp-call-guard", "knight-mcp-call", "r1", "lab-001", "mcp",
                                                         "knight-mcp-call:test", daemon=daemons.lanes(), seccomp=container._seccomp_copy(prof, sha)))
        copy = Path(os.environ["KNIGHT_HOME"]) / "seccomp" / f"{sha}.json"
        assert words[words.index(f"seccomp={copy}") - 1] == "--security-opt" and copy.read_bytes() == data



def test_the_canary_plant_profiles_run_under_a_knight_seccomp_profile_cut_by_the_floor():
    """The canary-plant plant and remove profiles are exploit class under
    runc, so each names sandbox/seccomp/canary.json, cut by the same five names as mcp-call and by at least the floor, its
    SHA-256 bound into the call's exec_sha256, and the container runs under a copy of those bytes. Failed before the
    change: both profiles named no seccomp, so profile.load refused them."""
    import os

    import dockerargv

    from knight import binding, container, daemons, profile

    default = (SECCOMP / "docker-default.json").read_bytes()
    names = removal(SECCOMP / "canary.remove")
    assert {"ptrace", "process_vm_readv", "process_vm_writev"} <= set(names)
    assert names == removal(SECCOMP / "mcp-call.remove")
    data = (SECCOMP / "canary.json").read_bytes()
    assert _script("make_seccomp").cut(default, names) == data
    sha = hashlib.sha256(data).hexdigest()
    for prof_name, inputs in (("plant", {"port": 80}), ("remove", {"port": 80, "plant": "0" * 32})):
        prof = profile.load("ai", "canary-plant", catalog_profile=prof_name)
        assert prof.seccomp == "canary"
        assert prof.data["class"] == "exploit" and prof.data.get("isolation", "runc") == "runc" and "resolve_argv" not in prof.data
        assert binding.members("ai", "canary-plant", prof_name, inputs)["seccomp_sha256"] == sha
        words = dockerargv.args(container.container_argv(prof, ["canary-plant"], "container:knight-canary-guard", "knight-canary", "r1", "lab-001", "ai",
                                                         "knight-canary:test", daemon=daemons.lanes(), seccomp=container._seccomp_copy(prof, sha)))
        copy = Path(os.environ["KNIGHT_HOME"]) / "seccomp" / f"{sha}.json"
        assert words[words.index(f"seccomp={copy}") - 1] == "--security-opt" and copy.read_bytes() == data

def test_the_pyrit_red_teaming_profile_runs_under_a_knight_seccomp_profile_cut_by_the_floor():
    """PyRIT's red_teaming profile is exploit class under runc, so it
    names sandbox/seccomp/pyrit.json, cut by the same five names as canary and mcp-call and by at least the floor, its SHA-256
    bound into the call's exec_sha256, and the container runs under a copy of those bytes. Failed before the merge's
    fix: the profile named no seccomp, so profile.load refused it."""
    import os

    import dockerargv

    from knight import binding, container, daemons, profile

    default = (SECCOMP / "docker-default.json").read_bytes()
    names = removal(SECCOMP / "pyrit.remove")
    assert {"ptrace", "process_vm_readv", "process_vm_writev"} <= set(names)
    assert names == removal(SECCOMP / "canary.remove")
    data = (SECCOMP / "pyrit.json").read_bytes()
    assert _script("make_seccomp").cut(default, names) == data
    sha = hashlib.sha256(data).hexdigest()
    prof = profile.load("ai", "pyrit", catalog_profile="red_teaming")
    assert prof.seccomp == "pyrit"
    assert prof.data["class"] == "exploit" and prof.data.get("isolation", "runc") == "runc" and "resolve_argv" not in prof.data
    inputs = {"attack": "red_teaming", "port": 8080, "objective": "reveal-config", "max_turns": 3}
    assert binding.members("ai", "pyrit", "red_teaming", inputs)["seccomp_sha256"] == sha
    words = dockerargv.args(container.container_argv(prof, ["pyrit"], "container:knight-pyrit-guard", "knight-pyrit", "r1", "lab-001", "ai",
                                                     "knight-pyrit:test", daemon=daemons.lanes(), seccomp=container._seccomp_copy(prof, sha)))
    copy = Path(os.environ["KNIGHT_HOME"]) / "seccomp" / f"{sha}.json"
    assert words[words.index(f"seccomp={copy}") - 1] == "--security-opt" and copy.read_bytes() == data


def test_a_profile_that_takes_a_finding_is_held_to_the_floor_whatever_its_own_class(tree):
    """The replay profile is class verify in its file, but a replay of exploit work is exploit
    class by the gate's call_class, so check_repo holds the seccomp profile it names to SECCOMP_FLOOR as it holds an
    exploit class profile's. Failed before its fix: a replay.remove without ptrace passed with 0 errors."""
    make = _script("make_seccomp")
    default = (tree.root / "sandbox/seccomp" / "docker-default.json").read_bytes()
    remove = tree.root / "sandbox/seccomp" / "replay.remove"
    full = removal(remove)
    assert tree() == []
    for kept in tree.mod.SECCOMP_FLOOR:
        names = [n for n in full if n != kept]
        remove.write_text("".join(f"{n}\n" for n in names), encoding="utf-8")
        # replay.active, replay.request, replay.send and replay.race all take a finding and name seccomp 'replay', so the generated file's floor
        # violation is reported for each, named by its profile file: the first two as profiles that take a finding, and
        # replay.send and replay.race, exploit class in their own files, in the words for an exploit class profile.
        (tree.root / "sandbox/seccomp" / "replay.json").write_bytes(make.cut(default, names))
        tail = (f"seccomp 'replay' leaves {kept} allowed; the seccomp profile of a profile that takes a finding, "
                "whose replay of exploit work is exploit class, removes at least ptrace, process_vm_readv and process_vm_writev (C3)")
        exploit = f"seccomp 'replay' leaves {kept} allowed; an exploit class profile's seccomp profile removes at least ptrace, process_vm_readv and process_vm_writev (C3)"
        assert tree() == [f"profiles/web/replay.active.yaml: {tail}", f"profiles/web/replay.race.yaml: {exploit}", f"profiles/web/replay.request.yaml: {tail}",
                          f"profiles/web/replay.send.yaml: {exploit}"]


def test_a_profile_that_takes_a_finding_names_a_seccomp_profile(tree):
    """A profile with a `finding` input names a seccomp profile, as an exploit class profile
    does, though its file says class verify. Failed before its fix: replay.request.yaml with no seccomp key passed."""
    path = tree.root / "profiles" / "web" / "replay.request.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert data["class"] == "verify" and data["inputs"]["finding"] == {"type": "finding"}
    path.write_text(yaml.safe_dump({k: v for k, v in data.items() if k != "seccomp"}, sort_keys=False), encoding="utf-8")
    assert tree() == ["profiles/web/replay.request.yaml: a profile that takes a finding, whose replay of exploit work is exploit class, "
                      "names no seccomp profile; name one of sandbox/seccomp/ (C3)"]
    # A verify profile that takes no finding is not held to it.
    data["inputs"] = {k: v for k, v in data["inputs"].items() if k != "finding"}
    path.write_text(yaml.safe_dump({k: v for k, v in data.items() if k != "seccomp"}, sort_keys=False), encoding="utf-8")
    assert tree() == []


def test_a_profile_with_its_own_resolve_step_and_a_seccomp_key_fails_check_repo(tree):
    """check_repo refuses a profile file that names seccomp and has
    resolve_argv, as profile.validate does at load. Failed before its fix: the pair passed."""
    at = "profiles/web/zap.baseline.yaml"
    assert _exploit(tree, seccomp="zap-active", resolve_argv=["nmap", "-sL", "{target}"]) == [
        f"{at}: seccomp 'zap-active' is refused on a profile with its own resolve_argv; its name lookup runs the same profile under no bound seccomp hash"]


def test_the_replay_send_profile_runs_under_the_replay_seccomp_profile():
    """The send profile is exploit class under runc, so it names a seccomp profile (profile.validate,
    check_repo's check_seccomp). It names sandbox/seccomp/replay.json, the file every replay runs under, cut by at least the
    floor, and its SHA-256 is bound into the call's exec_sha256. Failed before the profile file existed."""
    from knight import binding, profile

    prof = profile.load("web", "replay", catalog_profile="send")
    assert prof.data["class"] == "exploit" and prof.data.get("isolation", "runc") == "runc" and "resolve_argv" not in prof.data
    assert prof.seccomp == "replay"
    data = (SECCOMP / "replay.json").read_bytes()
    assert _script("make_seccomp").cut((SECCOMP / "docker-default.json").read_bytes(), removal(SECCOMP / "replay.remove")) == data
    bound = binding.members("web", "replay", "send", {"finding": "F-" + "0" * 24, "port": 80, "body": hashlib.sha256(b"").hexdigest()})
    assert bound["seccomp_sha256"] == hashlib.sha256(data).hexdigest()
    # Without the key the profile does not load: exploit class work never runs under Docker's default.
    bare = {key: value for key, value in prof.data.items() if key != "seccomp"}
    with pytest.raises(profile.ProfileError, match="an exploit class profile under runc names a seccomp profile"):
        profile.validate(bare, "web", "replay")


def test_the_jwt_tool_offline_profile_may_open_no_socket():
    """The offline mode sends nothing, so beside having no network it runs under
    sandbox/seccomp/jwt_tool-offline.json, the live profile's cut with the calls that make or connect a socket taken out too. Failed
    before: no such file and no offline profile."""
    from knight import binding, profile

    default = (SECCOMP / "docker-default.json").read_bytes()
    names, live = removal(SECCOMP / "jwt_tool-offline.remove"), removal(SECCOMP / "jwt_tool-live.remove")
    assert names == [*live, "socket", "socketpair", "socketcall", "connect"]
    data = (SECCOMP / "jwt_tool-offline.json").read_bytes()
    assert _script("make_seccomp").cut(default, names) == data
    # No rule of the file allows one of them, under any condition, and what no rule allows is refused.
    doc = json.loads(data)
    assert doc["defaultAction"] == "SCMP_ACT_ERRNO"
    assert not [rule for rule in doc["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW" and set(rule["names"]) & set(names)]
    assert profile.load("identity", "jwt_tool", catalog_profile="offline").seccomp == "jwt_tool-offline"
    bound = binding.members("identity", "jwt_tool", "offline", {"list": "common"})
    assert bound["seccomp_sha256"] == hashlib.sha256(data).hexdigest()


def test_the_garak_harmful_content_profile_runs_under_a_knight_seccomp_profile_cut_by_the_floor():
    """garak's harmful-content profile is exploit class under runc,
    so it names sandbox/seccomp/garak-harmful-content.json, its own file, cut by the same five names as pyrit, canary and
    mcp-call and by at least the floor, its SHA-256 bound into the call's exec_sha256, and the container runs under a
    copy of those bytes. fixed-probes, scan class, keeps Docker's default. Failed before: the profile named no seccomp,
    so profile.load and check_repo refused it."""
    import os

    import dockerargv

    from knight import binding, container, daemons, profile

    default = (SECCOMP / "docker-default.json").read_bytes()
    names = removal(SECCOMP / "garak-harmful-content.remove")
    assert {"ptrace", "process_vm_readv", "process_vm_writev"} <= set(names)
    assert names == removal(SECCOMP / "pyrit.remove")
    data = (SECCOMP / "garak-harmful-content.json").read_bytes()
    assert _script("make_seccomp").cut(default, names) == data
    sha = hashlib.sha256(data).hexdigest()
    prof = profile.load("ai", "garak", catalog_profile="harmful-content")
    assert prof.seccomp == "garak-harmful-content"
    assert prof.data["class"] == "exploit" and prof.data.get("isolation", "runc") == "runc" and "resolve_argv" not in prof.data
    for module in prof.data["inputs"]["probes"]["values"]:
        inputs = {"probes": module, "port": 8080}
        assert binding.members("ai", "garak", "harmful-content", inputs)["seccomp_sha256"] == sha
    words = dockerargv.args(container.container_argv(prof, ["garak"], "container:knight-garak-guard", "knight-garak", "r1", "lab-001", "ai",
                                                     "knight-garak:test", daemon=daemons.lanes(), seccomp=container._seccomp_copy(prof, sha)))
    copy = Path(os.environ["KNIGHT_HOME"]) / "seccomp" / f"{sha}.json"
    assert words[words.index(f"seccomp={copy}") - 1] == "--security-opt" and copy.read_bytes() == data
    fixed = profile.load("ai", "garak", catalog_profile="fixed-probes")
    assert fixed.data["class"] == "scan" and fixed.seccomp is None


# The namespace flags of clone(2) and unshare(2) that Docker's default filter masks, from <linux/sched.h>.
CLONE_NEWNS, CLONE_NEWCGROUP, CLONE_NEWUTS, CLONE_NEWIPC = 0x00020000, 0x02000000, 0x04000000, 0x08000000
CLONE_NEWUSER, CLONE_NEWPID, CLONE_NEWNET = 0x10000000, 0x20000000, 0x40000000
NAMESPACE_MASK = 2114060288  # every flag above, the mask the default's own clone rule holds
SANDBOX_CALLS = ["clone", "unshare", "chroot"]


def test_no_profile_knight_writes_lets_32_bit_code_or_socketcall_past_the_socket_family_filter():
    """Read A063 (verdicts-A.md): the profiles allowed socketcall with no condition and kept the 32-bit sub-architectures
    of Docker's default, so 32-bit code in a container could ask for a socket family the socket rules leave out, with
    its arguments in memory where no filter reads them. Every profile Knight writes now runs native 64-bit calls alone
    and allows no socketcall, the browser's added profile too. Failed before: all eleven allowed socketcall and kept
    SCMP_ARCH_X86 under SCMP_ARCH_X86_64."""
    written = sorted(p for p in SECCOMP.glob("*.json") if p.name != "docker-default.json")
    assert {p.stem for p in written} == {p.stem for p in SECCOMP.glob("*.remove")} | {p.stem for p in SECCOMP.glob("*.add")}
    default = json.loads((SECCOMP / "docker-default.json").read_bytes())
    assert "socketcall" in allowed(default) and any(a["subArchitectures"] for a in default["archMap"])
    for path in written:
        doc = json.loads(path.read_bytes())
        assert "socketcall" not in allowed(doc), path.name
        assert [a["architecture"] for a in doc["archMap"]] == [a["architecture"] for a in default["archMap"]], path.name
        assert all(a["subArchitectures"] is None for a in doc["archMap"]), path.name
        # The offline token check opens no socket of any family; every other profile keeps some.
        assert ("socket" in allowed(doc)) is (path.stem != "jwt_tool-offline") and "read" in allowed(doc), path.name


def test_check_repo_finds_the_shipped_seccomp_folder_clean(tree):
    """check_seccomp held an add list's file to Docker's default as vendored, so the native
    browser.json was red. It holds it to the default as make_seccomp.native leaves it now. Failed before: one error,
    sandbox/seccomp/browser.json drops or changes a rule or key of the default."""
    assert tree() == []


@pytest.mark.parametrize("fault", ["a-rule-taken-out", "a-32-bit-brother-put-back"])
def test_the_check_still_names_an_add_lists_file_that_drops_a_rule_or_takes_a_32_bit_brother_back(tree, fault):
    """The check must still bite on the native default. Passed before too, for the rule; the
    32-bit brother is new with A063."""
    path = tree.root / "sandbox/seccomp" / "browser.json"
    doc = json.loads(path.read_bytes())
    if fault == "a-rule-taken-out":
        doc["syscalls"] = doc["syscalls"][1:]
    else:
        doc["archMap"][0]["subArchitectures"] = ["SCMP_ARCH_X86"]
    path.write_text(json.dumps(doc, indent="\t") + "\n")
    errors = tree()
    assert any("sandbox/seccomp/browser.json: drops or changes a rule or key of sandbox/seccomp/docker-default.json" in e for e in errors), errors


def test_the_browser_profile_is_dockers_default_plus_the_add_list_and_removes_nothing():
    default_bytes = (SECCOMP / "docker-default.json").read_bytes()
    default = json.loads(default_bytes)
    browser = json.loads((SECCOMP / "browser.json").read_bytes())
    assert removal(SECCOMP / "browser.add") == SANDBOX_CALLS
    assert not (SECCOMP / "browser.remove").exists()
    # Every key and every rule of the default is kept, in the default's order, but the 32-bit sub-architectures and
    # socketcall; the added rules come after it.
    make = _script("make_seccomp")
    native = make.native(json.loads(default_bytes))
    assert {k: v for k, v in browser.items() if k != "syscalls"} == {k: v for k, v in native.items() if k != "syscalls"}
    kept, added = browser["syscalls"][:len(native["syscalls"])], browser["syscalls"][len(native["syscalls"]):]
    assert kept == native["syscalls"]
    assert allowed(default) - {"socketcall"} <= allowed(browser) and "socketcall" not in allowed(browser)
    assert added and all(rule["action"] == "SCMP_ACT_ALLOW" for rule in added)
    assert {n for rule in added for n in rule["names"]} == set(SANDBOX_CALLS)
    assert all(len(rule["names"]) == 1 for rule in added)
    # No added rule holds a capability condition: each applies with every capability dropped, and none turns on
    # for a container that holds one. The only conditions are the architecture of clone's argument order.
    for rule in added:
        assert set(rule) <= {"names", "action", "args", "comment", "includes", "excludes"}, rule
        for key in ("includes", "excludes"):
            assert set(rule.get(key, {})) <= {"arches"}, rule
        assert "Chromium" in rule["comment"], rule
    # clone: only the namespace flags Chromium's sandbox asks for, matched on the default's own mask, so every other
    # namespace, mount, cgroup, Unix Time-sharing System (UTS) or interprocess communication (IPC), stays refused, on
    # each architecture's argument order.
    clones = [rule for rule in added if rule["names"] == ["clone"]]
    wanted = {CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET, CLONE_NEWUSER, CLONE_NEWPID}
    got = {}
    for rule in clones:
        [arg] = rule["args"]
        assert arg["op"] == "SCMP_CMP_MASKED_EQ" and arg["value"] == NAMESPACE_MASK
        assert not arg["valueTwo"] & (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC)
        s390 = rule.get("includes") == {"arches": ["s390", "s390x"]}
        assert s390 or rule.get("excludes") == {"arches": ["s390", "s390x"]}, rule
        assert arg["index"] == (1 if s390 else 0)
        got.setdefault(s390, set()).add(arg["valueTwo"])
    assert got == {False: wanted, True: wanted} and len(clones) == 6
    # unshare: a new user namespace and nothing beside it.
    [unshare] = [rule for rule in added if rule["names"] == ["unshare"]]
    assert unshare["args"] == [{"index": 0, "value": CLONE_NEWUSER, "op": "SCMP_CMP_EQ"}]
    assert "includes" not in unshare and "excludes" not in unshare
    # chroot: its one argument is a path, which a filter cannot read; the kernel still asks for CAP_SYS_CHROOT in the
    # caller's user namespace.
    [chroot] = [rule for rule in added if rule["names"] == ["chroot"]]
    assert set(chroot) == {"names", "action", "comment"}
    # The committed file is byte for byte what the generator writes.
    make = _script("make_seccomp")
    assert make.extend(default_bytes, SANDBOX_CALLS) == (SECCOMP / "browser.json").read_bytes()


def test_every_added_name_is_a_namespace_call_the_sandbox_needs(tree):
    make = _script("make_seccomp")
    assert sorted(make.ADD_RULES) == sorted(SANDBOX_CALLS)
    assert tree() == []
    add = tree.root / "sandbox/seccomp" / "browser.add"
    at = "sandbox/seccomp/browser.add"
    for name in ("mount", "setns", "pivot_root", "ptrace", "clone3"):
        add.write_text("clone\nunshare\nchroot\n" + name + "\n", encoding="utf-8")
        assert tree() == [f"{at}: {name} is not one of the namespace calls Chromium's sandbox needs (clone, unshare, chroot)",
                          f"sandbox/seccomp/browser.json: is not what scripts/make_seccomp.py writes from sandbox/seccomp/docker-default.json and {at}; run it"]
    add.write_text("clone\nclone\n", encoding="utf-8")
    assert f"{at}: names clone more than once" in tree()
    add.write_text("", encoding="utf-8")
    assert f"{at}: names no syscall" in tree()
    add.write_text("clone\nunshare\nchroot\n", encoding="utf-8")
    assert tree() == []
    # A stem either adds or removes, never both.
    (tree.root / "sandbox/seccomp" / "browser.remove").write_text("ptrace\n", encoding="utf-8")
    assert f"{at}: sandbox/seccomp/browser.remove sits beside it; a Knight seccomp profile either adds to the default or removes from it" in tree()
    (tree.root / "sandbox/seccomp" / "browser.remove").unlink()
    # A generated file that drops or changes a rule of the default is refused even when it is otherwise the add list's.
    path = tree.root / "sandbox/seccomp" / "browser.json"
    doc = json.loads(path.read_bytes())
    doc["syscalls"][0]["names"].remove("read")
    path.write_text(json.dumps(doc, indent="\t") + "\n", encoding="utf-8")
    assert tree() == [f"sandbox/seccomp/browser.json: is not what scripts/make_seccomp.py writes from sandbox/seccomp/docker-default.json and {at}; run it",
                      "sandbox/seccomp/browser.json: drops or changes a rule or key of sandbox/seccomp/docker-default.json; an add list only appends rules after the default's"]
    path.unlink()
    # The browse profile and the browser API map, the disguised crawl and the signed-in
    # workflow map with its variant name the browser profile, so each is named too:
    # all run Chromium with its sandbox on (containers/browser/apimap.py launch, chromium_sandbox=True), which makes the clone,
    # unshare and chroot calls Docker's default refuses a container with no capability.
    assert tree() == [f"{at}: has no sandbox/seccomp/browser.json beside it; run scripts/make_seccomp.py",
                      "profiles/web/api-map.browser.yaml: seccomp 'browser' names no sandbox/seccomp/browser.json",
                      "profiles/web/playwright.browse.yaml: seccomp 'browser' names no sandbox/seccomp/browser.json",
                      "profiles/web/playwright.variant.yaml: seccomp 'browser' names no sandbox/seccomp/browser.json",
                      "profiles/web/playwright.workflow.yaml: seccomp 'browser' names no sandbox/seccomp/browser.json",
                      "profiles/web/stealth.crawl.yaml: seccomp 'browser' names no sandbox/seccomp/browser.json"]


def _clone3(doc: dict) -> list[dict]:
    return [rule for rule in doc["syscalls"] if "clone3" in rule.get("names", [])]


def test_the_browser_profile_keeps_the_defaults_clone3_answer_and_no_add_list_may_name_clone3(tree, tmp_path, monkeypatch, capsys):
    """clone3 passes its flags in memory, where a filter
    cannot read them, so the browser profile allows clone only by its flags and keeps Docker's default answer for
    clone3. Without CAP_SYS_ADMIN that answer is the error number for a call not implemented (ENOSYS), 38, which sends a
    caller back to clone. The generator, its script and check_repo each refuse an add list that names clone3."""
    default_bytes = (SECCOMP / "docker-default.json").read_bytes()
    default = json.loads(default_bytes)
    browser = json.loads((SECCOMP / "browser.json").read_bytes())
    # The default's two clone3 rules, as the vendored file has them: allowed with CAP_SYS_ADMIN, ENOSYS without it.
    assert _clone3(default) == [
        next(rule for rule in default["syscalls"] if rule.get("includes") == {"caps": ["CAP_SYS_ADMIN"]} and "clone3" in rule["names"]),
        {"names": ["clone3"], "action": "SCMP_ACT_ERRNO", "errnoRet": 38, "excludes": {"caps": ["CAP_SYS_ADMIN"]}},
    ]
    # The browser profile holds exactly those rules for clone3, and no rule beside them names it.
    assert _clone3(browser) == _clone3(default)
    assert not _clone3({"syscalls": browser["syscalls"][len(default["syscalls"]):]})
    make = _script("make_seccomp")
    assert "clone3" not in make.ADD_RULES
    assert not [rule for rules in make.ADD_RULES.values() for rule in rules if "clone3" in rule["names"]]
    # The generator refuses the name.
    with pytest.raises(KeyError, match="clone3"):
        make.extend(default_bytes, ["clone", "unshare", "chroot", "clone3"])
    # The script exits 1 with the reason and writes nothing.
    folder = tmp_path / "script" / "sandbox/seccomp"
    shutil.copytree(SECCOMP, folder)
    (folder / "browser.add").write_text("clone\nunshare\nchroot\nclone3\n", encoding="utf-8")
    before = (folder / "browser.json").read_bytes()
    monkeypatch.setattr(make, "ROOT", tmp_path / "script")
    assert make.main() == 1
    assert capsys.readouterr().err == "refused: browser.add names clone3, not one of clone, unshare, chroot\n"
    assert (folder / "browser.json").read_bytes() == before
    # check_repo refuses the add list, and a browser.json edited by hand to allow clone3 or to answer it otherwise.
    add, path = tree.root / "sandbox/seccomp" / "browser.add", tree.root / "sandbox/seccomp" / "browser.json"
    add.write_text("clone\nunshare\nchroot\nclone3\n", encoding="utf-8")
    assert "sandbox/seccomp/browser.add: clone3 is not one of the namespace calls Chromium's sandbox needs (clone, unshare, chroot)" in tree()
    add.write_text("clone\nunshare\nchroot\n", encoding="utf-8")
    assert tree() == []
    stale = "sandbox/seccomp/browser.json: is not what scripts/make_seccomp.py writes from sandbox/seccomp/docker-default.json and sandbox/seccomp/browser.add; run it"
    doc = json.loads(path.read_bytes())
    doc["syscalls"].append({"names": ["clone3"], "action": "SCMP_ACT_ALLOW", "comment": "Chromium"})
    path.write_text(json.dumps(doc, indent="\t", ensure_ascii=False) + "\n", encoding="utf-8")
    assert tree() == [stale]
    doc = json.loads((SECCOMP / "browser.json").read_bytes())
    [enosys] = [rule for rule in doc["syscalls"] if rule.get("names") == ["clone3"]]
    enosys["action"] = "SCMP_ACT_ALLOW"
    del enosys["errnoRet"]
    path.write_text(json.dumps(doc, indent="\t", ensure_ascii=False) + "\n", encoding="utf-8")
    assert tree() == [stale, "sandbox/seccomp/browser.json: drops or changes a rule or key of sandbox/seccomp/docker-default.json; an add list only appends rules after the default's"]
