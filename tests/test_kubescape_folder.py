"""kubescape's image folder: Knight's script over a stand-in for kubescape, the framework files by their hashes, the profile, and the parser on
what the image really printed."""

import collections
import hashlib
import importlib.util
import json
import re
import stat
import sys
from pathlib import Path

import pytest

from knight import parse, profile, supply

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers" / "kubescape"
FIXTURES = ROOT / "tests" / "fixtures" / "kubescape"
UID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"
SYSTEM = {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kube-system", "uid": UID}}
WHOLE = {"coverageScore": 95, "evaluatedControls": 1, "totalControls": 1, "degraded": True}
POD_SPEC = "workload apps/v1/Deployment embeds a PodSpec that is not evaluated by the selected policies"
DEPLOYMENT = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "shop", "namespace": "web"}}


@pytest.fixture
def tool(monkeypatch, tmp_path):
    """scan.py, fresh, over a stand-in for kubescape that writes down what it was given and prints `tool.gives`."""
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    spec = importlib.util.spec_from_file_location("kubescape_under_test", FOLDER / "scan.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    binary, seen = tmp_path / "kubescape", tmp_path / "seen.json"
    mod.gives = {"summaryDetails": {"controls": {"C-0001": {}}}}

    def stand_in(status: int = 0, words: str = "") -> None:
        binary.write_text(f"#!{sys.executable} -I\nimport json,pathlib,sys\na=sys.argv\nheld=pathlib.Path(a[a.index('--use-artifacts-from')+1])\n"
                          f"pathlib.Path({str(seen)!r}).write_text(json.dumps({{'argv': a[1:], 'names': sorted(p.name for p in held.iterdir()), "
                          f"'scope': json.loads((held/(a[3]+'.json')).read_text()).get('scanningScope'), 'inputs': json.loads((held/'controls-inputs.json').read_text())}}))\n"
                          f"sys.stderr.write({words!r})\npathlib.Path(a[a.index('--output')+1]).write_text({json.dumps(mod.gives)!r})\nsys.exit({status})\n")
        binary.chmod(binary.stat().st_mode | stat.S_IXUSR)

    stand_in()
    mod.stand_in, mod.seen = stand_in, lambda: json.loads(seen.read_text())
    monkeypatch.setattr(mod, "BINARY", str(binary))
    monkeypatch.setattr(mod, "ARTIFACTS", str(FOLDER / "rules"))
    return mod


def raw(*items) -> bytes:
    return json.dumps({"apiVersion": "v1", "kind": "List", "items": list(items or (SYSTEM, DEPLOYMENT))}).encode()


def ran(tool, monkeypatch, capsys, framework="nsa", data=None):
    data = raw() if data is None else data
    monkeypatch.setattr(tool.sys, "stdin", type("In", (), {"buffer": __import__("io").BytesIO(data)})())
    status = tool.main(["--framework", framework, "--cluster", hashlib.sha256(data).hexdigest()])
    first, second = capsys.readouterr().out.splitlines()
    return status, json.loads(first)["knight-kubescape"], json.loads(second)


def test_every_framework_file_is_the_one_the_page_names():
    named = dict(re.findall(r"^\| `([^`]+\.json)` \| `([0-9a-f]{64})` \|$", (FOLDER / "README.md").read_text(encoding="utf-8"), re.M))
    assert named == {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in (FOLDER / "rules").iterdir()} and len(named) == 21


def test_the_script_the_parser_the_profile_and_the_files_name_the_same_frameworks_kinds_and_size(tool):
    prof = profile.load("cluster-audit", "kubescape")
    assert tool.FRAMEWORKS == parse.KUBE_FRAMEWORKS == tuple(prof.data["inputs"]["framework"]["values"]) == tuple(prof.data["argv_by_profile"])
    assert (tool.KINDS, tool.OWNERS, tool.MAX_OBJECTS) == (parse.KUBE_KINDS, parse.KUBE_OWNERS, parse.KUBE_OBJECTS) and not {"Secret", "ConfigMap"} & set(tool.KINDS)
    assert {f"{name}.json" for name in tool.FRAMEWORKS} | set(tool.SETTINGS) == {f.name for f in (FOLDER / "rules").iterdir()}
    assert tool.MAX_FILE == prof.data["inputs"]["cluster"]["max_bytes"] and tool.MAX_OUTPUT == prof.data["output"]["kubescape.json"]["max_bytes"]
    assert tool.WALL_SECONDS < prof.data["timeout_seconds"] and prof.data["parser"] == "kubescape_json_v1"
    assert supply.read_lock("kubescape", ROOT)["version"] == prof.data["version"]


@pytest.mark.parametrize("framework", parse.KUBE_FRAMEWORKS)
def test_a_framework_for_one_cloud_alone_is_widened_on_a_copy_and_says_so_and_no_other_is(tool, monkeypatch, capsys, framework):
    # Failed before: kubescape judged a file by none of these five frameworks' controls and ended well, which reads as a clean cluster.
    before = (FOLDER / "rules" / f"{framework}.json").read_bytes()
    status, said, _ = ran(tool, monkeypatch, capsys, framework)
    seen = tool.seen()
    theirs = json.loads(before).get("scanningScope")
    assert status == 0 and said.get("widened") is (True if framework in parse.KUBE_WIDENED else None)
    if framework in parse.KUBE_WIDENED:
        assert seen["scope"] == {**theirs, "matches": [*theirs["matches"], "file"]}
    else:
        assert seen["scope"] == theirs
    assert seen["names"] == sorted((*tool.SETTINGS, f"{framework}.json"))
    # kubescape takes its lists by name alone, and the release holds them two levels down. Failed before: it read none of them and ended well.
    release = json.loads((FOLDER / "rules" / "controls-inputs.json").read_bytes())
    assert seen["inputs"] == release["settings"]["postureControlInputs"] and len(seen["inputs"]["insecureCapabilities"]) == 13
    assert said["controls"] == sorted(c["controlID"] for c in json.loads(before)["controls"]) and (said["passed_over"], said["system_uid"]) == (0, UID)
    assert (FOLDER / "rules" / f"{framework}.json").read_bytes() == before
    assert seen["argv"][:3] == ["scan", "framework", framework] and {"--keep-local", "--omit-raw-resources"} <= set(seen["argv"])
    # What the script prints of itself is what the parser's first line takes.
    assert parse._kube_head(json.dumps({"knight-kubescape": said})).framework == framework


@pytest.mark.parametrize("gives, status, words, why", [
    ({"summaryDetails": {"controls": None}}, 0, "", "kubescape judged no control"), ({"summaryDetails": {"controls": {}}}, 0, "", "kubescape judged no control"),
    ({"summaryDetails": {"controls": {"C-0001": {}}}}, 1, "Error: no resources found to scan", "holds no object this framework asks about"),
    ({"summaryDetails": {"controls": {"C-0001": {}}}}, 1, "another fault", "kubescape ended with status 1")])
def test_a_run_that_judged_nothing_never_ends_well(tool, monkeypatch, capsys, gives, status, words, why):
    tool.gives = gives
    tool.stand_in(status, words)
    with pytest.raises(SystemExit) as ended:
        ran(tool, monkeypatch, capsys)
    out = capsys.readouterr()
    assert ended.value.code == 1 and out.out == "" and why in out.err and len(out.err.splitlines()) == 1


@pytest.mark.parametrize("data, why", [
    (raw({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": "s"}}), "holds a Secret"),
    (raw({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "s"}}), "a kind or version this scan does not take"),
    (raw({**DEPLOYMENT, "apiVersion": "v1"}), "a kind or version this scan does not take"), (raw(*[DEPLOYMENT] * 2501), "or more than the limit"),
    (b"[]", "is not one JSON List")], ids=["secret", "config-map", "version", "too-many", "no-list"])
def test_a_file_the_script_does_not_take_starts_no_kubescape(tool, monkeypatch, capsys, data, why):
    with pytest.raises(SystemExit) as ended:
        ran(tool, monkeypatch, capsys, data=data)
    out = capsys.readouterr()
    assert ended.value.code == 2 and out.out == "" and why in out.err
    with pytest.raises(FileNotFoundError):
        tool.seen()


@pytest.mark.parametrize("gap, why", [
    ({"policyDegradations": [{"component": "controlInputs", "reason": "x"}]}, "could not read one of its settings"), (None, "does not say plainly what it missed"),
    ({"skippedManifests": [{"path": "00001.json", "reason": "read error: x"}]}, "could not read an object"), ({"skippedManifests": [{"path": "00001.json", "reason": POD_SPEC + "; x"}]}, "could not read an object"),
    ({"skippedManifests": "x"}, "could not read an object"), ({"skippedManifests": [POD_SPEC]}, "could not read an object")])
def test_a_scan_that_missed_something_never_ends_well(tool, monkeypatch, capsys, gap, why):
    """Failed before: kubescape ends with 0 and names what it missed in one place, which nobody read."""
    tool.gives = {**tool.gives, "scanCoverage": gap if gap is None else {**WHOLE, **gap}}
    tool.stand_in()
    with pytest.raises(SystemExit) as ended:
        ran(tool, monkeypatch, capsys)
    out = capsys.readouterr()
    assert ended.value.code == 1 and out.out == "" and why in out.err and len(out.err.splitlines()) == 1


def test_an_object_the_framework_asks_nothing_about_is_counted(tool, monkeypatch, capsys):
    skips = [{"path": f"{n:05d}.json", "reason": POD_SPEC} for n in (1, 1, 0)]
    tool.gives = {**tool.gives, "scanCoverage": {**WHOLE, "skippedManifests": skips}}
    tool.stand_in()
    assert ran(tool, monkeypatch, capsys)[1]["passed_over"] == 2


@pytest.mark.parametrize("items", [(DEPLOYMENT,), ({**SYSTEM, "metadata": {"name": "kube-system"}}, DEPLOYMENT), ({**SYSTEM, "metadata": {"name": "kube-system", "uid": "x"}},), (SYSTEM, SYSTEM),
                                   ({**DEPLOYMENT, "metadata": {"name": "kube-system", "uid": UID}},)])
def test_a_file_that_does_not_say_whose_cluster_it_is_starts_no_kubescape(tool, monkeypatch, capsys, items):
    with pytest.raises(SystemExit) as ended:
        ran(tool, monkeypatch, capsys, data=raw(*items))
    out = capsys.readouterr()
    assert ended.value.code == 2 and out.out == "" and "kube-system" in out.err
    with pytest.raises(FileNotFoundError):
        tool.seen()


def test_a_full_temporary_folder_ends_in_one_fixed_line(tool, monkeypatch, capsys):
    def full(*_args, **_kwargs):
        raise OSError(28, "No space left on device", "/tmp/web-shop")

    monkeypatch.setattr(tool.Path, "write_text", full)
    with pytest.raises(SystemExit) as ended:
        ran(tool, monkeypatch, capsys)
    out = capsys.readouterr()
    assert ended.value.code == 1 and out.err.splitlines() == ["kubescape-run: failed: the temporary folder took no more"]


# A list that only adds to a rule or exempts from it: the rule judges without it. Every other list is one the rule looks things up in.
NO_LOOKUP = {"imageDigestExemptRepositories", "floatingImageTags", "cosignRequireTransparencyLog"}
# A list of one word that is a mode, by the word a rule asks for; the release ships another, so the rule never runs.
MODES = {"agentSandboxEgressMode": "strict"}
# What only a cloud's own service says of a cluster. A rule that takes nothing else is not asked of a file, and the control's other rule judges a cluster of one's own.
CLOUDS_WORD = {"ClusterDescribe"}
# Rules that take a kind no recorded file holds and lose nothing by it: the first fails where it cannot see a mend, and the others name the kind and never read it.
READS_WITHOUT = {"C-0059", "C-0257", "C-0260", "C-0266"}


def test_every_control_whose_answer_says_nothing_is_in_one_of_the_two_tables(tool):
    """Worked out again from the release's own files, so a newer release that adds one turns this red. Failed before: there was no table, and each passed."""
    rules = FOLDER / "rules"
    lists = json.loads((rules / "controls-inputs.json").read_bytes())["settings"]["postureControlInputs"]
    empty, blind, network, beside_of = set(), set(), set(), {}
    for control in json.loads((rules / "allcontrols.json").read_bytes())["controls"]:
        cid = control["controlID"]
        asked = []
        for rule in control["rules"]:
            wants = {each["path"].rsplit(".", 1)[1] for each in rule.get("controlConfigInputs") or []} - NO_LOOKUP
            empty |= {cid} if wants and not any(lists[name] and (name not in MODES or MODES[name] in lists[name]) for name in wants) else set()
            # What a rule reads beside the file and the lists: the name of the cloud alone, which kubescape does not know of a file.
            beside = set(re.findall(r"(?<![\w.])data\.(\w+ControlInputs)", rule["rule"])) - {"postureControlInputs"}
            assert beside <= {"dataControlInputs"}
            blind |= {cid} if beside else set()
            kinds = {kind for key in ("match", "dynamicMatch") for each in rule.get(key) or [] for kind in each.get("resources") or []}
            blind |= {cid} if kinds & set(tool.KINDS) and kinds - set(tool.KINDS) else set()
            asked.append(kinds)
            group = {"Pod" if kind in parse.KUBE_RUNS_PODS else kind for kind in kinds & set(tool.KINDS)}
            beside_of[cid] = beside_of.get(cid, set()) | (group if len(group) > 1 else set())
            network |= {cid} if re.search(r"cosign\.|http\.send", rule["rule"]) else set()
        # A control one of whose rules sees nothing in any file, beside one that judges. Failed before: C-0012 passed on its environment variables
        # with no word of the config maps its other rule wants.
        if any(kinds & set(tool.KINDS) for kinds in asked):
            blind |= {cid} if any(not kinds & set(tool.KINDS) and kinds - CLOUDS_WORD for kinds in asked) else set()
    # The kinds a control looks up beside one another, each named, so a file without one is told apart from a cluster without one.
    assert {cid: tuple(sorted(kinds)) for cid, kinds in beside_of.items() if kinds} == parse.KUBE_BESIDE
    said = {**parse.KUBE_PASS_SAYS_NOTHING, **parse.KUBE_SAYS_NOTHING}
    assert not set(parse.KUBE_PASS_SAYS_NOTHING) & set(parse.KUBE_SAYS_NOTHING) and READS_WITHOUT <= blind
    assert {cid for cid, why in said.items() if why == parse.KUBE_NETWORK} == network
    assert {cid for cid, why in said.items() if why == parse.KUBE_NOT_RECORDED} == blind - READS_WITHOUT
    assert {cid for cid, why in said.items() if why == "configuration"} == empty - network
    # The rules that fail whatever is not on a list of the allowed: with an empty one they fail everything.
    assert {cid for cid in empty - network if cid in parse.KUBE_SAYS_NOTHING} == {"C-0078", "C-0304"}
    # A list of one word is a mode or a limit somebody has to read: each is named here, so a new one turns this red.
    assert {name for name, held in lists.items() if len(held) == 1 and not held[0].isdigit()} == {"agentSandboxEgressMode", "cosignRequireTransparencyLog", "hardenedSandboxRuntimeClasses"}


SAMPLES = {
    "nsa": ({"failed": 15, "passed": 2, "skipped": 9}, 6), "agentruntime": ({"failed": 4, "skipped": 5}, 0), "cis-aks-t1.2.0": ({"failed": 6, "passed": 1, "skipped": 45}, 34),
    "cis-eks-t1.8.0": ({"failed": 14, "passed": 1, "skipped": 34}, 30), "cis-gke-v1.9.0": ({"failed": 7, "passed": 1, "skipped": 32}, 23),
}


@pytest.mark.parametrize("name", SAMPLES)
def test_the_parser_reads_what_the_image_printed(name):
    raw = (FIXTURES / f"{name}.jsonl").read_bytes()
    records = parse.PARSERS["kubescape_json_v1"](raw)
    states, left_out = SAMPLES[name]
    assert collections.Counter(r["state"] for r in records) == states and sum(r["why"] == parse.KUBE_LEFT_OUT for r in records) == left_out
    assert {r["system_uid"] for r in records} == {UID} and all(r["matched"] for r in records)
    # The three made-up passwords of the file, which the controls that look for them saw.
    assert b"made-up" not in raw


def test_the_settings_were_read_and_a_deployment_its_replicaset_and_its_pod_are_one():
    """Failed before: both controls passed on this very container, since kubescape had read none of its lists."""
    held = {r["control_id"]: r for r in parse.PARSERS["kubescape_json_v1"]((FIXTURES / "nsa.jsonl").read_bytes())}
    shop = {"namespace": "web", "kind": "Deployment", "name": "shop", "failed": 1}
    assert [held[cid]["objects"] for cid in ("C-0012", "C-0046")] == [[shop], [shop]]
    assert held["C-0057"]["objects"] == [{**shop, "name": "cart", "failed": 3}, shop] and (held["C-0057"]["failed"], held["C-0057"]["counted"]) == (4, 2)
    agent = parse.PARSERS["kubescape_json_v1"]((FIXTURES / "agentruntime.jsonl").read_bytes())
    assert {(r["read"], r["passed_over"]) for r in agent} == {(10, 4)}


@pytest.mark.parametrize("framework", parse.KUBE_WIDENED)
def test_a_framework_for_one_cloud_that_does_not_say_it_was_widened_is_not_taken_at_its_word(framework):
    first, second = (FIXTURES / "cis-eks-t1.8.0.jsonl").read_text(encoding="utf-8").splitlines()
    said = json.loads(first)["knight-kubescape"]
    assert said.pop("widened") is True
    with pytest.raises(parse.ParseError, match="line 1 is not the script's own summary"):
        parse.PARSERS["kubescape_json_v1"]((json.dumps({"knight-kubescape": {**said, "framework": framework}}) + "\n" + second + "\n").encode())


def test_the_scope_page_gives_one_command_for_every_kind_the_scan_takes(tool):
    """A kind left out of the command would be missing from every recording made by it. The kinds a cluster has only once an operator installs them stand apart, since
    kubectl stops at one the cluster does not know."""
    page = (ROOT / "docs" / "scope.md").read_text(encoding="utf-8")
    (listed,) = re.findall(r"^kubectl get ([a-z,]+) \\\n  --all-namespaces -o json > cluster\.json$", page, re.M)
    added = set(re.findall(r"`([a-z]+\.v[0-9a-z]+\.[a-z0-9.-]+)`", page.split("### Cluster files", 1)[1].split("\n## ", 1)[0]))

    # The makers' own plurals, written out: a rule that made them here and on the page shared one mistake, "gatewaies".
    plural = {
        "CiliumClusterwideNetworkPolicy": "ciliumclusterwidenetworkpolicies", "CiliumNetworkPolicy": "ciliumnetworkpolicies", "Gateway": "gateways", "HTTPRoute": "httproutes",
        "PodSecurityPolicy": "podsecuritypolicies", "Sandbox": "sandboxes", "SandboxTemplate": "sandboxtemplates", "TCPRoute": "tcproutes", "UDPRoute": "udproutes",
        "VirtualService": "virtualservices", "WorkerPool": "workerpools",
    }
    own = {kind for kind, version in tool.KINDS.items() if "/" not in version or version.split("/")[0] in ("apps", "batch", "autoscaling", "policy") or version.split("/")[0].endswith(".k8s.io")}
    own -= {kind for kind, version in tool.KINDS.items() if version.startswith(("gateway.networking.k8s.io/", "policy/v1beta1"))}
    assert sorted(listed.split(",")) == sorted(kind.lower() for kind in own) and len(own) == 31
    assert set(plural) == set(tool.KINDS) - own
    assert added == {f"{word}.{tool.KINDS[kind].split('/')[1]}.{tool.KINDS[kind].split('/')[0]}" for kind, word in plural.items()}


def test_the_notice_names_the_borrowed_rules_templates_and_technique_files_with_their_licenses():
    """The MIT License asks that its notice goes with each copy. Failed before: the file named none of the three."""
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    entries = {name: " ".join(notice.split(f"- {name}", 1)[1].split("\n- ", 1)[0].split())
               for name in ("containers/kubescape/rules/", "containers/nuclei/templates.lock", "tests/fixtures/invoke-atomic/T1082.yaml")}
    rules, templates, techniques = entries.values()
    [release] = set(re.findall(r"regolibrary (v[0-9.]+[0-9])", (FOLDER / "README.md").read_text(encoding="utf-8")))
    assert f"regolibrary {release}, unchanged. Apache License, Version 2.0." in rules
    assert "Copyright (c) 2025 ProjectDiscovery, Inc. MIT License, its text below." in templates and "containers/nuclei/templates/ are Knight's own" in templates and "src/knight/nuclei_rows.py" in templates
    assert "Copyright (c) 2018 Red Canary, Inc. MIT License, its text below." in techniques and "T1087.001.yaml" in techniques and "containers/invoke-atomic/yaml/" in techniques
    text = " ".join(notice.split("The MIT License of the nuclei-templates and Atomic Red Team files above:", 1)[1].split())
    assert text.startswith("Permission is hereby granted, free of charge,") and "THE SOFTWARE IS PROVIDED \"AS IS\"" in text
    for path in ("containers/kubescape/rules", "containers/nuclei/templates/detect/knight", "containers/nuclei/templates.lock", "containers/invoke-atomic/yaml",
                 "tests/fixtures/invoke-atomic/T1082.yaml", "tests/fixtures/invoke-atomic/T1087.001.yaml"):
        assert (ROOT / path).exists(), path
