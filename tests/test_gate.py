"""Which OPA the gate runs, which rule files it reads, and its answer when OPA fails (src/knight/gate.py).

The gate runs only the OPA Knight installed and checked by hash
(src/knight/opa.py), never one found on PATH. In a source checkout it reads
the checkout's own tracked policy and catalog, even when a stale bundle from
an old `pip install` sits in `src/knight/_resources`, which .gitignore hides.

When OPA fails a question the refusal is infrastructure only when the fixed
health question fails too. The fake `opa` in these tests is a
shell script handed to the gate through opa.argv, the one place the gate
takes its command from; PATH is never read.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import fdlist
from fakedns import World
import stockexploit
from opabin import needs_opa

from knight import admission, audit, cli, confine, control, credential, daemons, dispatch, failure, gate, opa, run, scope
from test_check_repo_catalog import CLOUD_RANGE_IDS
from test_run import SCAN, ZAP_SCAN, docker, home, listed_documentation_range, listed_v6_range, off_lab_scope, quiet_host, scanned_at, signed_off_lab, verified  # noqa: F401 - fixtures

REPO = Path(__file__).resolve().parents[1]
CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test"}
# A fake opa that never answers: the tests shorten the gate's limit so it is cut off at once.
HANGS = "exec /bin/sleep 60\n"
# A fake opa that fails every question, the fixed health question included.
EXITS_1 = "echo 'opa: cannot load the policy' >&2\nexit 1\n"


def layout(root, git=True, policy=True, bundle=True):
    """A source tree: src/knight/gate.py, and as asked a `.git` file (as in a worktree), policy/gate.rego and a bundle."""
    module = root / "src" / "knight" / "gate.py"
    module.parent.mkdir(parents=True)
    module.write_text("")
    if git:
        (root / ".git").write_text("gitdir: /nowhere/worktrees/x\n")
    if policy:
        (root / "policy").mkdir()
        (root / "policy" / "gate.rego").write_text("package knight.gate\n")
    if bundle:
        (module.parent / "_resources" / "policy").mkdir(parents=True)
        (module.parent / "_resources" / "policy" / "gate.rego").write_text("package knight.gate\n# stale\n")
    return module


def fake_opa(monkeypatch, tmp_path: Path, body: str) -> Path:
    """A shell script that stands in for the checked OPA: opa.argv hands the gate its path, and PATH is never read."""
    folder = tmp_path / "fake-opa"
    folder.mkdir(exist_ok=True)
    script = folder / "opa"
    script.write_text("#!/bin/sh\n" + body, encoding="utf-8")
    script.chmod(0o755)
    monkeypatch.setattr(opa, "argv", lambda *args: [str(script), *args])
    return script


def fails_but_answers_health(real_opa: str) -> str:
    """A fake opa that fails every question but the fixed health question, which it hands to the real opa."""
    return (
        'prev=""\n'
        'for a in "$@"; do\n'
        '  if [ "$prev" = "-i" ] && /usr/bin/grep -q \'"knight-health"\' "$a"; then exec ' + real_opa + ' "$@"; fi\n'
        '  prev="$a"\n'
        "done\n"
        "echo 'opa: this call broke the evaluator' >&2\n"
        "exit 1\n"
    )


# Each test below failed before its fix.


def test_the_gate_never_runs_an_opa_found_on_path(tmp_path, monkeypatch):
    # gate.ask ran whatever `opa` came first on PATH. It now runs only the installed, checked binary, so this one never runs.
    marker = tmp_path / "ran"
    fake = tmp_path / "path" / "opa"
    fake.parent.mkdir()
    fake.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 1\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}{os.pathsep}{os.environ['PATH']}")
    try:
        gate.ask(CALL, {})
    except scope.ScopeError:
        pass  # no installed OPA in this session: a refusal, and still nothing from PATH ran
    assert not marker.exists()


def test_a_checkout_reads_its_own_gate_even_beside_a_stale_bundle(tmp_path, monkeypatch):
    # repo_root() returned src/knight/_resources whenever it existed, so a checkout with an old build ran the old gate.
    module = layout(tmp_path / "checkout")
    monkeypatch.setattr(gate, "__file__", str(module))
    assert gate.repo_root() == tmp_path / "checkout"


@pytest.mark.parametrize(("git", "policy", "bundle", "want"), [
    (False, True, True, "bundle"),   # an installed package: no git beside it
    (True, False, True, "bundle"),   # a .git with no gate beside it is no Knight checkout
    (False, False, False, "source"),  # nothing found: the source tree path, as before
    (True, True, False, "source"),
])
def test_the_bundle_is_read_only_outside_a_checkout(tmp_path, monkeypatch, git, policy, bundle, want):
    module = layout(tmp_path / "tree", git=git, policy=policy, bundle=bundle)
    monkeypatch.setattr(gate, "__file__", str(module))
    assert gate.repo_root() == (module.parent / "_resources" if want == "bundle" else tmp_path / "tree")


def test_a_package_installed_inside_another_repository_reads_its_own_bundle(tmp_path):
    # `pip install --target <repo>/libs` inside a client repository puts gate.py two folders below that repository's
    # top. Its .git and policy/gate.rego made _root_for pick the client repository, whose scripts/tracked.py then ran
    # inside Knight and whose gate decided every call.
    repo = tmp_path / "client"
    (repo / "policy").mkdir(parents=True)
    (repo / "policy" / "gate.rego").write_text("package knight.gate\n\nimport rego.v1\n\nallow if true\n")
    (repo / ".git").mkdir()
    module = repo / "libs" / "knight" / "gate.py"
    (module.parent / "_resources").mkdir(parents=True)
    module.write_text("")
    assert gate._root_for(module) == module.parent / "_resources"
    # Its own checkout still wins, even beside a stale bundle.
    own = layout(tmp_path / "checkout")
    assert gate._root_for(own) == tmp_path / "checkout"


def test_a_stale_bundle_in_a_checkout_gets_no_exemption_from_the_tracked_check(tmp_path, monkeypatch):
    # The exemption from the tracked check is for an installed package's bundle alone. Asked with a checkout's stale
    # bundle as its root, the gate ran OPA on it unchecked.
    module = layout(tmp_path / "checkout")
    monkeypatch.setattr(gate, "__file__", str(module))

    def no_opa(*args, **kwargs):
        pytest.fail(f"OPA ran on a stale bundle the tracked check never saw: {args!r}")

    monkeypatch.setattr(gate.subprocess, "run", no_opa)
    decision = gate.ask(CALL, {}, root=module.parent / "_resources")
    assert not decision.allow
    assert len(decision.reasons) == 1 and "git tracks" in decision.reasons[0]


def test_the_gate_reads_the_tracked_policy_and_catalog():
    # With a stale bundle in src/knight/_resources, repo_root() was the bundle, and the gate read files git never saw.
    assert gate.repo_root() == REPO
    listed = subprocess.run(["git", "-C", str(REPO), "ls-files", "--cached", "-z", "--", "policy", "catalog"],
                            capture_output=True, text=True, timeout=60, check=True,
                            env={k: v for k, v in os.environ.items() if k not in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE")})
    tracked = {name for name in listed.stdout.split("\0") if name}
    # Every tracked rule or data file under policy/ and catalog/ is one the gate loads, and no other: CI's opa steps
    # load both folders whole, so a tracked file the gate never names would pass CI and be absent at run time. A
    # .DS_Store or an editor's swap file, which neither git nor the gate reads, does not count.
    loadable = {name for name in tracked
                if name.endswith((".rego", ".json", ".yaml", ".yml")) and not name.endswith("_test.rego")}
    # The verifier's criteria table sits in catalog/ under its own top-level key and is never a rule file, since the
    # gate never reads criteria (src/knight/verify/web.py reads it). The Joust's sensor table sits there
    # the same way, read by scripts/check_repo.py alone. No rule may name either one's data, so CI's whole-folder
    # load and the gate's named files still judge every call alike.
    criteria = {"catalog/verification.yaml", "catalog/sensors.yaml"}
    assert criteria <= tracked
    assert loadable - criteria == set(gate.RULE_FILES)
    for name in sorted(n for n in tracked if n.endswith(".rego")):
        text = (REPO / name).read_text(encoding="utf-8")
        assert "data.verification" not in text and "data.sensors" not in text, name


# The ten checks every allow path needs (milestones M6 and M7): one rule, universal_checks, so a
# check added there joins every allow path at once.
UNIVERSAL_CHECKS = ("well_formed", "authorized", "scope_lists_sound", "tripwires_recorded", "knowledge_sound", "not halted",
                    "engagement_matches", "lane_may_use_tool", "in_window", "autonomy_sound")


TRUE = {"type": "boolean", "value": True}


def _gate_rules(opa_path):
    """policy/gate.rego as OPA parses it: each rule name, with every definition of it."""
    parsed = subprocess.run([str(opa_path), "parse", "--format", "json", str(REPO / "policy" / "gate.rego")],
                            capture_output=True, text=True, timeout=60, check=True)
    rules: dict[str, list[dict]] = {}
    for rule in json.loads(parsed.stdout)["rules"]:
        rules.setdefault(rule["head"]["ref"][0]["value"], []).append(rule)
    return rules


def _checks(rule):
    """A body's expressions as bare rule names, `not ` before a negated one; None for any expression that is not one."""
    terms = [(expr.get("negated", False), expr["terms"]) for expr in rule["body"]]
    return [("not " if negated else "") + term["value"] if isinstance(term, dict) and term.get("type") == "var" else None
            for negated, term in terms]


def _plain(rules, name):
    """Every definition of `name`: a block that is true when its body holds, with no default, no else, no key and no
    arguments, so a one-line second definition, a default or an else branch is a definition this test reads too."""
    defs = rules.get(name, [])
    assert defs, name
    for rule in defs:
        head = rule["head"]
        assert not rule.get("default") and "else" not in rule and head.get("value") == TRUE, name
        assert len(head["ref"]) == 1 and "key" not in head and "args" not in head, name
    return defs


@needs_opa
def test_every_lane_with_a_road_of_its_own_is_kept_off_the_hosts_road(verified_opa):
    # The gate allows a call when any one allow rule does. A lane with a rule of its own and no `not <lane>_call` in
    # checks_but_approval has two roads: a call of it that names a host of the scope passes as a host's call, and none of
    # its own checks is asked. Its guard is the lane and nothing narrower, or a call that
    # misses the rest of the guard falls back on the hosts' road.
    rules = _gate_rules(verified_opa)
    [hosts] = _plain(rules, "checks_but_approval")
    own = [_checks(rule) for rule in rules["allow"] if not rule.get("default") and "checks_but_approval" not in _checks(rule)]
    assert own
    lanes = []
    for body in own:
        guards = [name for name in body if (name or "").endswith("_call") and not name.startswith("not ")]
        assert len(guards) == 1, body
        assert f"not {guards[0]}" in _checks(hosts), f"checks_but_approval lets {guards[0]} in"
        [guard] = _plain(rules, guards[0])
        assert len(guard["body"]) == 1, f"{guards[0]} asks for more than the lane"
        [expr] = guard["body"]
        operator, field, lane = expr["terms"]
        assert not expr.get("negated") and [part["value"] for part in operator["value"]] == ["equal"], guards[0]
        assert [part["value"] for part in field["value"]] == ["input", "lane"] and lane["type"] == "string", guards[0]
        lanes.append(lane["value"])
    assert len(set(lanes)) == len(lanes), lanes


@needs_opa
def test_every_allow_path_reads_universal_checks(verified_opa):
    # Read from OPA's own parse of the file, so no head written on one line, indented or chained with else escapes it.
    # Another file of the package defining allow is refused by scripts/locked_policy.py (RULE_FILES).
    rules = _gate_rules(verified_opa)
    assert [_checks(rule) for rule in _plain(rules, "universal_checks")] == [list(UNIVERSAL_CHECKS)]
    defaults = [rule for rule in rules["allow"] if rule.get("default")]
    assert [rule["head"]["value"] for rule in defaults] == [{"type": "boolean", "value": False}]
    allows = [rule for rule in rules["allow"] if not rule.get("default")]
    assert len(allows) >= 2
    for rule in allows:
        assert "else" not in rule and rule["head"].get("value") == TRUE and len(rule["head"]["ref"]) == 1
        checks = [name for name in _checks(rule) if name == "checks_but_approval" or (name or "").endswith("_checks")]
        assert len(checks) == 1, _checks(rule)
        assert all("universal_checks" in _checks(definition) for definition in _plain(rules, checks[0])), checks[0]


# The artifact branch: rea, current in the catalog (the maintainer's decision of 2026-12-31), as the gate is handed it; the scope lists one lab artifact by its SHA-256, and authorization.artifact_proofs holds the harness's
# proof of it, the value authorize.Prover.attach builds.
RE_ARTIFACT = "4" * 64
RE_CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "re", "tool": "rea", "subject_kind": "artifact",
           "artifact": RE_ARTIFACT, "isolation": "gvisor", "network_mode": "none", "memory_record": "exit_137", "daemon": "knight-re"}
OUTSIDE_ARTIFACT_KEYS = "an artifact call carries a key outside its closed list"


def _re_catalog() -> bytes:
    catalog = (REPO / gate.CATALOG).read_bytes()
    entry = b"    rea:\n      lanes: [re]\n      class: analyze\n      status: current\n"
    # The calls made with these bytes name no profile, as for a tool with one alone, so rea's own list of profiles is left out.
    named = b"      profiles: {static: analyze, unpack: analyze}\n"
    assert catalog.count(entry) == catalog.count(named) == 1
    return catalog.replace(named, b"")


def _artifact_scope(signed):
    row = {"sha256": RE_ARTIFACT, "name": "heap-overflow", "kind": "binary", "basis": "lab", "added": "2026-12-01",
           "provenance": "built from the lab's sources", "author": "tester"}
    auth = {"signature_verified": True, "mode": "self_owned", "owner_statement": "I own and built this binary.",
            "artifact_proofs": {RE_ARTIFACT: {"kind": "added", "seq": 3, "author": "tester"}}}
    return dict(signed, targets=[], artifacts=[row], authorization=auth)


def _artifact_keys(opa_path):
    """policy/gate.rego's artifact_keys, as OPA evaluates it."""
    out = subprocess.run([str(opa_path), "eval", "--format", "json", "--data", str(REPO / "policy" / "gate.rego"),
                          "data.knight.gate.artifact_keys"], capture_output=True, text=True, timeout=60, check=True).stdout
    return set(json.loads(out)["result"][0]["expressions"][0]["value"])


@needs_opa
def test_an_artifact_call_with_a_key_outside_artifact_keys_is_refused(verified, verified_opa):  # noqa: F811 - fixtures
    # The cases are every field only the harness sets (admission.HARNESS_FIELDS) that artifact_keys leaves out, read at
    # test time, so a field a later part adds joins them with no edit here. gate.ask replaces the two carried-address
    # fields with its own (with_carried), so policy/gate_artifact_test.rego holds those.
    keys = _artifact_keys(verified_opa)
    catalog, signed = _re_catalog(), _artifact_scope(verified[0])
    allowed = gate.ask(dict(RE_CALL), signed, catalog=catalog)
    assert allowed.allow and allowed.reasons == []
    outside = [k for k in admission.HARNESS_FIELDS if k not in keys and k not in gate.EMBEDDED_FIELDS]
    assert {"resolved_address", "egress_port", "callback_address", "canary", "artifact_proofs", "effective_class"} <= set(outside)
    for key in outside:
        refused = gate.ask(dict(RE_CALL, **{key: "x"}), signed, catalog=catalog)
        assert not refused.allow and OUTSIDE_ARTIFACT_KEYS in refused.reasons, key


@needs_opa
def test_the_gate_and_the_harness_name_the_same_records_of_a_memory_kill(verified_opa):
    query = [verified_opa, "eval", "--format", "json", "-d", str(REPO / "policy" / "gate.rego"), "data.knight.gate.memory_records"]
    out = subprocess.run(query, capture_output=True, text=True, timeout=60, check=True).stdout
    assert set(json.loads(out)["result"][0]["expressions"][0]["value"]) == set(confine.MEMORY_RECORDS)


@needs_opa
def test_artifact_keys_hold_only_the_harness_fields_of_a_call_that_reaches_no_address(verified_opa):
    keys = _artifact_keys(verified_opa)
    assert keys & set(admission.HARNESS_FIELDS) == {"planned", "daemon", "exec_sha256", "isolation", "network_mode", "memory_record", "host_platform"}
    assert not keys & {"target", "account", "owner_account", "destination", "address_family", *gate.EMBEDDED_FIELDS}


# The checks of the main path a cloud-audit call skips: the three lane guards and the three that hold a target to the
# scope's targets and its owner's proof. cloud_checks copies the rest by hand,
# so a check added to the main path later, or one dropped from the copy, fails here.
CLOUD_SKIPS = {"not osint_call", "not artifact_call", "not cloud_call", "not cluster_call", "owner_proven", "address_owner_ok", "target_in_scope"}
# A cluster-audit call names no target, no address, no port and no account, and its keys are closed, so it skips every check of the main
# path that reads one of them. What it asks of the main path stands here by name, so a check added there fails here until somebody
# has said on which side it belongs.
CLUSTER_SHARED = {"universal_checks", "daemon_ok", "environments_sound", "isolation_ok", "technique_ok"}
CLUSTER_SKIPS = {
    "not osint_call", "not artifact_call", "not cloud_call", "not cluster_call", "owner_proven", "address_owner_ok", "single_host", "scope_targets_ascii",
    "target_in_scope", "not target_excluded", "not target_is_decoy", "not target_translated", "address_ok", "port_ok", "ai_endpoint_ok", "mcp_server_ok",
    "caldera_server_ok", "api_definition_ok", "replay_active_net", "replay_active_source_ok", "ipv6_loopback_ok", "ipv6_space_ok", "carried_ok",
    "ipv6_targets_narrow", "letter_authority_ok", "family_ok", "replay_ok", "not target_never_connect", "not address_never_connect", "staging_ok",
    "callback_ok", "not listener_is_target", "metadata_reach_ok", "accounts_ok", "owner_ok", "emulate_host_ok", "emulate_technique_ok",
    "capture_read_ok", "module_family_ok",
    # Each of these reads the tool of a disguised crawl, a replay, a sign-in, a seed or an upgrade, or the target or the account of one.
    "disguised_ok", "replay_staging_ok", "seed_member_ok", "seed_place_ok", "sign_in_named_ok", "sign_in_owner_ok", "sign_in_scheme_ok",
    "sign_in_step_ok", "upgrade_session_ok"}


def _bare_checks(rule):
    """A body's checks that are one rule name, `not ` before a negated one; the others left out."""
    return {name for name in _checks(rule) if name is not None}


@needs_opa
def test_the_cloud_branch_runs_every_check_of_the_main_path_but_its_named_skips(verified_opa):
    rules = _gate_rules(verified_opa)
    [main] = _plain(rules, "checks_but_approval")
    [cloud] = _plain(rules, "cloud_checks")
    assert _bare_checks(main) - _bare_checks(cloud) == CLOUD_SKIPS
    assert "universal_checks" in _bare_checks(cloud)


@needs_opa
def test_the_cluster_branch_skips_the_checks_of_the_main_path_it_names_and_no_other(verified_opa):
    rules = _gate_rules(verified_opa)
    [main] = _plain(rules, "checks_but_approval")
    [cluster] = _plain(rules, "cluster_checks")
    assert _bare_checks(main) - _bare_checks(cluster) == CLUSTER_SKIPS and _bare_checks(main) & _bare_checks(cluster) == CLUSTER_SHARED


@needs_opa
def test_ask_refuses_a_staging_only_tool_on_a_production_target(verified):  # noqa: F811 - fixture
    # The staging marker: the catalog bytes the harness hands the gate carry staging_only, and the gate refuses the
    # call on a target the signed scope does not mark staging. Before the rule the marked call was allowed.
    catalog = (REPO / gate.CATALOG).read_bytes()
    entry = b"    nmap:\n      lanes: [scout]\n"
    assert catalog.count(entry) == 1
    marked = catalog.replace(entry, b"    nmap:\n      staging_only:\n        reason: a test marks it\n      lanes: [scout]\n")
    assert gate.ask(dict(SCAN), verified[0], catalog=catalog).allow
    refused = gate.ask(dict(SCAN), verified[0], catalog=marked)
    assert not refused.allow and not refused.run_wide and not refused.needs_signature
    assert refused.reasons == [
        '"nmap" runs only against staging (a test marks it), and target "juice-shop.lab.test" matches scope target '
        "\"juice-shop.lab.test\", which is not marked staging in the scope's environments",
    ]
    production = dict(verified[0], environments=[{"target": "juice-shop.lab.test", "environment": "production"}])
    assert gate.ask(dict(SCAN), production, catalog=marked).reasons == refused.reasons
    staging = dict(verified[0], environments=[{"target": "juice-shop.lab.test", "environment": "staging"}])
    allowed = gate.ask(dict(SCAN), staging, catalog=marked)
    assert allowed.allow and allowed.reasons == []


@needs_opa
def test_a_catalog_line_naming_web_daemon_refuses_the_call_and_never_moves_the_harness(verified):  # noqa: F811 - fixture
    # A top-level `scope:` in catalog/tools.yaml
    # would merge into the scope the gate reads at OPA's data root, so the gate refuses any top-level key but
    # catalog before OPA is asked, and a line naming web_daemon never reaches the scope. The daemon the harness picks
    # comes from the signed scope alone (daemons.planned_role), and the policy's own web_daemon rule still refuses a
    # call whose daemon is not the one the signed scope names.
    catalog = (REPO / gate.CATALOG).read_bytes()
    assert b"\nscope:" not in catalog and b"web_daemon" not in catalog
    one_key_more = gate.catalog_keys_refusal(2, 1)
    signed = verified[0]
    assert "web_daemon" not in signed
    # A signed scope that names no web_daemon: the harness plans lanes, and a catalog line naming knight-net is
    # refused before OPA.
    call = dict(ZAP_SCAN, daemon=daemons.planned_role("web", signed), egress_port=3000)
    assert call["daemon"] == "lanes"
    assert gate.ask(dict(call), signed, catalog=catalog).allow
    refused = gate.ask(dict(call), signed, catalog=catalog + b"\nscope:\n  web_daemon: knight-net\n")
    assert not refused.allow and refused.reasons == [one_key_more]
    assert daemons.planned_role("web", signed) == "lanes" and "web_daemon" not in signed
    # A signed scope that names knight-net: the harness plans knight-net, and a catalog line naming lanes is refused
    # before OPA in the same words.
    net = dict(signed, web_daemon="knight-net")
    on_net = dict(ZAP_SCAN, daemon=daemons.planned_role("web", net), egress_port=3000)
    assert on_net["daemon"] == "knight-net"
    assert gate.ask(dict(on_net), net, catalog=catalog).allow
    clash = gate.ask(dict(on_net), net, catalog=catalog + b"\nscope:\n  web_daemon: lanes\n")
    assert not clash.allow and clash.reasons == [one_key_more]
    assert daemons.planned_role("web", net) == "knight-net" and net["web_daemon"] == "knight-net"
    # The policy's own rule, asked directly on the clean catalog: a web call that reports lanes under a signed scope
    # naming knight-net is refused run-wide, in the rule's sentence.
    on_lanes = dict(ZAP_SCAN, daemon="lanes", egress_port=3000)
    wrong = gate.ask(dict(on_lanes), net, catalog=catalog)
    assert not wrong.allow and wrong.run_wide
    assert wrong.reasons == ["the scope names knight-net as the web daemon of engagement lab-001, and the harness reports daemon lanes"]


# Slice 1.6: the gate's answer when OPA fails.


@needs_opa
def test_the_pinned_health_question_gets_its_pinned_answer():
    # The pin drifts if the gate's rules change what this one question answers; then this test fails, and the pin
    # in gate.py is updated with the rules, so a gate that answers is never read as one that cannot.
    assert gate.healthy(opa.argv(), gate.repo_root())


@needs_opa
def test_a_gate_timeout_is_an_infrastructure_answer(verified, home, monkeypatch, tmp_path):  # noqa: F811 - fixtures
    # A gate that did not answer in time raised TimeoutExpired out of run.execute: no chain entry, a traceback.
    fake_opa(monkeypatch, tmp_path, HANGS)
    monkeypatch.setattr(gate, "ASK_SECONDS", 0.5, raising=False)
    decision = gate.ask(dict(SCAN), verified[0])
    assert not decision.allow and decision.failure_class == "infra_transient"
    assert "did not answer within" in decision.reasons[0]
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.failure_class == "infra_transient"
    (entry,) = [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]
    assert entry["status"] == "refused" and entry["failure_class"] == "infra_transient"
    assert credential.refused_since(audit.entries("lab-001"), {"r1"}, -1) == 0


@needs_opa
def test_a_gate_error_that_a_healthy_gate_confirms_still_counts(verified_opa, verified, home, monkeypatch, tmp_path):  # noqa: F811 - fixtures
    # Pin: an opa error the health question does not share belongs to the call, which may have been steered into it,
    # so it stays an ordinary gate refusal, counted at renewal and toward the pause.
    fake_opa(monkeypatch, tmp_path, fails_but_answers_health(str(verified_opa)))
    decision = gate.ask(dict(SCAN), verified[0])
    assert not decision.allow and decision.reasons == ["gate error: opa: this call broke the evaluator"]
    assert getattr(decision, "failure_class", None) is None
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert result.status == "refused" and result.gate_refused
    assert credential.refused_since(audit.entries("lab-001"), {"r1"}, -1) == 1


@needs_opa
def test_an_opa_that_exits_1_is_an_infrastructure_answer(verified, monkeypatch, tmp_path):  # noqa: F811 - fixtures
    fake_opa(monkeypatch, tmp_path, EXITS_1)
    decision = gate.ask(dict(SCAN), verified[0])
    assert not decision.allow and decision.failure_class == "infra_transient"
    assert decision.reasons[0].startswith("gate error: opa: cannot load the policy")


@needs_opa
def test_what_opa_says_of_an_error_is_kept_to_a_bound(verified, monkeypatch, tmp_path):  # noqa: F811 - fixtures
    # The words go into the chain, the terminal and the report; a call that makes OPA quote it at length fills none of them.
    fake_opa(monkeypatch, tmp_path, "echo 'opa: cannot read' >&2\n/usr/bin/head -c 300000 /dev/zero | /usr/bin/tr '\\0' x >&2\nexit 1\n")
    (reason,) = gate.ask(dict(SCAN), verified[0]).reasons
    assert reason.startswith("gate error: opa: cannot read\nxxx")
    cut = len("opa: cannot read\n") + 300_000 - gate.OPA_SAID_MAX
    # The health question fails as well, so its sentence follows.
    said, mark, rest = reason.partition(f"x ({cut} more characters)")
    assert mark and rest == gate.DOWN and len(said) == len("gate error: ") + gate.OPA_SAID_MAX - 1


def test_the_gate_is_asked_with_a_ten_second_limit(monkeypatch):
    # Slice 1.6: a call waited up to 30 seconds for the gate, and as long again for the health question. Both now
    # get ASK_SECONDS, ten, so a gate that hangs refuses the call within twenty.
    limits = []
    real_run = subprocess.run

    def fake_run(argv, **kwargs):
        if argv[0] != "/nonexistent/opa":
            # The tracked check runs git before OPA is asked; only the OPA runs are faked.
            return real_run(argv, **kwargs)
        limits.append(kwargs.get("timeout"))
        return subprocess.CompletedProcess(argv, 1, "", "opa: cannot load the policy")

    monkeypatch.setattr(opa, "argv", lambda *a: ["/nonexistent/opa", *a])
    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    decision = gate.ask(dict(SCAN), {})
    assert not decision.allow and decision.failure_class == "infra_transient"
    assert limits == [gate.ASK_SECONDS, gate.ASK_SECONDS] and gate.ASK_SECONDS == 10


def test_a_missing_installed_opa_still_raises_before_any_question(tmp_path, monkeypatch):
    # The health question is asked only after a question failed; with no checked OPA there is no command to ask it
    # with, so gate.ask raises opa.OpaError as before and runs nothing.
    monkeypatch.setattr(opa, "path", lambda: tmp_path / "bin" / f"opa-{opa.VERSION}")
    opa.forget()
    with pytest.raises(opa.OpaError, match="run knight opa install"):
        gate.ask(dict(SCAN), {})


# An IPv6 address can carry an IPv4 address inside it, and the gate checks each one it carries against the
# scope's lists. gate.ask works out which with addresses.embedded_ipv4 and hands them over as embedded_ipv4 (the
# target) and resolved_embedded_ipv4 (the resolved address); a caller's value never reaches the gate.
ISATAP = "2001:db8:a00:a00::5efe:a14:11"
NAT64 = "2001:db8:a00::a14:28"


def asked_with(monkeypatch, call):
    """The call gate.ask hands OPA, with OPA itself stood in for."""
    seen = []

    def fake_evaluate(command, root, asked, verified_scope, catalog=None):
        seen.append(asked)
        return gate.Decision(True, [])

    monkeypatch.setattr(opa, "argv", lambda *a: ["/nonexistent/opa", *a])
    monkeypatch.setattr(gate, "_evaluate", fake_evaluate)
    assert gate.ask(call, {}).allow
    (asked,) = seen
    return asked


def test_ask_hands_the_gate_this_platform_never_the_callers(monkeypatch):
    # The gate's Mac rows turn on input.host_platform, so only the harness writes it.
    assert asked_with(monkeypatch, dict(CALL))["host_platform"] == sys.platform
    monkeypatch.setattr("knight.mac_ranges.host_platform", lambda: "linux")
    assert asked_with(monkeypatch, dict(CALL, host_platform="darwin"))["host_platform"] == "linux"
    monkeypatch.setattr("knight.mac_ranges.host_platform", lambda: "darwin")
    assert asked_with(monkeypatch, dict(CALL, host_platform="linux"))["host_platform"] == "darwin"


def test_ask_adds_the_carried_addresses_for_an_ipv6_target_and_answer(monkeypatch):
    # The lists policy/gate_ipv6_test.rego hands the gate for these two addresses.
    isatap = {"exact": ["10.20.0.17"], "possible": ["0.0.94.254", "0.10.0.0", "0.94.254.10", "10.0.0.94", "10.0.10.0"]}
    nat64 = {"exact": [], "possible": ["0.0.0.10", "10.0.0.0", "10.20.0.40"]}
    call = dict(CALL, target=ISATAP, resolved_address=ISATAP)
    asked = asked_with(monkeypatch, call)
    assert asked["embedded_ipv4"] == isatap and asked["resolved_embedded_ipv4"] == isatap
    assert "embedded_ipv4" not in call, "the caller's call is not changed"
    # A name gets the field for its answer only, and the gate's spelling rules (case, one trailing dot) hold.
    asked = asked_with(monkeypatch, dict(CALL, resolved_address=NAT64.upper()))
    assert asked["resolved_embedded_ipv4"] == nat64 and "embedded_ipv4" not in asked
    assert asked_with(monkeypatch, dict(CALL, target=ISATAP.upper() + "."))["embedded_ipv4"] == isatap
    # The loopback address and the unspecified one carry nothing, and still get the field the gate asks for.
    assert asked_with(monkeypatch, dict(CALL, target="::1"))["embedded_ipv4"] == {"exact": [], "possible": []}


def test_a_callers_embedded_field_is_replaced(monkeypatch):
    forged = {"embedded_ipv4": {"exact": [], "possible": []}, "resolved_embedded_ipv4": {"exact": [], "possible": []}}
    asked = asked_with(monkeypatch, dict(CALL, target=ISATAP, resolved_address=ISATAP, **forged))
    assert asked["embedded_ipv4"]["exact"] == ["10.20.0.17"] and asked["resolved_embedded_ipv4"]["exact"] == ["10.20.0.17"]
    # Where the harness adds no field, a caller's is dropped: an IPv4 call, a name with no answer yet, and a translated
    # address, which the gate refuses on its own rule.
    for call in (dict(CALL, target="10.20.0.5"), dict(CALL), dict(CALL, target="64:ff9b::a14:5", resolved_address="64:ff9b::a14:5")):
        asked = asked_with(monkeypatch, dict(call, **forged))
        assert not forged.keys() & asked.keys(), call


# Pin: an IPv4 call, an IPv4-mapped spelling and a name before its lookup get no field.
def test_an_ipv4_call_gets_no_embedded_field(monkeypatch):
    for call in (
        dict(CALL, target="10.20.0.5", resolved_address="10.20.0.5"),
        dict(CALL, resolved_address="10.20.0.5"),
        dict(CALL, target="::ffff:10.20.0.5", resolved_address="::FFFF:10.20.0.5"),
        dict(CALL),
        dict(CALL, target="fe80::1%eth0"),
    ):
        asked = asked_with(monkeypatch, call)
        assert not {"embedded_ipv4", "resolved_embedded_ipv4"} & asked.keys(), call


# Pin: a value in hex digits and colons that is not an IPv6 address gets no field, so the gate judges it as the name it
# is, never as an address that carries nothing.
def test_a_colon_spelling_that_is_not_an_ipv6_address_gets_no_embedded_field(monkeypatch):
    for value in ("a:b", "1:2:3", "::1::", "1:2:3:4:5:6:7:8:9", "2001:db8::10.20.0.5.6"):
        assert gate.carried(value) is None, value
        asked = asked_with(monkeypatch, dict(CALL, target=value, resolved_address=value))
        assert not set(gate.EMBEDDED_FIELDS) & asked.keys(), value


# The cloud range tools are catalogued as proposed, and the gate refuses a call to each for its
# status alone. Before the entries the gate refused each as a tool it did not know.
@needs_opa
@pytest.mark.parametrize("name", CLOUD_RANGE_IDS)
def test_the_gate_refuses_each_cloud_range_tool_for_its_status_alone_in_lane_emulate(verified, name):  # noqa: F811 - fixtures
    decision = gate.ask(dict(CALL, lane="emulate", tool=name), verified[0])
    assert not decision.allow
    assert f'tool "{name}" has status "proposed", which the gate refuses' in decision.reasons
    # policy/gate.rego lane_may_use_tool holds only for a runnable tool, so the lane refusal comes from the status too.
    # Every emulate call but analyze must also target a
    # host the signed scope lists under emulation_hosts, which this scope does not.
    assert set(decision.reasons) == {f'tool "{name}" has status "proposed", which the gate refuses',
                                     f'lane "emulate" may not use "{name}"',
                                     f'"{name}" runs attack code on its target, and the signed scope does not list that target under emulation_hosts'}


# Fail-open D3: when the gate gave no answer for a call to a scope's flagged decoy, the call was refused with stop_lane
# False, so the chain read decoy=False, no lane was held, and the lane's next calls ran. gate.ask now matches the call
# against the scope's decoys itself on every return that is not the policy's answer (_decoy_hold). Each test below
# failed before its fix, except the controls, each marked as one: a call or scope that reaches no decoy, or a gate
# that answers, which passed before the fix and pins what it leaves as it was.
DECOY = "203.0.113.66"
OTHER = "203.0.113.9"
DECOY_WORDS = [f'target "{DECOY}" is flagged as a decoy, lane stops']
UNMATCHED = "the call names a target Knight could not match against the scope's decoys, so its lane stops"
DOWN = "x; the gate could not answer its fixed health question either, so Knight's own gate is down and this refusal is not counted"
HOST = "host.example.test"


def no_answer(monkeypatch, healthy=True):
    """gate._evaluate gives no answer ("x") for every question, and the health question is stood in for as asked."""
    def evaluate(command, root, call, verified_scope, catalog=None):
        raise gate._NoAnswer("x")

    monkeypatch.setattr(opa, "argv", lambda *a: ["/nonexistent/opa", *a])
    monkeypatch.setattr(gate, "_evaluate", evaluate)
    monkeypatch.setattr(gate, "healthy", lambda command, root, catalog=None: healthy)


def decoy_scope(decoys=(DECOY,), excluded=(), resolved=None):
    return {"flagged_decoys": list(decoys), "excluded": list(excluded), **({"resolved": resolved} if resolved is not None else {})}


@pytest.mark.parametrize(("call", "scope", "words"), [
    (dict(CALL, target=DECOY), decoy_scope(), DECOY_WORDS),
    (dict(CALL, target=DECOY), decoy_scope(["203.0.113.64/30"]), DECOY_WORDS),
    (dict(CALL, target=DECOY + "."), decoy_scope(), [f'target "{DECOY}." is flagged as a decoy, lane stops']),
    (dict(CALL, target="::FFFF:" + DECOY), decoy_scope(), [f'target "::FFFF:{DECOY}" is flagged as a decoy, lane stops']),
    (dict(CALL, target="2001:DB8:0::66"), decoy_scope(["2001:db8::66"]), ['target "2001:DB8:0::66" is flagged as a decoy, lane stops']),
    (dict(CALL, target="Decoy.Example.Test."), decoy_scope(["decoy.example.test"]), ['target "Decoy.Example.Test." is flagged as a decoy, lane stops']),
    (dict(CALL, target=DECOY), decoy_scope(["decoy.example.test"], resolved={"Decoy.Example.Test": [DECOY]}), DECOY_WORDS),
    (dict(CALL, target=HOST, resolved_address=DECOY), decoy_scope(),
     [f'resolved address "{DECOY}" of "{HOST}" is flagged as a decoy, lane stops']),
    (dict(CALL, target=ISATAP), decoy_scope(["10.20.0.17"]),
     [f'target "{ISATAP}" carries the IPv4 address "10.20.0.17", which is flagged as a decoy, lane stops']),
    (dict(CALL, target=HOST, resolved_address=NAT64.upper()), decoy_scope(["10.20.0.40"]),
     [f'resolved address "{NAT64}" of "{HOST}" may carry the IPv4 address "10.20.0.40", which is flagged as a decoy, lane stops']),
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "hostname", "subject": "Decoy.Example.Test"}, decoy_scope(["decoy.example.test."]),
     ['subject "Decoy.Example.Test" is flagged as a decoy in the scope, so the OSINT lane stops']),
    # A host name below a decoy, at any depth and in any spelling the gate folds.
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "hostname", "subject": "a.b.decoy.example.test"}, decoy_scope(["decoy.example.test"]),
     ['subject "a.b.decoy.example.test" is flagged as a decoy in the scope, so the OSINT lane stops']),
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "domain", "subject": "www.decoy.example.test"}, decoy_scope(["decoy.example.test"]),
     ['subject "www.decoy.example.test" is flagged as a decoy in the scope, so the OSINT lane stops']),
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "hostname", "subject": "WWW.Decoy.Example.Test."}, decoy_scope(["DECOY.example.test."]),
     ['subject "WWW.Decoy.Example.Test." is flagged as a decoy in the scope, so the OSINT lane stops']),
    ({"lane": "osint", "tool": "rdap", "subject_kind": "ip_range", "subject": "203.0.113.64/28"}, decoy_scope(),
     ['subject "203.0.113.64/28" is flagged as a decoy in the scope, so the OSINT lane stops']),
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "domain", "subject": "example.test", "destination": "crt.example.test",
      "destination_address": DECOY}, decoy_scope(),
     [f'destination address "{DECOY}" of "crt.example.test" is flagged as a decoy in the scope, so the OSINT lane stops']),
    # A destination address in upper case with a trailing
    # dot that carries a decoy, which only the gate's spelling of it hands the carried match; a target and a resolved
    # address that both reach a decoy, whose two words come sorted; an ip_range subject over two decoy entries, which
    # gives its words once; and a resolved address in upper case with a trailing dot, matched by the gate's spelling.
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "domain", "subject": "example.test", "destination": "crt.example.test",
      "destination_address": ISATAP.upper() + "."}, decoy_scope(["10.20.0.17"]),
     [f'destination address "{ISATAP}" of "crt.example.test" is flagged as a decoy in the scope, so the OSINT lane stops']),
    (dict(CALL, target="Decoy.Example.Test", resolved_address=DECOY), decoy_scope(["decoy.example.test", DECOY]),
     [f'resolved address "{DECOY}" of "Decoy.Example.Test" is flagged as a decoy, lane stops',
      'target "Decoy.Example.Test" is flagged as a decoy, lane stops']),
    ({"lane": "osint", "tool": "rdap", "subject_kind": "ip_range", "subject": "203.0.113.64/28"}, decoy_scope([DECOY, "203.0.113.67"]),
     ['subject "203.0.113.64/28" is flagged as a decoy in the scope, so the OSINT lane stops']),
    # A storage bucket, by its bare name: in the list of its own, which may be the scope's only decoy, and in the common one.
    ({"lane": "osint", "tool": "s3scanner", "subject_kind": "bucket", "subject": "gcs/example-files"}, {**decoy_scope([]), "osint": {"decoy_buckets": ["example-files"]}},
     ['subject "gcs/example-files" is flagged as a decoy in the scope, so the OSINT lane stops']),
    ({"lane": "osint", "tool": "s3scanner", "subject_kind": "bucket", "subject": "gcs/example-files"}, decoy_scope(["example-files"]),
     ['subject "gcs/example-files" is flagged as a decoy in the scope, so the OSINT lane stops']),
    (dict(CALL, target=HOST, resolved_address="2001:DB8::66."), decoy_scope(["2001:db8::66"]),
     [f'resolved address "2001:db8::66" of "{HOST}" is flagged as a decoy, lane stops']),
    # An address target with a trailing dot inside a
    # range entry, which only the gate's spelling of the target reads as an address; and an ISATAP target with a trailing
    # dot, which only the gate's spelling of it hands the carried match.
    (dict(CALL, target=DECOY + "."), decoy_scope(["203.0.113.64/30"]), [f'target "{DECOY}." is flagged as a decoy, lane stops']),
    (dict(CALL, target=ISATAP + "."), decoy_scope(["10.20.0.17"]),
     [f'target "{ISATAP}." carries the IPv4 address "10.20.0.17", which is flagged as a decoy, lane stops']),
])
def test_a_decoy_call_the_gate_gives_no_answer_about_stops_its_lane_in_the_gates_own_words(monkeypatch, call, scope, words):
    no_answer(monkeypatch)
    decision = gate.ask(call, scope)
    assert (decision.allow, decision.stop_lane, decision.reasons, decision.failure_class) == (False, True, words, None)
    assert decision == gate.Decision(False, words, stop_lane=True, no_answer="x")


def test_a_decoy_call_stops_its_lane_with_the_gate_down_for_every_question(monkeypatch):
    # The down sentence goes in no_answer, and the reasons are the gate's own decoy words, with no failure class.
    no_answer(monkeypatch, healthy=False)
    decision = gate.ask(dict(CALL, target=DECOY), decoy_scope())
    assert (decision.stop_lane, decision.reasons, decision.failure_class) == (True, DECOY_WORDS, None)
    assert decision == gate.Decision(False, DECOY_WORDS, stop_lane=True, no_answer=DOWN)


@pytest.mark.parametrize("healthy", [True, False])
@pytest.mark.parametrize(("call", "scope"), [
    (dict(CALL, target=DECOY), decoy_scope([])),
    (dict(CALL, target=DECOY), {}),
    (dict(CALL, target=DECOY), decoy_scope([5, None, ["203.0.113.66"]])),
    (dict(CALL, target=OTHER), decoy_scope()),
    (dict(CALL, target="203.0.113.77"), decoy_scope(excluded=["203.0.113.77"])),
    (dict(CALL, target="64:ff9b::cb00:7142"), decoy_scope()),
    (dict(CALL, target=HOST, resolved_address=OTHER), decoy_scope(["decoy.example.test"], resolved={"decoy.example.test": [DECOY]})),
    ({"lane": "osint", "tool": "rdap", "subject_kind": "ip_range", "subject": "198.51.100.0/24"}, decoy_scope([DECOY, "decoy.example.test"])),
    # A subject the gate never matches against the decoys, an organization or a code organization in the
    # OSINT lane and a top-level subject key outside it, may be any text, so its letters are no reason to stop a lane.
    # Failed before the fix: a subject that is not ASCII was a match Knight could not make, so its lane stopped.
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "organization", "subject": "Ex\u00e4mple Gruppe"}, decoy_scope()),
    ({"lane": "osint", "tool": "github", "subject_kind": "code_org", "subject": "\u00e9xample"}, decoy_scope()),
    (dict(CALL, target=OTHER, subject="\u00e9xample"), decoy_scope()),
    # The gate drops one trailing dot, so this target and this subject spell no decoy, answered or not
    # (test_the_gate_and_knights_own_match_read_a_target_with_two_trailing_dots_alike). Failed before the fix, which
    # matched them by a spelling with every trailing dot dropped.
    (dict(CALL, target=DECOY + ".."), decoy_scope()),
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "hostname", "subject": "decoy.example.test.."}, decoy_scope(["decoy.example.test"])),
    # A name beside a decoy or above it is none, by whole labels, a host name and a domain alike.
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "hostname", "subject": "notdecoy.example.test"}, decoy_scope(["decoy.example.test"])),
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "hostname", "subject": "example.test"}, decoy_scope(["decoy.example.test"])),
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "domain", "subject": "notdecoy.example.test"}, decoy_scope(["decoy.example.test"])),
])
def test_a_call_that_is_no_decoy_keeps_todays_no_answer_refusal(monkeypatch, call, scope, healthy):
    # A control: no decoy, an excluded address that is no decoy, and a scope with no decoy text: refused as today, no
    # lane stop. It reads no_answer through getattr, so it runs on fb2c64b8 too, whose Decision has no such field.
    no_answer(monkeypatch, healthy=healthy)
    decision = gate.ask(call, scope)
    if healthy:
        assert decision == gate.Decision(False, ["x"])
    else:
        assert decision == gate.Decision(False, [DOWN], failure_class="infra_transient")
    assert getattr(decision, "no_answer", None) is None


def test_a_scope_with_no_decoy_text_never_reaches_the_matcher(monkeypatch):
    # A control: a scope that flags no decoy is never matched, before the fix and after it.
    from knight import authorize

    def boom(*a, **k):
        raise AssertionError("matched with no decoy to match")

    monkeypatch.setattr(authorize, "_tripwire", boom)
    no_answer(monkeypatch)
    for flagged in (decoy_scope([]), decoy_scope([5])):
        assert gate.ask(dict(CALL, target=DECOY), flagged) == gate.Decision(False, ["x"])
    # A decoy bucket is none for a call about anything else.
    assert gate.ask(dict(CALL, target=DECOY), {**decoy_scope([]), "osint": {"decoy_buckets": ["example-files"]}}) == gate.Decision(False, ["x"])


@pytest.mark.parametrize(("call", "kind"), [
    (dict(CALL, target="fe80::1%eth0"), "AddressError"),
    ({"lane": "osint", "tool": "rdap", "subject_kind": "ip_range", "subject": "not-a-range"}, "ValueError"),
    # A target or subject that is not ASCII, which the gate refuses whatever it names. Failed before
    # the fix: Python's lower() of U+0130 matched no decoy, so the lane went on.
    (dict(CALL, target="ju\u0130ce.example.test"), "ValueError"),
    ({"lane": "osint", "tool": "crtsh", "subject_kind": "hostname", "subject": "ju\u0130ce.example.test"}, "ValueError"),
])
def test_a_decoy_match_that_cannot_be_made_fails_closed(monkeypatch, call, kind):
    no_answer(monkeypatch)
    decision = gate.ask(call, decoy_scope())
    assert (decision.stop_lane, decision.reasons) == (True, [UNMATCHED])
    assert decision == gate.Decision(False, [UNMATCHED], stop_lane=True, no_answer=f"x; {kind}")


def test_a_matcher_that_raises_stops_the_lane(monkeypatch):
    from knight import authorize

    def broken(*a, **k):
        raise RuntimeError("the matcher broke")

    monkeypatch.setattr(authorize, "_tripwire", broken)
    no_answer(monkeypatch, healthy=False)
    decision = gate.ask(dict(CALL, target=OTHER), decoy_scope())
    assert (decision.stop_lane, decision.reasons, decision.failure_class) == (True, [UNMATCHED], None)
    # The exception's type comes before the down sentence, so no_answer still ends with it (gate.down).
    assert decision == gate.Decision(False, [UNMATCHED], stop_lane=True, no_answer="x; RuntimeError" + DOWN.removeprefix("x"))
    assert gate.down(decision.no_answer)


def test_the_colon_and_untracked_refusals_stop_a_decoy_calls_lane(tmp_path, monkeypatch):
    # Both refuse every call before OPA is asked, and the chain read decoy=False of a decoy call refused by them.
    monkeypatch.setattr(opa, "argv", lambda *a: pytest.fail("OPA asked"))
    colon = tmp_path / "a:b"
    colon.mkdir()
    plain = tmp_path / "plain"
    plain.mkdir()
    for root, start in ((colon, "gate error: the gate root"), (plain, "gate error: cannot")):
        decision = gate.ask(dict(CALL, target=DECOY), decoy_scope(), root)
        assert decision.stop_lane and decision.reasons == DECOY_WORDS and decision.failure_class is None
        assert decision.no_answer.startswith(start)
        other = gate.ask(dict(CALL, target=OTHER), decoy_scope(), root)
        assert other == gate.Decision(False, [decision.no_answer]) and other.no_answer is None


def _scout_calls():
    return [e["data"] for e in audit.read("lab-001") if e["kind"] == "call"]


def only_the_call_unanswered(monkeypatch, healthy=True):
    """The real gate answers the health question (or, with healthy False, nothing at all); the call gets no answer."""
    real = gate._evaluate

    def evaluate(command, root, call, verified_scope, catalog=None):
        if call is not gate.HEALTH_CALL or not healthy:
            raise gate._NoAnswer("x")
        return real(command, root, call, verified_scope, catalog)

    monkeypatch.setattr(gate, "_evaluate", evaluate)


@needs_opa
@pytest.mark.parametrize(("healthy", "why"), [(True, "x"), (False, DOWN)])
def test_run_execute_stops_the_lane_at_a_decoy_the_gate_gives_no_answer_about(home, docker, quiet_host, listed_documentation_range, monkeypatch, healthy, why):  # noqa: F811 - fixtures
    only_the_call_unanswered(monkeypatch, healthy)
    result = run.execute(dict(SCAN, target=DECOY), off_lab_scope(decoys=[DECOY]), Path("unused.pub"), prover=World().prover())
    assert (result.status, result.stop_lane, result.failure_class, result.reasons) == ("refused", True, "decoy", DECOY_WORDS)
    (entry,) = _scout_calls()
    assert entry["decoy"] is True and entry["failure_class"] == "decoy" and entry["gate_no_answer"] == why
    assert set(control.chain_lanes(audit.read("lab-001"))) == {"scout"}
    assert docker.calls == []


@needs_opa
@pytest.mark.parametrize(("target", "excluded"), [(OTHER, ()), ("203.0.113.77", ("203.0.113.77",))])
def test_run_execute_keeps_todays_refusal_for_a_call_that_is_no_decoy(home, docker, quiet_host, listed_documentation_range, monkeypatch, target, excluded):  # noqa: F811 - fixtures
    # A control: a call that reaches no decoy keeps today's refusal and stops no lane.
    only_the_call_unanswered(monkeypatch)
    s = off_lab_scope(excluded=excluded, decoys=[DECOY])
    result = run.execute(dict(SCAN, target=target), s, Path("unused.pub"), prover=World().prover())
    assert (result.status, result.stop_lane, result.failure_class, result.reasons) == ("refused", False, "target_caused", ["x"])
    (entry,) = _scout_calls()
    assert entry["decoy"] is False and "gate_no_answer" not in entry
    assert control.chain_lanes(audit.read("lab-001")) == {}


@needs_opa
def test_run_refuse_gate_passes_a_classed_decoy_stop_on(verified, home, docker, monkeypatch):  # noqa: F811 - fixtures
    # The second wall: a gate decision that carries a failure class and a lane stop dropped the stop.
    verdict = gate.Decision(False, DECOY_WORDS, stop_lane=True, failure_class="infra_transient", no_answer=DOWN)
    monkeypatch.setattr(run.gate, "ask", lambda *a, **k: verdict)
    result = run.execute(dict(SCAN), verified[0], verified[2])
    assert (result.status, result.stop_lane, result.failure_class) == ("refused", True, "decoy")
    (entry,) = _scout_calls()
    assert entry["decoy"] is True and entry["gate_no_answer"] == DOWN


# The parity table: each row goes once through the answered gate (real OPA) and once
# through the no-answer path (the call's own evaluation gives no answer, the health question is the real one). The
# class, the lane stop, the chain's decoy value and the lane hold are the same in both, and a decoy's reasons read
# alike, except a target Knight cannot match (the dotted capital I row), whose no-answer reason is the fixed UNMATCHED
# reason and whose gate_no_answer names the exception. Each decoy row failed before the fix: the no-answer path gave stop_lane False, class target_caused, decoy
# False and no hold. The rows "a non-decoy" and "excluded but not a decoy" are controls that passed before it.
SIX = "2001:db8::66"
# An ISATAP address in 2001:db8::/48 whose interface id carries 203.0.113.66 (cb00:7142).
CARRIER = "2001:db8:0:a00::5efe:cb00:7142"
NAMED = "decoy.example.test"
LOOKALIKE = "ju\u0130ce.example.test"
PARITY = {
    "exact IPv4 decoy": (DECOY, {"decoys": [DECOY]}),
    "exact IPv6 decoy": (SIX, {"decoys": [SIX]}),
    "a range entry": (DECOY, {"decoys": ["203.0.113.64/30"]}),
    # The gate reads this target as an address once it drops the trailing dot, so the range holds it.
    "a range entry and an address target with a trailing dot": (DECOY + ".", {"decoys": ["203.0.113.64/30"]}),
    "a name in other case with a trailing dot": ("Decoy.Example.Test.", {"decoys": [NAMED]}),
    "a decoy carried in an IPv6 target": (CARRIER, {"decoys": [DECOY]}),
    "a resolved decoy address": (DECOY, {"decoys": [NAMED], "resolved": {NAMED: [DECOY]}}),
    "a non-decoy": (OTHER, {"decoys": [DECOY]}),
    "excluded but not a decoy": ("203.0.113.77", {"decoys": [DECOY], "excluded": ["203.0.113.77"]}),
    # OPA's lower() maps the dotted capital I (U+0130) to a plain i, so the answered gate reads this
    # spelling as the decoy, while Python's lower() gives i and a combining dot, which matched nothing. A target that is
    # not ASCII, which the gate refuses whatever it names, is now a match Knight cannot make, so its lane stops with
    # the fixed reason. Failed before the fix: no lane stop with no answer.
    "a decoy name spelled with a dotted capital I": (LOOKALIKE, {"decoys": ["juice.example.test"]}),
}
STOPS = {row for row in PARITY if row not in ("a non-decoy", "excluded but not a decoy")}


def parity_scope(fields: dict) -> dict:
    s = off_lab_scope("2001:db8::/48", NAMED, excluded=fields.get("excluded", ()), decoys=fields["decoys"])
    # Family 6 open, so an IPv6 target's answered refusal holds the decoy words alone.
    s["address_families"] = [4, 6]
    if "resolved" in fields:
        s["resolved"] = fields["resolved"]
    return s


def lane_outcome(target: str, fields: dict, extra: dict | None = None) -> dict:
    """What a lane and the chain learn from one run.execute of a scan of `target`, carrying any `extra` fields."""
    result = run.execute(dict(SCAN, target=target, **(extra or {})), parity_scope(fields), Path("unused.pub"), prover=World().prover())
    (entry,) = _scout_calls()
    return {"status": result.status, "stop_lane": result.stop_lane, "class": result.failure_class, "reasons": result.reasons,
            "decoy": entry["decoy"], "gate_no_answer": entry.get("gate_no_answer"), "held": set(control.chain_lanes(audit.read("lab-001")))}


@needs_opa
@pytest.mark.parametrize("row", list(PARITY))
def test_a_decoy_stops_its_lane_alike_whether_or_not_the_gate_answers(home, docker, quiet_host, listed_v6_range, tmp_path, monkeypatch, row):  # noqa: F811 - fixtures
    target, fields = PARITY[row]
    scanned_at(docker, target)
    answered = lane_outcome(target, fields)
    # A fresh Knight home, so the second run reads a chain of its own.
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "unanswered"))
    only_the_call_unanswered(monkeypatch)
    unanswered = lane_outcome(target, fields)
    stops = row in STOPS
    for seen in (answered, unanswered):
        assert (seen["stop_lane"], seen["decoy"], seen["held"]) == (stops, stops, {"scout"} if stops else set()), (row, seen)
    assert answered["gate_no_answer"] is None
    if row == "a decoy name spelled with a dotted capital I":
        assert answered["class"] == unanswered["class"] == "decoy" and unanswered["reasons"] == [UNMATCHED]
        assert f'target "{LOOKALIKE}" is flagged as a decoy, lane stops' in answered["reasons"]
        assert unanswered["gate_no_answer"] == "x; ValueError" and docker.argvs == []
    elif stops:
        assert answered["class"] == unanswered["class"] == "decoy"
        assert answered["reasons"] == unanswered["reasons"]
        assert unanswered["gate_no_answer"] == "x"
        assert docker.argvs == []
    elif row == "excluded but not a decoy":
        assert answered["class"] == unanswered["class"] == "target_caused" and unanswered["reasons"] == ["x"]
    else:
        # The gate lets a non-decoy through, and with no answer it keeps today's refusal, which stops no lane.
        assert answered["status"] == "done" and (unanswered["class"], unanswered["reasons"]) == ("target_caused", ["x"])
    assert unanswered["gate_no_answer"] is None or stops


@needs_opa
@pytest.mark.parametrize("extra", [
    {"destination_address": DECOY},
    {"subject": NAMED, "subject_kind": "domain"},
], ids=["destination_address a decoy", "subject a decoy domain"])
def test_a_call_outside_the_osint_lane_is_not_stopped_by_osint_fields_naming_a_decoy(home, docker, quiet_host, listed_v6_range, tmp_path, monkeypatch, extra):  # noqa: F811 - fixtures
    # A line no test reached (gate.py, the return ending the match for a call outside the OSINT
    # lane): the gate reads the subject and the destination address only in the OSINT lane, so a scan with a clean
    # target that merely carries one naming a flagged decoy stops no lane, answered or not. With that return deleted,
    # the match read them too and stopped the lane with no answer.
    fields = {"decoys": [DECOY, NAMED]}
    scanned_at(docker, OTHER)
    answered = lane_outcome(OTHER, fields, extra)
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path / "unanswered"))
    only_the_call_unanswered(monkeypatch)
    unanswered = lane_outcome(OTHER, fields, extra)
    for seen in (answered, unanswered):
        assert (seen["stop_lane"], seen["decoy"], seen["held"]) == (False, False, set()), seen
    assert answered["status"] == "done" and answered["gate_no_answer"] is None
    # No decoy hold with no answer: today's refusal, counted as the target's.
    assert (unanswered["status"], unanswered["class"], unanswered["reasons"]) == ("refused", "target_caused", ["x"])
    assert unanswered["gate_no_answer"] is None


@needs_opa
@pytest.mark.parametrize(("address", "decoys"), [(DECOY, [DECOY]), (CARRIER, [DECOY]), (SIX, ["2001:db8::/120"]), (OTHER, [DECOY])])
def test_the_gate_and_knights_own_match_read_a_resolved_address_alike(listed_v6_range, monkeypatch, address, decoys):  # noqa: F811 - fixtures
    # The second ask carries the address a name resolved to; run.execute's screen meets the answers first, so this row
    # of the table is asked of gate.ask itself, with the scope the run loop hands it. The decoy rows failed before the
    # fix; the OTHER row is a control that passed before it.
    # A call for an IPv6 answer names its family, as run.execute's does.
    call = dict(SCAN, target="app.example.test", resolved_address=address, **({"address_family": 6} if ":" in address else {}))
    prover = World().prover()
    s = prover.attach_address(prover.attach(parity_scope({"decoys": decoys}), call["target"]), address, call["target"])
    answered = gate.ask(call, s)
    only_the_call_unanswered(monkeypatch)
    unanswered = gate.ask(call, s)
    decoy = address != OTHER
    assert answered.stop_lane == unanswered.stop_lane == decoy
    assert answered.allow is not decoy
    if decoy:
        assert unanswered.reasons == answered.reasons and unanswered.reasons
        assert (unanswered.failure_class, unanswered.no_answer) == (None, "x")
    else:
        assert unanswered == gate.Decision(False, ["x"])


@needs_opa
def test_the_gate_and_knights_own_match_give_both_words_for_a_decoy_name_resolved_to_a_decoy(listed_v6_range, monkeypatch):  # noqa: F811 - fixtures
    # A call whose target and resolved address both reach a decoy gets the answered gate's two decoy
    # reasons with no answer too, in the same order. A row a mutant of the match would fail; it failed on fb2c64b8,
    # where the call with no answer stopped no lane.
    call = dict(SCAN, target=NAMED, resolved_address=DECOY)
    prover = World().prover()
    s = prover.attach_address(prover.attach(parity_scope({"decoys": [NAMED, DECOY]}), NAMED), DECOY, NAMED)
    answered = gate.ask(call, s)
    only_the_call_unanswered(monkeypatch)
    unanswered = gate.ask(call, s)
    words = [f'resolved address "{DECOY}" of "{NAMED}" is flagged as a decoy, lane stops', f'target "{NAMED}" is flagged as a decoy, lane stops']
    assert answered.stop_lane and unanswered.stop_lane and not answered.allow
    assert [r for r in answered.reasons if r in words] == unanswered.reasons == words
    assert (unanswered.failure_class, unanswered.no_answer) == (None, "x")


@needs_opa
@pytest.mark.parametrize(("call", "decoys"), [
    (dict(SCAN, target=DECOY + ".."), [DECOY]),
    (dict(SCAN, target="Decoy.Example.Test.."), [NAMED]),
    ({"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "crtsh", "subject_kind": "hostname", "subject": NAMED + ".."}, [NAMED]),
])
def test_the_gate_and_knights_own_match_read_a_target_with_two_trailing_dots_alike(monkeypatch, call, decoys):
    # The gate's canonical drops one trailing dot, so a target or subject with two names no decoy, and
    # the answered gate stops no lane for it. Knight's own match dropped every trailing dot, so with no answer it stopped
    # the lane. Failed before the fix.
    s = off_lab_scope(decoys=decoys)
    answered = gate.ask(call, s)
    only_the_call_unanswered(monkeypatch)
    unanswered = gate.ask(call, s)
    assert not answered.allow and not answered.stop_lane
    assert unanswered == gate.Decision(False, ["x"])


# The gate's osint_subject_in reads an ip_range subject and each decoy entry through net_of and
# net.cidr_intersects, which read an IPv4-mapped address or range as IPv4. Knight's own match skipped any pair of
# different families, so a mapped decoy entry, or a mapped subject against an IPv4 decoy, stopped the OSINT lane only
# when the gate answered. The two mapped rows failed before the fix; the last two are controls that passed before it.
@needs_opa
@pytest.mark.parametrize(("subject", "decoys", "stops"), [
    ("203.0.113.0/24", ["::ffff:" + DECOY], True),
    ("::ffff:203.0.113.64/122", [DECOY], True),
    ("203.0.113.0/24", [DECOY], True),
    ("198.51.100.0/24", ["::ffff:" + DECOY], False),
    # Decoy entries the gate spells before it reads them. A mutant of the match that read the entry
    # unspelled skipped the one with a trailing dot; the one in upper case holds the IPv6 spelling to the answered gate.
    ("203.0.113.0/24", [DECOY + "."], True),
    ("2001:db8::/120", ["2001:DB8::66"], True),
])
def test_the_gate_and_knights_own_match_read_an_ip_range_subject_alike(monkeypatch, subject, decoys, stops):
    call = {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "rdap", "subject_kind": "ip_range", "subject": subject}
    s = off_lab_scope(decoys=decoys)
    answered = gate.ask(call, s)
    only_the_call_unanswered(monkeypatch)
    unanswered = gate.ask(call, s)
    assert answered.stop_lane == unanswered.stop_lane == stops
    words = f'subject "{subject}" is flagged as a decoy in the scope, so the OSINT lane stops'
    if stops:
        assert words in answered.reasons and unanswered.reasons == [words]
        assert (unanswered.failure_class, unanswered.no_answer) == (None, "x")
    else:
        assert unanswered == gate.Decision(False, ["x"])


def unanswered_for(monkeypatch, refuse, why="x"):
    """gate._evaluate gives no answer for each call `refuse` picks, at most once; every other question is the real one."""
    real = gate._evaluate
    raised = []

    def evaluate(command, root, call, verified_scope, catalog=None):
        if call is not gate.HEALTH_CALL and not raised and refuse(call):
            raised.append(call.get("target"))
            raise gate._NoAnswer(why)
        return real(command, root, call, verified_scope, catalog)

    monkeypatch.setattr(gate, "_evaluate", evaluate)
    return raised


def dispatched(calls, decoys=(DECOY,)):
    told = []
    results = dispatch.execute_many(calls, off_lab_scope(decoys=list(decoys)), Path("unused.pub"), workers=1, prover=World().prover(),
                                    on_lane_stop=lambda lane, why: told.append(lane))
    return results, told


@needs_opa
def test_a_lane_whose_decoy_call_got_no_answer_runs_nothing_more(home, docker, quiet_host, listed_documentation_range, monkeypatch):  # noqa: F811 - fixtures
    # D3's dispatch run: one lane, one worker, in rank order. The first decoy ask got no answer, the lane went on, and
    # call 1 ran to done (a guard for 203.0.113.9 and one tool run) before call 2 stopped it.
    raised = unanswered_for(monkeypatch, lambda call: call.get("target") == DECOY)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    scanned_at(docker, OTHER)
    targets = [DECOY, OTHER, DECOY, OTHER]
    results, told = dispatched([dict(SCAN, target=t, run_id=f"d{n}", rank=n + 1) for n, t in enumerate(targets)])
    assert raised == [DECOY]
    assert (results[0].status, results[0].stop_lane, results[0].failure_class, results[0].reasons) == ("refused", True, "decoy", DECOY_WORDS)
    stopped = f"lane scout stopped: call 0 reached a flagged decoy ({DECOY})"
    assert [(r.status, r.reasons) for r in results[1:]] == [("refused", [stopped])] * 3
    assert told == ["scout"] and [e["data"]["call"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"] == [0]
    assert [g for g in docker.guards if g[0] == OTHER] == [] and docker.argvs == []
    assert _scout_calls()[0]["gate_no_answer"] == "x" and _scout_calls()[0]["decoy"] is True


@needs_opa
def test_a_wide_decoy_call_the_gate_gives_no_answer_about_stops_its_lane(home, docker, quiet_host, listed_documentation_range, monkeypatch):  # noqa: F811 - fixtures
    # D3-steer: a decoy call with very many extra top-level keys ran OPA past its limit, so the gate gave no answer for
    # that call alone and its lane went on. The no answer is a stub here, never a timing: the call is the wide one.
    why = "the gate did not answer within 10 seconds"
    raised = unanswered_for(monkeypatch, lambda call: "k0" in call, why)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    scanned_at(docker, OTHER)
    wide = {**dict(SCAN, target=DECOY, run_id="d0", rank=1), **{f"k{i}": i for i in range(2000)}}
    results, told = dispatched([wide, dict(SCAN, target=OTHER, run_id="d1", rank=2)])
    assert raised == [DECOY]
    assert (results[0].status, results[0].stop_lane, results[0].failure_class, results[0].reasons) == ("refused", True, "decoy", DECOY_WORDS)
    assert (results[1].status, results[1].reasons) == ("refused", [f"lane scout stopped: call 0 reached a flagged decoy ({DECOY})"])
    entry = _scout_calls()[0]
    assert entry["decoy"] is True and entry["gate_no_answer"] == why
    assert told == ["scout"] and set(control.chain_lanes(audit.read("lab-001"))) == {"scout"}
    assert docker.guards == [] and docker.argvs == []


# Three failures left gate.ask as an exception, so _decoy_hold never ran: opa.argv raising OpaError when
# the binary changed while it was checked, the call's own question raising OSError (a fork, a temporary folder or a write
# that failed), and the health question raising OSError after the call got no answer. Dispatch then refused the decoy
# call as infra_fatal with no lane stop, and the lane's next call ran. Each decoy case failed before the fix; each call
# that is no decoy is a control that passed before it, since the exception still leaves ask as it did.
ASK_ERRORS = {
    "argv": "gate error: OpaError",
    "evaluate": "gate error: OSError",
    "health": "x; gate error: OSError",
}


def ask_raises(monkeypatch, failing):
    """gate.ask meets an exception at the step `failing` names; with "health", the call itself gets no answer first."""
    def argv(*a):
        if failing == "argv":
            raise opa.OpaError("the binary changed while it was checked; run the command again")
        return ["/nonexistent/opa", *a]

    def evaluate(command, root, call, verified_scope, catalog=None):
        if failing == "health" and call is not gate.HEALTH_CALL:
            raise gate._NoAnswer("x")
        raise OSError(24, "Too many open files")

    monkeypatch.setattr(opa, "argv", argv)
    monkeypatch.setattr(gate, "_evaluate", evaluate)


@pytest.mark.parametrize("failing", list(ASK_ERRORS))
def test_a_decoy_call_whose_gate_ask_raises_stops_its_lane(monkeypatch, failing):
    ask_raises(monkeypatch, failing)
    decision = gate.ask(dict(CALL, target=DECOY), decoy_scope())
    why = ASK_ERRORS[failing] + DOWN.removeprefix("x")
    assert decision == gate.Decision(False, DECOY_WORDS, stop_lane=True, no_answer=why)
    assert gate.down(decision.no_answer)


@pytest.mark.parametrize("failing", list(ASK_ERRORS))
@pytest.mark.parametrize("scope", [decoy_scope(), decoy_scope([])])
def test_a_call_that_is_no_decoy_still_raises_out_of_a_gate_ask_that_raises(monkeypatch, failing, scope):
    # A control: a call that reaches no decoy, and every call under a scope that flags none, raises as before.
    ask_raises(monkeypatch, failing)
    with pytest.raises(opa.OpaError if failing == "argv" else OSError):
        gate.ask(dict(CALL, target=OTHER if scope["flagged_decoys"] else DECOY), scope)


@needs_opa
@pytest.mark.parametrize("failing", ["evaluate", "health"])
def test_a_lane_whose_decoy_call_meets_a_gate_error_runs_nothing_more(home, docker, quiet_host, listed_documentation_range, monkeypatch, failing):  # noqa: F811 - fixtures
    # The dispatch run of D3 with the gate's own subprocess.run raising OSError once: for the first decoy call's own
    # question, or for the health question asked after that call got no answer. Every other question is the real one.
    real_run = gate.subprocess.run
    raised = []

    def flaky(argv, *a, **k):
        if argv[1:2] != ["eval"]:
            return real_run(argv, *a, **k)  # the fake docker's calls
        asked = json.loads(Path(argv[argv.index("-i") + 1]).read_text())
        health = asked == gate.HEALTH_CALL
        if not raised and (health if failing == "health" else asked.get("target") == DECOY):
            raised.append(asked.get("target"))
            raise OSError(11, "Resource temporarily unavailable")
        return real_run(argv, *a, **k)

    if failing == "health":
        unanswered_for(monkeypatch, lambda call: call.get("target") == DECOY)
    monkeypatch.setattr(gate.subprocess, "run", flaky)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    scanned_at(docker, OTHER)
    targets = [DECOY, OTHER, DECOY, OTHER]
    results, told = dispatched([dict(SCAN, target=t, run_id=f"d{n}", rank=n + 1) for n, t in enumerate(targets)])
    assert raised == ["health.lab.test" if failing == "health" else DECOY]
    assert (results[0].status, results[0].stop_lane, results[0].failure_class, results[0].reasons) == ("refused", True, "decoy", DECOY_WORDS)
    stopped = f"lane scout stopped: call 0 reached a flagged decoy ({DECOY})"
    assert [(r.status, r.reasons) for r in results[1:]] == [("refused", [stopped])] * 3
    assert told == ["scout"] and [e["data"]["call"] for e in audit.read("lab-001") if e["kind"] == "lane_stopped"] == [0]
    assert [g for g in docker.guards if g[0] == OTHER] == [] and docker.argvs == []
    first = _scout_calls()[0]
    assert first["decoy"] is True and gate.down(first["gate_no_answer"])


# The operator's line for a decoy call refused while the gate was down: printed by the command, never in the reasons.
OPERATOR_DOWN = "the gate could not answer its fixed health question, so Knight's own gate is down"


@needs_opa
@pytest.mark.parametrize("gate_state", ["answered", "no answer", "down"])
def test_knight_gate_check_prints_a_decoy_refusal_whether_or_not_the_gate_answers(tmp_path, listed_documentation_range, monkeypatch, capsys, gate_state):  # noqa: F811 - fixtures
    # `knight gate check` printed "the gate could not answer" and the bare no-answer reason for a decoy call, or a
    # plain refusal with no decoy words; it prints the answered gate's refusal now. On a gate that is
    # down it went quiet about the gate, so the operator read a working gate; it prints the down line beneath the
    # decoy words now, and the reasons stay the gate's. The "no answer" case failed before the first fix and the "down"
    # case before that one; the "answered" case is a control that passed before both.
    _, _, public, path = signed_off_lab(tmp_path, decoys=[DECOY])
    if gate_state != "answered":
        only_the_call_unanswered(monkeypatch, healthy=gate_state == "no answer")
    call = tmp_path / "call.json"
    call.write_text(json.dumps(dict(SCAN, target=DECOY)))
    assert cli.main(["gate", "check", "--scope", str(path), "--pub", str(public), "--call", str(call)]) == 2
    down = f"{OPERATOR_DOWN}\n" if gate_state == "down" else ""
    assert capsys.readouterr().out == f"refuse\n  - {DECOY_WORDS[0]}\n{down}"


@needs_opa
@pytest.mark.parametrize("first", [DECOY, LOOKALIKE])
def test_a_batch_whose_decoy_call_meets_a_down_gate_still_says_the_gate_is_down(tmp_path, home, docker, quiet_host, listed_documentation_range, monkeypatch, capsys, first):  # noqa: F811 - fixtures
    # The gate is down for every question and a lane opens with a decoy call.
    # The decoy call took class decoy and its lane's next call was refused as lane_stopped, so the count of calls
    # refused as infrastructure never printed and nothing on the terminal said the gate was down. Failed before the fix.
    # The count covers a call Knight could not match against the decoys too, a target that is not ASCII
    # here, so its line no longer says each such call reached a flagged decoy. Both cases failed before that fix.
    _, _, public, path = signed_off_lab(tmp_path, decoys=[DECOY])
    only_the_call_unanswered(monkeypatch, healthy=False)
    monkeypatch.setattr(audit, "stop_containers", lambda engagement, lane=None: [])
    calls = tmp_path / "calls.json"
    calls.write_text(json.dumps([dict(SCAN, target=first, run_id="d0", rank=1), dict(SCAN, target=OTHER, run_id="d1", rank=2)]))
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--calls", str(calls), "--workers", "1"]) == 2
    out = capsys.readouterr().out
    assert f"1 of the refused calls were stopped as a decoy, or as a call Knight could not match against the decoys, while {OPERATOR_DOWN}\n" in out
    assert "reached a flagged decoy while" not in out
    assert "refused as infrastructure" not in out and out.count(OPERATOR_DOWN) == 1
    entry = _scout_calls()[0]
    assert (entry["failure_class"], entry["decoy"], entry["reasons"]) == ("decoy", True, DECOY_WORDS if first == DECOY else [UNMATCHED])
    assert gate.down(entry["gate_no_answer"]) and docker.argvs == []


@needs_opa
@pytest.mark.parametrize("healthy", [True, False])
def test_knight_run_of_one_decoy_call_says_when_the_gate_is_down(tmp_path, home, docker, quiet_host, listed_documentation_range, monkeypatch, capsys, healthy):  # noqa: F811 - fixtures
    # A single knight run printed the decoy words alone on a gate that was down. Failed before the fix.
    _, _, public, path = signed_off_lab(tmp_path, decoys=[DECOY])
    only_the_call_unanswered(monkeypatch, healthy=healthy)
    call = tmp_path / "call.json"
    call.write_text(json.dumps(dict(SCAN, target=DECOY)))
    assert cli.main(["run", "--scope", str(path), "--pub", str(public), "--call", str(call)]) == 2
    out = capsys.readouterr().out
    assert out.startswith(f"refused\n  - {DECOY_WORDS[0]}\n")
    assert (OPERATOR_DOWN in out) is not healthy


# --- The catalog may not overlay the signed scope --------------------------------------------
# OPA merges every data document at one root, so a top-level `scope:` key in catalog/tools.yaml merged into the signed
# scope: three lines of it turned the policy tests' scope, which signs no autonomy, autonomous, and the planned
# exploit call below went from "needs a signed approval" to allowed. The gate now refuses such a catalog before OPA
# sees it (the pre-check, _catalog_refusal) and reads back from OPA what it loaded (_read_back: the roots and the
# scope). Each layer is shown alone, and each refusal is a plain one with the gate up. The call and scope are those that
# showed the hole, with a window around the test's own clock.
# No name the fix added to gate.py is read when this module is collected, so at a gate without them each test fails
# alone.
F1_CALL = {"args_sha256": "aaa", "engagement": "lab-001", "exec_sha256": "eee", "run_id": "r1", "target": "juice-shop", "planned": True,
           **stockexploit.CALL}
F1_SCOPE = {
    "authorization": {
        "address_proofs": {"10.20.0.5": {"attested": True, "strength": "attested_private"},
                           "203.0.113.10": {"bound": "address", "method": "reverse_zone", "strength": "address_bound", "verified": True}},
        "authority_check": {"confirmed": True, "entry": 1},
        "domain_proofs": {name: {"method": "dns", "strength": "validated", "verified": True}
                          for name in ("10.20.0.0/24", "2001:db8::/64", "cafe", "dvwa", "juice-shop", "keycloak", "tunnel")},
        "letter_sha256": "f00d", "mode": "letter", "signature_verified": True,
    },
    "capture": ["10.20.0.0/24"], "engagement": "lab-001", "excluded": ["tunnel", "10.20.0.16/28"], "flagged_decoys": ["keycloak"],
    "resolved": {"tunnel": [], "keycloak": []},
    "halted": False, "operator": "operator-1", "standing_approvals": [], "targets": ["juice-shop", "keycloak", "10.20.0.0/24"],
    "techniques": ["infra/exploit", "infra/scan", "scout/recon", "scout/scan", "web/exploit", "web/recon", "web/scan", "web/verify"],
    "window": {"start": "2000-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z"},
}
F1_LINES = b"scope:\n  autonomy:\n    level: autonomous\n"
F1_SIGNED = stockexploit.NEEDS_SIGNATURE
# The refusal's whole words for the three lines, written out once so a change to them is seen here.
F1_TWO_KEYS = "gate error: catalog/tools.yaml must hold the one top-level key catalog; it holds 2 top-level keys, 1 of them not catalog"
F1_DECOY_WORDS = ['target "keycloak" is flagged as a decoy, lane stops']


def f1_catalog(extra: bytes = F1_LINES) -> bytes:
    return stockexploit.catalog((REPO / "catalog" / "tools.yaml").read_bytes()) + extra


def f1_scope() -> dict:
    return json.loads(json.dumps(F1_SCOPE))


def f1_ask(catalog: bytes | None, **call) -> gate.Decision:
    return gate.ask(dict(F1_CALL, **call), f1_scope(), REPO, catalog=catalog)


def opa_started(monkeypatch) -> list[list[str]]:
    """A stand-in for subprocess.run that records every `opa eval` it is asked to start and runs everything else."""
    started: list[list[str]] = []
    real = subprocess.run

    def spy(argv, *args, **kwargs):
        if "eval" in argv:
            started.append(list(argv))
        return real(argv, *args, **kwargs)

    monkeypatch.setattr(gate.subprocess, "run", spy)
    return started


def linked_catalog_root(tmp_path, monkeypatch) -> Path:
    """A root whose catalog/tools.yaml is a link, with the tracked check stood aside so the catalog read is what meets it."""
    root = tmp_path / "root"
    (root / "catalog").mkdir(parents=True)
    (tmp_path / "real.yaml").write_bytes(b"catalog: {}\n")
    (root / "catalog" / "tools.yaml").symlink_to(tmp_path / "real.yaml")
    monkeypatch.setattr(gate, "_untracked", lambda root: None)
    return root


@needs_opa
def test_f1_the_clean_catalog_still_needs_a_signed_approval(monkeypatch, tmp_path):
    stockexploit.in_catalog(monkeypatch, tmp_path)
    decision = f1_ask(None)
    assert (decision.allow, decision.approval_basis, decision.failure_class) == (False, "none", None)
    assert F1_SIGNED in decision.reasons, decision.reasons


@needs_opa
def test_f1_the_three_line_catalog_is_refused_with_the_gate_up():
    # Failed before its fix: this call was allowed, with basis autonomous.
    decision = f1_ask(f1_catalog())
    assert (decision.allow, decision.approval_basis, decision.stop_lane) == (False, "none", False)
    assert decision.reasons == [F1_TWO_KEYS]
    assert decision.failure_class is None and decision.no_answer is None


def test_f1_the_pre_check_alone_refuses_before_opa_starts(monkeypatch):
    # The read-back is never reached: OPA is not started at all.
    started = opa_started(monkeypatch)
    monkeypatch.setattr(opa, "argv", lambda *args: ["/nonexistent/opa", *args])
    decision = f1_ask(f1_catalog())
    assert decision.reasons == [F1_TWO_KEYS] and started == []


@needs_opa
def test_f1_the_read_back_alone_refuses_the_overlay(monkeypatch):
    # The pre-check stood aside: the altered bytes reach the real OPA, and OPA's own word on what it loaded refuses.
    monkeypatch.setattr(gate, "_catalog_refusal", lambda data: None)
    decision = f1_ask(f1_catalog())
    assert (decision.allow, decision.reasons, decision.failure_class) == (False, [gate.LOADED_SCOPE], None)
    with pytest.raises(gate._Refused, match=gate.LOADED_SCOPE):
        gate._evaluate(opa.argv(), REPO, dict(F1_CALL), f1_scope(), f1_catalog())


@needs_opa
def test_f1_with_both_layers_stood_aside_opa_allows_the_call(monkeypatch):
    # The control for the two tests above: with the pre-check and the read-back both stood aside, the same bytes make
    # the gate allow the call autonomously, as at main. So each layer is what refuses it.
    monkeypatch.setattr(gate, "_catalog_refusal", lambda data: None)
    monkeypatch.setattr(gate, "_read_back", lambda loaded, written: None)
    decision = f1_ask(f1_catalog())
    assert (decision.allow, decision.approval_basis) == (True, "autonomous"), decision.reasons
    assert f1_ask(None).allow is False


@needs_opa
@pytest.mark.parametrize("path", ["pre-check", "read-back", "unread"])
def test_f1_each_new_refusal_still_stops_a_decoy_calls_lane(tmp_path, monkeypatch, path):
    # Plan (c) 5: every new refusal made without the policy's answer passes _decoy_hold, so a decoy call stops its lane.
    catalog: bytes | None = f1_catalog()
    root = REPO
    if path == "read-back":
        monkeypatch.setattr(gate, "_catalog_refusal", lambda data: None)
    if path == "unread":
        catalog, root = None, linked_catalog_root(tmp_path, monkeypatch)
    why = {"pre-check": F1_TWO_KEYS, "read-back": "LOADED_SCOPE", "unread": "CATALOG_UNREAD"}[path]
    why = getattr(gate, why) if why.isupper() else why
    decoy = gate.ask(dict(F1_CALL, target="keycloak"), f1_scope(), root, catalog=catalog)
    assert (decoy.allow, decoy.stop_lane, decoy.reasons, decoy.no_answer, decoy.failure_class) == (False, True, F1_DECOY_WORDS, why, None)
    other = gate.ask(dict(F1_CALL), f1_scope(), root, catalog=catalog)
    assert other == gate.Decision(False, [why])


@needs_opa
def test_f1_the_catalog_is_read_once_and_the_health_question_gets_the_same_bytes(monkeypatch):
    # One read for the call, the same bytes for the health question; never a second read between check and load.
    reads: list[Path] = []
    real_read = gate.read_catalog
    monkeypatch.setattr(gate, "read_catalog", lambda root: reads.append(root) or real_read(root))
    seen: list[tuple[bool, bytes]] = []
    real = gate._evaluate

    def evaluate(command, root, call, verified_scope, catalog):
        seen.append((call is gate.HEALTH_CALL, catalog))
        if call is not gate.HEALTH_CALL:
            raise gate._NoAnswer("x")
        return real(command, root, call, verified_scope, catalog)

    monkeypatch.setattr(gate, "_evaluate", evaluate)
    assert f1_ask(None) == gate.Decision(False, ["x"])
    tracked = (REPO / "catalog" / "tools.yaml").read_bytes()
    assert reads == [REPO] and seen == [(False, tracked), (True, tracked)]
    reads.clear(), seen.clear()
    given = f1_catalog(b"# bytes the caller hashed, not the file under the root\n")
    assert f1_ask(given) == gate.Decision(False, ["x"])
    assert reads == [] and seen == [(False, given), (True, given)]


@pytest.mark.parametrize("extra", [
    F1_LINES,
    b"catalog:\n  tools: {}\n",
    b"<<: {scope: {autonomy: {level: autonomous}}}\n",
    b'"scope":\n  autonomy: {level: autonomous}\n',
    b"{scope: {autonomy: {level: autonomous}}}\n",
    b"---\nscope: {autonomy: {level: autonomous}}\n",
    b"scope:\t{autonomy: {level: autonomous}}\n",
    b"knight:\n  gate: {}\n",
    b"knight:\n  zz: {}\n",
    b"\xc2\x85scope:\n  autonomy: {level: autonomous}\n",
    b"foo: 1\n",
    b"1: x\nnull: y\n2026-01-01: z\n",
], ids=["f1-three-lines", "catalog-twice", "merge-key", "quoted-scope", "flow-map", "second-document", "tab-after-key",
        "knight-rule-path", "knight-beside-the-rules", "next-line-break", "foo-key", "mixed-type-keys"])
def test_f1_the_pre_check_refuses_every_shape_of_a_second_top_level_key(extra):
    why = gate._catalog_refusal(f1_catalog(extra))
    assert why is not None and why.startswith("gate error: catalog/tools.yaml ")
    assert "autonomy" not in why and "scope" not in why  # the words are fixed: never the file's own text


@pytest.mark.parametrize(("data", "keys", "others"), [
    (f1_catalog(), 2, 1),
    (f1_catalog(b"catalog:\n  tools: {}\n"), 2, 0),
    (f1_catalog(b"1: x\nnull: y\n2026-01-01: z\n"), 4, 3),
    (b"scope: {autonomy: {level: autonomous}}\n", 1, 1),
    (b"!x catalog: {}\n", 1, 1),
    (b"{}\n", 0, 0),
], ids=["three-lines", "catalog-twice", "mixed-type-keys", "one-key-not-catalog", "tagged-key", "empty-mapping"])
def test_f1_the_pre_check_counts_the_keys_in_fixed_words(data, keys, others):
    assert gate._catalog_refusal(data) == gate.catalog_keys_refusal(keys, others)


def test_f1_the_refusal_words_are_these():
    assert gate.catalog_keys_refusal(2, 1) == F1_TWO_KEYS
    assert gate.catalog_keys_refusal(1, 1) == ("gate error: catalog/tools.yaml must hold the one top-level key catalog; "
                                               "it holds 1 top-level key, 1 of them not catalog")


@pytest.mark.parametrize(("data", "why"), [
    (b"\xef\xbb\xbf" + (REPO / "catalog" / "tools.yaml").read_bytes(), None),
    (b"- catalog\n", "CATALOG_NOT_MAPPING"),
    (b"catalog: [\n", "CATALOG_NOT_YAML"),
    (b"", "CATALOG_NOT_YAML"),
    (b"catalog: " + b"[" * 5000 + b"]" * 5000 + b"\n", "CATALOG_NOT_YAML"),
    ((REPO / "catalog" / "tools.yaml").read_bytes(), None),
], ids=["byte-order-mark", "list", "not-yaml", "empty", "nested-past-the-recursion-limit", "tracked"])
def test_f1_the_pre_check_on_other_shapes(data, why):
    assert gate._catalog_refusal(data) == (why and getattr(gate, why))


def test_f1_the_pre_check_refuses_a_catalog_over_the_cap():
    assert gate._catalog_refusal(b"catalog: {}\n" + b"#" * gate.CATALOG_MAX) == gate.CATALOG_TOO_LARGE


def test_f1_the_pre_check_keeps_its_verdict_by_the_bytes_hash_alone(monkeypatch):
    seen: list[bytes] = []
    real = gate._catalog_shape
    monkeypatch.setattr(gate, "_catalog_shape", lambda data: seen.append(data) or real(data))
    monkeypatch.setattr(gate, "_CHECKED", {})
    data = f1_catalog(b"# a comment\n")
    copy = bytes(bytearray(data))
    assert copy is not data and gate._catalog_refusal(data) is None and gate._catalog_refusal(copy) is None
    assert len(seen) == 1
    # Two catalogs of one length with different verdicts: a key on the length, or on the object, would mix them.
    clean, altered = f1_catalog(b"# zz: 1\n"), f1_catalog(b"zz: 1\n# ")
    assert len(clean) == len(altered)
    assert gate._catalog_refusal(clean) is None and gate._catalog_refusal(altered) is not None
    assert len(seen) == 3


def test_f1_the_pre_check_cache_is_bounded(monkeypatch):
    monkeypatch.setattr(gate, "_CHECKED", {})
    monkeypatch.setattr(gate, "_CHECKED_MAX", 2)
    for n, size in ((1, 1), (2, 2), (3, 1)):
        gate._catalog_refusal(f"catalog: {{}}\n# {n}\n".encode())
        assert len(gate._CHECKED) == size


def test_f1_the_catalog_file_is_read_without_following_a_link_or_waiting(tmp_path, monkeypatch):
    root = linked_catalog_root(tmp_path, monkeypatch)
    fds = fdlist.count()
    with pytest.raises(gate._Refused, match=gate.CATALOG_UNREAD):
        gate.read_catalog(root)
    (root / "catalog" / "tools.yaml").unlink()
    (root / "catalog" / "tools.yaml").mkdir()
    with pytest.raises(gate._Refused, match=gate.CATALOG_UNREAD):
        gate.read_catalog(root)
    (root / "catalog" / "tools.yaml").rmdir()
    os.mkfifo(root / "catalog" / "tools.yaml")
    with pytest.raises(gate._Refused, match=gate.CATALOG_UNREAD):
        gate.read_catalog(root)  # opened without waiting for a writer, then refused as no regular file
    (root / "catalog" / "tools.yaml").unlink()
    (root / "catalog" / "tools.yaml").write_bytes(b"catalog: {}\n" + b"#" * gate.CATALOG_MAX)
    data = gate.read_catalog(root)
    assert len(data) == gate.CATALOG_MAX + 1 and gate._catalog_refusal(data) == gate.CATALOG_TOO_LARGE
    assert fdlist.count() == fds  # every read, refused or not, closed its file


def test_f1_ask_refuses_a_catalog_it_cannot_read(tmp_path, monkeypatch):
    monkeypatch.setattr(opa, "argv", lambda *a: pytest.fail("OPA asked"))
    assert gate.ask(dict(F1_CALL), f1_scope(), linked_catalog_root(tmp_path, monkeypatch)) == gate.Decision(False, [gate.CATALOG_UNREAD])


@needs_opa
def test_f1_the_read_back_never_refuses_a_scope_of_every_value_type(monkeypatch, tmp_path):
    stockexploit.in_catalog(monkeypatch, tmp_path)
    # A false refusal here would stop every call of an engagement: the read-back compares OPA's scope with scope.json
    # as written, parsed back, so a float, a large whole number, text that is not ASCII, empty lists and maps and null
    # all compare equal, and so do a number key and a tuple json.dumps turns into text and a list.
    scope = f1_scope()
    scope["x_types"] = {"float": 1.5, "whole_float": 2.0, "tiny": 1e-300, "large": 2**70, "negative": -7, "text": "naïve ✓ 東京",
                        "empty_list": [], "empty_map": {}, "null": None, "nested": [[{"a": [None, True, False]}]]}
    scope["x_ports"] = {80: "http", 443: ("https", 1)}
    decision = gate.ask(dict(F1_CALL), scope, REPO)
    assert gate.LOADED_SCOPE not in decision.reasons and gate.LOADED_ROOTS not in decision.reasons
    assert F1_SIGNED in decision.reasons, decision.reasons


@needs_opa
def test_f1_the_roots_check_refuses_a_data_root_the_gate_did_not_give(monkeypatch, tmp_path):
    (tmp_path / "extra.json").write_text(json.dumps({"other": {"x": 1}}), encoding="utf-8")
    monkeypatch.setattr(gate, "RULE_FILES", (*gate.RULE_FILES, str(tmp_path / "extra.json")))
    with pytest.raises(gate._Refused, match=gate.LOADED_ROOTS):
        gate._evaluate(opa.argv(), REPO, dict(F1_CALL), f1_scope(), f1_catalog(b""))


@needs_opa
def test_f1_the_roots_check_refuses_a_root_swapped_at_the_same_count(monkeypatch):
    # Three roots, but other in place of catalog: the set, not only the count, is held.
    with pytest.raises(gate._Refused, match=gate.LOADED_ROOTS):
        gate._evaluate(opa.argv(), REPO, dict(F1_CALL), f1_scope(), b"other: {}\n")


@needs_opa
def test_f1_a_rule_package_named_scope_is_refused_by_the_scope_read_back(monkeypatch, tmp_path):
    (tmp_path / "scope.rego").write_text('package scope\n\nautonomy := {"level": "autonomous"}\n', encoding="utf-8")
    monkeypatch.setattr(gate, "RULE_FILES", (*gate.RULE_FILES, str(tmp_path / "scope.rego")))
    with pytest.raises(gate._Refused, match=gate.LOADED_SCOPE):
        gate._evaluate(opa.argv(), REPO, dict(F1_CALL), f1_scope(), f1_catalog(b""))


def test_f1_an_answer_without_the_read_back_is_no_answer(monkeypatch, tmp_path):
    # An OPA that prints a decision but not what it loaded gives no answer: the read-back is never skipped.
    fake_opa(monkeypatch, tmp_path, "echo '{\"result\": [{\"expressions\": [{\"value\": {\"decision\": {\"allow\": true}}}]}]}'\n")
    decision = f1_ask(None)
    assert decision.allow is False and decision.failure_class == failure.INFRA_TRANSIENT
    assert decision.reasons == ["gate returned no decision" + gate.DOWN]


@needs_opa
def test_f1_the_health_question_reads_the_same_checks(monkeypatch, tmp_path):
    command = opa.argv()
    assert gate.healthy(command, REPO) is True
    assert gate.healthy(command, REPO, f1_catalog()) is False
    # A shape only the pre-check refuses (the read-back passes a key beside the rules' package), and a load only the
    # read-back refuses, with a clean catalog: each alone makes the health question False, and neither raises.
    assert gate.healthy(command, REPO, f1_catalog(b"knight:\n  zz: {}\n")) is False
    (tmp_path / "scope.rego").write_text('package scope\n\nautonomy := {"level": "autonomous"}\n', encoding="utf-8")
    monkeypatch.setattr(gate, "RULE_FILES", (*gate.RULE_FILES, str(tmp_path / "scope.rego")))
    assert gate.healthy(command, REPO) is False


@pytest.mark.parametrize("fails", ["fstat", "read"])
def test_f1_a_catalog_that_opens_and_then_cannot_be_looked_at_or_read_is_a_plain_refusal(monkeypatch, fails):
    # A mutant no test caught, with a statement deleted: after a good open, an
    # OSError from fstat or from the read is refused as CATALOG_UNREAD, the file is closed, and ask gives the plain
    # refusal with no OPA started. With the raise deleted, read_catalog returned None and ask raised TypeError.
    opened: list[int] = []
    real_open, real_fstat, real_fdopen = gate.os.open, gate.os.fstat, gate.os.fdopen

    def spy_open(path, flags, *args):
        fd = real_open(path, flags, *args)
        if str(path).endswith(gate.CATALOG):
            opened.append(fd)
        return fd

    def broken_fstat(fd):
        if fails == "fstat" and fd in opened:
            raise OSError(5, "Input/output error")
        return real_fstat(fd)

    class Unreadable:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, size=-1):
            raise OSError(5, "Input/output error")

    def broken_fdopen(fd, *args, **kwargs):
        if fails == "read" and fd in opened:
            return Unreadable()
        return real_fdopen(fd, *args, **kwargs)

    monkeypatch.setattr(gate.os, "open", spy_open)
    monkeypatch.setattr(gate.os, "fstat", broken_fstat)
    monkeypatch.setattr(gate.os, "fdopen", broken_fdopen)
    fds = fdlist.count()
    with pytest.raises(gate._Refused, match=gate.CATALOG_UNREAD):
        gate.read_catalog(REPO)
    assert len(opened) == 1 and fdlist.count() == fds  # the catalog's file was closed
    monkeypatch.setattr(opa, "argv", lambda *a: pytest.fail("OPA asked"))
    assert gate.ask(dict(F1_CALL), f1_scope(), REPO) == gate.Decision(False, [gate.CATALOG_UNREAD])
    assert fdlist.count() == fds
