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

import os
import subprocess
from pathlib import Path

import pytest
from opabin import needs_opa

from knight import audit, credential, gate, opa, run, scope
from test_check_repo_catalog import CLOUD_RANGE_IDS
from test_run import SCAN, home, verified  # noqa: F401 - fixtures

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
    # gate never reads criteria (src/knight/verify/web.py reads it). No rule may name its data, so CI's whole-folder
    # load and the gate's named files still judge every call alike.
    criteria = {"catalog/verification.yaml"}
    assert criteria <= tracked
    assert loadable - criteria == set(gate.RULE_FILES)
    for name in sorted(n for n in tracked if n.endswith(".rego")):
        assert "data.verification" not in (REPO / name).read_text(encoding="utf-8"), name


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
    assert set(decision.reasons) == {f'tool "{name}" has status "proposed", which the gate refuses',
                                     f'lane "emulate" may not use "{name}"'}
