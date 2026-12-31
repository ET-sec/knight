"""The road of a cloud_token to Knight's own reader of a GitHub organization.

A github-org settings call goes through run.execute here, on the fake backend, with api.github.com looked up in a made up
internet and the reader's answer made up too (tests/githuborg.py), and a repositories call beside it (tests/githubrepos.py). The run loop opens the token of the account
the signed scope names for the call's subject, once the gate has allowed the call, and hands it to that profile as one
frame on its standard input, as it hands caldera-import its key. The world below has a stand-in for the gate and for the
token; one test goes through the real gate, with a scope and an approval signed for it and a token in GitHub's own form.

Each test failed before the join: the settings profile was no row of the account route's table, so the call was refused
as a tool that takes a key outside the table (run.STDIN_OUTSIDE_TABLE), listed subject or not, and accounts.open_cloud
opened a cloud_token for prowler, which the run loop never called. The repositories tests failed before that profile had its file.
"""

from __future__ import annotations

import contextlib
import copy
import json
import re
from types import SimpleNamespace

import githuborg
import githubrepos
import pytest
import sealed
import yaml
from fakedns import World, Zone
from opabin import needs_opa

import fakebackend
from knight import accounts, accountsource, approval, audit, cli, dispatch, failure, findings, gate, loot, plan, profile, ranges, records, report, run, scope, toolkey
from test_accounts_keys import CLOUD_SUBJECT, GH_READER, leaked, long_token, stand_in, with_subjects
from test_run import _token_places, _tools, _zeroed, home, quiet_host  # noqa: F401 (home and quiet_host are fixtures)
from test_run_signin import _escaped, _key_buffers_zero, _never, forms, frame
from test_scope import CUSTOMER, accounts_doc, cloud_admin  # noqa: F401 (cloud_admin is a fixture)

ENGAGEMENT = "lab-001"
SUBJECT = CLOUD_SUBJECT["id"]
# Knight refuses a documentation address as special-use, so this is a public one the secret scan's rule names; nothing here connects to it.
ADDRESS = "9.9.9.9"
CALL = {"engagement": ENGAGEMENT, "run_id": "g1", "lane": "cloud-audit", "tool": "github-org", "profile": "settings",
        "subject_kind": "cloud_subject", "subject": SUBJECT, "inputs": {"port": 443}}
ANSWERS = "github-org.settings"
ROW = toolkey.Row("cloud-audit", "github-org", "settings")
REPOS_CALL, REPOS_ROW = dict(CALL, profile="repositories"), toolkey.Row("cloud-audit", "github-org", "repositories")
# The gate's own question, kept before the world below stands in for it.
ASK = gate.ask
# The fields only the harness sets that no cloud-audit call has a use for: a callback, a listener, an API scan's slots, a
# replay, the binding's own words. The gate's closed list refuses a cloud call that carries one. A field added to the
# harness's lists fails the test below until it is placed here or in cloud_keys.
NO_CLOUD_CALL_CARRIES = {"replay_of", "ai_endpoint", "mcp_server", "caldera_server", "egress_proxy", "callback_address", "callback_port",
                         "oast_listener", "oast_port", "oast_network", "metadata_reach", "memory_record", "canary", *profile.API_FIELDS, "api_map_scripts",
                         "api_map_pages", "actor_step", "module_family", "network_mode", "effective_class", "artifact_proofs"}


def cloud_keys() -> set[str]:
    """The gate's closed list of the keys a cloud-audit call may carry, read from the policy's own text."""
    text = (gate.repo_root() / "policy" / "gate.rego").read_text(encoding="utf-8")
    (body,) = re.findall(r"^cloud_keys := \{\n(.*?)^\}", text, re.M | re.S)
    named = re.findall(r'"([^"]*)"', body)
    assert named and len(named) == len(set(named)), named
    return set(named)


def github() -> World:
    """A made up internet in which api.github.com has one address."""
    world = World(extra_zones=(Zone("com."), Zone("github.com.")))
    world.address(githuborg.HOST, ADDRESS)
    return world


def cloud_world(tmp_path, monkeypatch, make=stand_in) -> SimpleNamespace:
    """The scope with the cloud_token account and its subject, the stand-in token sealed, the gate allowing, and spies on
    what the harness opens, zeroes and stores. The rows are put
    in the verified scope as tests/test_accounts_keys.py puts them, since signing one needs the administrator's file."""
    path = tmp_path / "cloud.yaml"
    path.write_text(yaml.safe_dump(accounts_doc(CUSTOMER, GH_READER)))
    private, public = tmp_path / "cloud.key", tmp_path / "cloud.pub"
    scope.generate_key(private, public)
    scope.sign(path, private)
    signed = with_subjects(scope.verify(path, public), CLOUD_SUBJECT)
    secret = make()
    key_id = accounts.add(ENGAGEMENT, GH_READER["id"], bytearray(secret), signed, kind=accounts.CLOUD_TOKEN)
    w = SimpleNamespace(signed=signed, public=public, secret=secret, key_id=key_id, kinds=[], asked=[], opened=[], zeroed=[], stored=[],
                        decision=run.gate.Decision(True, []))
    monkeypatch.setattr(run.gate, "ask", lambda call, s, **k: w.asked.append(dict(call)) or w.decision)
    w.fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(rootless=True))
    w.fake.answers[ANSWERS] = lambda r: githuborg.output(login=SUBJECT)
    w.fake.answers["github-org.repositories"] = lambda r: githubrepos.output(githubrepos.repo(1), githubrepos.bare(2), login=SUBJECT)
    real_resolve, real_zero, real_store = accounts._resolve, run.zero_token, run.store_evidence

    def resolve(*a, **k):
        w.kinds.append(k.get("kind"))
        got = real_resolve(*a, **k)
        w.opened.append(got)
        return got

    def zero(buffer):
        w.zeroed.append(buffer)
        real_zero(buffer)

    def stored(engagement, data):
        w.stored.append(bytes(data))
        return real_store(engagement, data)

    monkeypatch.setattr(accounts, "_resolve", resolve)
    monkeypatch.setattr(run, "zero_token", zero)
    monkeypatch.setattr(run, "store_evidence", stored)
    w.run = lambda call=None, **kw: run.execute(copy.deepcopy(call or CALL), signed, public, prover=github().prover(), **kw)
    return w


@pytest.fixture
def cloud(tmp_path, home, quiet_host, monkeypatch):  # noqa: F811 (the fixtures test_run defines)
    return cloud_world(tmp_path, monkeypatch)


@pytest.fixture
def cloud_with_a_long_token(tmp_path, home, quiet_host, monkeypatch):  # noqa: F811
    """The same world with a token of the form GitHub gives since 2026: mixed case, underscores and two dots."""
    return cloud_world(tmp_path, monkeypatch, long_token)


def _kinds() -> list[str]:
    return [e["kind"] for e in audit.read(ENGAGEMENT)]


def _nothing_opened(world) -> bool:
    return world.opened == [] and world.kinds == [] and _tools(world.fake) == [] and audit.CALL_STARTED not in _kinds()


def test_each_read_a_cloud_finding_rests_on_has_its_whole_road_or_is_planned():
    """Failed before: the second read had its parser, its judge and its finding and no way to be
    called. A read of the finding lane is a planned profile, or its file, its catalog entry, its row of the token's route and
    its reader's row all stand and name the finding's own parser: never half of them."""
    root = gate.repo_root()
    tools = yaml.safe_load((root / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]
    program = {"settings": "github_org.py", "repositories": "github_repos.py"}
    assert findings.CLOUD_PARTS
    for (lane, tool, name), part in findings.CLOUD_PARTS.items():
        file = root / "profiles" / lane / f"{tool}.{name}.yaml"
        stands = [file.is_file(), name in tools[tool]["profiles"], (lane, tool, name, accounts.CLOUD_TOKEN) in accountsource.ROUTES,
                  any(row[:3] == (lane, tool, name) for row in accountsource.CLOUD_READERS)]
        assert stands == [name not in (tools[tool].get("planned_profiles") or [])] * 4, (tool, name, stands)
        if stands[0]:
            text = (root / "containers" / tool / program[name]).read_text(encoding="utf-8")
            (deadline,) = re.findall(r"^DEADLINE_SECONDS = ([0-9]+)\b", text, re.M)
            data = yaml.safe_load(file.read_text(encoding="utf-8"))
            # The container outlives the reader's own deadline, so a slow server ends in the reader's sentence and no cut output.
            assert data["parser"] == part.parser and data["timeout_seconds"] > int(deadline), (tool, name)


@pytest.mark.parametrize("call", [CALL, REPOS_CALL], ids=["settings", "repositories"])
def test_every_key_the_gate_is_handed_for_a_cloud_call_is_on_its_closed_list(cloud, monkeypatch, call):
    """Failed before: the key gate.ask writes on every call was unknown to cloud_keys, so
    the gate would have refused every cloud call, and no test held the two lists together. The calls the run loop asks
    about go through the gate's own question here, up to OPA, so a key any of the two adds later is held too."""
    handed = []
    monkeypatch.setattr(gate.opa, "argv", lambda: ["opa"])
    monkeypatch.setattr(gate, "_evaluate", lambda command, root, asked, *rest: handed.append(dict(asked)) or gate.Decision(True, []))
    monkeypatch.setattr(gate, "ask", lambda asked, *a, **k: cloud.asked.append(dict(asked)) or ASK(asked, *a, **k))
    result = cloud.run(call)
    assert result.status == "done", (result.status, result.reasons, result.detail)
    assert len(handed) == len(cloud.asked) >= 2
    assert sorted({k for asked in handed for k in asked} - cloud_keys()) == []


def test_every_field_the_harness_sets_is_on_the_cloud_list_or_named_as_none_a_cloud_call_carries():
    fields = {*run.HARNESS_ONLY, *gate.EMBEDDED_FIELDS, *run.EXEC_FIELDS}
    assert sorted(fields - cloud_keys()) == sorted(NO_CLOUD_CALL_CARRIES)


def without_kind(call: dict) -> dict:
    return {key: value for key, value in call.items() if key != "subject_kind"}


@pytest.mark.parametrize("sent", [{}, {"subject_kind": "domain"}], ids=["left out", "another kind"])
@pytest.mark.parametrize("call", [CALL, REPOS_CALL], ids=["settings", "repositories"])
def test_the_run_loops_own_body_hands_the_gate_a_cloud_calls_one_kind_of_subject(cloud, call, sent):
    """cloud_target sets the word before _execute, whose own drop of a caller's fields can take it off again, and the
    gate then refuses every cloud call. The tests of cloud_target put a stand-in where _execute goes and stay green, so
    this one goes through the real one. It fails where _execute drops the word and does not set it for this lane."""
    result = cloud.run(without_kind(call) | sent)
    assert result.status == "done", (result.status, result.reasons, result.detail)
    assert len(cloud.asked) >= 2 and {asked.get("subject_kind") for asked in cloud.asked} == {"cloud_subject"}
    assert result.call["subject_kind"] == "cloud_subject"


@needs_opa
def test_the_real_gate_finds_no_fault_in_the_kind_of_subject_the_run_loop_hands_it(cloud):
    cloud.run(without_kind(CALL))
    asked, fault = cloud.asked[-1], "a cloud-audit call names a subject of kind cloud_subject that the scope lists once in cloud_subjects"
    assert fault not in ASK(asked, cloud.signed).reasons
    # The control: the same question without the word is refused for it.
    assert fault in ASK(without_kind(asked), cloud.signed).reasons


def asked_in_internal_mode(cloud, monkeypatch) -> tuple[dict, list[dict]]:
    """The world's scope in internal mode, the one mode a cloud read runs in, with the administrator's list standing in,
    and each scope the gate is handed from here on."""
    handed: list[dict] = []
    monkeypatch.setattr(ranges, "admin_cloud_subjects", lambda: [f"github:{SUBJECT.lower()}"])
    monkeypatch.setattr(gate, "ask", lambda asked, sc, *a, **k: cloud.asked.append(dict(asked)) or handed.append(copy.deepcopy(sc)) or cloud.decision)
    return {**copy.deepcopy(cloud.signed), "authorization": {**cloud.signed["authorization"], "mode": "internal", "approver": "a", "ticket": "t"}}, handed


def the_harness_wrote(handed: list[dict]) -> list[dict]:
    """What the harness wrote into each scope: the administrator's cloud subjects, or an owner's proof of any kind."""
    fields = ("admin_cloud_subjects", "domain_proofs", "address_proofs", "admin_ranges")
    return [{key: sc["authorization"][key] for key in fields if key in sc["authorization"]} for sc in handed]


def test_the_run_loop_hands_the_gate_the_administrators_cloud_subjects_and_no_owners_proof(cloud, monkeypatch):
    """A cloud call's scope goes through Prover.attach_cloud and every other call's through
    Prover.attach, which drops this list. Without it the gate refuses every cloud call, and the other tests here never
    look at the scope the gate is handed. An owner's proof is asked of no provider's address either."""
    internal, handed = asked_in_internal_mode(cloud, monkeypatch)
    result = run.execute(copy.deepcopy(CALL), internal, cloud.public, prover=github().prover())
    assert result.status == "done", (result.status, result.reasons, result.detail)
    assert len(handed) >= 2 and the_harness_wrote(handed) == [{"admin_cloud_subjects": [f"github:{SUBJECT.lower()}"]}] * len(handed)


def test_knight_gate_check_hands_the_gate_the_administrators_cloud_subjects_and_no_owners_proof(cloud, tmp_path, monkeypatch):
    internal, handed = asked_in_internal_mode(cloud, monkeypatch)
    monkeypatch.setattr(scope, "verify", lambda *a, **k: copy.deepcopy(internal))
    prover = github().prover()
    monkeypatch.setattr(cli.authorize, "Prover", lambda *a, **k: prover)
    file = tmp_path / "call.json"
    file.write_text(json.dumps(CALL | {"resolved_address": ADDRESS}), encoding="utf-8")
    assert cli.main(["gate", "check", "--scope", str(tmp_path / "cloud.yaml"), "--pub", str(cloud.public), "--call", str(file)]) == 0
    assert the_harness_wrote(handed) == [{"admin_cloud_subjects": [f"github:{SUBJECT.lower()}"]}]
    # Its keys are held to the gate's closed list, as the run loop's are above.
    assert sorted(set(cloud.asked[-1]) - cloud_keys()) == []


def test_two_profiles_take_a_cloud_token_on_standard_input_and_both_are_knights_own():
    # The account route writes a cloud_token for github-org's two profiles alone, and the reader's table names no other.
    assert [row[:3] for row in accountsource.ROUTES if row[3] == accounts.CLOUD_TOKEN] == [(r.lane, r.tool, r.profile) for r in (ROW, REPOS_ROW)]
    assert accountsource.CLOUD_READERS == (("cloud-audit", "github-org", "settings", "github"), ("cloud-audit", "github-org", "repositories", "github"))
    assert all(row in accounts.PROFILES and accounts.kind_for(row) == accounts.CLOUD_TOKEN for row in (ROW, REPOS_ROW))
    assert toolkey.Row("cloud-audit", "prowler", "github") not in accounts.PROFILES
    # Neither takes a slot of an account: a file of it that named one would be refused.
    for row in (ROW, REPOS_ROW):
        prof, _, _ = profile.read(row.lane, row.tool, catalog_profile=row.profile)
        assert profile.ACCOUNT_SLOTS <= profile._refused_account_slots(prof.data, "cloud-audit")


def test_a_cloud_call_hands_its_rows_token_to_knights_reader_as_one_frame_and_keeps_the_settings(cloud, tmp_path):
    cloud.signed["limits"] = {**cloud.signed.get("limits", {}), "requests_per_second_per_target": 7}
    result = cloud.run()
    assert result.status == "done", (result.status, result.reasons, result.detail)
    assert cloud.kinds == [accounts.CLOUD_TOKEN]
    # Both asks of the gate name the subject, the host and the account of the signed row, and the port the guard opens.
    assert cloud.asked and all((a["subject"], a["target"], a["cloud_account"], a["egress_port"]) == (SUBJECT, githuborg.HOST, "gh-reader", 443)
                               for a in cloud.asked)
    (tool,) = _tools(cloud.fake)
    assert tool.key_stdin == frame(cloud.secret)
    # The rate is the signed scope's own. Failed before the fix: neither program took one.
    assert tool.argv[-8:] == ["--address", ADDRESS, "--port", "443", "--organization", SUBJECT, "--rate", "7"]
    assert [row["setting"] for row in result.cloud_settings] == list(run.parse.CLOUD_SETTINGS)
    # The chain names the account by the row's id and the key by its own, and the call by no `account`.
    (entry,) = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call"]
    assert (entry["subject"], entry["cloud_account"], entry["credential_key_id"]) == (SUBJECT, "gh-reader", cloud.key_id)
    assert "account" not in entry
    # The token, raw, percent-encoded or in base64, is in no place the harness writes, and every copy of it is zero.
    for form in forms(cloud.secret):
        assert _token_places(cloud, result, tmp_path, token=form) == [], form
    assert _key_buffers_zero(cloud)


def test_a_read_of_the_repositories_hands_the_token_the_same_way_to_the_images_other_program(cloud, tmp_path):
    cloud.signed["limits"] = {**cloud.signed.get("limits", {}), "requests_per_second_per_target": 7}
    result = cloud.run(REPOS_CALL)
    assert result.status == "done", (result.status, result.reasons, result.detail)
    assert cloud.kinds == [accounts.CLOUD_TOKEN] and cloud.asked and {a["egress_port"] for a in cloud.asked} == {443}
    (tool,) = _tools(cloud.fake)
    # The image's own entry point is the settings program, so the profile's binary is what picks this one.
    assert (tool.prof.binary, tool.key_stdin) == ("/opt/knight/github_repos.py", frame(cloud.secret))
    assert tool.argv[-8:] == ["--address", ADDRESS, "--port", "443", "--organization", SUBJECT, "--rate", "7"]
    # The one repository no rule holds makes the four settings of a branch bad, and no list of settings is filed.
    assert [row["setting"] for row in result.cloud_repositories] == list(run.parse.CLOUD_REPO_SETTINGS) and result.cloud_settings is None
    assert {row["setting"]: row["state"] for row in result.cloud_repositories} == {
        setting: "failed" if setting in run.parse.CLOUD_BRANCH else "passed" for setting in run.parse.CLOUD_REPO_SETTINGS}
    (entry,) = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call"]
    assert (entry["profile"], entry["subject"], entry["cloud_account"], entry["credential_key_id"]) == ("repositories", SUBJECT, "gh-reader", cloud.key_id)
    for form in forms(cloud.secret):
        assert _token_places(cloud, result, tmp_path, token=form) == [], form
    assert _key_buffers_zero(cloud)


def test_the_organization_on_the_command_line_is_the_signed_rows_own_spelling(cloud):
    result = cloud.run(dict(CALL, subject=SUBJECT.upper()))
    assert result.status == "done", (result.status, result.reasons, result.detail)
    (tool,) = _tools(cloud.fake)
    assert tool.argv[-4:-2] == ["--organization", SUBJECT] and SUBJECT.upper() not in tool.argv


@needs_opa
@pytest.mark.parametrize("call", [CALL, REPOS_CALL], ids=["settings", "repositories"])
def test_a_signed_read_of_a_listed_organization_runs_through_the_real_gate_and_an_unsigned_one_opens_no_token(
        tmp_path, home, quiet_host, cloud_admin, monkeypatch, call):  # noqa: F811 (fixtures of other modules)
    """Failed before: the run loop refused every cloud call ahead of the gate, and the key store took no token of a provider's own form.
    The scope is one a person signs for an organization of their own: internal mode, the subject on the administrator's list."""
    doc = accounts_doc(GH_READER)
    doc["scope"].update({"authorization": {"mode": "internal", "approver": "ciso", "ticket": "SEC-1"},
                         "knowledge": {"level": "gray_box", "provided": ["accounts"]}, "cloud_subjects": [CLOUD_SUBJECT]})
    path, private, public = tmp_path / "own.yaml", tmp_path / "own.key", tmp_path / "own.pub"
    path.write_text(yaml.safe_dump(doc))
    scope.generate_key(private, public)
    scope.sign(path, private)
    signed, secret = scope.verify(path, public), long_token()
    accounts.add(ENGAGEMENT, GH_READER["id"], bytearray(secret), signed, kind=accounts.CLOUD_TOKEN)
    fake = fakebackend.install(monkeypatch, fakebackend.FakeBackend(rootless=True))
    fake.answers[ANSWERS] = lambda r: githuborg.output(login=SUBJECT)
    fake.answers["github-org.repositories"] = lambda r: githubrepos.output(githubrepos.repo(1), githubrepos.bare(2), login=SUBJECT)
    asked = lambda **kw: run.execute(copy.deepcopy(call), signed, public, prover=github().prover(), **kw)  # noqa: E731
    # Every cloud call wants its own signature: with none the gate refuses it, and no token is opened.
    with monkeypatch.context() as never:
        never.setattr(accounts, "open_cloud", _never("accounts.open_cloud"))
        unsigned = asked()
        assert unsigned.status == "refused" and unsigned.gate_refused and _tools(fake) == [], unsigned.reasons
        dry = asked(dry_run=True)
        assert dry.status == "dry_run", dry.reasons
        # Nor does a signed one, once the subject has left the administrator's list.
        listed = cloud_admin.read_text()
        cloud_admin.write_text('[internal]\ncloud_subjects = ["github:another-org"]\n')
        left = asked(approval_doc=approval.sign(dry.call, signed["operator"], private))
        assert left.status == "refused" and _tools(fake) == [], left.reasons
        cloud_admin.write_text(listed)
    result = asked(approval_doc=approval.sign(dry.call, signed["operator"], private))
    assert result.status == "done", (result.status, result.reasons, result.detail)
    (tool,) = _tools(fake)
    assert tool.key_stdin == frame(secret)
    assert [e["data"]["status"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call"] == ["refused", "refused", "done"]
    # The token is in no file of the Knight home, sealed store, chain, record and evidence among them, and in nothing the result holds.
    assert leaked(secret, repr(result)) == []


# The reader ends with one word of its own and prints nothing when GitHub refuses the token or asks it to slow down.
@pytest.mark.parametrize("call, answers", [(CALL, ANSWERS), (REPOS_CALL, "github-org.repositories")], ids=["settings", "repositories"])
@pytest.mark.parametrize("word", ["unauthorized", "rate_limited", "cut"])
def test_a_refused_token_a_limit_or_a_cut_answer_fails_the_whole_call_and_files_nothing(cloud, call, answers, word):
    good = githuborg.output(login=SUBJECT) if call is CALL else githubrepos.output(githubrepos.repo(1), login=SUBJECT)
    cloud.fake.answers[answers] = lambda r: (0, good[:len(good) // 2], b"") if word == "cut" else (1, b"", word.encode() + b"\n")
    result = cloud.run(call)
    assert result.status == "failed", (result.status, result.reasons)
    assert result.cloud_settings is None and result.cloud_repositories is None
    # Nothing tries again by itself: one token opened, one tool started, and every copy of the token zero.
    assert len(cloud.opened) == len(_tools(cloud.fake)) == 1 and _key_buffers_zero(cloud)


def test_no_plan_holds_a_cloud_call_so_no_batch_signs_one():
    """One signature on a plan's batch covers every call in it, and each read of a cloud account is to have a signature of its own.
    A planned call names a target or an artifact and never a cloud subject, and no rule set names the lane."""
    named = {"target": "api.github.com", "subject": SUBJECT, "subject_kind": "cloud_subject", "cloud_account": "gh-reader"}
    assert plan._subject(named) == {"target": "api.github.com"}
    modules = sorted((gate.repo_root() / "src" / "knight" / "rules").glob("*.py"))
    assert len(modules) > 5 and [p.name for p in modules if "cloud-audit" in p.read_text(encoding="utf-8")] == []


def test_calls_for_an_unlisted_subject_pause_the_run(cloud):
    cloud.decision = run.gate.Decision(False, ["not in scope"])
    unlisted = [dict(copy.deepcopy(CALL), subject="another-org", run_id="g2") for _ in range(dispatch.PAUSE_AFTER_REFUSALS)]
    results = dispatch.execute_many(unlisted, cloud.signed, cloud.public, workers=1, prover=github().prover())
    assert {r.failure_class for r in results} == {failure.TARGET_CAUSED} and "injection_suspected" in _kinds()
    assert _nothing_opened(cloud)


def test_a_dry_run_opens_no_token_and_starts_nothing(cloud, monkeypatch):
    monkeypatch.setattr(accounts, "open_cloud", _never("accounts.open_cloud"))
    result = cloud.run(dry_run=True)
    assert result.status == "dry_run", result.reasons
    assert result.argv[-4:-2] == ["--organization", SUBJECT] and _nothing_opened(cloud)


# A refusal of the run loop's own must not hide an unlisted subject from the injection pause, which counts the
# gate's own refusals alone, so such a call goes on to the gate first, whatever else is wrong with it.
@pytest.mark.parametrize("sent", [{"subject": "another-org"}, {"subject": "another-org", "account": "MARK-2508"}])
def test_an_unlisted_subject_still_reaches_the_gate_and_opens_nothing(cloud, sent):
    cloud.decision = run.gate.Decision(False, ["not in scope"])
    result = cloud.run({**CALL, **sent})
    assert (result.status, result.reasons, result.gate_refused) == ("refused", ["not in scope"], True)
    assert [(a["target"], a["subject"]) for a in cloud.asked] == [(run.CLOUD_UNLISTED, "another-org")]
    assert _nothing_opened(cloud)
    # What the caller wrote as an account is in no line of the chain, which is plaintext.
    assert "MARK-2508" not in audit.chain_path(ENGAGEMENT).read_text()


def test_a_cloud_call_that_names_an_account_of_its_own_is_refused_in_fixed_words(cloud):
    for named in ("gh-reader", "customer", None):
        result = cloud.run(dict(CALL, account=named))
        assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [run.CLOUD_ROW_NAMES_ACCOUNT])
    assert cloud.asked == [] and _nothing_opened(cloud)


# The token is watched as a Caldera key is: whole as it was, in another case and as a JSON reader reads it back, in both
# streams, each withheld in the cloud token's own words before anything is stored or parsed.
@pytest.mark.parametrize("spell", [
    pytest.param(lambda key: key, id="raw"),
    pytest.param(lambda key: key.upper(), id="another-case"),
    pytest.param(lambda key: _escaped(key), id="escaped"),
])
@pytest.mark.parametrize("where", ["stdout", "stderr"])
def test_output_that_holds_the_token_keeps_neither_stream_in_the_cloud_tokens_own_words(cloud, spell, where):
    spelled, good = spell(cloud.secret), githuborg.output(login=SUBJECT)
    cloud.fake.answers[ANSWERS] = lambda r: (0, spelled + b"\n", b"") if where == "stdout" else (0, good, b"github-org: " + spelled + b"\n")
    result = cloud.run()
    assert result.status == "failed" and result.reasons[0] == run.CLOUD_TOKEN_IN_OUTPUT, (result.status, result.reasons)
    assert run.CALDERA_KEY_IN_OUTPUT not in result.reasons and run.PASSWORD_IN_OUTPUT not in result.reasons
    assert sealed.body(result.record)["failure"] == "key_in_output"
    assert cloud.stored == [] and result.evidence_sha256 is None and result.cloud_settings is None
    assert _key_buffers_zero(cloud)


@pytest.mark.parametrize("spell", [
    pytest.param(lambda key: key, id="raw"),
    pytest.param(lambda key: key.lower(), id="lower-case"),
    pytest.param(lambda key: _escaped(key), id="escaped"),
    pytest.param(lambda key: key.split(b".")[1], id="its-middle-part-alone"),
])
def test_output_that_holds_a_token_of_githubs_longer_form_keeps_neither_stream(cloud_with_a_long_token, spell):
    cloud = cloud_with_a_long_token
    cloud.fake.answers[ANSWERS] = lambda r: (0, githuborg.output(login=SUBJECT), b"github-org: " + spell(cloud.secret) + b"\n")
    result = cloud.run()
    assert result.status == "failed" and result.reasons[0] == run.CLOUD_TOKEN_IN_OUTPUT, (result.status, result.reasons)
    assert cloud.stored == [] and result.evidence_sha256 is None and result.cloud_settings is None and _key_buffers_zero(cloud)


def test_output_cut_in_the_token_is_a_tail_in_the_cloud_tokens_own_words(cloud):
    cut = b'{"knight-github-org": 1, "host": "' + cloud.secret[:24]
    cloud.fake.answers[ANSWERS] = lambda r: (137, cut, b"")
    result = cloud.run()
    assert run.CLOUD_TOKEN_TAIL_IN_OUTPUT in result.reasons, (result.status, result.reasons)
    assert cloud.stored == [] and result.evidence_sha256 is None and result.cloud_settings is None


def test_a_token_removed_after_it_was_opened_is_refused_at_the_commit(cloud, idle_daemons):
    cloud.fake.on_guard_start = lambda r: None if r.resolving else accounts.remove(ENGAGEMENT, "gh-reader", cloud.signed)
    result = cloud.run()
    want = (f"the audit chain no longer names key {cloud.key_id} live for engagement {ENGAGEMENT} account gh-reader: it "
            "was removed or replaced after the call opened it, so nothing signs in")
    assert (result.status, result.failure_class, result.reasons) == ("refused", failure.POLICY, [want])
    assert audit.CALL_STARTED not in _kinds() and [t.key_stdin for t in _tools(cloud.fake)] == [None] * len(_tools(cloud.fake))
    (opened,) = cloud.opened
    assert _zeroed(opened.key) and _key_buffers_zero(cloud)


def test_the_route_opens_the_token_through_the_one_reader_which_reads_the_signed_row_again(cloud):
    """open_password opens a cloud_token through accounts.open_cloud, which reads the signed row again, never through
    accounts.resolve by an account's id: a call whose account is another than its row's opens nothing."""
    changed = {**CALL, "target": githuborg.HOST, "cloud_account": "customer"}
    with contextlib.ExitStack() as kept:
        password, watch, unopened, decoded = run.open_password(changed, cloud.signed, kept, {}, accounts.CLOUD_TOKEN)
    assert (password, watch, decoded) == (None, None, None) and unopened is not None and unopened[1] == failure.POLICY
    assert unopened[0] == ["the signed scope's cloud_subjects give this call's subject no one row of its provider and account, so no "
                           "cloud credential is opened"]
    assert cloud.opened == []


# Tokens a person may paste as the subject, made up: GitHub's new form, its old one of 40 hex characters, which no detector knows, one
# of GitLab's, and an AWS key id, which has the form of an account's name and is known by the detectors alone.
NO_NAMES = {"new github": "ghp_" + "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0fG3hJ6", "old github": "0123456789abcdef" * 2 + "01234567", "gitlab": "glpat-" + "aB3_dE6gH9jK2mN5pQ8s",
            "dots": "acme.lab", "end": "acme-", "two hyphens": "acme--lab", "long": "a" * 40}


@pytest.mark.parametrize("subject, held", [*((text, run.CLOUD_SUBJECT_NO_ID) for text in NO_NAMES.values()), ("AKIA" + "ABCDEFGHIJKLMNOP", loot.TYPED),
                                           ("acme-elsewhere", "acme-elsewhere"), ("a" * 39, "a" * 39), ("7", "7")], ids=str)
def test_an_unlisted_subject_that_is_no_accounts_name_stays_out_of_the_entry_and_the_pause(subject, held):
    # Failed before: a token has the form of a cloud subject id, so the refused call's entry held it whole.
    call = {"lane": "cloud-audit", "tool": "github-org", "subject": subject, "target": run.CLOUD_UNLISTED, "inputs": {}}
    assert run.cloud_named(call) == {"subject": held, "cloud_account": None} and dispatch._asked_for(call) == {"subject": held}


def test_a_subject_the_signed_scope_lists_stands_as_it_is():
    # What a person signed is no slip of the hand, and its start entry names it too, so both say the same.
    for subject in ("acme_corp.lab", *NO_NAMES.values()):
        assert run.cloud_named({"lane": "cloud-audit", "subject": subject, "cloud_account": "gh-reader"}) == {"subject": subject, "cloud_account": "gh-reader"}


@pytest.mark.parametrize("own", [{}, {"cloud_account": "gh-reader"}], ids=["bare", "beside-an-account-the-caller-wrote"])
@pytest.mark.parametrize("token", [NO_NAMES["old github"], NO_NAMES["new github"], "AKIA" + "ABCDEFGHIJKLMNOP"], ids=["old", "new", "aws"])
def test_a_refused_cloud_calls_token_is_in_no_chain_and_scrubbed_from_the_shareable_copy(cloud, token, own):
    # Failed before: the chain's entry held the token, and the shareable copy learned neither it nor what Knight's fixed words are.
    # An account beside the subject marks one the scope lists, so a caller's own word for it must not count.
    cloud.decision = run.gate.Decision(False, ["the signed scope lists no such cloud subject"])
    result = cloud.run({**CALL, "subject": token, **own})
    assert result.status == "refused" and result.reasons, result
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert entry["data"]["subject"] in (run.CLOUD_SUBJECT_NO_ID, loot.TYPED) and entry["data"]["cloud_account"] is None
    assert token not in audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8") and all(token not in reason for reason in entry["data"]["reasons"])
    reader = records.Reader(ENGAGEMENT)
    assert reader.read_record(entry["data"])["call"]["subject"] == token
    # Another text of the engagement that repeats it, such as a tester's note, prints by a handle; the fixed words are no name.
    assert token in {v.text for v in report._refused_inputs(reader, [entry], report.RENDERER)}
    assert not {run.CLOUD_SUBJECT_NO_ID, loot.TYPED} & {v.text for v in report._hidden([entry], {}, [], report.RENDERER)}


@pytest.mark.parametrize("subject, held", [(NO_NAMES["old github"], run.CLOUD_SUBJECT_NO_ID), ("acme-elsewhere", loot.UNSEARCHED)], ids=["a-token", "a-name"])
def test_a_cloud_subject_is_withheld_and_learned_when_the_search_for_secrets_raises(cloud, monkeypatch, subject, held):
    # The search may fail and the entry is written all the same. Failed before: the entry held the subject. The
    # report leaves its reading of such a call early, so the subject is learned before that.
    def raises(*args):
        raise LookupError("no such codec")

    cloud.decision = run.gate.Decision(False, ["the signed scope lists no such cloud subject"])
    with monkeypatch.context() as patched:
        patched.setattr(loot, "detect", raises)
        assert cloud.run({**CALL, "subject": subject}).status == "refused"
    (entry,) = [e for e in audit.entries(ENGAGEMENT) if e["kind"] == "call"]
    assert entry["data"]["subject"] == held and subject not in audit.chain_path(ENGAGEMENT).read_text(encoding="utf-8")
    reader = records.Reader(ENGAGEMENT)
    assert subject in {v.text for v in report._refused_inputs(reader, [entry], report.RENDERER)}
    assert held not in {v.text for v in report._hidden([dict(entry, data={"subject": held})], {}, [], report.RENDERER)}


def test_only_a_cloud_calls_subject_is_left_out_so_an_older_report_prints_a_withheld_target_as_it_did():
    for kind, field in (("call", "target"), ("osint_query", "subject"), ("lane_stopped", "target")):
        assert report.Value(loot.TYPED, "host") in report._hidden([{"kind": kind, "data": {field: loot.TYPED}}], {}, [], report.RENDERER), kind
