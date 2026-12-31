"""The playwright workflow profile, the account and the
call's key through the key feed, the recording relay in its workflow mode, and a workflow kind in the change log.

The signed-in workflow map signs in as one lab test account of the signed scope. Its tool takes two standard input
frames, the account's `<user name>:<password>` and then the call's key, 32 random bytes the harness makes for the call
alone (run.workflow_key) and feeds the call's relay too, as that relay's one frame (relaycall.Launch.key), so the
browser's record and the relay's capture key their digests alike. No argument, environment variable, record or chain
entry holds the key. Each test here failed before this commit: there was no playwright.workflow profile, no
accounts.WORKFLOW_ROW, no profile.behind_relay, no workflow mode in relaycall (relay_args named no mode, ever), no
run.workflow_key or run.stdin_frames, no workflow change kind, and check_relay refused any key beside a relay.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import dataclasses
import json
import os
import sys
import types
from pathlib import Path
from typing import Any

import pytest
import yaml

import sealed
from knight import accounts, audit, broker, changelog, container, findings, graph, parse, profile, relaycall, report, run, toolkey
from test_report import NOTES, change_rows
from test_run import home  # noqa: F401 (a fixture)
from test_run_signin import ACCOUNT_SIGNIN, CUSTOMER, ENGAGEMENT, make_world, signed_scope

ROOT = Path(__file__).resolve().parents[1]
KEY = bytes(range(32))
# The harness's own feed, taken before the sign-in tests' world stands in for it.
REAL_KEY_FEED = container.key_feed
# The shop's sign-in takes a form and gives a cookie session, the one kind the workflow browser takes.
SHOP_SIGNIN = dict(ACCOUNT_SIGNIN, kind="form", session={"kind": "cookie", "name": "shop_session"})
SHOPPER = dict(CUSTOMER, signin=SHOP_SIGNIN)
STEPS = [{"type": "sign_in"}, {"type": "open", "path": "/shop/weak/cart"},
         {"type": "fill", "role": "textbox", "name": "Note", "value": "leave at the door"},
         {"type": "click", "role": "button", "name": "Pay"}]
MARKER = "knight-lab-order-confirmed"
WORKFLOW = {"engagement": ENGAGEMENT, "run_id": "w1", "lane": "web", "tool": "playwright", "profile": "workflow",
            "target": "juice-shop.lab.test", "account": "customer",
            "inputs": {"scheme": "http", "port": 3000, "steps": STEPS, "marker": MARKER}}


def workflow_profile() -> profile.Profile:
    return profile.load("web", "playwright", catalog_profile="workflow")


def browse_profile() -> profile.Profile:
    return profile.load("web", "playwright", catalog_profile="browse")


def workflow_spec(**over) -> relaycall.Spec:
    return relaycall.Spec(**{"address": "172.18.0.2", "port": 3000, "name": "juice-shop.lab.test", "markers": (),
                             "signin_path": "/rest/user/login", **over})


# --- The profile, its catalog row and its account row ------------------------------------------------------------


def test_the_profile_is_an_exploit_class_browser_that_takes_two_frames_on_standard_input_and_needs_a_marker():
    prof = workflow_profile()
    data = prof.data
    assert (data["id"], data["class"], data["build"], data["binary"], data["parser"]) == \
        ("playwright.workflow", "exploit", "browser-signin", "/opt/knight/workflow.py", "workflow_v1")
    assert (prof.credential_delivery, data["reads_key_once"]) == ("stdin", True)
    # http alone: the relay ends no TLS (run.RELAY_HTTPS), and the browser takes --scheme http alone.
    assert data["inputs"]["scheme"]["values"] == ["http"] and list(data["argv_by_profile"]) == ["http"]
    assert data["inputs"]["steps"] == {"type": "workflow_steps"} and data["inputs"]["marker"] == {"type": "marker"}
    argv = data["argv_by_profile"]["http"]
    # Every account slot is the harness's, and no argument names a key.
    assert [a for a in argv if a.startswith("{account.")] == [
        "{account.kind}", "{account.path}", "{account.check_path}", "{account.username_field}", "{account.pass_field}",
        "{account.session_kind}", "{account.session_name}"]
    # The words are the ones containers/browser-signin/workflow.py requires, each once.
    assert [a for a in argv if a.startswith("--")] == [
        "--address", "--host", "--port", "--scheme", "--timeout", "--steps", "--signin-kind", "--signin-path", "--check-path",
        "--username-field", "--password-field", "--session-kind", "--session-name", "--marker"]
    assert not [a for a in argv if "key" in a.lower() and a != "--signin-kind"]
    assert profile.workflow_mode(prof) and profile.behind_relay(prof) and not profile.maps_pages(prof)
    assert not profile.workflow_mode(browse_profile()) and not profile.behind_relay(browse_profile())
    assert profile.behind_relay(profile.load("web", "api-map", catalog_profile="browser"))


def test_the_catalog_names_the_profile_a_never_auto_browser_on_one_port():
    catalog = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))
    row = catalog["catalog"]["tools"]["playwright"]
    assert row["profiles"]["workflow"] == "exploit"
    assert "workflow" in row["single_port"] and "workflow" in row["browser_profiles"]
    assert sorted(row["profile_never_auto"]["workflow"]) == ["credential_use", "data_change"]


def test_the_account_row_is_one_account_with_no_owner_and_no_swap_check():
    assert accounts.WORKFLOW_ROW == toolkey.Row("web", "playwright", "workflow")
    assert accounts.WORKFLOW_ROW in accounts.PROFILES
    # Not a two-account row, so OWNER_NOT_SWAP keeps an owner off it, and not the swap's row, so run.access_check
    # does not hold it: it reads no other account's object.
    assert accounts.WORKFLOW_ROW not in accounts.TWO_ACCOUNTS and accounts.WORKFLOW_ROW != accounts.SWAP_ROW


def test_an_account_the_scope_does_not_list_is_refused_and_a_listed_one_fills_the_sign_in_slots():
    prof = workflow_profile()
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(prof, dict(copy.deepcopy(WORKFLOW), account="nobody"), 3000, {"accounts": [SHOPPER]})
    assert str(refused.value) == run.ACCOUNT_UNLISTED
    slots = run.account_slots(prof, copy.deepcopy(WORKFLOW), 3000, {"accounts": [SHOPPER]})
    assert (slots["account.kind"], slots["account.path"], slots["account.session_kind"]) == ("form", "/rest/user/login", "cookie")
    assert (slots["account.check_path"], slots["account.session_name"]) == ("/rest/user/whoami", "shop_session")
    # An owner account is refused on a one-account row.
    with pytest.raises(profile.ProfileError):
        run.account_slots(prof, dict(copy.deepcopy(WORKFLOW), owner_account="admin"), 3000, {"accounts": [SHOPPER]})


@pytest.mark.parametrize("session", [{"kind": "bearer", "name": "token"},
                                     {"kind": "bearer", "name": "token", "send": "cookie", "cookie_name": "token"}],
                         ids=["bearer", "a-cookie-the-tool-writes"])
def test_a_session_a_browser_does_not_carry_is_refused_before_a_password_is_opened(session):
    entry = dict(SHOPPER, signin=dict(SHOP_SIGNIN, session=session))
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(workflow_profile(), copy.deepcopy(WORKFLOW), 3000, {"accounts": [entry]})
    assert str(refused.value) == run.WORKFLOW_NOT_COOKIE


@pytest.mark.parametrize("target", ["shop.example.test", "Shop.Example.Test.", "juice-shop.lab.test.example.test", "notlab.test"])
def test_a_workflow_map_off_the_lab_is_refused_before_a_password_is_opened(target):
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(workflow_profile(), dict(copy.deepcopy(WORKFLOW), target=target), 3000,
                          {"accounts": [dict(SHOPPER, target=target)]})
    assert str(refused.value) == run.WORKFLOW_OFF_LAB
    # Folded as scope matching folds it, a lab target written another way still passes.
    run.workflow_step({"target": "Juice-Shop.lab.test."}, SHOP_SIGNIN["session"])


SECRET = b"lab:canary%41-0123456789abcdef"  # a colon in it: the frame is cut at its first


@pytest.mark.parametrize("step", [
    {"type": "fill", "role": "textbox", "name": "Note", "value": f"x {SECRET.decode()} x"},
    {"type": "fill", "role": "textbox", "name": SECRET.decode(), "value": "x"},
    {"type": "click", "role": "button", "name": SECRET.decode()},
    {"type": "open", "path": f"/x?p={SECRET.decode()}"},
    {"type": "open", "path": "/x?p=" + "".join(f"%{b:02x}" for b in SECRET)},
], ids=["fill-value", "fill-name", "click-name", "open-path", "open-path-encoded"])
def test_a_step_that_holds_the_accounts_own_password_is_refused_and_never_repeated(monkeypatch, step):
    password = broker.Credential("0123456789abcdef", bytearray(b"customer@example.test:" + SECRET))
    monkeypatch.setattr(run, "open_password", lambda *a: (password, None, None, None))
    # As if an account call had shown the password, which the tests of the count below ask for real.
    monkeypatch.setattr(accounts, "unshown", lambda *a: None)
    call = dict(copy.deepcopy(WORKFLOW), inputs=dict(WORKFLOW["inputs"], steps=[*STEPS[:2], step]))
    with contextlib.ExitStack() as kept:
        *_, unopened, _decoded = run.open_passwords(call, {}, kept, {})
    assert unopened == ([run.WORKFLOW_STEP_PASSWORD], run.failure.POLICY)
    assert SECRET.decode() not in run.WORKFLOW_STEP_PASSWORD
    # The frame itself is untouched, for `kept` to zero.
    assert bytes(password.key).endswith(SECRET)


def test_a_marker_that_is_the_accounts_own_password_is_refused_before_it_is_kept_anywhere(monkeypatch):
    """Failed before: only the steps were searched, and a marker is in the command line, the chain and
    the plan."""
    password = broker.Credential("0123456789abcdef", bytearray(b"customer@example.test:" + SECRET))
    for marker, held in ((SECRET.decode(), True), (f"x{SECRET.decode()}x", True), ("knight-lab-order-confirmed", False)):
        call = dict(copy.deepcopy(WORKFLOW), inputs=dict(WORKFLOW["inputs"], marker=marker))
        assert run.step_holds_password(call, password) is held, marker
    assert "the marker" in run.WORKFLOW_STEP_PASSWORD


def test_a_step_that_holds_the_user_name_alone_or_no_step_list_opens_as_before(monkeypatch):
    password = broker.Credential("0123456789abcdef", bytearray(b"customer@example.test:" + SECRET))
    named = dict(copy.deepcopy(WORKFLOW), inputs=dict(WORKFLOW["inputs"], steps=[
        *STEPS[:2], {"type": "fill", "role": "textbox", "name": "Email", "value": "customer@example.test"}]))
    assert not run.step_holds_password(named, password)
    for inputs in ({}, None, {"steps": "[]"}, {"steps": [7, {"type": "sign_in"}]}):
        assert not run.step_holds_password({"inputs": inputs}, password)


# --- The variant: one signed list run twice, the second time less one step. Each test failed before it: there was
# no variant profile, account row, skip check or record field.

VARIANT = dict(WORKFLOW, run_id="v1", profile="variant", inputs=dict(WORKFLOW["inputs"], skip=3))


def variant_profile() -> profile.Profile:
    return profile.load("web", "playwright", catalog_profile="variant")


def test_the_variant_profile_is_the_maps_but_for_its_skip_its_parser_and_its_name():
    mapped, twice = workflow_profile().data, variant_profile().data
    moved = {key for key in mapped.keys() | twice.keys() if mapped.get(key) != twice.get(key)}
    assert moved == {"id", "catalog_profile", "inputs", "argv_by_profile", "parser", "estimate"}
    assert twice["inputs"] == {**mapped["inputs"], "skip": {"type": "int", "min": parse.FIRST_SKIP, "max": parse.MAX_WORKFLOW_STEPS - 1}}
    assert twice["argv_by_profile"]["http"] == [*mapped["argv_by_profile"]["http"], "--skip", "{inputs.skip}"]
    assert twice["parser"] == "workflow_variant_v1" and parse.RECORD_FIELD["workflow_variant_v1"] == "workflow_variants"
    assert profile.workflow_mode(variant_profile()) and accounts.VARIANT_ROW in accounts.PROFILES
    assert accounts.VARIANT_ROW not in accounts.TWO_ACCOUNTS
    catalog = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["playwright"]
    assert catalog["profiles"]["variant"] == "exploit" and catalog["profile_never_auto"]["variant"] == ["credential_use", "data_change"]


def test_a_variant_call_meets_the_maps_own_refusals_and_a_good_one_fills_its_slots():
    slots = run.account_slots(variant_profile(), copy.deepcopy(VARIANT), 3000, {"accounts": [SHOPPER]})
    assert slots["account.check_path"] == "/rest/user/whoami"
    bearer = dict(SHOPPER, signin=dict(SHOP_SIGNIN, session={"kind": "bearer", "name": "token"}))
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(variant_profile(), copy.deepcopy(VARIANT), 3000, {"accounts": [bearer]})
    assert str(refused.value) == run.WORKFLOW_NOT_COOKIE
    off = "shop.example.test"
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(variant_profile(), dict(copy.deepcopy(VARIANT), target=off), 3000, {"accounts": [dict(SHOPPER, target=off)]})
    assert str(refused.value) == run.WORKFLOW_OFF_LAB


@pytest.mark.parametrize("skip", [None, 1, 2, 4, 31, True, "3"])
def test_a_skip_that_names_no_step_of_the_calls_list_that_may_go_is_refused_before_a_password_is_opened(skip):
    inputs = {k: v for k, v in dict(VARIANT["inputs"], skip=skip).items() if v is not None}
    with pytest.raises(profile.ProfileError) as refused:
        run.account_slots(variant_profile(), dict(copy.deepcopy(VARIANT), inputs=inputs), 3000, {"accounts": [SHOPPER]})
    assert str(refused.value) == run.WORKFLOW_SKIP


def test_a_variants_change_entry_names_two_runs():
    entry, why = changelog.change(copy.deepcopy(VARIANT), _bound(), {}, variant_profile().as_called(VARIANT["inputs"])[1], 3000)
    assert why is None and (entry["kind"], entry["profile"]) == ("workflow", "variant")
    assert entry["workflow"] == {"steps": 4, "fills": [3], "runs": 2}


# --- The call's key ----------------------------------------------------------------------------------------------


def test_the_key_is_made_for_a_workflow_call_alone_and_zeroed_when_the_call_ends():
    with contextlib.ExitStack() as kept:
        assert run.workflow_key(browse_profile(), kept) is None
        key = run.workflow_key(workflow_profile(), kept)
        assert isinstance(key, bytearray) and len(key) == relaycall.KEY_BYTES == 32
        other = run.workflow_key(workflow_profile(), kept)
        assert other != key  # one key a call
    assert key == bytearray(32) and other == bytearray(32)


def test_the_tool_takes_the_account_frame_then_a_copy_of_the_key_each_zeroed_on_every_way_out():
    password = broker.Credential("0123456789abcdef", bytearray(b"customer@example.test:lab-canary-0123456789abcdef"))
    key = bytearray(KEY)
    with contextlib.ExitStack() as kept:
        frames = run.stdin_frames(password, None, key, kept)
        assert isinstance(frames, tuple) and frames[0] is password
        assert frames[1].key == bytearray(KEY) and frames[1].key is not key
        assert "withheld" in repr(frames[1]) and KEY.hex() not in repr(frames[1])
        copy_of_key = frames[1].key
    assert copy_of_key == bytearray(32)
    # The key's own buffer is the relay's, which relaycall.start zeroes; stdin_frames never touches it.
    assert key == bytearray(KEY)
    # Every other account call keeps its frames as before.
    owner = broker.Credential("fedcba9876543210", bytearray(b"admin@example.test:x"))
    with contextlib.ExitStack() as kept:
        assert run.stdin_frames(password, None, None, kept) is password
        assert run.stdin_frames(password, owner, None, kept) == (owner, password)


def test_the_key_feed_writes_the_account_frame_then_the_key_frame_as_the_browser_reads_them():
    password = broker.Credential("0123456789abcdef", bytearray(b"customer@example.test:lab-canary-0123456789abcdef"))
    with contextlib.ExitStack() as kept:
        frames = run.stdin_frames(password, None, bytearray(KEY), kept)
        read, write = os.pipe()
        with os.fdopen(write, "wb", buffering=0) as pipe:
            container.key_feed(frames)(pipe, None)
        with os.fdopen(read, "rb") as got:
            data = got.read()
    account = b"customer@example.test:lab-canary-0123456789abcdef"
    assert data == len(account).to_bytes(4, "big") + account + (32).to_bytes(4, "big") + KEY
    assert frames[1].key == bytearray(32) and password.key == bytearray(len(account))


# --- The relay's workflow mode -----------------------------------------------------------------------------------


def test_a_workflow_spec_names_the_mode_its_sign_in_path_and_no_marker():
    spec = workflow_spec()
    assert spec.workflow and spec.mode == "pass_credentials" == relaycall.WORKFLOW_MODE
    words = relaycall.relay_args(spec)
    assert words[-4:] == ["--pass-credentials", "--workflow", "--signin-path", "/rest/user/login"]
    assert "--marker" not in words
    # A read-only spec still names no mode.
    plain = relaycall.Spec("172.18.0.2", 3000, "juice-shop.lab.test", run.API_MAP_MARKERS)
    assert not plain.workflow and plain.mode == "read_only"
    assert not {"--pass-credentials", "--workflow", "--signin-path"} & set(relaycall.relay_args(plain))


@pytest.mark.parametrize("over, match", [
    ({"markers": ("knight-fake-0123456789",)}, "takes no marker"),
    ({"signin_path": "rest/user/login"}, "sign-in path"),
    ({"signin_path": "/rest/user/login?next=/"}, "sign-in path"),
    ({"signin_path": "/" + "a" * 256}, "sign-in path"),
])
def test_a_workflow_spec_out_of_its_rules_is_refused(over, match):
    with pytest.raises(relaycall.RelayError, match=match):
        workflow_spec(**over)


def test_the_signin_path_rule_is_the_relays_own():
    import importlib.util

    spec = importlib.util.spec_from_file_location("relay_for_rules", ROOT / "sandbox/proxy" / "relay.py")
    relay = importlib.util.module_from_spec(spec)
    # A __pycache__ in a build folder refuses its image, so loading the relay's file writes none.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(relay)
    finally:
        sys.dont_write_bytecode = before
    assert relaycall.SIGNIN_PATH.pattern == relay.SIGNIN_PATH.pattern
    assert relaycall.SIGNIN_PATH_MAX == relay.SIGNIN_PATH_MAX and relaycall.KEY_BYTES == relay.KEY_BYTES
    assert relaycall.WORKFLOW_MODE == relay.MODES[1]


def test_a_launch_holds_the_key_exactly_for_a_workflow_spec_and_never_shows_it():
    launch = relaycall.Launch(workflow_spec(), "knight-proxy:0123456789abcdef", bytearray(KEY))
    assert KEY.hex() not in repr(launch) and repr(list(KEY)) not in repr(launch)
    with pytest.raises(relaycall.RelayError):
        relaycall.Launch(workflow_spec(), "knight-proxy:0123456789abcdef")
    with pytest.raises(relaycall.RelayError):
        relaycall.Launch(relaycall.Spec("172.18.0.2", 3000, "juice-shop.lab.test", run.API_MAP_MARKERS), "img", bytearray(KEY))
    with pytest.raises(relaycall.RelayError):
        relaycall.Launch(workflow_spec(), "img", bytearray(KEY[:16]))
    with pytest.raises(relaycall.RelayError):
        relaycall.Launch(workflow_spec(), "img", bytes(KEY))  # type: ignore[arg-type]


def test_the_relays_key_frame_is_written_once_and_the_key_zeroed():
    read, write = os.pipe()
    stdin = os.fdopen(write, "wb", buffering=0)
    handle = types.SimpleNamespace(_proc=types.SimpleNamespace(stdin=stdin), name="call-relay", _finish=lambda seconds: None)
    key = bytearray(KEY)
    relaycall._write_key(handle, key, "the relay for juice-shop.lab.test")
    stdin.close()
    with os.fdopen(read, "rb") as got:
        assert got.read() == (32).to_bytes(4, "big") + KEY
    assert key == bytearray(32)


def test_a_relay_whose_pipe_refuses_the_key_is_killed_and_the_key_still_zeroed():
    read, write = os.pipe()
    os.close(read)
    stdin = os.fdopen(write, "wb", buffering=0)
    finished = []
    handle = types.SimpleNamespace(_proc=types.SimpleNamespace(stdin=stdin), name="call-relay",
                                   _finish=lambda seconds: finished.append(seconds))
    key = bytearray(KEY)
    with pytest.raises(relaycall.RelayError, match="did not take the call's key"):
        relaycall._write_key(handle, key, "the relay for juice-shop.lab.test")
    assert finished == [0] and key == bytearray(32)
    stdin.close()


def test_a_workflow_relay_is_ready_only_in_the_mode_it_was_launched_for():
    # Each event below is the one its launch asked for but for one value, so what refuses it is that value's own check (with a
    # key left out of all of them, no other check was held).
    proc = types.SimpleNamespace(stdout=None, stderr=None)

    def ready(spec: relaycall.Spec, mode: str, **change: Any) -> bool:
        said = {"ready": True, "mode": mode, "markers": len(spec.markers), "max_requests": spec.max_requests, "call_max": spec.call_max, **change}
        body = json.dumps({k: v for k, v in said.items() if v is not None}, separators=(",", ":")).encode()
        return relaycall.Handle(proc, "call-relay", None, spec)._count(b"E", body)

    signed_in = workflow_spec()
    plain = relaycall.Spec("172.18.0.2", 3000, "juice-shop.lab.test", run.API_MAP_MARKERS)
    assert ready(signed_in, "pass_credentials") and ready(plain, "read_only")
    assert not ready(signed_in, "read_only") and not ready(plain, "pass_credentials")
    # The caps it names are held to the spec's too, and one that names none runs as no call asked.
    for change in ({"max_requests": 576}, {"max_requests": None}, {"call_max": signed_in.call_max - 1}, {"call_max": None}, {"markers": 1}):
        assert not ready(signed_in, "pass_credentials", **change), change


def test_relay_for_gives_a_workflow_launch_for_the_scopes_sign_in_path_and_the_calls_key():
    key, flow = bytearray(KEY), profile.load("web", "playwright", catalog_profile="workflow")
    launch = run.relay_for(flow, "knight-proxy:0123456789abcdef", "172.18.0.2", 3000, "Juice-Shop.lab.test.", signin_path="/rest/user/login", key=key)
    assert launch.spec == workflow_spec(max_requests=relaycall.MAP_MAX_REQUESTS) and launch.key is key
    plain = run.relay_for(profile.load("web", "api-map", catalog_profile="browser"), "knight-proxy:0123456789abcdef", "172.18.0.2", 3000, "juice-shop.lab.test")
    assert plain.key is None and plain.spec.markers == run.API_MAP_MARKERS
    with pytest.raises(relaycall.RelayError):
        run.relay_for(flow, "knight-proxy:0123456789abcdef", "172.18.0.2", 3000, "juice-shop.lab.test", signin_path=None, key=bytearray(KEY))


def test_the_relays_command_line_and_the_tools_hold_no_key():
    # From a launch that holds the key, and the tool's own arguments beside the relay's (R85: neither was so before).
    launch = run.relay_for(profile.load("web", "playwright", catalog_profile="variant"), "knight-proxy:0123456789abcdef", "172.18.0.2", 3000, "juice-shop.lab.test", signin_path="/rest/user/login", key=bytearray(KEY))
    assert bytes(launch.key) == KEY
    slots = {"resolved_ip": "172.18.0.2", "target": "juice-shop.lab.test", "account.kind": "form", "account.path": "/rest/user/login",
             "account.check_path": "/whoami", "account.username_field": "email", "account.pass_field": "secret",
             "account.session_kind": "cookie", "account.session_name": "shop_session"}
    lines = {"the relay": relaycall.relay_args(launch.spec), "workflow": workflow_profile().argv(WORKFLOW["inputs"], slots),
             "variant": profile.load("web", "playwright", catalog_profile="variant").argv({**WORKFLOW["inputs"], "skip": 3}, slots)}
    held = (KEY.hex(), KEY.hex().upper(), base64.b64encode(KEY).decode().rstrip("="), base64.urlsafe_b64encode(KEY).decode().rstrip("="), repr(KEY))
    for who, words in lines.items():
        assert words and not any(form in w for w in words for form in held), who
        assert not any(w.lstrip("-").startswith("key") for w in words), who


# --- The backend's checks ----------------------------------------------------------------------------------------


def _isolation():
    return types.SimpleNamespace(mode=container.GUARDED, allowed="172.18.0.2", port=3000)


def test_check_relay_takes_the_workflow_maps_two_frames_beside_a_workflow_relay_and_nothing_else():
    prof = workflow_profile()
    one = broker.Credential("0123456789abcdef", bytearray(b"u:p"))
    two = broker.Credential(run.WORKFLOW_KEY_ID, bytearray(KEY))
    launch = relaycall.Launch(workflow_spec(max_requests=relaycall.MAP_MAX_REQUESTS), "img", bytearray(KEY))
    container.check_relay(prof, _isolation(), launch, credential=(one, two))
    with pytest.raises(run.RunError, match="two frames"):
        container.check_relay(prof, _isolation(), launch, credential=one)
    with pytest.raises(run.RunError, match="two frames"):
        container.check_relay(prof, _isolation(), launch)
    plain = relaycall.Launch(relaycall.Spec("172.18.0.2", 3000, "juice-shop.lab.test", run.API_MAP_MARKERS), "img")
    with pytest.raises(run.RunError, match="workflow mode"):
        container.check_relay(prof, _isolation(), plain, credential=(one, two))
    with pytest.raises(run.RunError, match="carries a test account's session, and the call was handed no relay"):
        container.check_relay(prof, _isolation(), None, credential=(one, two))
    browser = profile.load("web", "api-map", catalog_profile="browser")
    with pytest.raises(run.RunError, match="workflow mode"):
        container.check_relay(browser, _isolation(), launch)
    with pytest.raises(run.RunError, match="no key"):
        container.check_relay(browser, _isolation(), plain, credential=one)


def test_a_workflow_map_meets_the_browser_maps_four_refusals_before_the_gate(monkeypatch):
    prof = workflow_profile()
    assert run.relay_refusal(prof, {"scheme": "https"}, "web", {}) == (run.RELAY_HTTPS, run.failure.POLICY)
    assert run.relay_refusal(prof, {"scheme": "http"}, "web", {}, target="[::1]")[0] == run.RELAY_NAME_REFUSED
    monkeypatch.setattr(run, "relay_installed", lambda: False)
    monkeypatch.setattr(run, "on_macos", lambda: False)
    assert run.relay_refusal(prof, {"scheme": "http"}, "web", {}, target="juice-shop.lab.test")[0] == run.RELAY_NOT_INSTALLED
    assert "a signed-in workflow map" in run.RELAY_NOT_INSTALLED  # It named the other two alone
    assert run.relay_refusal(browse_profile(), {"scheme": "http"}, "web", {}) is None


def test_the_call_entry_says_the_relay_passed_credentials_and_took_no_marker(monkeypatch):
    # Failed before: relay_facts said read_only and four markers of every relay, which the report then prints.
    monkeypatch.setattr(run.records, "store_stream", lambda *a: "0" * 64)
    held = run.relay_facts(ENGAGEMENT, relaycall.Report(refused={}, complete=True, unstopped=False, workflow=True), None)
    assert (held["read_only"], held["markers"]) == (False, 0)
    mapped = run.relay_facts(ENGAGEMENT, relaycall.Report(refused={}, complete=True, unstopped=False), None)
    assert (mapped["read_only"], mapped["markers"]) == (True, len(run.API_MAP_MARKERS))


def test_a_workflow_call_whose_relay_carried_a_socket_is_the_targets_failure(monkeypatch):
    """Failed before: the count stood in the entry, nothing read it and the call ended done."""
    monkeypatch.setattr(run, "write_record", lambda result, extra, may_run: "a-record")

    def ends(count, workflow=True, **more):
        extra: dict = {}
        report = relaycall.Report(refused={}, complete=True, unstopped=False, workflow=workflow, counts={"socket_channels": count, **more})
        return run.relay_socket(WORKFLOW, report, ["x"], 0, extra, None), extra

    result, extra = ends(1)
    assert (result.status, result.reasons, result.failure_class, result.record) == ("failed", [run.RELAY_SOCKET], run.failure.TARGET_CAUSED, "a-record")
    # A word of its own, which no cap counts. Failed before: "parser", which web-3's cap of two counts.
    assert extra == {"failure": "relay_socket"}
    assert "relay_socket" in run.FAILURES and "relay_socket" not in graph.COUNTED_FAILURES
    for call in (ends(0), ends(1, workflow=False)):
        assert call == (None, {})
    assert run.relay_socket(WORKFLOW, None, ["x"], 0, {}, None) is None


def test_what_the_relay_says_ends_the_call_before_its_record_is_read(monkeypatch):
    monkeypatch.setattr(run, "write_record", lambda result, extra, may_run: "a-record")
    knights = object()

    def ends(report):
        return run.relay_ended(WORKFLOW, report, ["x"], 0, {}, None, lambda exc, argv: (knights, str(exc), argv))

    def said(complete, sockets):
        return relaycall.Report(refused={}, complete=complete, unstopped=False, workflow=True, counts={"socket_channels": sockets})

    # One that did not say it was done whole fails the call whatever it counted, and so does none at all.
    for answer in (None, said(False, 0), said(False, 1)):
        assert ends(answer) == (knights, run.RELAY_INCOMPLETE, ["x"])
    assert ends(said(True, 1)).reasons == [run.RELAY_SOCKET] and ends(said(True, 0)) is None


@pytest.mark.parametrize("hit", ["whole", "tail"])
def test_a_password_in_the_output_is_told_whatever_the_relay_says(monkeypatch, hit):
    """Failed before its fix: a relay that did not end whole gave the call its reason alone, and nobody was told to change
    the password the output held."""
    monkeypatch.setattr(run, "write_record", lambda result, extra, may_run: "a-record")
    words = run.PASSWORD_IN_OUTPUT if hit == "whole" else run.PASSWORD_TAIL_IN_OUTPUT

    def ends(report):
        return run.relay_ended(WORKFLOW, report, ["x"], 0, {}, None, lambda exc, argv: str(exc), words)

    def said(complete, sockets=0, error=None):
        return relaycall.Report(refused={}, complete=complete, unstopped=False, workflow=True, counts={"socket_channels": sockets}, error=error)

    for answer in (None, said(False)):
        assert ends(answer) == f"{run.RELAY_INCOMPLETE}; {words}"
    assert ends(said(True, 1)).reasons == [run.RELAY_SOCKET, words]
    capped = ends(said(False, error=sorted(run.RELAY_TARGET_ERRORS)[0]))
    assert capped.reasons[0].startswith(run.RELAY_INCOMPLETE) and capped.reasons[1:] == [words]
    # The run loop hands it what the scan of the output found.
    import inspect

    assert "leak_words(hit, bool(account)) if hit else None" in inspect.getsource(run._execute)


# --- The change log ----------------------------------------------------------------------------------------------


def _bound():
    return {"catalog": {"never_auto": [], "profile_never_auto": ["credential_use", "data_change"]}}


def test_the_change_entry_names_the_step_count_and_the_fill_indexes_never_a_value():
    entry, why = changelog.change(copy.deepcopy(WORKFLOW), _bound(), {}, workflow_profile().as_called(WORKFLOW["inputs"])[1], 3000)
    assert why is None
    assert (entry["kind"], entry["tool"], entry["profile"], entry["undo"]) == ("workflow", "playwright", "workflow", changelog.SEE_EVIDENCE)
    assert entry["workflow"] == {"steps": 4, "fills": [3], "runs": 1}
    assert list(entry) == [*changelog.KEYS, "workflow"]
    text = json.dumps(entry)
    for word in ("leave at the door", "Note", MARKER, "/shop/weak/cart"):
        assert word not in text, word


@pytest.mark.parametrize("steps", [None, [], STEPS, "[]", "no list", '{"type":"sign_in"}', '[{"type":"open","path":"/"}]', '[{"type":"sign_in"}]'])
def test_a_workflow_call_whose_steps_cannot_be_named_is_refused(steps):
    """The run loop hands the change log the call's checked values, whose steps are one word (profile.steps_word)."""
    assert changelog.change(copy.deepcopy(WORKFLOW), _bound(), {}, {"scheme": "http", "steps": steps}, 3000) == \
        (None, changelog.WORKFLOW_REFUSED)


def test_every_other_kind_keeps_its_bytes():
    assert changelog.KINDS[("playwright", "workflow")] == "workflow"
    assert ("playwright", "browse") not in changelog.KINDS


# --- The record ----------------------------------------------------------------------------------------------------


def test_the_workflows_field_is_routed_now_and_refused_no_longer():
    for field in ("workflows", "workflow_variants"):
        assert field in run.ROUTED_FIELDS and field not in run.REFUSED_FIELDS
    assert "workflows" in run._BRANCHED
    assert parse.RECORD_FIELD["workflow_v1"] == "workflows"
    assert run.Result.__dataclass_fields__["workflows"].default is None


# --- two changes joined: a lockout count and a call that signs in twice --------------------------


def test_the_relay_check_takes_each_profiles_own_relay_and_no_other_profiles():
    """Each launch as the run loop makes it. Failed before: the check held every relay to the browser map's four
    markers and 576 requests, so every disguised crawl and signed-in map was refused before it started."""
    frames = (broker.Credential("0123456789abcdef", bytearray(b"u:p")), broker.Credential(run.WORKFLOW_KEY_ID, bytearray(KEY)))
    named = [("api-map", "browser"), ("stealth", "crawl"), ("playwright", "workflow"), ("playwright", "variant")]
    profs = {name: profile.load("web", tool, catalog_profile=name) for tool, name in named}

    def launch(prof, cap=None):
        flow = profile.workflow_mode(prof)
        made = run.relay_for(prof, "img", "172.18.0.2", 3000, "juice-shop.lab.test", run.call_markers(prof), "/rest/user/login" if flow else None,
                             bytearray(KEY) if flow else None)
        return made if cap is None else dataclasses.replace(made, spec=dataclasses.replace(made.spec, max_requests=cap))

    for name, prof in profs.items():
        credential = frames if profile.workflow_mode(prof) else None
        container.check_relay(prof, _isolation(), launch(prof), credential=credential)
        bound = relaycall.map_bound(prof)
        assert (bound["mode"], bound["max_requests"]) == (launch(prof).spec.mode, launch(prof).spec.max_requests), name
        with pytest.raises(run.RunError, match="exec hash binds"):
            container.check_relay(prof, _isolation(), launch(prof, relaycall.MAX_REQUESTS), credential=credential)
        for other in profs.values():
            if relaycall.map_bound(other) != bound:
                with pytest.raises(run.RunError):
                    container.check_relay(prof, _isolation(), launch(other), credential=credential)
    assert len({json.dumps(relaycall.map_bound(p), sort_keys=True) for p in profs.values()}) == 4
    # Two runs of a browser held to its own cap in each, through one relay.
    assert relaycall.request_cap(profs["variant"]) == 2 * relaycall.request_cap(profs["workflow"]) <= relaycall.MAX_REQUESTS


MAPPED = (ROOT / "tests" / "fixtures" / "workflow" / "weak_confirmed.json").read_bytes()
TWICE = (ROOT / "tests" / "fixtures" / "workflow_variant" / "skip_confirmed.json").read_bytes()


@pytest.fixture
def flow_world(tmp_path, home, monkeypatch):  # noqa: F811
    """The sign-in tests' world with the shop's account, whose session is a cookie, and both flows behind a stand-in relay."""
    w = make_world(tmp_path, monkeypatch)
    w.signed, w.public = signed_scope(tmp_path, SHOPPER, name="flows")
    # This world's daemon is rootful, as one off a Mac: on a Mac a rootful daemon runs nothing behind the relay.
    monkeypatch.setattr(run, "on_macos", lambda: False)
    monkeypatch.setattr(run, "relay_installed", lambda: True)
    monkeypatch.setattr(run, "relay_image", lambda box, engagement, bound: "knight-proxy:test")
    # The spy of the sign-in tests reads one frame; a flow's tool takes two.
    monkeypatch.setattr(container, "key_feed", REAL_KEY_FEED)
    w.fake.relay_report = relaycall.Report(refused={}, complete=True, unstopped=False, counts=dict.fromkeys(relaycall.COUNTS, 0),
                                           capture=b"{}", workflow=True)
    w.fake.answers["playwright.workflow"], w.fake.answers["playwright.variant"] = (lambda r: MAPPED), (lambda r: TWICE)
    w.account = lambda n: w.run(w.call(run_id=f"a{n}"))
    w.flow = lambda call, n: w.run(dict(copy.deepcopy(call), run_id=f"f{n}"), allow_rootful=True)
    w.failed = lambda: accounts.failed_in_a_row(audit.read(ENGAGEMENT), w.key_id)
    return w


def test_a_signed_in_map_and_its_variant_go_through_the_run_loop_whole(flow_world):
    """Both profiles from the call file to the closing entry. Failed before, on the tree every reader had
    passed: the change log took a list of steps alone, the run loop hands it the one word, and so every such call was
    refused. The unit tests gave it a list and the live test starts the container itself, so none of them could see it."""
    w = flow_world
    assert w.account(0).status == "done"
    for n, (call, field, runs) in enumerate(((WORKFLOW, "workflows", 1), (VARIANT, "workflow_variants", 2)), 1):
        result = w.flow(call, n)
        assert result.status == "done", (result.reasons, result.detail)
        assert getattr(result, field) and all(r["target"] == "juice-shop.lab.test" for r in getattr(result, field))
        [ran] = [r for r in w.fake.runs if r.profile_id == f"playwright.{call['profile']}"]
        assert ran.relay_spec.workflow and ran.relay_spec.signin_path == SHOP_SIGNIN["path"] and ran.relay_spec.max_requests == 576 * runs
        begun = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED][-1]
        assert begun["change"]["workflow"] == {"steps": 4, "fills": [3], "runs": runs}
        said = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call"][-1]
        assert (said["relay"]["read_only"], said["relay"]["markers"], said["sign_ins"]) == (False, 0, {w.key_id: accounts.SESSION})
        text = json.dumps(audit.read(ENGAGEMENT))
        assert "leave at the door" not in text and w.password.decode() not in text
        # What section 9 is handed holds no key it does not print.
        assert set(begun["change"]) <= report.CHANGE_KEYS and set(said["change_outcome"]) <= report.CHANGE_OUTCOME_KEYS
    # And on to the finding: the variant's record gives one candidate, which the map's alone does not.
    [found] = findings.collect(ENGAGEMENT, public_key=w.public, verified_scope=w.signed)
    assert (found["status"], findings.judged_kind(found)) == ("candidate", findings.WORKFLOW_KIND)


def test_a_signed_in_flow_that_stopped_halfway_is_never_told_as_done(flow_world):
    # Its record said it, step by step, and the chain entry and the terminal called it done.
    w = flow_world
    assert w.account(0).status == "done"
    halfway, second = json.loads(MAPPED), json.loads(TWICE)
    halfway["steps"][-1].update(ran=False, reached=False)
    halfway["requests"] = [r for r in halfway["requests"] if r["step"] is None or r["step"] <= len(halfway["steps"])]
    w.fake.answers["playwright.workflow"] = lambda r: json.dumps(halfway).encode()
    steps = len(halfway["steps"])
    result = w.flow(WORKFLOW, 1)
    assert result.status == "done" and result.partial == {"step": steps, "of": steps}, (result.reasons, result.detail)
    [said] = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("profile") == "workflow"]
    assert said["partial"] == {"step": steps, "of": steps}
    # A variant whose second run stopped, since the step left out was needed, is whole: that is what it was made to see.
    second["skipped"]["steps"][-1].update(ran=False, reached=False, marker_seen=False)
    second["skipped"]["check_status"] = None
    records = parse.workflow_variant_v1(json.dumps(second).encode())
    assert run.workflow_stop(records, STEPS) is None
    assert run.workflow_stop([{**r, "ran": False} if r.get("run") == "full" and r.get("step") == 2 else r for r in records], STEPS) is not None
    # A list of another length than the call's leaves the end unknown, all of it run or not.
    short = [r for r in records if not (r.get("kind") == "step" and r.get("run") == "full" and r.get("step") == len(STEPS))]
    for other in (short, []):
        assert run.workflow_stop(other, STEPS) == {"step": None, "of": len(STEPS)}
        assert run.failure.partial(run.workflow_stop(other, STEPS)) == "the tool did not say whether every step ran, so the call is not taken as whole"


def test_good_maps_and_variants_never_use_up_the_accounts_tries(flow_world):
    """Failed before: a map's closing entry said nothing of its sign-in, which counts as a failed one, so the third
    map after two good ones was refused and the words told the tester to change the password."""
    w = flow_world
    early = w.flow(WORKFLOW, 0)
    assert early.status == "refused" and "run signin/account for it first" in early.reasons[0] and w.opened == []
    assert w.account(0).status == "done"
    results = [w.flow(call, n) for n, call in enumerate((WORKFLOW, VARIANT, WORKFLOW, VARIANT, WORKFLOW), 1)]
    assert [r.status for r in results] == ["done"] * 5, [r.reasons for r in results]
    assert w.failed() == 0
    ended = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and e["data"].get("tool") == "playwright" and e["data"]["status"] == "done"]
    assert [e["sign_ins"] for e in ended] == [{w.key_id: accounts.SESSION}] * 5
    begun = [e["data"]["credential_key_ids"] for e in audit.read(ENGAGEMENT) if e["kind"] == audit.CALL_STARTED and e["data"].get("tool") == "playwright"]
    assert [ids.count(w.key_id) for ids in begun] == [1, 2, 1, 2, 1]


def test_a_flow_with_no_record_counts_and_a_variant_counts_two_and_needs_room_for_both(flow_world):
    """Failed before: a variant signs in twice in one call and counted as one try, so with a lock at
    3 and one try used both of its sign-ins could fail and lock the client's account."""
    w = flow_world
    assert w.account(0).status == "done"
    # The browser prints no record when a sign-in failed; what Knight then reads is no record of a flow.
    w.fake.answers["playwright.workflow"] = w.fake.answers["playwright.variant"] = lambda r: b""
    assert w.flow(WORKFLOW, 1).status == "failed" and w.failed() == 1
    opened = len(w.opened)
    refused = w.flow(VARIANT, 2)
    assert refused.status == "refused" and "signs in 2 times" in refused.reasons[0] and len(w.opened) == opened
    assert "customer" not in refused.reasons[0]
    # A done account call starts the count again, so the variant has its room, and uses both up at once.
    assert w.account(1).status == "done" and w.failed() == 0
    assert w.flow(VARIANT, 3).status == "failed" and w.failed() == 2
    last = w.flow(WORKFLOW, 4)
    assert last.status == "refused" and "have shown no login, or have not ended yet, since the last that did" in last.reasons[0]
    # Failed before: the words told the tester to change a password that was right, and named no other reason.
    for said in (refused.reasons[0], last.reasons[0]):
        assert accounts.NOT_ALWAYS_THE_PASSWORD in said


def _tries_said(w):
    """The `sign_ins` of the last closing entry of a started call, or "nothing" when it holds none."""
    [*_, last] = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and type(e["data"].get("start_entry")) is int]
    return last.get("sign_ins", "nothing")


@pytest.mark.parametrize("why, left", [("relay", None), ("relay", "still up"), ("docker", False), ("docker", None), ("docker", True), ("docker, left", False),
                                       ("stop", None), ("stop", "still up")])
def test_a_variant_whose_tool_provably_never_started_uses_up_no_try_and_any_doubt_counts_two(flow_world, monkeypatch, why, left):
    """Failed before: a relay that did not start, a container Docker never ran and a stop before the tool
    each counted as two failed sign-ins, and at the limit even the account call that would show a login was refused."""
    w = flow_world
    assert w.account(0).status == "done"
    if why == "relay":
        w.fake.relay_fails, w.fake.relay_left = "the relay did not say it was ready", left
    elif why != "stop":
        w.fake.answers["playwright.variant"] = lambda r: (125, b"", b"docker: could not start")
        w.fake.memory = lambda r, c: container.MemoryRecord(False, started=left) if c == 125 else container.MemoryRecord(False)
    real, stands = w.fake.run, "still up" if why == "docker, left" else left if why == "stop" else None

    def ran(*a, **k):
        # _execute hands the commit by name; a name lookup's container commits nothing and is let be.
        if k.get("commit") is not None:
            w.fake.remove_fails = stands
            if why == "stop":
                k["commit"] = lambda go=k["commit"], **more: go(**more) or "the engagement was halted"
        return real(*a, **k)

    monkeypatch.setattr(w.fake, "run", ran)
    result = w.flow(VARIANT, 1)
    docker = why.startswith("docker")
    proven = why == "docker" and left is False or not docker and left is None
    assert result.status == ("failed" if docker else "refused"), result.reasons
    if why == "stop":
        assert "the engagement was halted" in result.reasons[0]
    assert (_tries_said(w), w.failed()) == (({}, 0) if proven else ("nothing", 2)), result.reasons
    [*_, last] = [e["data"] for e in audit.read(ENGAGEMENT) if e["kind"] == "call" and type(e["data"].get("start_entry")) is int]
    assert (last.get("unstopped") is True) == (left == "still up" or why == "docker, left")
    # No tool started, so nothing was sent, on every road. Failed before on two: the entry said that no password was
    # sent, and section 9 beside it that the target is to be treated as changed.
    never = not docker or left is False
    model = report.build(ENGAGEMENT, w.signed, None, report.load_notes(NOTES), public_key=w.public)
    for raw in (report.render(model, "full"), report.render(report.sanitize(model, ENGAGEMENT), "sanitized")):
        row = change_rows(raw)[-1][0]
        assert ("no run was made and no session was opened" in row) == never == ("treat the target as changed" not in row), row


def _unreached(raw):
    """The record as the browser prints it when no page was reached: the first open's one request, answered by the relay."""
    doc = json.loads(raw)
    flow = doc.get("full", doc)
    for step in flow["steps"]:
        step["ran"], step["reached"] = step["step"] <= 2, step["step"] == 1
    flow["steps"][-1]["marker_seen"] = False
    flow["requests"] = [dict(flow["requests"][0], status=502, relay_answer=True)]
    if flow is not doc:
        doc["skipped"], flow["final_status"], flow["final_page"], flow["marker_before"] = None, None, False, False
    return json.dumps(doc).encode()


@pytest.mark.parametrize("call, code, out, said", [
    (WORKFLOW, 4, "map", True), (VARIANT, 4, "variant", True),
    (WORKFLOW, 3, "map", False), (WORKFLOW, 4, "none", False), (WORKFLOW, 4, "torn", False), (VARIANT, 4, "map", False),
])
def test_a_flow_that_reached_no_page_says_its_sign_in_worked_by_the_record_it_kept(flow_world, call, code, out, said):
    """Failed before: only a call that ended done said how its sign-in fared, so one the browser ended with
    target_unreached, whose record it prints only after a good sign-in, counted as a failed login."""
    w = flow_world
    assert w.account(0).status == "done"
    printed = {"map": _unreached(MAPPED), "variant": _unreached(TWICE), "none": b"", "torn": _unreached(MAPPED)[:-9]}[out]
    w.fake.answers[f"playwright.{call['profile']}"] = lambda r: (code, printed, b"")
    result = w.flow(call, 1)
    assert (result.status, result.workflows, result.workflow_variants) == ("failed", None, None)
    assert _tries_said(w) == ({w.key_id: accounts.SESSION} if said else "nothing")
    assert w.failed() == (0 if said else accounts.tries(call))


def test_the_exit_of_a_refused_flow_is_the_browsers_own():
    text = (ROOT / "containers/browser-signin" / "browse.py").read_text(encoding="utf-8")
    assert f"\nREFUSED = {run.FLOW_REFUSED}  #" in text


def test_an_account_that_locks_at_two_takes_no_variant_and_the_commit_asks_for_room_again():
    entry = {"lockout_after": 2}
    assert accounts._locked("x", entry, "k", []) is None and "signs in 2 times" in accounts._locked("x", entry, "k", [], 2)
    started = [{"seq": 1, "kind": audit.CALL_STARTED, "data": {"credential_key_ids": ["k", "k"]}}]
    assert accounts.failed_in_a_row(started, "k") == 2
    for call, count in ((WORKFLOW, 1), (VARIANT, 2), ({}, 1)):
        assert accounts.tries(call) == count
        assert accounts.key_ids({"credential_key_id": "k"}, call) == ["k"] * count


def test_a_signed_in_flow_keeps_how_many_requests_it_left_open(flow_world):
    # Nothing of the record, the terminal or the report said it, and the flow read whole.
    w = flow_world
    assert w.account(0).status == "done"
    left = {**json.loads(MAPPED), "pending": 2}
    w.fake.answers["playwright.workflow"] = lambda r: json.dumps(left).encode()
    result = w.flow(WORKFLOW, 1)
    assert result.status == "done" and result.partial is None and result.requests_open == 2, (result.reasons, result.detail)
    assert sealed.body(result.record)["flow"] == {"pending": 2}
