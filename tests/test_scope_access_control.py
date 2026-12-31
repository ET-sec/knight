"""A signed scope's access_control list: the objects a two-account read may read, each with the two accounts and its marker.

Each item names target, scheme, port, path,
account (the actor), owner_account (the owner) and marker, in the call's own words. verify, scope.sign and knight scope
sign refuse an item the run loop would refuse for the same call: a target the scope does not list; one account as
both; an account not listed for that target, or with no sign-in step, or the two on different steps; a scheme or port
that is not the step's; a path that is not absolute printable text; a marker out of the swap profile's own marker shape
(accountsource.MARKER); and a marker that the call's own read would send (verify/access.echoed, the test run.py
applies, MARKER_IN_REQUEST). A scope that lists objects is gray_box. The summary prints each item, so the signer reads
every object the plan may read.
"""

import ast
import copy
import json
import re
from pathlib import Path

import pairfix
import pytest
import yaml

from knight import accountsource, cli, profile, scope
from knight.verify import access

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "scope" / "lab.yaml"
TARGET = "juice-shop.lab.test"
STEP = {"kind": "json", "path": "/rest/user/login", "username_field": "email", "password_field": "password",
        "session": {"kind": "bearer", "name": "token"}, "check_path": "/rest/user/whoami", "port": 3000}
OWNER = {"id": "owner", "target": TARGET, "role": "customer", "credential_ref": "juice-owner", "signin": STEP}
ACTOR = {"id": "actor", "target": TARGET, "role": "customer", "credential_ref": "juice-actor", "signin": STEP}
ITEM = {"target": TARGET, "scheme": "https", "port": 3000, "path": "/api/notes/1", "account": "actor", "owner_account": "owner",
        "marker": "knight-note-of-owner"}
SCHEMA = json.loads((Path(__file__).resolve().parents[1] / "config/schemas" / "scope.schema.json").read_text(encoding="utf-8"))


def body(*items, accounts=(OWNER, ACTOR), level="gray_box") -> dict:
    """The example scope's body with these accounts and access_control items, at this knowledge level (None: no field)."""
    doc = yaml.safe_load(EXAMPLE.read_text())["scope"]
    doc["accounts"] = [copy.deepcopy(a) for a in accounts]
    doc["access_control"] = [copy.deepcopy(i) for i in items]
    if level is None:
        doc.pop("knowledge", None)
    else:
        doc["knowledge"] = {"level": level}
    return doc


def problem(*items, **kw) -> str | None:
    return scope.access_control_problem(body(*items, **kw))


@pytest.fixture
def keys(tmp_path):
    private, public = tmp_path / "op.key", tmp_path / "op.pub"
    scope.generate_key(private, public)
    return private, public


@pytest.fixture
def lab(tmp_path):
    return tmp_path / "lab.yaml"


def write(lab: Path, doc: dict) -> Path:
    lab.write_text(yaml.safe_dump({"scope": doc}))
    return lab


# --- the check ------------------------------------------------------------------


def test_the_lab_shaped_item_passes():
    assert problem(ITEM) is None
    assert problem() is None
    assert scope.access_control_problem({"targets": [TARGET]}) is None


@pytest.mark.parametrize("level", ["black_box", "white_box", None])
def test_a_scope_that_lists_objects_is_gray_box(level):
    assert problem(ITEM, level=level) == scope.ACCESS_NOT_GRAY_BOX
    # A scope that lists none is not held to a level by this check.
    assert problem(level=level) is None


def test_an_item_whose_target_the_scope_does_not_list_is_refused():
    other = dict(OWNER, target="other.lab.test"), dict(ACTOR, target="other.lab.test")
    assert problem(dict(ITEM, target="other.lab.test"), accounts=(OWNER, ACTOR, *other)) == "access_control entry 1 names a target that is not one of the scope's targets; write its target as one of them and sign the scope again"


def test_an_item_on_an_address_range_is_refused():
    doc = body(dict(ITEM, target="198.51.100.0/24"), accounts=(dict(OWNER, target="198.51.100.0/24"), dict(ACTOR, target="198.51.100.0/24")))
    doc["targets"] = [*doc["targets"], "198.51.100.0/24"]
    assert scope.access_control_problem(doc) == "access_control entry 1 names an address range, and a two-account read reads one host"


def test_the_target_is_read_as_scope_matching_folds_it():
    assert problem(dict(ITEM, target="JUICE-SHOP.lab.test.")) is None


def test_one_account_as_both_is_refused():
    assert problem(dict(ITEM, owner_account="actor")) == "access_control entry 1 names one test account as both its account and its owner_account; a two-account read compares two"


@pytest.mark.parametrize("field", ["account", "owner_account"])
def test_an_account_the_scope_does_not_list_for_the_target_is_refused(field):
    assert problem(dict(ITEM, **{field: "nobody"})) == f"access_control entry 1 names a {field} the scope's accounts do not list for its target"
    elsewhere = dict(OWNER if field == "owner_account" else ACTOR, target="198.51.100.7")
    kept = ACTOR if field == "owner_account" else OWNER
    assert problem(ITEM, accounts=(kept, elsewhere)) == f"access_control entry 1 names a {field} the scope's accounts do not list for its target"


def test_accounts_with_no_signin_step_or_two_steps_are_refused():
    plain = {k: v for k, v in OWNER.items() if k != "signin"}
    assert problem(ITEM, accounts=(plain, ACTOR)) == "access_control entry 1 names accounts that do not both sign in by one step of the scope; a two-account read signs both in by one"
    moved = dict(OWNER, signin=dict(STEP, check_path="/rest/user/me"))
    assert problem(ITEM, accounts=(moved, ACTOR)) == "access_control entry 1 names accounts that do not both sign in by one step of the scope; a two-account read signs both in by one"


@pytest.mark.parametrize("change", [{"scheme": "http"}, {"port": 3001}])
def test_a_scheme_or_port_that_is_not_the_steps_is_refused(change):
    assert problem(dict(ITEM, **change)) == "access_control entry 1 names a scheme or port that is not its accounts' sign-in step's, which the read goes by"


def test_an_http_step_takes_an_http_item():
    plain = dict(STEP, scheme="http")
    assert problem(dict(ITEM, scheme="http"), accounts=(dict(OWNER, signin=plain), dict(ACTOR, signin=plain))) is None


@pytest.mark.parametrize("path", ["api/notes/1", "", "/api/notes 1", "/api/n\u00f6tes", "/api/\x7f", "/" + "a" * 2048, 7, None])
def test_a_path_that_is_not_absolute_printable_text_is_refused(path):
    assert problem(dict(ITEM, path=path)) == "access_control entry 1 has a path that is not absolute printable text: a / and then up to 2047 characters from ! to ~"


# An item's marker is held to the swap profile's own marker shape, read from profile.py, so
# a scope never signs an item whose swap the profile would refuse before it runs. Each value below was taken before.
NOT_THE_PROFILES = "access_control entry 1 has a marker that is not the swap profile's marker: 8 to 64 letters, digits, _ and -"


@pytest.mark.parametrize("marker", ["", " ", "a b", "n\u00f6te", None, 3, "x" * 129, "notes", "short-1", "x" * 65, "knight.note",
                                    "knight:note", "knight/note", "knight~note", "knight!note", "shop.lab.test:3000"])
def test_a_marker_out_of_the_swap_profiles_shape_is_refused(marker):
    assert problem(dict(ITEM, marker=marker)) == NOT_THE_PROFILES


@pytest.mark.parametrize("marker", ["k" * 8, "K" * 64, "knight_note-of-owner-0123"])
def test_a_marker_in_the_swap_profiles_shape_passes(marker):
    assert problem(dict(ITEM, marker=marker)) is None


def test_the_marker_shape_is_the_one_profile_py_holds_not_a_copy(monkeypatch):
    assert profile.MARKER.pattern == accountsource.MARKER
    # Moved in the leaf, the check moves with it: a word the shape takes passes, one it refuses is refused.
    monkeypatch.setattr(accountsource, "MARKER", r"[q]{3}")
    assert problem(dict(ITEM, marker="qqq")) is None
    assert problem(ITEM) == NOT_THE_PROFILES


def test_the_swap_profile_takes_its_marker_by_the_marker_type():
    # A pin, not failing-first: the shape read is the one the swap profile's marker input is checked by.
    swap = profile.load("web", "signin", catalog_profile="swap")
    assert swap.data["inputs"]["marker"]["type"] == "marker"


@pytest.mark.parametrize(
    ("marker", "change"),
    [("knightnotes", {"path": "/api/knightnotes/1"}), ("KNIGHTNOTES", {"path": "/api/knightnotes/1"}), ("juice-shop", {}),
     ("user-agent", {}), ("knight-replay", {}), ("Authorization", {})],
    ids=["path", "path-case", "host", "fixed-header", "tool-word", "fixed-header-name"],
)
def test_a_marker_the_reads_own_request_holds_is_refused_as_the_run_loop_refuses_it(marker, change):
    item = dict(ITEM, marker=marker, **change)
    assert problem(item) == scope.ACCESS_MARKER_SENT
    # The run loop's own test says the same of the call this item plans.
    assert access.echoed(marker, "GET", item["path"], f"{TARGET}:3000", "token", "")


def test_a_marker_the_session_name_holds_is_refused():
    step = dict(STEP, session={"kind": "bearer", "name": "knightsession"})
    accounts = (dict(OWNER, signin=step), dict(ACTOR, signin=step))
    assert problem(ITEM, accounts=accounts) is None
    assert problem(dict(ITEM, marker="knightsession"), accounts=accounts) == scope.ACCESS_MARKER_SENT


def test_a_marker_in_the_query_is_refused():
    assert problem(dict(ITEM, path="/api/notes/1?owner=knight-note-of-owner")) == scope.ACCESS_MARKER_SENT
    # The same word outside the request passes, so the query is what refused it.
    assert problem(dict(ITEM, path="/api/notes/1?owner=someone")) is None


def test_a_cookie_sends_name_is_read_as_the_run_loop_reads_it():
    step = dict(STEP, session={"kind": "cookie", "name": "sid", "send": "cookie", "cookie_name": "knightcookie"})
    accounts = (dict(OWNER, signin=step), dict(ACTOR, signin=step))
    assert problem(ITEM, accounts=accounts) is None
    assert problem(dict(ITEM, marker="knightcookie"), accounts=accounts) == scope.ACCESS_MARKER_SENT


def test_a_marker_the_host_header_holds_only_with_its_port_is_refused_by_its_shape_first():
    # The run loop leaves the port out of Host for the scheme's own port; sign time reads the host with its port
    # always. A marker holds no colon, so the port part never holds one: the shape refuses it first.
    step = dict(STEP, port=443)
    accounts = (dict(OWNER, signin=step), dict(ACTOR, signin=step))
    assert problem(dict(ITEM, port=443, marker="test:443"), accounts=accounts) == NOT_THE_PROFILES


@pytest.mark.parametrize("item", ["/api/notes/1", ["x"], None, {k: v for k, v in ITEM.items() if k != "marker"}])
def test_an_item_that_is_not_a_whole_mapping_is_refused(item):
    # sign runs no schema check, so the check refuses a malformed item itself.
    assert problem(item) == "access_control entry 1 is not a mapping of target, scheme, port, path, account, owner_account and marker"


def test_access_control_that_is_not_a_list_is_refused():
    doc = body()
    doc["access_control"] = {"target": TARGET}
    assert scope.access_control_problem(doc) == "access_control must be a list of objects"


def test_the_second_item_is_named_by_its_place():
    assert problem(ITEM, dict(ITEM, path="/api/orders/1", owner_account="actor")).startswith("access_control entry 2 ")


# --- the schema, the summary and the sign and verify paths ------------------------------------


def test_the_schema_holds_the_item_to_the_seven_fields():
    item = SCHEMA["$defs"]["scope"]["properties"]["access_control"]["items"]
    assert sorted(item["required"]) == sorted(scope.ACCESS_PRINTED) == sorted(item["properties"])
    assert item["additionalProperties"] is False


def test_the_schema_holds_the_marker_to_the_swap_profiles_shape():
    item = SCHEMA["$defs"]["scope"]["properties"]["access_control"]["items"]
    assert item["properties"]["marker"]["pattern"] == f"^{profile.MARKER.pattern}$"


def test_the_summary_prints_each_object_the_scope_lets_a_read_read():
    base = {"engagement": "e", "operator": "o", "targets": [TARGET], "window": {"start": "s", "end": "x"}}
    shown = scope.summary(base | {"access_control": [ITEM]})
    assert ("access control: 'actor' reads what 'owner' owns at https 'juice-shop.lab.test' port 3000 path '/api/notes/1', "
            "marker 'knight-note-of-owner'") in shown
    assert "access control" not in scope.summary(base)
    for key, value in ITEM.items():
        assert scope.summary(base | {"access_control": [dict(ITEM, **{key: "zz" if isinstance(value, str) else 1})]}) != shown, key


def test_each_printed_value_is_read_by_the_separator_check():
    base = {"engagement": "e", "operator": "o", "targets": [TARGET], "window": {"start": "s", "end": "x"}}
    assert scope.separator_problem(base | {"access_control": [dict(ITEM, marker="a; b")]}) is not None
    assert scope.separator_problem(base | {"access_control": [ITEM]}) is None


def test_the_lab_shaped_scope_signs_and_verifies(lab, keys):
    write(lab, body(ITEM))
    scope.sign(lab, keys[0])
    assert scope.verify(lab, keys[1])["access_control"] == [ITEM]


def test_sign_refuses_and_writes_no_signature(lab, keys):
    write(lab, body(dict(ITEM, owner_account="actor")))
    with pytest.raises(scope.ScopeError, match="access_control entry 1 names one test account as both"):
        scope.sign(lab, keys[0])
    assert not scope.signature_path(lab).exists()


def test_knight_scope_sign_refuses_it(lab, keys, capsys):
    write(lab, body(dict(ITEM, marker="juice-shop")))
    assert cli.main(["scope", "sign", str(lab), "--key", str(keys[0])]) != 0
    out = capsys.readouterr()
    assert scope.ACCESS_MARKER_SENT in out.err + out.out
    assert not scope.signature_path(lab).exists()


def test_verify_refuses_a_hand_signed_scope(lab, keys):
    # Written as scope.sign writes a signature, so verify alone refuses: the schema takes the item, the check does not.
    write(lab, body(dict(ITEM, marker="juice-shop")))
    pairfix.sign_scope_file(lab, keys[0])
    with pytest.raises(scope.ScopeError, match=re.escape(scope.ACCESS_MARKER_SENT)):
        scope.verify(lab, keys[1])
    write(lab, body(ITEM, level="black_box"))
    pairfix.sign_scope_file(lab, keys[0])
    with pytest.raises(scope.ScopeError):
        scope.verify(lab, keys[1])


# --- gaps mutation testing found ------------------------------------------------------------


def on(target: str) -> tuple[dict, tuple[dict, dict]]:
    """ITEM and the two accounts moved to this target."""
    return dict(ITEM, target=target), (dict(OWNER, target=target), dict(ACTOR, target=target))


@pytest.mark.parametrize(("target", "host"), [("198.51.100.7", "198.51.100.7:3000"), ("2001:db8::7", "[2001:db8::7]:3000"),
                                              ("2001:0db8:0:0:0:0:0:7", "[2001:db8::7]:3000"), (TARGET, f"{TARGET}:3000")],
                         ids=["ipv4", "ipv6", "ipv6-long", "name"])
def test_an_address_targets_host_is_read_as_the_run_loop_writes_it(target, host):
    # An IPv6 address goes in brackets, compressed, an IPv4 address bare, each with its port. No marker can
    # hold a dot or a colon, so this text is held here and not through a marker it would echo.
    assert scope._access_host(target, 3000) == host
    item, accounts = on(target)
    doc = body(item, accounts=accounts)
    doc["targets"] = [*doc["targets"], target]
    assert scope.access_control_problem(doc) is None


def test_the_summary_shows_an_item_that_is_not_a_mapping_as_written():
    base = {"engagement": "e", "operator": "o", "targets": [TARGET], "window": {"start": "s", "end": "x"}}
    assert "access control 'x'" in scope.summary(base | {"access_control": ["x"]})
    assert "access control 'x'" in scope.summary(base | {"access_control": "x"})


def test_the_separator_check_reads_a_field_that_is_not_a_list_whole():
    base = {"engagement": "e", "operator": "o", "targets": [TARGET], "window": {"start": "s", "end": "x"}}
    assert scope.separator_problem(base | {"access_control": "a; b"}) is not None
    assert scope.separator_problem(base | {"access_control": ["a; b"]}) is not None
    assert scope.separator_problem(base | {"access_control": "ab"}) is None


# --- One object for one pair of accounts, once -----------------------------------


@pytest.mark.parametrize("change", [{"marker": "another-word"}, {"target": "Juice-Shop.lab.test."}, {}], ids=["other-marker", "spelled-otherwise", "same"])
def test_two_items_naming_one_object_for_one_pair_of_accounts_are_refused(change):
    assert problem(ITEM, dict(ITEM, **change)) == "access_control entries 1 and 2 name one object on one scheme and port for one pair of accounts; list it once"


@pytest.mark.parametrize("change", [{"path": "/api/notes/2"}, {"account": "owner", "owner_account": "actor"}, {"scheme": "http"}],
                         ids=["other-path", "accounts-swapped", "other-scheme"])
def test_two_items_that_differ_in_object_scheme_or_accounts_pass(change):
    accounts = (OWNER, ACTOR)
    if change.get("scheme") == "http":
        both = dict(STEP, scheme="http")
        accounts = (dict(OWNER, signin=both), dict(ACTOR, signin=both))
        assert problem(dict(ITEM, **change), accounts=accounts) is None
        return
    assert problem(ITEM, dict(ITEM, **change), accounts=accounts) is None


# --- http off the lab ---------------------------------------------------------------------------
# A sign-in sends two passwords over http only on the lab. The planner held that alone (web-2's
# _swap_jobs); a scope that listed an http item off the lab signed, and a hand-written approved swap would send both
# passwords in clear. Failed before the fix: access_control_problem returned None for such an item.

OFF_LAB = "shop.example.test"


def off_lab_body(scheme: str) -> dict:
    plain = dict(STEP, scheme=scheme) if scheme == "http" else dict(STEP)
    owner, actor = dict(OWNER, target=OFF_LAB, signin=plain), dict(ACTOR, target=OFF_LAB, signin=plain)
    doc = body(dict(ITEM, target=OFF_LAB, scheme=scheme), accounts=(owner, actor))
    doc["targets"] = [*doc["targets"], OFF_LAB]
    return doc


def test_an_http_item_off_the_lab_is_refused_and_the_same_item_over_https_passes():
    assert scope.access_control_problem(off_lab_body("http")) == (
        "access_control entry 1 names http on a target off the lab, and a sign-in sends two passwords over http only on "
        "the lab; list it over https")
    assert scope.access_control_problem(off_lab_body("https")) is None


@pytest.mark.parametrize("spelled", ["Shop.Example.Test", "shop.example.test.", "lab.test.example.test", "notlab.test"])
def test_a_target_is_on_the_lab_only_under_the_lab_suffix_as_scope_matching_folds_it(spelled):
    doc = off_lab_body("http")
    doc["targets"] = [*doc["targets"], spelled]
    for account in doc["accounts"]:
        account["target"] = spelled
    doc["access_control"][0]["target"] = spelled
    assert scope.access_control_problem(doc) is not None and "off the lab" in scope.access_control_problem(doc)


def test_the_lab_suffix_is_the_planners_own():
    from knight.rules import web_2

    assert scope.LAB_SUFFIX == web_2.LAB_SUFFIX == ".lab.test"


# --- no check is lost from either list ------------------------------------------------------------
# sign and the sign command read one list of checks (scope.sign_problem), verify another. A new check that is written and put on
# neither, or on one alone, says nothing anywhere: a scope it refuses signs, or a scope signed before it was written runs.

SIGN_ALONE = {"separator_problem", "cloud_subject_unlisted"}


def test_every_check_of_a_scope_is_asked_at_the_signature_and_at_the_verification():
    tree = ast.parse(Path(scope.__file__).read_text(encoding="utf-8"))
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    checks = {name for name in functions if name.endswith("_problem") and name != "sign_problem"} | {"cloud_subject_unlisted"}
    asked = {name: [ast.unparse(call.func) for call in ast.walk(functions[name]) if isinstance(call, ast.Call)] for name in ("sign_problem", "sign", "verify")}
    # services.may_hear_problem reads the services' own table, so it stands beside that; the gate asks the same at each call.
    assert "access_control_problem" in checks and {name for name in asked["sign_problem"]} == checks | {"services.may_hear_problem"}
    assert asked["sign"].count("sign_problem") == 1 and not checks & set(asked["sign"])
    assert checks & set(asked["verify"]) == checks - SIGN_ALONE


def test_the_sign_command_asks_the_same_list_and_no_check_of_its_own():
    called = {ast.unparse(call.func) for call in ast.walk(ast.parse(Path(cli.__file__).read_text(encoding="utf-8"))) if isinstance(call, ast.Call)}
    assert "scope.sign_problem" in called and not {name for name in called if name.startswith("scope.") and name.endswith("_problem")} - {"scope.sign_problem"}
