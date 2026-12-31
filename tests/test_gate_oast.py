"""The out-of-band application security testing (OAST) callback, read through the Python gate (src/knight/gate.py).

The Rego suite (policy/gate_oast_test.rego) proves the rule against a fixed
clock and fixtures; these run the same cases through gate.ask against the
checkout's real catalog and the real OPA, so the whole layer answers as the
policy does. A call whose profile the catalog lists under oast opens its
approved target and Knight's own recorded listener and nothing else; the gate
proves the second address is that listener, on its recorded port, inside its
recorded lab network. The listener record is harness-only input the gate reads
at call time (input.oast_listener, input.oast_port, input.oast_network), the
same shape as resolved_address: admission drops any value an outside caller
sends, and the operator-signed scope never names it. With no well-formed record
no callback opens, a profile the catalog does not list under oast opens none,
and the listener is never itself a target.
"""

import re
from pathlib import Path

import pytest
from opabin import needs_opa

from knight import daemons, gate, run

REPO = Path(__file__).resolve().parents[1]

# A scope with a wide window and verified authorization, so gate.ask against the
# real clock allows a web call the operator has signed. Modelled on the probe
# scope in test_gate.py (F1_SCOPE).
SCOPE = {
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

# A per-call approval for the web/zap/active call below, with an expiry past the
# window so the real clock reads it as live. Its fields match the call the gate
# checks a signoff against (gate.rego `signed`).
APPROVAL = {
    "signature_verified": True, "signed_by": "operator-1", "engagement": "lab-001", "run_id": "z1",
    "lane": "web", "tool": "zap", "profile": "active", "target": "juice-shop",
    "args_sha256": "aaa", "exec_sha256": "eee", "expires": "2100-01-01T00:00:00Z",
}

# A web/zap/active call, exploit class and signed, on knight-net, which the gate
# allows on its own, with the address its name resolved to, as the harness sets it
# before the ask that carries a callback. The listener record rides in the
# harness-only input fields.
BASE = {
    "engagement": "lab-001", "run_id": "z1", "lane": "web", "tool": "zap", "profile": "active",
    "target": "juice-shop", "args_sha256": "aaa", "exec_sha256": "eee", "egress_port": 3000,
    "daemon": "knight-net", "planned": True, "approval": APPROVAL, "resolved_address": "10.20.0.5",
}

# A web/zap/baseline call, scan class, allowed without an approval.
BASELINE = {
    "engagement": "lab-001", "run_id": "z1", "lane": "web", "tool": "zap", "profile": "baseline",
    "target": "juice-shop", "egress_port": 3000,
}

# The listener sits on the call's network and outside every scope target: the scope lists 10.20.0.0/24, which the
# call's own address is in and the listener is not.
OAST = {"oast_listener": "10.20.1.9", "oast_port": 8888, "oast_network": "10.20.0.0/16"}

LISTENER_ALONE = "a callback opens Knight's recorded listener alone, on its recorded port, inside its recorded network"
NO_LISTENER = "a callback opens Knight's recorded listener, and Knight has recorded no listener"
NOT_OAST = "a callback address is opened only by a call whose profile the catalog lists under oast"
NEVER_TARGET = "Knight's callback listener is never a target"
SCOPE_COVERS = "the scope covers Knight's own callback listener, so callback calls are refused"


def with_oast(call, record=OAST):
    return {**call, **record}


def with_cb(call, addr, port):
    return {**call, "callback_address": addr, "callback_port": port}


def ask(call, scope=None):
    return gate.ask(dict(call), scope or SCOPE, REPO)


@needs_opa
def test_an_oast_call_opens_the_target_and_the_listener():
    # The signed base call is allowed with the listener recorded and no callback yet,
    # and still allowed when it opens the recorded listener as its second address.
    assert ask(with_oast(BASE)).allow, ask(with_oast(BASE)).reasons
    opened = ask(with_cb(with_oast(BASE), "10.20.1.9", 8888))
    assert opened.allow, opened.reasons


@needs_opa
def test_a_callback_that_is_not_the_listener_is_refused():
    decision = ask(with_cb(with_oast(BASE), "10.20.1.8", 8888))
    assert not decision.allow
    assert LISTENER_ALONE in decision.reasons, decision.reasons


@needs_opa
def test_the_callback_port_is_proven():
    decision = ask(with_cb(with_oast(BASE), "10.20.1.9", 9999))
    assert not decision.allow
    assert LISTENER_ALONE in decision.reasons, decision.reasons


@needs_opa
def test_the_callback_must_lie_in_the_recorded_lab_network():
    # The recorded network holds the call's own address and not the listener, so this clause alone decides.
    elsewhere = {"oast_listener": "10.20.1.9", "oast_port": 8888, "oast_network": "10.20.0.0/24"}
    decision = ask(with_cb(with_oast(BASE, elsewhere), "10.20.1.9", 8888))
    assert not decision.allow
    assert LISTENER_ALONE in decision.reasons, decision.reasons


# The recorded listener itself is refused as a callback when it is an address the scope excludes, a flagged decoy or a
# never-connect address, in the words of the listener proof, and when a scope target covers it, in words of its own:
# its own address, a range that holds it, or a name the scope's resolved record points at
# it. Each case holds every other clause of the gate's rules true (the callback is the recorded listener, on its port,
# inside its network, and the call's own address is on that network), and the same call with no callback is allowed,
# so that one clause alone decides. For each: the record, the change to the scope,
# and the one reason the gate gives.
LISTENER_REFUSED = {
    "in an excluded range": (OAST, {"excluded": [*SCOPE["excluded"], "10.20.1.0/28"]}, LISTENER_ALONE),
    "a flagged decoy": (OAST, {"flagged_decoys": [*SCOPE["flagged_decoys"], "10.20.1.9"]}, LISTENER_ALONE),
    "a never-connect address": ({"oast_listener": "169.254.169.254", "oast_port": 8888, "oast_network": "0.0.0.0/0"}, {}, LISTENER_ALONE),
    "a scope target": (OAST, {"targets": [*SCOPE["targets"], "10.20.1.9"]}, SCOPE_COVERS),
    "inside a scope target range": (OAST, {"targets": [*SCOPE["targets"], "10.20.1.0/24"]}, SCOPE_COVERS),
    "the lab network listed whole as a scope target": (OAST, {"targets": [*SCOPE["targets"], "10.20.0.0/16"]}, SCOPE_COVERS),
    "the address a scope target name resolves to": (OAST, {"targets": [*SCOPE["targets"], "callback-host"], "resolved": {**SCOPE["resolved"], "callback-host": ["10.20.1.9"]}},
                                                      SCOPE_COVERS),
}


@needs_opa
@pytest.mark.parametrize("case", sorted(LISTENER_REFUSED))
def test_a_recorded_listener_the_scope_keeps_out_is_refused_as_a_callback(case):
    record, change, why = LISTENER_REFUSED[case]
    scope = {**SCOPE, **change}
    plain = ask(with_oast(BASE, record), scope)
    assert plain.allow, plain.reasons
    decision = ask(with_cb(with_oast(BASE, record), record["oast_listener"], record["oast_port"]), scope)
    assert not decision.allow
    assert decision.reasons == [why], decision.reasons


@needs_opa
def test_the_scope_covers_refusal_is_said_for_that_cause_alone():
    # The words are for a scope that covers the listener, so an operator who listed the lab network whole
    # is told why. They are said beside whatever else is wrong with the callback, never of a call that opens no
    # callback, and never under a scope that covers nothing of the listener.
    covering = {**SCOPE, "targets": [*SCOPE["targets"], "10.20.1.0/24"]}
    both = ask(with_cb(with_oast(BASE), "10.20.1.8", 8888), covering)
    assert not both.allow and sorted(both.reasons) == sorted([LISTENER_ALONE, SCOPE_COVERS]), both.reasons
    assert ask(with_oast(BASE), covering).allow
    elsewhere = ask(with_cb(with_oast(BASE), "10.20.1.8", 8888))
    assert not elsewhere.allow and elsewhere.reasons == [LISTENER_ALONE], elsewhere.reasons
    # With no listener recorded there is no address a scope could cover, so the words are not said.
    unrecorded = ask(with_cb(BASE, "10.20.1.9", 8888), covering)
    assert not unrecorded.allow and SCOPE_COVERS not in unrecorded.reasons, unrecorded.reasons


@needs_opa
def test_a_scope_target_range_that_ends_beside_the_listener_leaves_the_callback_open():
    # 10.20.1.0/29 ends at 10.20.1.7, two short of the listener: the range covers nothing of it.
    beside = {**SCOPE, "targets": [*SCOPE["targets"], "10.20.1.0/29"]}
    opened = ask(with_cb(with_oast(BASE), "10.20.1.9", 8888), beside)
    assert opened.allow, opened.reasons


@needs_opa
def test_a_callback_call_whose_target_is_off_the_listeners_network_is_refused():
    # The planted address means the listener only to a host on the listener's network. The recorded
    # network holds the listener and not the call's own address, so the same call with no callback is allowed and the
    # callback is refused.
    narrow = {"oast_listener": "10.20.1.9", "oast_port": 8888, "oast_network": "10.20.1.0/24"}
    assert ask(with_oast(BASE, narrow)).allow, ask(with_oast(BASE, narrow)).reasons
    decision = ask(with_cb(with_oast(BASE, narrow), "10.20.1.9", 8888))
    assert not decision.allow
    assert decision.reasons == [LISTENER_ALONE], decision.reasons
    # With no resolved address there is no address to place on the network, so the callback stays shut.
    unresolved = {k: v for k, v in BASE.items() if k != "resolved_address"}
    assert ask(with_oast(unresolved)).allow, ask(with_oast(unresolved)).reasons
    decision = ask(with_cb(with_oast(unresolved), "10.20.1.9", 8888))
    assert not decision.allow
    assert decision.reasons == [LISTENER_ALONE], decision.reasons


@needs_opa
def test_a_scope_name_with_no_resolved_record_does_not_cover_the_listener():
    # A known gap: the gate cannot place a bare name, so a callback call whose scope lists a name (with
    # no resolved record) that would resolve to the listener runs today. knight verify catches the plant that follows.
    scope = {**SCOPE, "targets": [*SCOPE["targets"], "knight-oast.lab.test"]}
    decision = ask(with_cb(with_oast(BASE), "10.20.1.9", 8888), scope)
    assert decision.allow, decision.reasons


@needs_opa
def test_a_callback_call_with_an_ipv6_resolved_address_is_refused():
    # A3 fails closed for an IPv6 resolved address, since the IPv4 listener network cannot
    # contain it.
    v6 = {**BASE, "resolved_address": "2001:db8::5"}
    decision = ask(with_cb(with_oast(v6), "10.20.1.9", 8888))
    assert not decision.allow
    assert LISTENER_ALONE in decision.reasons, decision.reasons


@needs_opa
def test_a_non_oast_profile_cannot_open_a_callback():
    # The baseline profile is allowed on its own, but the catalog does not list it
    # under oast, so it opens no callback.
    assert ask(with_oast(BASELINE)).allow, ask(with_oast(BASELINE)).reasons
    decision = ask(with_cb(with_oast(BASELINE), "10.20.1.9", 8888))
    assert not decision.allow
    assert NOT_OAST in decision.reasons, decision.reasons


@needs_opa
def test_an_absent_listener_record_refuses_a_callback():
    decision = ask(with_cb(BASE, "10.20.1.9", 8888))
    assert not decision.allow
    assert NO_LISTENER in decision.reasons, decision.reasons


@needs_opa
def test_a_malformed_listener_record_refuses_a_callback():
    bad_addr = {"oast_listener": "not-an-ip", "oast_port": 8888, "oast_network": "10.20.0.0/24"}
    bad_port = {"oast_listener": "10.20.1.9", "oast_port": 0, "oast_network": "10.20.0.0/24"}
    bad_net = {"oast_listener": "10.20.1.9", "oast_port": 8888, "oast_network": "nonsense"}
    for record in (bad_addr, bad_port, bad_net):
        decision = ask(with_cb(with_oast(BASE, record), "10.20.1.9", 8888))
        assert not decision.allow
        assert NO_LISTENER in decision.reasons, decision.reasons


@needs_opa
def test_a_call_that_names_the_listener_as_its_target_is_refused():
    # Once Knight records a listener, a call whose target or resolved address is that
    # listener is refused by its own rule, even when the scope lists the address.
    listing = {**SCOPE, "targets": [*SCOPE["targets"], "10.20.1.9"]}
    as_target = ask(with_oast({**BASELINE, "target": "10.20.1.9"}), listing)
    assert not as_target.allow
    assert NEVER_TARGET in as_target.reasons, as_target.reasons
    as_resolved = ask(with_oast({**BASELINE, "resolved_address": "10.20.1.9"}), listing)
    assert not as_resolved.allow
    assert NEVER_TARGET in as_resolved.reasons, as_resolved.reasons


# --- a harness-only field never rides the osint path --------------------
# The osint lane reaches a third-party source, never a target, so the main allow path's rules do not
# run for it. Because `deny` never grants, a harness-only field only the main path reads could ride an
# osint call to a decision the osint path omits; osint_checks now refuses it. The test iterates
# run.HARNESS_ONLY so a field added later is covered: it is denied by default until it is placed in
# OSINT_MAY_HOLD on purpose.

# A base osint call the gate allows on its own: a crtsh lookup of a listed domain on port 443.
OSINT_BLOCK = {
    "subjects": {"domains": ["example.com"], "hostnames": [], "organizations": [], "asns": [],
                 "ip_ranges": [], "code_orgs": [], "cloud_accounts": []},
    "sources": ["crtsh"], "third_party_lookups": "allowed", "personal_data": "redact", "keep_raw": False,
}
OSINT_SCOPE = {**SCOPE, "osint": OSINT_BLOCK}
OSINT_CALL = {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "crtsh",
              "subject_kind": "domain", "subject": "example.com", "destination": "crt.sh", "egress_port": 443}

# Harness-only fields a path other than the gate's main allow path also reads, so an osint call may
# legitimately hold one: egress_port is the osint egress port; daemon and planned are infra the osint
# path ignores; resolved_address the osint path already forbids by name; host_platform is what gate.ask
# writes on every call, the caller's dropped, for the never-connect rows; the rest belong to other
# target lanes. Every other harness-only field is one only the main allow path reads.
OSINT_MAY_HOLD = {"resolved_address", "planned", "egress_port", "replay_of", "ai_endpoint", "mcp_server", "caldera_server", "daemon",
                  "egress_proxy", "host_platform"}

# A value for each main-path-only harness field that would sail through on the main path; the default
# covers any field added to run.HARNESS_ONLY later, which is then denied by default.
HARNESS_VALUE = {"callback_address": "10.20.1.9", "callback_port": 8888, "oast_listener": "10.20.1.9",
                 "oast_port": 8888, "oast_network": "10.20.0.0/24", "metadata_reach": "169.254.169.254"}


@needs_opa
def test_no_main_path_only_harness_field_rides_an_osint_call():
    assert ask(OSINT_CALL, OSINT_SCOPE).allow, ask(OSINT_CALL, OSINT_SCOPE).reasons
    checked = [f for f in run.HARNESS_ONLY if f not in OSINT_MAY_HOLD]
    assert checked, "no main-path-only harness field is being checked"
    for field in run.HARNESS_ONLY:
        if field in OSINT_MAY_HOLD:
            continue
        call = {**OSINT_CALL, field: HARNESS_VALUE.get(field, "10.20.1.9")}
        assert not ask(call, OSINT_SCOPE).allow, field


def test_the_osint_rule_names_every_main_path_only_harness_field_and_no_other():
    # api_map_pages joined run.HARNESS_ONLY (60f4ac1cd) without joining the gate's osint rule, so an
    # osint call could carry it. The rule's own field list must be the main-path-only harness fields exactly, so a field
    # added to either list without the other fails here, read from the policy text without needing OPA. A capture call's two
    # fields stand in the rule beside them: the harness fills both from the call's inputs
    # (daemons.capture_fields), run.HARNESS_ONLY leaves them out on purpose, and so the rule refuses a caller's own.
    text = (REPO / "policy" / "gate.rego").read_text(encoding="utf-8")
    body = re.search(r"^osint_no_listener_fields if \{\n(.*?)^\}", text, re.M | re.S)
    assert body, "gate.rego has no osint_no_listener_fields rule"
    lines = [line.strip() for line in body.group(1).splitlines() if line.strip()]
    named = [re.fullmatch(r'not "([a-z0-9_]+)" in object\.keys\(input\)', line) for line in lines]
    assert all(named), [line for line, m in zip(lines, named, strict=True) if not m]
    fields = [m.group(1) for m in named if m]
    assert len(fields) == len(set(fields)), fields
    capture = set(daemons.capture_fields({"lane": "capture"}))
    assert capture == {"sensor_ref", "keep"} and not capture & set(run.HARNESS_ONLY)
    assert sorted(fields) == sorted({f for f in run.HARNESS_ONLY if f not in OSINT_MAY_HOLD} | capture)
