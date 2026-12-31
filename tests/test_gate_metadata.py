"""The metadata stop (GA-132), read through the Python gate (src/knight/gate.py) and the shipped planner rules.

The Rego suite (policy/gate_metadata_test.rego) proves the rule against a fixed
clock and fixtures; these run the allow and deny cases through gate.ask against
the checkout's real catalog and the real OPA, so the whole layer answers as the
policy does. A finding whose evidence shows a request reached a cloud metadata
address is recorded reachable and stops there: a follow-up that would fetch a
credential from that address names the address it reached in the harness-only
field input.metadata_reach, and the gate then adds never-auto credential_use, so
no autonomy level runs it unsigned. A metadata_reach that is not a cloud metadata
address is refused outright. The rule is dormant cover: no shipped planner rule
proposes such a follow-up, which the last test guards.
"""

from pathlib import Path

import stockexploit
from opabin import needs_opa

from knight import gate

REPO = Path(__file__).resolve().parents[1]

# A scope with a wide window and verified authorization, so gate.ask against the
# real clock allows an infra/stock-exploit call the operator has signed. Modelled on
# the scope in test_gate_oast.py.
SCOPE = {
    "authorization": {
        "address_proofs": {"10.20.0.5": {"attested": True, "strength": "attested_private"}},
        "authority_check": {"confirmed": True, "entry": 1},
        "domain_proofs": {name: {"method": "dns", "strength": "validated", "verified": True}
                          for name in ("10.20.0.0/24", "juice-shop", "keycloak", "tunnel")},
        "letter_sha256": "f00d", "mode": "letter", "signature_verified": True,
    },
    "capture": ["10.20.0.0/24"], "engagement": "lab-001", "excluded": ["tunnel", "10.20.0.16/28"], "flagged_decoys": ["keycloak"],
    "resolved": {"tunnel": [], "keycloak": []},
    "halted": False, "operator": "operator-1", "standing_approvals": [], "targets": ["juice-shop", "keycloak", "10.20.0.0/24"],
    "techniques": ["infra/exploit", "infra/scan"],
    "window": {"start": "2000-01-01T00:00:00Z", "end": "2100-01-01T00:00:00Z"},
}

# A per-call approval for the infra/stock-exploit/check call below, with an expiry
# past the window so the real clock reads it as live.
APPROVAL = {
    "signature_verified": True, "signed_by": "operator-1", "engagement": "lab-001", "run_id": "m1",
    **stockexploit.CALL, "target": "juice-shop",
    "args_sha256": "aaa", "exec_sha256": "eee", "expires": "2100-01-01T00:00:00Z",
}

# An infra/stock-exploit/check call (the tests' own exploit tool), exploit class, which the gate allows on its own
# signed approval. The reached metadata address rides in the harness-only field.
BASE = {
    "engagement": "lab-001", "run_id": "m1", **stockexploit.CALL,
    "target": "juice-shop", "args_sha256": "aaa", "exec_sha256": "eee", "approval": APPROVAL,
}

METADATA = "169.254.169.254"  # gitleaks:allow

DENY_REASON = "a metadata reach is set only to a cloud metadata address, and this one is not"


def ask(call, scope=None):
    return gate.ask(dict(call), scope or SCOPE, REPO, catalog=stockexploit.catalog(gate.read_catalog(REPO)))


@needs_opa
def test_a_metadata_reach_follow_up_runs_signed_and_autonomy_runs_it_only_when_the_scope_names_credential_use():
    # The signed base call is allowed with a reach to a metadata address recorded.
    allowed = ask({**BASE, "metadata_reach": METADATA})
    assert allowed.allow, allowed.reasons
    # The same call without its signature is denied. That holds with or without a reach, since the call is exploit
    # class, so it is the two autonomy cases below that show the reach carries credential_use.
    unsigned = ask({**{k: v for k, v in BASE.items() if k != "approval"}, "metadata_reach": METADATA})
    assert not unsigned.allow
    # An autonomous scope that does not name credential_use cannot run it, but one that does runs it unsigned.
    planned = {**{k: v for k, v in BASE.items() if k != "approval"}, "metadata_reach": METADATA, "planned": True}
    plain = {**SCOPE, "autonomy": {"level": "autonomous", "allow_never_auto": []}}
    allows = {**SCOPE, "autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}}
    assert not ask(planned, plain).allow
    lifted = ask(planned, allows)
    assert lifted.allow, lifted.reasons


@needs_opa
def test_a_metadata_reach_that_is_not_a_metadata_address_is_denied():
    # A plain private address, a non-address string, and a malformed value each refuse the otherwise-allowed signed call.
    for bad in ("10.20.0.5", "not-an-ip", "169.254.169.254.:80"):  # gitleaks:allow
        decision = ask({**BASE, "metadata_reach": bad})
        assert not decision.allow
        assert DENY_REASON in decision.reasons, decision.reasons


def test_no_shipped_planner_rule_proposes_a_metadata_reach_follow_up():
    # The gate rule is dormant cover (GA-132): no scan rule sends a request to a metadata address and no planner rule
    # proposes a credential fetch from a metadata-reaching finding at this head, so nothing sets input.metadata_reach.
    # This guards the fail-open side: when a later part wires such a follow-up it must carry the field, and this fires.
    rules_dir = REPO / "src" / "knight" / "rules"
    assert (rules_dir / "common.py").is_file()
    offenders = [path.name for path in sorted(rules_dir.glob("*.py")) if "metadata_reach" in path.read_text()]
    assert offenders == [], offenders
