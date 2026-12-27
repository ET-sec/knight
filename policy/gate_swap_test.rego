package knight.gate_swap_test

# A two-account read signs in as two test accounts, so it is signed-only at
# every autonomy level, whatever the scope says. Its own signed approval binds
# both accounts; an approval for no owner or for another owner covers nothing;
# no allow_never_auto entry and no standing approval covers it. Each test below
# failed while the gate read no owner_account.

import rego.v1

import data.knight.gate
import data.knight.gate_owner_account_test as oa
import data.knight.gate_test.noon

swap := oa.swap("owner")

level(l) := object.union(oa.scope, {"autonomy": {"level": l}})

waived(l) := object.union(oa.scope, {"autonomy": {"level": l, "allow_never_auto": ["credential_use"]}})

allowed_with(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as noon

reasons_with(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as noon

signed(c, owner_id) := object.union(c, {"approval": object.union(oa.approval(c), {"owner_account": owner_id})})

swap_reason := "a call that signs in as a test account uses a credential and needs a signed approval: knight approve --call for that call, or knight approve --plan for its plan; no standing approval, autonomy level or allow_never_auto entry covers it"

# --- signed-only at every level ------------------------------------------------

test_an_unsigned_swap_is_refused_at_every_level if {
	every l in gate.autonomy_levels {
		not allowed_with(swap, level(l))
		swap_reason in reasons_with(swap, level(l))
	}
}

test_a_swap_signed_for_its_owner_runs_at_every_level if {
	every l in gate.autonomy_levels {
		allowed_with(signed(swap, "owner"), level(l))
	}
}

test_an_approval_for_no_owner_or_another_owner_covers_no_swap_at_any_level if {
	unbound := object.union(swap, {"approval": oa.approval(swap)})
	every l in gate.autonomy_levels {
		not allowed_with(unbound, level(l))
		not allowed_with(signed(swap, "stepped"), level(l))
	}
}

test_a_swap_approval_covers_no_call_of_the_same_account_without_an_owner if {
	every l in gate.autonomy_levels {
		not allowed_with(object.union(oa.call, {"approval": object.union(oa.approval(oa.call), {"owner_account": "owner"})}), level(l))
	}
}

# --- the scope cannot waive it ------------------------------------------------

test_allow_never_auto_covers_none_of_a_swap if {
	every l in gate.autonomy_levels {
		not allowed_with(swap, waived(l))
		r := reasons_with(swap, waived(l))
		swap_reason in r
		every m in r {
			not contains(m, "add each effect to autonomy.allow_never_auto")
		}
	}
}

test_a_signed_swap_still_runs_when_the_scope_lists_credential_use if allowed_with(signed(swap, "owner"), waived("standing"))

test_a_standing_approval_never_covers_a_swap if {
	c := oa.call
	s := object.union(level("standing"), {"standing_approvals": [{
		"lane": c.lane, "tool": c.tool, "profile": "swap", "target": c.target,
		"exec_sha256": c.exec_sha256, "expires": "2026-10-20T00:00:00Z",
	}]})
	not allowed_with(swap, s)
	swap_reason in reasons_with(swap, s)
}

# --- An unsigned swap is planned, waiting for a signature -----------------------

# A planned swap of the sign-in tool (lane web, tool signin, profile swap), as
# web-2 plans it and knight plan's preflight asks about it. With the tool
# current, as the catalog lists it, every check but the approval passes,
# so the gate answers needs_signature, which preflight lists for knight approve
# --plan, and never allow. While the tool is proposed it is a plain refusal.
# A one-port profile carries the port it opens (profile.egress_fields), as preflight sets it from the inputs.
signin_swap := object.union(swap, {"lane": "web", "tool": "signin", "profile": "swap", "planned": true, "egress_port": 8080})

signin_current := data.catalog.tools

needs_with(i, s, t) if gate.needs_signature with input as i with data.scope as s with data.catalog.tools as t with time.now_ns as noon

allowed_with_tools(i, s, t) if gate.allow with input as i with data.scope as s with data.catalog.tools as t with time.now_ns as noon

test_an_unsigned_planned_swap_needs_a_signature_at_every_level_once_signin_is_current if {
	every l in gate.autonomy_levels {
		needs_with(signin_swap, level(l), signin_current)
		not allowed_with_tools(signin_swap, level(l), signin_current)
	}
}

# The approval knight approve --plan expands for the call: it names the profile too.
signed_swap := object.union(signin_swap, {"approval": object.union(oa.approval(signin_swap), {"owner_account": "owner", "profile": "swap"})})

test_a_signed_planned_swap_is_allowed_and_no_longer_waits if {
	allowed_with_tools(signed_swap, level("ask"), signin_current)
	not needs_with(signed_swap, level("ask"), signin_current)
}

test_a_planned_swap_whose_owner_check_fails_never_merely_waits_for_a_signature if {
	every o in ["other", "nobody", "stepped"] {
		not needs_with(object.union(signin_swap, {"owner_account": o}), level("ask"), signin_current)
	}
}

signin_proposed := object.union(data.catalog.tools, {"signin": object.union(data.catalog.tools.signin, {"status": "proposed"})})

test_while_signin_is_proposed_a_planned_swap_is_a_plain_refusal if {
	not needs_with(signin_swap, level("ask"), signin_proposed)
}
