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

swap_reason := "a call that signs in as test account \"other\" uses a credential and needs a signed approval for that call: knight approve --call; no standing approval, autonomy level or allow_never_auto entry covers it"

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
		"lane": c.lane, "tool": c.tool, "target": c.target,
		"exec_sha256": c.exec_sha256, "expires": "2026-10-20T00:00:00Z",
	}]})
	not allowed_with(swap, s)
	swap_reason in reasons_with(swap, s)
}
