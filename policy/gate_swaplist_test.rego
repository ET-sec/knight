package knight.gate_swaplist_test

# The list profile reads what another
# account owns, as the swap does, so every rule on a two-account read holds for
# it: an owner is named, its own signed approval binds both accounts, it goes to
# the accounts' port, and nothing but that approval covers it. Each test below
# failed before the gate knew the profile.

import rego.v1

import data.knight.gate
import data.knight.gate_owner_account_test as oa
import data.knight.gate_swap_test as gs

list := object.union(oa.swap("owner"), {"profile": "swaplist"})

test_a_list_signed_for_its_owner_runs if {
	gs.allowed_with(gs.signed(list, "owner"), oa.scope)
}

test_an_unsigned_list_is_refused_at_every_level if {
	every l in gate.autonomy_levels {
		not gs.allowed_with(list, gs.level(l))
		not gs.allowed_with(list, gs.waived(l))
		gs.swap_reason in gs.reasons_with(list, gs.level(l))
	}
}

test_a_list_signed_for_another_owner_is_refused if {
	not gs.allowed_with(gs.signed(list, "other"), oa.scope)
}

test_a_list_that_names_no_owner_is_refused if {
	none := object.remove(list, ["owner_account"])
	not gs.allowed_with(gs.signed(none, "owner"), oa.scope)
	some r in gs.reasons_with(none, oa.scope)
	contains(r, "names no owner account")
}

test_an_account_call_still_names_no_owner if {
	one := object.union(list, {"profile": "account"})
	some r in gs.reasons_with(one, oa.scope)
	contains(r, "only the sign-in tool's swap, swaplist and seed profiles")
}
