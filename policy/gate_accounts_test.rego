package knight.gate_accounts_test

# A call may name a test account only when the signed
# scope lists that id for the call's own target. A present account key that
# is not a non-empty string, or names an id listed for another target or not
# at all, is refused with a reason that names the id and the target only. An
# OSINT call never carries an account.

import rego.v1

import data.knight.gate
import data.knight.gate_osint_test as o
import data.knight.gate_test.noon
import data.knight.gate_test.recon
import data.knight.gate_test.scope

accounts := [
	{"id": "deploy", "target": "juice-shop", "role": "customer", "credential_ref": "lab-deploy"},
	{"id": "ops", "target": "10.20.0.0/24", "role": "admin", "credential_ref": "lab-ops"},
]

with_accounts := object.union(scope, {"accounts": accounts})

naming(v) := object.union(recon, {"account": v})

checks(i, s) if gate.checks_but_approval with input as i with data.scope as s with time.now_ns as noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as noon

not_a_string := "the account this call names for target \"juice-shop\" is not an id of 1 to 64 lower-case letters, digits, hyphens or underscores, so it names no test account of the signed scope"

unlisted(_, t) := sprintf("the test account this call names is not listed in the signed scope for target %q", [t])

# --- what passes this check ------------------------------------------------

test_a_call_with_no_account_key_passes if {
	checks(recon, with_accounts)
	every m in reasons(recon, with_accounts) {
		not contains(m, "account")
	}
}

test_an_id_listed_for_the_calls_target_passes if checks(naming("deploy"), with_accounts)

test_an_id_listed_under_a_range_holding_the_calls_address_passes if {
	i := object.union(naming("ops"), {"target": "10.20.0.5"})
	checks(object.union(recon, {"target": "10.20.0.5"}), with_accounts)
	checks(i, with_accounts)
}

# --- a present value that is not a non-empty string ------------------------

test_a_number_is_refused_with_its_reason if {
	not checks(naming(7), with_accounts)
	not_a_string in reasons(naming(7), with_accounts)
}

test_an_object_is_refused_with_its_reason if {
	i := naming({"id": "deploy"})
	not checks(i, with_accounts)
	not_a_string in reasons(i, with_accounts)
}

test_null_is_refused_with_its_reason if {
	not checks(naming(null), with_accounts)
	not_a_string in reasons(naming(null), with_accounts)
}

test_an_empty_string_is_refused_with_its_reason if {
	not checks(naming(""), with_accounts)
	not_a_string in reasons(naming(""), with_accounts)
}

# false, true and a list were not tested before:
# a mutation of account_given to `if input.account` let false
# through.
test_false_true_and_a_list_are_refused_with_the_fixed_reason if {
	every v in [false, true, [], ["deploy"]] {
		not checks(naming(v), with_accounts)
		not_a_string in reasons(naming(v), with_accounts)
	}
}

# A string outside the id pattern gets the fixed reason and is never quoted,
# however long. The two cases with a
# line feed hold the pattern's anchors to the whole string (a multi-line
# change once passed every test).
long_id := concat("", [x | some _ in numbers.range(1, 20000); x := "a"])

test_a_string_outside_the_id_pattern_is_refused_and_not_quoted if {
	every v in ["Deploy", "deploy ", "de ploy", "deploy.x", "deploy\n", "x\ndeploy", concat("", ["d", substring(long_id, 0, 64)]), long_id] {
		not checks(naming(v), with_accounts)
		reasons(naming(v), with_accounts) == {not_a_string}
	}
}

test_an_id_of_64_characters_is_read_as_an_id if {
	id := substring(long_id, 0, 64)
	reasons(naming(id), with_accounts) == {unlisted(id, "juice-shop")}
}

# --- an id the scope does not list for this target -------------------------

test_an_id_listed_for_another_target_is_refused_with_its_reason if {
	not checks(naming("ops"), with_accounts)
	unlisted("ops", "juice-shop") in reasons(naming("ops"), with_accounts)
}

test_an_id_the_scope_never_lists_is_refused_with_its_reason if {
	not checks(naming("ghost"), with_accounts)
	unlisted("ghost", "juice-shop") in reasons(naming("ghost"), with_accounts)
}

test_a_scope_with_no_accounts_block_refuses_every_account if {
	not checks(naming("deploy"), scope)
	unlisted("deploy", "juice-shop") in reasons(naming("deploy"), scope)
}

# An accounts value that is not a list lists nothing, as accounts.listed reads
# it.
test_an_accounts_mapping_lists_nothing if {
	s := object.union(scope, {"accounts": {"k": {"id": "deploy", "target": "juice-shop", "role": "customer", "credential_ref": "lab-deploy"}}})
	not checks(naming("deploy"), s)
	unlisted("deploy", "juice-shop") in reasons(naming("deploy"), s)
}

test_a_reason_names_no_role_and_no_credential_handle if {
	every v in [7, null, "", "ops", "ghost"] {
		every m in reasons(naming(v), with_accounts) {
			not contains(m, "lab-")
			not contains(m, "ghost")
			not contains(m, "\"ops\"")
			not contains(m, "customer")
			not contains(m, "admin")
		}
	}
}

# --- an OSINT call never carries an account -------------------

osint_scope := object.union(o.scope, {"accounts": accounts})

osint_allowed(i) if gate.allow with input as i with data.scope as osint_scope with time.now_ns as noon

osint_reasons(i) := r if r := gate.deny with input as i with data.scope as osint_scope with time.now_ns as noon

osint_refusal := "an OSINT call names a subject, never a test account; remove account"

test_the_osint_ask_without_an_account_runs if osint_allowed(o.ct)

# Exactly one reason: before, a string account also raised credential_use and
# the never-auto reason advised lifting it in the scope.
test_an_osint_ask_naming_a_listed_account_is_refused_with_its_reason if {
	i := object.union(o.ct, {"account": "deploy"})
	not osint_allowed(i)
	osint_reasons(i) == {osint_refusal}
}

test_an_osint_ask_with_a_false_account_is_refused_with_its_reason if {
	i := object.union(o.ct, {"account": false})
	not osint_allowed(i)
	osint_reasons(i) == {osint_refusal}
}

test_an_osint_ask_with_a_null_account_is_refused_with_its_reason if {
	i := object.union(o.ct, {"account": null})
	not osint_allowed(i)
	osint_refusal in osint_reasons(i)
}
