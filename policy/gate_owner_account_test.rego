package knight.gate_owner_account_test

# A two-account read names a second test account, the
# owner whose object the account reads (owner_account). The owner must be an
# id the signed scope lists for the call's own target, another id than the
# account, signing in by the same step, and named only beside an account. A
# signed approval binds it: an approval for no owner or for another owner
# covers nothing. Each refusal names ids and the target only. An OSINT call
# never carries one. Each test below failed before: the gate read no
# owner_account.

import rego.v1

import data.knight.gate
import data.knight.gate_osint_test as o
import data.knight.gate_test.noon
import data.knight.gate_test.recon
import data.knight.gate_test.scope as base_scope

step := {"kind": "json", "path": "/api/login", "username_field": "name", "password_field": "password", "session": {"kind": "bearer", "name": "token"}, "check_path": "/api/session", "port": 8080}

owner := {"id": "owner", "target": "juice-shop", "role": "owner", "credential_ref": "lab-owner", "signin": step}

other := {"id": "other", "target": "juice-shop", "role": "other", "credential_ref": "lab-other", "signin": step}

elsewhere := {"id": "elsewhere", "target": "10.20.0.0/24", "role": "owner", "credential_ref": "lab-elsewhere", "signin": step}

stepped := {"id": "stepped", "target": "juice-shop", "role": "owner", "credential_ref": "lab-stepped", "signin": object.union(step, {"path": "/api/other-login"})}

scope := object.union(base_scope, {"accounts": [owner, other, elsewhere, stepped]})

# A sign-in, since only the sign-in tool's swap, swaplist and seed name an owner;
# until then these tests named one on a scout call.
call := object.union(recon, {
	"lane": "web", "tool": "signin", "profile": "account", "egress_port": 8080, "inputs": {"scheme": "https", "port": 8080},
	"args_sha256": "aaa", "exec_sha256": "eee", "account": "other",
})

swap(o_id) := object.union(call, {"profile": "swap", "owner_account": o_id})

checks(i) if gate.checks_but_approval with input as i with data.scope as scope with time.now_ns as noon

reasons(i) := r if r := gate.deny with input as i with data.scope as scope with time.now_ns as noon

allowed(i) if gate.allow with input as i with data.scope as scope with time.now_ns as noon

approval(c) := {
	"signature_verified": true,
	"signed_by": "operator-1",
	"engagement": c.engagement,
	"run_id": c.run_id,
	"lane": c.lane,
	"tool": c.tool,
	"profile": c.profile,
	"target": c.target,
	"args_sha256": c.args_sha256,
	"exec_sha256": c.exec_sha256,
	"account": c.account,
	"expires": "2026-10-16T00:00:00Z",
}

with_approval(c, a) := object.union(c, {"approval": a})

# --- what passes ------------------------------------------------------------

test_a_listed_owner_beside_a_listed_account_with_one_step_passes if checks(swap("owner"))

test_a_sign_in_with_no_owner_is_checked_as_before if checks(call)

test_a_signed_swap_runs if allowed(with_approval(swap("owner"), object.union(approval(swap("owner")), {"owner_account": "owner"})))

# --- the owner refused, each with its own reason ----------------------------

test_an_owner_with_no_account_is_refused if {
	i := object.remove(swap("owner"), ["account"])
	not checks(i)
	"the call for target \"juice-shop\" names an owner account and no account to read as, so nothing is compared" in reasons(i)
}

test_an_owner_that_is_no_id_is_refused if {
	every v in [7, "", "Owner", "owner account", {"id": "owner"}] {
		not checks(swap(v))
		"the owner account this call names for target \"juice-shop\" is not an id of 1 to 64 lower-case letters, digits, hyphens or underscores, so it names no test account of the signed scope" in reasons(swap(v))
	}
}

test_an_unlisted_owner_is_refused if {
	not checks(swap("nobody"))
	"the test account this call names as the owner is not listed in the signed scope for target \"juice-shop\"" in reasons(swap("nobody"))
}

test_an_owner_listed_for_another_target_is_refused if {
	not checks(swap("elsewhere"))
	"the test account this call names as the owner is not listed in the signed scope for target \"juice-shop\"" in reasons(swap("elsewhere"))
}

test_the_account_as_its_own_owner_is_refused if {
	not checks(swap("other"))
	"the call for target \"juice-shop\" names one test account as both the owner and the account, and a two-account read compares two accounts" in reasons(swap("other"))
}

test_an_owner_with_another_sign_in_step_is_refused if {
	not checks(swap("stepped"))
	"the two test accounts this call names for target \"juice-shop\" sign in by different steps in the signed scope, and a two-account read signs both in by one" in reasons(swap("stepped"))
}

test_no_reason_quotes_an_id_a_role_or_a_handle if {
	every v in ["nobody", "elsewhere", "other", "stepped"] {
		every m in reasons(swap(v)) {
			not contains(m, "lab-")
			not contains(m, "/api/")
			not contains(m, sprintf("%q", [v]))
		}
	}
}

# --- the approval binds the owner ------------------------------------------

test_an_approval_with_no_owner_does_not_cover_a_swap if {
	not allowed(with_approval(swap("owner"), approval(swap("owner"))))
}

test_an_approval_for_another_owner_does_not_cover_the_swap if {
	a := object.union(approval(swap("owner")), {"owner_account": "stepped"})
	not allowed(with_approval(swap("owner"), a))
}

test_an_approval_naming_an_owner_does_not_cover_the_read_with_none if {
	a := object.union(approval(call), {"owner_account": "owner"})
	not allowed(with_approval(call, a))
}

test_an_unsigned_swap_is_refused if not allowed(swap("owner"))

# --- an OSINT call never carries one ----------------------------------------

osint_scope := object.union(o.scope, {"accounts": [owner, other]})

test_the_osint_ask_without_an_owner_runs if gate.allow with input as o.ct with data.scope as osint_scope with time.now_ns as noon

test_an_osint_call_with_an_owner_account_is_refused_with_one_reason if {
	i := object.union(o.ct, {"owner_account": "owner"})
	not gate.allow with input as i with data.scope as osint_scope with time.now_ns as noon
	r := gate.deny with input as i with data.scope as osint_scope with time.now_ns as noon
	r == {"an OSINT call names a subject, never a test account; remove owner_account"}
}
