package knight.gate_account_test

# A call that names a test account carries the
# never-auto effect credential_use, so it runs only with a signed approval,
# at every autonomy level, and the scope cannot waive it.

import rego.v1

import data.knight.gate
import data.knight.gate_autonomy_test.garak_harmful
import data.knight.gate_autonomy_test.garak_standing
import data.knight.gate_test.capture_scope
import data.knight.gate_test.exploit
import data.knight.gate_test.noon
import data.knight.gate_test.recon
import data.knight.gate_test.scope as base_scope
import data.knight.gate_test.signed_capture

# The accounts the calls below name are ones the signed scope lists for their
# target, so the account check (accounts_ok) passes and only the
# signature decides. Two accounts on one target, so an approval for one can be
# tried on the other.
deploy := {"id": "deploy", "target": "juice-shop", "role": "customer", "credential_ref": "lab-deploy"}

admin := {"id": "admin", "target": "juice-shop", "role": "administrator", "credential_ref": "lab-admin"}

scope := object.union(base_scope, {"accounts": [deploy, admin]})

level(l) := object.union(scope, {"autonomy": {"level": l}})

# A free-class call with the hashes a signed approval binds to.
call := object.union(recon, {"args_sha256": "aaa", "exec_sha256": "eee"})

with_account := object.union(call, {"account": "deploy"})

# The approval for exactly that call (gate.signed checks every field). It
# names the call's profile and account when the call names them, as the
# harness's approval does once approval.BOUND holds account.
approval_for(c) := object.union(approval_fields(c), object.filter(c, ["account", "profile"]))

approval_fields(c) := {
	"signature_verified": true,
	"signed_by": "operator-1",
	"engagement": c.engagement,
	"run_id": c.run_id,
	"lane": c.lane,
	"tool": c.tool,
	"target": c.target,
	"args_sha256": c.args_sha256,
	"exec_sha256": c.exec_sha256,
	"expires": "2026-10-16T00:00:00Z",
}

signed_call(c) := object.union(c, {"approval": approval_for(c)})

allowed_with(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as noon

effects_with(i, s) := e if e := gate.call_effects with input as i with data.scope as s with time.now_ns as noon

# --- the effect is raised exactly when an account is named ----------------

test_an_account_raises_credential_use if "credential_use" in effects_with(with_account, scope)

test_no_account_no_credential_use if not "credential_use" in effects_with(call, scope)

test_an_empty_account_raises_nothing if {
	not "credential_use" in effects_with(object.union(call, {"account": ""}), scope)
}

# --- control: the same call with no account runs on its own ---------------

test_the_call_without_an_account_runs if allowed_with(call, level("ask"))

# --- refused without a signature, at every level --------------------------

test_refused_unsigned_at_every_level if {
	every l in gate.autonomy_levels {
		not allowed_with(with_account, level(l))
	}
}

test_refused_unsigned_with_no_autonomy_block if not allowed_with(with_account, scope)

# --- allowed with a signature, at every level -----------------------------

test_allowed_signed_at_every_level if {
	every l in gate.autonomy_levels {
		allowed_with(signed_call(with_account), level(l))
	}
}

# --- binding: the approval covers one call ---------------------------------
# gate.signed holds the approval's account equal to the call's, an absent one
# equal only to an absent one. In each test below only the account differs
# between the call the approval was signed for and the call that runs, every
# hash and every other field the same.

with_admin := object.union(call, {"account": "admin"})

test_an_approval_for_the_call_with_no_account_does_not_cover_a_sign_in if {
	approval_for(call) == object.remove(approval_for(with_account), ["account"])
	not allowed_with(object.union(with_account, {"approval": approval_for(call)}), level("ask"))
	sign_in_reason in reasons_with(object.union(with_account, {"approval": approval_for(call)}), level("ask"))
}

test_an_approval_for_one_account_does_not_cover_another if {
	object.remove(approval_for(with_account), ["account"]) == object.remove(approval_for(with_admin), ["account"])
	not allowed_with(object.union(with_admin, {"approval": approval_for(with_account)}), level("ask"))
	allowed_with(object.union(with_admin, {"approval": approval_for(with_admin)}), level("ask"))
}

# An exploit class call, which needs the approval whatever it names, so the
# approval alone decides.
exploit_call := object.union(exploit, {"args_sha256": "aaa", "exec_sha256": "eee"})

test_an_approval_naming_an_account_does_not_cover_the_call_with_none if {
	not allowed_with(object.union(exploit_call, {"approval": approval_for(object.union(exploit_call, {"account": "deploy"}))}), level("ask"))
	allowed_with(object.union(exploit_call, {"approval": approval_for(exploit_call)}), level("ask"))
}

test_refused_with_an_approval_for_other_arguments if {
	other := object.union(with_account, {"args_sha256": "bbb"})
	not allowed_with(object.union(with_account, {"approval": approval_for(other)}), level("standing"))
}

test_refused_with_an_unverified_approval if {
	a := object.union(approval_for(with_account), {"signature_verified": false})
	not allowed_with(object.union(with_account, {"approval": a}), level("standing"))
}

test_refused_with_an_approval_for_another_target if {
	a := object.union(approval_for(with_account), {"target": "keycloak"})
	not allowed_with(object.union(with_account, {"approval": a}), level("standing"))
}

# --- the scope cannot waive it -----------

waived(l) := object.union(level(l), {"autonomy": {"level": l, "allow_never_auto": ["credential_use"]}})

test_allow_never_auto_does_not_waive_a_sign_in if {
	every l in gate.autonomy_levels {
		not allowed_with(with_account, waived(l))
	}
}

test_a_signed_sign_in_still_runs_when_the_scope_lists_it if {
	allowed_with(signed_call(with_account), waived("standing"))
}

# --- a standing approval never covers it ----------------------------------

test_a_standing_approval_never_covers_a_sign_in if {
	s := object.union(level("standing"), {"standing_approvals": [{
		"lane": call.lane, "tool": call.tool, "target": call.target,
		"exec_sha256": call.exec_sha256, "expires": "2026-10-20T00:00:00Z",
	}]})
	not allowed_with(with_account, s)
}

# --- the reason names the account and offers only a signature -------------

sign_in_reason := "a call that signs in as a test account uses a credential and needs a signed approval: knight approve --call for that call, or knight approve --plan for its plan; no standing approval, autonomy level or allow_never_auto entry covers it"

reasons_with(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as noon

test_an_unsigned_sign_in_is_refused_with_its_own_reason if {
	every l in gate.autonomy_levels {
		sign_in_reason in reasons_with(with_account, level(l))
	}
}

test_the_reason_never_offers_allow_never_auto_for_a_sign_in if {
	r := reasons_with(with_account, waived("standing"))
	sign_in_reason in r
	every m in r {
		not contains(m, "add each effect to autonomy.allow_never_auto")
	}
}

test_a_signed_sign_in_has_no_sign_in_reason if not sign_in_reason in reasons_with(signed_call(with_account), level("ask"))

# --- exploit and capture work: no standing approval or level covers it ----
# Each scope below also lifts credential_use under allow_never_auto, so only
# the sign-in switch keeps that effect uncovered. Each gated class call runs
# on its own without an account (the control) and is refused with the sign-in
# reason once it names a listed account (a
# mutation limiting the switch to free class calls passed every test).

listing(s, t) := object.union(s, {
	"accounts": [object.union(deploy, {"target": t})],
	"autonomy": {"level": s.autonomy.level, "allow_never_auto": ["credential_use"]},
})

test_a_standing_approved_planned_exploit_call_is_refused_once_it_names_an_account if {
	s := listing(garak_standing, "juice-shop")
	allowed_with(garak_harmful, s)
	i := object.union(garak_harmful, {"account": "deploy"})
	not allowed_with(i, s)
	sign_in_reason in reasons_with(i, s)
}

test_an_autonomous_planned_exploit_call_is_refused_once_it_names_an_account if {
	s := listing(object.union(garak_standing, {"autonomy": {"level": "autonomous"}, "standing_approvals": []}), "juice-shop")
	allowed_with(garak_harmful, s)
	i := object.union(garak_harmful, {"account": "deploy"})
	not allowed_with(i, s)
	sign_in_reason in reasons_with(i, s)
}

# The approval names no account, so it signs for the call without one and for no other.
test_a_signed_capture_call_is_refused_once_it_names_an_account if {
	s := listing(capture_scope, "10.20.0.0/24")
	c := signed_capture
	allowed_with(c, s)
	i := object.union(c, {"account": "deploy"})
	not allowed_with(i, s)
	sign_in_reason in reasons_with(i, s)
}

# --- one reason, the right one --

test_an_unlisted_id_gets_only_the_not_listed_reason if {
	reasons_with(object.union(call, {"account": "ghost"}), level("ask")) == {"the test account this call names is not listed in the signed scope for target \"juice-shop\""}
}

# --- an unlisted or malformed account on gated work: one reason ------------
# account_named holds only for a listed account, so an unlisted id or one
# outside the id pattern on a standing-approved or signed capture call is
# refused with the not-listed or not-an-id reason alone, never also told it
# needs a signed approval.

not_an_id(t) := sprintf("the account this call names for target %q is not an id of 1 to 64 lower-case letters, digits, hyphens or underscores, so it names no test account of the signed scope", [t])

not_listed(_, t) := sprintf("the test account this call names is not listed in the signed scope for target %q", [t])

test_an_unlisted_or_malformed_account_on_a_standing_approved_exploit_call_gets_one_reason if {
	s := listing(garak_standing, "juice-shop")
	i := object.union(garak_harmful, {"account": "ghost"})
	not allowed_with(i, s)
	reasons_with(i, s) == {not_listed("ghost", "juice-shop")}
	j := object.union(garak_harmful, {"account": "Deploy"})
	not allowed_with(j, s)
	reasons_with(j, s) == {not_an_id("juice-shop")}
}

test_an_unlisted_or_malformed_account_on_a_signed_capture_call_gets_one_reason if {
	s := listing(capture_scope, "10.20.0.0/24")
	i := object.union(signed_capture, {"account": "ghost", "approval": {"account": "ghost"}})
	not allowed_with(i, s)
	reasons_with(i, s) == {not_listed("ghost", "10.20.0.5")}
	j := object.union(signed_capture, {"account": "x\ndeploy", "approval": {"account": "x\ndeploy"}})
	not allowed_with(j, s)
	reasons_with(j, s) == {not_an_id("10.20.0.5")}
}
