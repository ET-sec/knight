package knight.gate_signin_current_test

# The signin move: the catalog lists the sign-in tool as
# current, so the gate may allow a sign-in, and each call still needs a signed
# approval of its own, which binds the account, since no scope lifts a
# sign-in's credential_use. Every test here reads the checked-in catalog, with
# no copy and no override. The first four failed while the catalog listed
# signin as proposed, which the gate refuses for its status alone; the rest
# are their controls, and passed then too.

import rego.v1

import data.knight.gate
import data.knight.gate_test.noon
import data.knight.gate_test.owned_scope
import data.knight.gate_test.scope as letter_scope

lab := "juice-shop.lab.test"

# The lab's own sign-in step, over http, which the gate allows only on a lab
# name (gate_signin_scheme_test.rego).
step := {"kind": "json", "path": "/rest/user/login", "username_field": "email", "password_field": "password", "session": {"kind": "cookie", "name": "token"}, "check_path": "/rest/user/whoami", "port": 3000, "scheme": "http"}

account(id, role, t, s) := {"id": id, "target": t, "role": role, "credential_ref": sprintf("lab-%s", [id]), "signin": s}

lab_scope := object.union(owned_scope([lab]), {"accounts": [account("actor", "customer", lab, step), account("owner", "owner", lab, step)]})

profiles := ["account", "swap", "seed", "upgrade"]

# The run loop names the owner of a two-account read and of a seeded read, and
# runs exploit class web work, the seed, on knight-net alone.
extra("swap") := {"owner_account": "owner"}

extra("seed") := {"owner_account": "owner", "daemon": "knight-net"}

extra(p) := {} if not p in {"swap", "seed"}

call(p) := object.union(
	{
		"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "signin", "profile": p,
		"target": lab, "account": "actor", "egress_port": 3000, "args_sha256": "aaa", "exec_sha256": "eee",
		"inputs": {"scheme": "http", "port": 3000, "seed_field": "note"},
	},
	extra(p),
)

approval(i) := {
	"signature_verified": true, "signed_by": "operator-1", "engagement": i.engagement, "run_id": i.run_id,
	"lane": i.lane, "tool": i.tool, "profile": i.profile, "target": i.target, "args_sha256": i.args_sha256,
	"exec_sha256": i.exec_sha256, "account": i.account, "owner_account": object.get(i, "owner_account", null),
	"expires": "2026-10-16T00:00:00Z",
}

signed(i) := object.union(i, {"approval": approval(i)})

allowed(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as noon

status_reason := "tool \"signin\" has status \"proposed\", which the gate refuses"

credential := "a call that signs in as a test account uses a credential and needs a signed approval: knight approve --call for that call, or knight approve --plan for its plan; no standing approval, autonomy level or allow_never_auto entry covers it"

# --- failed while signin was proposed -----------------------------------------

test_the_checked_in_catalog_lists_signin_as_current_and_never_auto_for_its_credential if {
	data.catalog.tools.signin.status == "current"
	every p in profiles {
		"credential_use" in data.catalog.tools.signin.profile_never_auto[p]
	}
	data.catalog.tools.signin.profile_never_auto.seed == ["credential_use", "data_change"]
}

test_a_signed_sign_in_on_the_lab_runs_on_each_profile_but_the_seed_which_waits if {
	every p in ["account", "swap", "upgrade"] {
		allowed(signed(call(p)), lab_scope)
	}
	not allowed(signed(call("seed")), lab_scope)
}

# Unsigned, the credential is what stands in the way, never the status.
test_an_unsigned_sign_in_is_refused_for_its_credential_and_never_for_its_status if {
	every p in profiles {
		not allowed(call(p), lab_scope)
		credential in reasons(call(p), lab_scope)
		not status_reason in reasons(call(p), lab_scope)
	}
}

# Signed, an http sign-in off the lab is refused for the owner's A alone.
test_a_signed_http_sign_in_off_the_lab_is_refused_for_its_scheme_alone if {
	s := object.union(letter_scope, {"accounts": [account("actor", "customer", "juice-shop", step)]})
	i := signed(object.union(call("account"), {"target": "juice-shop"}))
	not allowed(i, s)
	reasons(i, s) == {sprintf("the test account's sign-in step writes http, which sends its password in clear, and a sign-in over http runs only against the practice lab, a target under .lab.test; target %q is not one, so the step must write https or name no scheme", ["juice-shop"])}
}

# --- controls -------------------------------------------------------------------

# An approval binds its account: one signed for the owner covers no sign-in as
# the actor.
test_an_approval_for_another_account_covers_nothing if {
	other := object.union(call("account"), {"approval": approval(object.union(call("account"), {"account": "owner"}))})
	not allowed(other, lab_scope)
	credential in reasons(other, lab_scope)
}

# No autonomy level and no allow_never_auto entry lifts a sign-in's credential.
test_an_autonomous_scope_that_allows_every_never_auto_effect_still_needs_a_signature if {
	s := object.union(lab_scope, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use", "data_change"]}})
	every p in profiles {
		not allowed(call(p), s)
		credential in reasons(call(p), s)
	}
}

test_a_sign_in_runs_in_the_web_lane_alone if {
	every lane in ["ai", "capture", "cicd", "cloud-audit", "emulate", "identity", "infra", "mcp", "re", "scout"] {
		i := signed(object.union(call("account"), {"lane": lane}))
		not allowed(i, lab_scope)
		sprintf("lane %q may not use \"signin\"", [lane]) in reasons(i, lab_scope)
	}
}


# --- The gate holds what the run loop held alone -------------
# the gate let a sign-in with no
# account, a swap with no owner and a call to another port or scheme pass,
# and the run loop refused each first. Every test here but the controls failed
# before: the gate had no such rule.

every_effect := {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use", "data_change"]}}

without(i, keys) := object.remove(i, keys)

# Refused signed and unsigned alike, with the one reason given.
refused_for(i, s, reason) if {
	not allowed(i, s)
	reason in reasons(i, s)
}

test_a_sign_in_always_names_an_account if {
	reason := "a call of the sign-in tool for target \"juice-shop.lab.test\" names no test account, so nothing can sign in"
	every p in ["account", "upgrade"] {
		i := without(call(p), ["account"])
		refused_for(i, lab_scope, reason)
		refused_for(i, object.union(lab_scope, every_effect), reason)
	}
}

test_a_swap_and_a_seed_always_name_an_owner if {
	every p in ["swap", "seed"] {
		i := without(signed(call(p)), ["owner_account"])
		refused_for(i, lab_scope, sprintf("signin/%s reads as one test account what another owns, and the call for target \"juice-shop.lab.test\" names no owner account", [p]))
	}
}

test_no_other_profile_and_no_other_tool_names_an_owner if {
	reason := "the call for target \"juice-shop.lab.test\" names an owner account, and only the sign-in tool's swap, swaplist and seed profiles read what another account owns"
	every p in ["account", "upgrade"] {
		refused_for(signed(object.union(call(p), {"owner_account": "owner"})), lab_scope, reason)
	}
	refused_for(object.union(without(call("swap"), ["profile"]), {"lane": "scout", "tool": "nmap"}), lab_scope, reason)
}

test_a_sign_in_goes_to_its_steps_own_port_and_scheme if {
	reason := "the call for target \"juice-shop.lab.test\" does not go to the port and over the scheme that its test account's sign-in step names in the signed scope, so no password is sent"
	every p in profiles {
		every change in [
			{"egress_port": 3001}, {"egress_port": "3000"}, {"inputs": {"scheme": "https", "port": 3000}},
			{"inputs": {"port": 3000}}, {"inputs": null}, {"inputs": "http"},
		] {
			# Set whole, since object.union would merge the changed inputs into the old ones.
			inputs := object.get(change, "inputs", {"scheme": "http", "port": 3000})
			i := object.union(without(call(p), ["inputs"]), object.union(without(change, ["inputs"]), {"inputs": inputs}))
			refused_for(signed(i), lab_scope, reason)
		}
		refused_for(without(signed(call(p)), ["egress_port"]), lab_scope, reason)
	}
}

test_an_account_with_no_step_or_no_port_in_it_signs_in_nowhere if {
	every s in [null, {}, object.remove(step, ["port"]), "http"] {
		sc := object.union(owned_scope([lab]), {"accounts": [account("actor", "customer", lab, s)]})
		not allowed(signed(call("account")), sc)
	}
}

test_an_upgrade_rides_a_cookie_the_target_set_and_no_other_session if {
	reason := "signin/upgrade rides a session cookie the target set, and the test account this call names for target \"juice-shop.lab.test\" signs in to a session of another kind, which a page on another site never sends"
	every session in [
		{"kind": "bearer", "name": "token"}, {"kind": "bearer", "name": "token", "send": "cookie", "cookie_name": "token"},
		{"kind": "cookie", "name": "token", "send": "cookie", "cookie_name": "other"}, null,
	] {
		s := object.union(owned_scope([lab]), {"accounts": [account("actor", "customer", lab, object.union(object.remove(step, ["session"]), {"session": session}))]})
		refused_for(signed(call("upgrade")), s, reason)
		gate.upgrade_session_ok with input as signed(call("account")) with data.scope as s
	}
}

# A sign-in that names no account is no way past the credential either.
test_no_scope_waives_the_credential_of_any_sign_in_call if {
	s := object.union(lab_scope, every_effect)
	every p in profiles {
		every i in [call(p), without(call(p), ["account"])] {
			"credential_use" in gate.uncovered with input as i with data.scope as s with time.now_ns as noon
		}
	}
}

# --- a seed writes, so it runs in the lab or on staging alone -------------------

https_step := object.union(object.remove(step, ["scheme"]), {"port": 443})

away := "shop.example.com"

away_scope := object.union(letter_scope, {
	"targets": [away],
	"accounts": [account("actor", "customer", away, https_step), account("owner", "owner", away, https_step)],
	# Both names proven, or the missing proof would refuse every call run-wide.
	"authorization": {"domain_proofs": {t: {"verified": true, "method": "dns", "strength": "validated"} | some t in [away, "www.example.com"]}},
})

away_call(p) := signed(object.union(call(p), {"target": away, "egress_port": 443, "inputs": {"scheme": "https", "port": 443, "seed_field": "note"}}))

staged(rows) := object.union(away_scope, {"environments": rows})

seed_place := "signin/seed writes into the target and nothing puts the old value back, so it runs only in the practice lab, a target under .lab.test, or where the signed scope marks the target staging and no scope target beside it may share its front end; target \"shop.example.com\" is neither"

test_a_seed_off_the_lab_runs_only_where_the_scope_marks_staging if {
	refused_for(away_call("seed"), away_scope, seed_place)
	refused_for(away_call("seed"), staged([{"target": away, "environment": "production"}]), seed_place)
	every m in reasons(away_call("seed"), staged([{"target": away, "environment": "staging"}])) {
		not contains(m, "writes into the target")
	}
	gate.seed_place_ok with input as away_call("seed") with data.scope as staged([{"target": away, "environment": "staging"}])
}

test_a_production_target_beside_a_staging_one_keeps_a_seed_out_until_its_addresses_are_recorded if {
	beside := object.union(staged([{"target": away, "environment": "staging"}]), {"targets": [away, "www.example.com"]})
	refused_for(away_call("seed"), beside, seed_place)
	gate.seed_place_ok with input as away_call("seed") with data.scope as object.union(beside, {"resolved": {"www.example.com": []}})
}

# The scope's own unrecorded target is no target's doing, so it never counts
# toward the injection pause, as for the other two staging rules.
test_a_seed_an_unrecorded_target_keeps_out_is_refused_run_wide if {
	beside := object.union(staged([{"target": away, "environment": "staging"}]), {"targets": [away, "www.example.com"]})
	gate.run_wide with input as away_call("seed") with data.scope as beside with time.now_ns as noon
	not gate.run_wide with input as away_call("seed") with data.scope as staged([{"target": away, "environment": "staging"}]) with time.now_ns as noon
	not gate.run_wide with input as away_call("seed") with data.scope as staged([{"target": away, "environment": "production"}]) with time.now_ns as noon
}

test_a_seed_never_writes_the_member_its_own_step_signs_in_by if {
	reason := "signin/seed for target \"juice-shop.lab.test\" names no member to write, or the one its test account's own sign-in step sends its user name or password in, which a seeded read never writes"
	every member in ["email", "Email", "password", null] {
		i := object.union(without(call("seed"), ["inputs"]), {"inputs": {"scheme": "http", "port": 3000, "seed_field": member}})
		refused_for(signed(i), lab_scope, reason)
	}
	gate.seed_member_ok with input as call("seed") with data.scope as lab_scope
	gate.seed_member_ok with input as call("swap") with data.scope as lab_scope
}

test_the_other_three_profiles_need_no_staging_mark if {
	every p in ["account", "swap", "upgrade"] {
		gate.seed_place_ok with input as away_call(p) with data.scope as away_scope
	}
}

# No reason a sign-in is refused for names an account, so none can carry
# an id into the attempt log or the sanitized report.
test_no_reason_names_an_account if {
	named := object.union(owned_scope([lab]), {"accounts": [account("zz-actor", "customer", lab, step), account("zz-owner", "owner", lab, object.union(step, {"path": "/other"}))]})
	every who in [
		{"account": "zz-actor"}, {"account": "zz-ghost"}, {"account": "zz-actor", "owner_account": "zz-owner"},
		{"account": "zz-actor", "owner_account": "zz-actor"}, {"account": "zz-actor", "owner_account": "zz-ghost"},
	] {
		i := object.union(without(call("swap"), ["account", "owner_account"]), who)
		count(reasons(i, named)) > 0
		every m in reasons(i, named) {
			not contains(m, "zz-")
		}
	}
}
