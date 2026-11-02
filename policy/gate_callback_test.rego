package knight.gate_callback_test

# The signed phone callback (decision 0030, OQ6). In letter mode the operator
# calls the client back on a number the client publishes and records the
# answer, signed with the operator's key, in the audit chain (knight authorize
# callback). The harness reads the chain and writes what it found under
# authorization.authority_check, which a scope file can never set
# (scope.HARNESS_FIELDS). A letter mode call runs only while a confirmed record
# for the scope's summary stands. A missing or unconfirmed record is the
# run's, never the target's, so it never counts toward the injection pause.
# Other modes and OSINT lookups need no callback.

import rego.v1

import data.knight.gate
import data.knight.gate_osint_test as o
import data.knight.gate_test as g

allowed(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon

run_wide(i, s) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon

# object.union merges objects key by key, so the old check and the authorization block are removed before each is set.
with_check(s, c) := object.union(object.remove(s, ["authorization"]), {"authorization": object.union(object.remove(s.authorization, ["authority_check"]), {"authority_check": c})})

without_check(s) := object.union(object.remove(s, ["authorization"]), {"authorization": object.remove(s.authorization, ["authority_check"])})

needed(why) := sprintf("letter mode needs a phone callback record, signed with the operator's key, that confirms the signer's authority for this scope's summary: %s; record one with knight authorize callback", [why])

withdrawn := "the phone callback recorded at audit chain entry 7 did not confirm the signer's authority"

internal_scope := object.union(
	object.remove(g.scope, ["authorization", "targets", "excluded", "flagged_decoys"]),
	{"targets": ["10.20.0.0/24"], "excluded": [], "flagged_decoys": [], "authorization": g.internal_auth},
)

owned_scope := object.union(
	object.remove(g.scope, ["authorization", "targets", "excluded", "flagged_decoys"]),
	{"targets": ["juice-shop.lab.test"], "excluded": [], "flagged_decoys": [], "authorization": g.self_owned},
)

internal_call := object.union(g.recon, {"target": "10.20.0.5"})

owned_call := object.union(g.recon, {"target": "juice-shop.lab.test"})

test_letter_mode_without_the_callback_record_is_refused if {
	not allowed(g.recon, without_check(g.scope))
	needed("Knight did not look for one") in reasons(g.recon, without_check(g.scope))
	not allowed(g.with_approval(g.signoff), without_check(g.scope))
	not gate.needs_signature with input as g.exploit with data.scope as without_check(g.scope) with time.now_ns as g.noon
}

test_a_missing_callback_record_is_run_wide if {
	run_wide(g.recon, without_check(g.scope))
	run_wide(g.recon, with_check(g.scope, {"confirmed": false, "reason": withdrawn}))
	not run_wide(g.recon, g.scope)
}

test_a_callback_that_did_not_confirm_is_refused if {
	s := with_check(g.scope, {"confirmed": false, "reason": withdrawn})
	not allowed(g.recon, s)
	reasons(g.recon, s) == {needed(withdrawn)}
	every bad in [{"confirmed": "true", "entry": 1}, {"entry": 1}, true, "confirmed", [{"confirmed": true}]] {
		not allowed(g.recon, with_check(g.scope, bad))
		needed("Knight did not look for one") in reasons(g.recon, with_check(g.scope, bad))
	}
}

test_a_confirmed_callback_runs if {
	allowed(g.recon, with_check(g.scope, {"confirmed": true, "entry": 3, "at": "2026-10-14T09:30:00+00:00"}))
	count(reasons(g.recon, g.scope)) == 0
}

test_other_modes_need_no_callback_record if {
	allowed(internal_call, internal_scope)
	allowed(owned_call, owned_scope)
	count(reasons(internal_call, internal_scope)) == 0
	not run_wide(internal_call, internal_scope)
	every c in [{"confirmed": false, "reason": withdrawn}, "nothing"] {
		allowed(internal_call, with_check(internal_scope, c))
		allowed(owned_call, with_check(owned_scope, c))
	}
}

test_an_osint_lookup_needs_no_callback_record if {
	allowed(o.ct, without_check(o.scope))
	allowed(o.ct, with_check(o.scope, {"confirmed": false, "reason": withdrawn}))
	count(reasons(o.ct, without_check(o.scope))) == 0
}
