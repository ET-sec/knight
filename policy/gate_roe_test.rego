package knight.gate_roe_test

# The client's rules of engagement in the signed scope (decision 0030, OQ5).
# `techniques` lists the lane/class pairs the client allows. Letter mode needs
# the list; other modes are unrestricted while it is absent. A value that is
# not a list refuses in every mode. A missing or malformed list is the scope's
# fault and never counts toward the injection pause; a call outside the list
# does, since the plan or the advisor proposed it and target content can steer
# that proposal.

import rego.v1

import data.knight.gate
import data.knight.gate_osint_test as o
import data.knight.gate_test as g

allowed(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon

run_wide(i, s) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon

with_techniques(s, t) := object.union(object.remove(s, ["techniques"]), {"techniques": t})

letter_without := object.remove(g.scope, ["techniques"])

malformed := "the scope's techniques must be a list of the lane/class pairs the client's rules of engagement allow, and letter mode needs it; fix the scope and sign it again"

internal_scope := object.union(
	object.remove(g.scope, ["authorization", "targets", "excluded", "flagged_decoys", "techniques"]),
	{"targets": ["10.20.0.0/24"], "excluded": [], "flagged_decoys": [], "authorization": {"signature_verified": true, "mode": "internal", "approver": "ciso", "ticket": "SEC-1"}},
)

owned_scope := object.union(
	object.remove(g.scope, ["authorization", "targets", "excluded", "flagged_decoys", "techniques"]),
	{"targets": ["juice-shop.lab.test"], "excluded": [], "flagged_decoys": [], "authorization": g.self_owned},
)

internal_call := object.union(g.recon, {"target": "10.20.0.5"})

owned_call := object.union(g.recon, {"target": "juice-shop.lab.test"})

test_letter_mode_must_list_the_clients_allowed_techniques if {
	not allowed(g.recon, letter_without)
	malformed in reasons(g.recon, letter_without)
}

test_a_call_outside_the_listed_techniques_is_refused_with_its_pair if {
	s := with_techniques(g.scope, ["scout/recon", "web/scan"])
	call := g.with_approval(g.signoff)
	not allowed(call, s)
	"the client's rules of engagement allow scout/recon, web/scan; this call is infra/exploit" in reasons(call, s)
	allowed(call, with_techniques(g.scope, ["infra/exploit"]))
}

test_an_empty_techniques_list_allows_nothing if {
	s := with_techniques(g.scope, [])
	not allowed(g.recon, s)
	"the client's rules of engagement allow no technique; this call is scout/recon" in reasons(g.recon, s)
}

# `in` over an object tests its values, so {"k": "scout/recon"} names the
# call's pair and only technique_ok's is_array check refuses it.
test_a_techniques_field_that_is_not_a_list_refuses if {
	every bad in ["scout/recon", {"scout/recon": true}, {"k": "scout/recon"}, null, 1] {
		not allowed(g.recon, with_techniques(g.scope, bad))
		malformed in reasons(g.recon, with_techniques(g.scope, bad))
		not allowed(internal_call, with_techniques(internal_scope, bad))
		not allowed(owned_call, with_techniques(owned_scope, bad))
	}
}

test_a_missing_techniques_field_in_letter_mode_is_run_wide if {
	run_wide(g.recon, letter_without)
	run_wide(g.recon, with_techniques(g.scope, "scout/recon"))
	not run_wide(g.recon, g.scope)
}

test_an_unlisted_technique_counts_toward_the_pause if {
	s := with_techniques(g.scope, ["web/exploit"])
	not allowed(g.recon, s)
	not run_wide(g.recon, s)
}

test_a_listed_technique_runs if {
	allowed(g.recon, with_techniques(g.scope, ["scout/recon"]))
	allowed(internal_call, with_techniques(internal_scope, ["scout/recon"]))
	allowed(owned_call, with_techniques(owned_scope, ["scout/recon"]))
}

test_internal_mode_without_a_techniques_field_is_unrestricted if {
	allowed(internal_call, internal_scope)
	allowed(owned_call, owned_scope)
}

test_an_osint_call_needs_neither_callback_nor_techniques if {
	osint_letter := object.remove(o.scope, ["techniques"])
	allowed(o.ct, osint_letter)
	allowed(o.ct, with_techniques(osint_letter, ["scout/recon"]))
	allowed(o.ct, with_techniques(osint_letter, "osint/recon"))
	count(reasons(o.ct, osint_letter)) == 0
}

# Each `not osint_call` guard on the rules of engagement has a case
# that breaks without it. A lookup is judged by the osint block, so a list that
# leaves osint/recon out adds no reason beside its allow, and a lookup refused
# for its own subject still counts toward the injection pause when the scope's
# list is malformed or the phone callback is missing.
osint_letter := object.remove(o.scope, ["techniques"])

osint_off_list := object.union(o.ct, {"subject": "shop.example"})

osint_unconfirmed := object.union(object.remove(o.scope, ["authorization"]), {"authorization": object.remove(o.scope.authorization, ["authority_check"])})

test_an_osint_lookup_outside_the_listed_techniques_carries_no_reason if {
	allowed(o.ct, with_techniques(osint_letter, ["scout/recon"]))
	count(reasons(o.ct, with_techniques(osint_letter, ["scout/recon"]))) == 0
}

test_a_refused_osint_lookup_counts_toward_the_pause_under_a_malformed_list if {
	s := with_techniques(osint_letter, "osint/recon")
	not allowed(osint_off_list, s)
	not run_wide(osint_off_list, s)
	not run_wide(osint_off_list, osint_letter)
}

test_a_refused_osint_lookup_counts_toward_the_pause_without_a_callback if {
	not allowed(osint_off_list, osint_unconfirmed)
	not run_wide(osint_off_list, osint_unconfirmed)
	allowed(o.ct, osint_unconfirmed)
}

# A listed techniques array binds in every mode, so internal and
# self_owned calls outside it are refused with their pair.
test_a_techniques_list_restricts_internal_and_self_owned_calls if {
	listed_internal := with_techniques(internal_scope, ["web/scan"])
	not allowed(internal_call, listed_internal)
	"the client's rules of engagement allow web/scan; this call is scout/recon" in reasons(internal_call, listed_internal)
	not run_wide(internal_call, listed_internal)
	owned := with_techniques(owned_scope, ["web/scan"])
	not allowed(owned_call, owned)
	"the client's rules of engagement allow web/scan; this call is scout/recon" in reasons(owned_call, owned)
	not run_wide(owned_call, owned)
}
