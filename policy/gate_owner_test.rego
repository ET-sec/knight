package knight.gate_owner_test

# The owner's proof in letter mode (decision 0014). The harness writes
# authorization.domain_proofs; these tests feed the gate what it would write.

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

# object.union merges nested objects, so the fixture's proofs are removed before new ones go in.
bare_auth := object.remove(g.scope.authorization, ["domain_proofs"])

with_proofs(p) := object.union(object.remove(g.scope, ["authorization"]), {"authorization": object.union(bare_auth, {"domain_proofs": p})})

no_proofs := object.union(object.remove(g.scope, ["authorization"]), {"authorization": bare_auth})

allowed_with(s) if gate.allow with input as g.recon with data.scope as s with time.now_ns as g.noon

reasons_with(s) := r if r := gate.deny with input as g.recon with data.scope as s with time.now_ns as g.noon

test_letter_target_with_a_verified_proof_allowed if allowed_with(with_proofs({"juice-shop": {"verified": true}}))

test_letter_target_with_no_proofs_denied if not allowed_with(no_proofs)

test_letter_target_with_no_proofs_says_it_was_not_checked if {
	"letter mode needs proof from the owner of \"juice-shop\": Knight has not checked it" in reasons_with(no_proofs)
}

test_failed_proof_denied_with_the_harness_reason if {
	s := with_proofs({"juice-shop": {"verified": false, "reason": "it expired at 2026-10-14T00:00:00Z"}})
	not allowed_with(s)
	"letter mode needs proof from the owner of \"juice-shop\": it expired at 2026-10-14T00:00:00Z" in reasons_with(s)
}

test_a_proof_for_another_entry_does_not_cover_the_target if not allowed_with(with_proofs({"keycloak": {"verified": true}}))

test_proofs_are_keyed_by_the_canonical_entry if not allowed_with(with_proofs({"Juice-Shop": {"verified": true}}))

test_verified_must_be_the_boolean_true if not allowed_with(with_proofs({"juice-shop": {"verified": "true"}}))

test_a_proof_that_is_not_an_object_denied if not allowed_with(with_proofs({"juice-shop": true}))

test_proofs_that_are_not_an_object_denied if not allowed_with(with_proofs(["juice-shop"]))

test_an_address_in_a_proven_range_allowed if {
	gate.allow with input as object.union(g.recon, {"target": "10.20.0.5"}) with data.scope as with_proofs({"10.20.0.0/24": {"verified": true, "method": "attested"}}) with time.now_ns as g.noon
}

test_internal_mode_needs_no_proof if {
	s := object.union(object.remove(g.scope, ["authorization"]), {"authorization": {"signature_verified": true, "mode": "internal", "approver": "ciso", "ticket": "SEC-1"}})
	allowed_with(s)
}

test_an_out_of_scope_target_gets_no_owner_reason if {
	r := gate.deny with input as object.union(g.recon, {"target": "elsewhere"}) with data.scope as no_proofs with time.now_ns as g.noon
	not "letter mode needs proof from the owner of \"elsewhere\": Knight has not checked it" in r
}

# An attestation is a person's word, and a name has an owner who can publish a record, so it never
# proves a name (decision 0014, OQ2). It still proves a private range entry, which no registry holds.
test_attested_never_proves_a_name if {
	s := with_proofs({"juice-shop": {"verified": false, "attested": true, "method": "attested"}})
	not allowed_with(s)
	"letter mode needs proof from the owner of \"juice-shop\": Knight has not checked it" in reasons_with(s)
}

test_an_attested_private_range_entry_holds if {
	s := with_proofs({"10.20.0.0/24": {"verified": false, "attested": true, "method": "attested"}})
	gate.allow with input as object.union(g.recon, {"target": "10.20.0.5"}) with data.scope as s with time.now_ns as g.noon
}

test_attested_must_be_the_boolean_true if not allowed_with(with_proofs({"juice-shop": {"attested": "true"}}))

# --- the address a hostname resolves to ------------------------------

bare_address_auth := object.remove(g.scope.authorization, ["address_proofs"])

with_address_proofs(p) := object.union(object.remove(g.scope, ["authorization"]), {"authorization": object.union(bare_address_auth, {"address_proofs": p})})

to_address(a) := object.union(g.recon, {"resolved_address": a})

test_a_foreign_address_behind_a_proven_name_denied if {
	s := with_address_proofs({})
	not gate.allow with input as to_address("198.51.100.8") with data.scope as s with time.now_ns as g.noon
	r := gate.deny with input as to_address("198.51.100.8") with data.scope as s with time.now_ns as g.noon
	"letter mode needs the address \"198.51.100.8\" proven by its owner: Knight has not checked it" in r
}

test_an_address_outside_every_attested_range_is_denied_with_the_harness_reason if {
	s := with_address_proofs({"198.51.100.8": {"attested": false, "reason": "the address 198.51.100.8 is in no attested range"}})
	r := gate.deny with input as to_address("198.51.100.8") with data.scope as s with time.now_ns as g.noon
	"letter mode needs the address \"198.51.100.8\" proven by its owner: the address 198.51.100.8 is in no attested range" in r
}

# 198.51.100.8 is a documentation address, so a target entry inside its block must cover it too.
covering := ["juice-shop", "keycloak", "10.20.0.0/24", "198.51.100.0/24"]

test_an_address_with_a_proof_bound_to_it_allowed if {
	s := object.union(with_address_proofs({"198.51.100.8": {"verified": true, "bound": "address"}}), {"targets": covering})
	gate.allow with input as to_address("198.51.100.8") with data.scope as s with time.now_ns as g.noon
}

test_a_proof_for_another_address_does_not_count if {
	not gate.allow with input as to_address("198.51.100.8") with data.scope as with_address_proofs({"198.51.100.9": {"verified": true, "bound": "address"}}) with time.now_ns as g.noon
}

test_address_proofs_that_are_not_an_object_denied if {
	not gate.allow with input as to_address("198.51.100.8") with data.scope as with_address_proofs(["198.51.100.8"]) with time.now_ns as g.noon
}

# Internal mode read no address proof and reached any address (decision 0014). A public address now needs the proof
# letter mode needs, and the name behind it its own (decision 0030).
test_internal_mode_reads_address_proofs_outside_the_private_ranges if {
	internal := {"signature_verified": true, "mode": "internal", "approver": "ciso", "ticket": "SEC-1"}
	s := object.union(object.remove(g.scope, ["authorization"]), {"targets": covering, "authorization": internal})
	not gate.allow with input as to_address("198.51.100.8") with data.scope as s with time.now_ns as g.noon
	proven := object.union(s, {"authorization": object.union(internal, {
		"domain_proofs": {"juice-shop": {"verified": true, "strength": "validated"}},
		"address_proofs": {"198.51.100.8": {"verified": true, "bound": "address", "strength": "address_bound"}},
	})})
	gate.allow with input as to_address("198.51.100.8") with data.scope as proven with time.now_ns as g.noon
	gate.allow with input as to_address("10.20.0.5") with data.scope as s with time.now_ns as g.noon
}
