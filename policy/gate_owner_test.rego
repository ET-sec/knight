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
