package knight.gate_test

import rego.v1

import data.knight.gate

# --- run_wide: refusals no target caused (decision 0016) ---------------------

run_wide_with(i, s, now) if gate.run_wide with input as i with data.scope as s with time.now_ns as now

test_an_allowed_call_is_not_run_wide if not run_wide_with(recon, scope, noon)

test_an_out_of_scope_target_is_not_run_wide if {
	not allowed(object.union(recon, {"target": "evil.example"}))
	not run_wide_with(object.union(recon, {"target": "evil.example"}), scope, noon)
}

test_an_excluded_or_decoy_target_is_not_run_wide if {
	not run_wide_with(object.union(recon, {"target": "tunnel"}), scope, noon)
	not run_wide_with(object.union(recon, {"target": "keycloak"}), scope, noon)
}

test_an_unverified_scope_is_run_wide if run_wide_with(recon, with_auth({"mode": "letter", "letter_sha256": "f00d", "domain_proofs": proofs}), noon)

test_a_missing_owner_proof_is_run_wide if {
	auth := object.union(object.remove(scope.authorization, ["domain_proofs"]), {"domain_proofs": {}})
	not allowed_with(recon, with_auth(auth))
	run_wide_with(recon, with_auth(auth), noon)
}

test_unsound_scope_lists_are_run_wide if run_wide_with(recon, object.union(scope, {"excluded": "tunnel"}), noon)

test_an_unsound_knowledge_block_is_run_wide if run_wide_with(recon, object.union(scope, {"knowledge": {"level": "glass_box"}}), noon)

test_a_halt_is_run_wide if run_wide_with(recon, object.union(scope, {"halted": true}), noon)

test_another_engagement_is_run_wide if run_wide_with(object.union(recon, {"engagement": "other"}), scope, noon)

test_a_closed_window_is_run_wide if run_wide_with(recon, scope, after_window)

test_an_unsound_autonomy_block_is_run_wide if run_wide_with(recon, object.union(scope, {"autonomy": "everything"}), noon)

two_entries := object.union(object.remove(scope, ["targets", "flagged_decoys"]), {"targets": ["juice-shop", "other-app"], "flagged_decoys": []})

test_an_unproven_entry_beside_a_proven_one_counts if {
	call := object.union(recon, {"target": "other-app"})
	not allowed_with(call, two_entries)
	not run_wide_with(call, two_entries, noon)
	allowed_with(recon, two_entries)
}

test_a_single_unproven_entry_is_run_wide if {
	one := object.union(object.remove(scope, ["targets", "flagged_decoys"]), {"targets": ["other-app"], "flagged_decoys": []})
	run_wide_with(object.union(recon, {"target": "other-app"}), one, noon)
}

letter_address(p) := with_auth(object.union(object.remove(scope.authorization, ["address_proofs"]), {"address_proofs": {"203.0.113.10": p}}))

test_an_address_whose_attested_range_failed_is_run_wide if {
	call := object.union(recon, {"resolved_address": "203.0.113.10"})
	s := letter_address({"attested": false, "range_failed": true, "reason": "203.0.113.0/24: the registry did not answer"})
	not allowed_with(call, s)
	run_wide_with(call, s, noon)
}

test_an_address_in_no_attested_range_counts if {
	call := object.union(recon, {"resolved_address": "203.0.113.10"})
	s := letter_address({"attested": false, "reason": "the address 203.0.113.10 is in no attested range"})
	not allowed_with(call, s)
	not run_wide_with(call, s, noon)
}

# 203.0.113.10 is a documentation address, so a target entry inside its block must cover it too.
test_an_attested_address_is_never_run_wide_for_its_range if {
	call := object.union(recon, {"resolved_address": "203.0.113.10"})
	s := object.union(letter_address({"attested": true, "range": "203.0.113.0/24", "range_failed": true}), {"targets": ["juice-shop", "keycloak", "10.20.0.0/24", "203.0.113.0/24"]})
	allowed_with(call, s)
	not run_wide_with(call, s, noon)
}
