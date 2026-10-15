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
