package knight.gate_held_walls_test

# Conditions of the gate's allow rules that no other policy test would miss. Each was found by taking it out of policy/gate.rego and
# running every policy test, which stayed green: another rule refuses the same calls today, so no call gets through, and a later
# change could take the condition out unseen. Here each is made false for a call its rule accepts, and the rule must then refuse.
# The first three are also tested by a call that nothing else in the gate refuses.

import rego.v1

import data.knight.gate
import data.knight.gate_cloud_test as cl
import data.knight.gate_cluster_test as cu
import data.knight.gate_oast_test as oa
import data.knight.gate_osint_test as os
import data.knight.gate_test as g

never(_) := false

# --- an osint call never passes as a target call ----------------------------------

with_target := object.union(object.remove(os.ct, ["egress_port"]), {"target": "juice-shop"})

test_control_the_lookup_itself_is_allowed if os.A(os.ct)

test_a_lookup_that_also_names_a_target_never_takes_the_target_path if {
	not gate.checks_but_approval with input as with_target with data.scope as os.scope with time.now_ns as g.noon
}

# --- Knight's own listener is never a target ----------------------------------------

inside(targets) := object.union(g.with_auth(g.internal_auth), {"targets": array.concat(g.scope.targets, targets)})

test_control_the_same_scan_of_a_neighbour_is_allowed if {
	oa.As(object.union(oa.baseline, {"target": "10.20.1.8"}), oa.oast, inside(["10.20.1.8", "10.20.1.9"]))
}

test_the_listener_as_a_target_is_refused_by_that_alone if not oa.As(oa.listener_target, oa.oast, inside(["10.20.1.9"]))

# --- an address that carries another one is no target ----------------------------------

proven := {"verified": true, "method": "dns", "strength": "validated"}

six_scope(range) := g.six(object.union(g.scope, {"targets": array.concat(g.scope.targets, [range]), "authorization": {"domain_proofs": {range: proven}}}))

six_call(a, carried) := object.union(g.recon, {"target": a, "embedded_ipv4": {"exact": carried, "possible": []}})

test_control_a_plain_ipv6_target_with_the_same_proof_is_allowed if {
	g.allowed_with(six_call("2600:a14:5::1", []), six_scope("2600:a14:5::/48"))
}

test_a_6to4_target_is_refused_by_that_alone if {
	not g.allowed_with(six_call("2002:a14:5::1", ["10.20.0.5"]), six_scope("2002:a14:5::/48"))
}

# --- each allow rule asks for its own lane ----------------------------------------------

# A scan of a host nobody listed, which no rule allows, with every other check of one lane's own rule made true.
stray := object.union(g.recon, {"target": "nobody-listed-this"})

own_lane_opens if {
	gate.allow with input as object.union(stray, {"lane": "osint"}) with data.scope as g.scope with time.now_ns as g.noon
		with data.knight.gate.osint_checks as true
		with data.knight.gate.osint_class_ok as true
}

test_control_the_made_true_checks_open_the_lanes_own_rule if own_lane_opens

test_the_lookup_rule_lets_no_call_of_another_lane_through if {
	not gate.allow with input as stray with data.scope as g.scope with time.now_ns as g.noon
		with data.knight.gate.osint_checks as true
		with data.knight.gate.osint_class_ok as true
}

test_the_artifact_rule_lets_no_call_of_another_lane_through if {
	not gate.allow with input as stray with data.scope as g.scope with time.now_ns as g.noon
		with data.knight.gate.artifact_checks as true
		with data.knight.gate.artifact_class_ok as true
}

test_the_cluster_rule_lets_no_call_of_another_lane_through if {
	not gate.allow with input as stray with data.scope as g.scope with time.now_ns as g.noon
		with data.knight.gate.cluster_checks as true
		with data.knight.gate.cluster_class_ok as true
}

# --- the checks every target call passes --------------------------------------------------

checks if gate.checks_but_approval with input as g.recon with data.scope as g.scope with time.now_ns as g.noon

test_control_a_plain_scan_passes_the_checks if checks

test_a_replay_held_to_knight_net_alone_passes_no_other_way if not checks with data.knight.gate.replay_active_net as false

test_a_sign_in_that_names_no_account_passes_no_other_way if not checks with data.knight.gate.sign_in_named_ok as false

# --- capture --------------------------------------------------------------------------------

captures if gate.capture_ok with input as g.signed_capture with data.scope as g.capture_scope with time.now_ns as g.noon

signs if gate.class_ok with input as g.signed_capture with data.scope as g.capture_scope with time.now_ns as g.noon

would_sign if gate.class_ok_if_signed with input as g.capture with data.scope as g.capture_scope with time.now_ns as g.noon

test_control_a_signed_capture_passes_its_own_rules if {
	captures
	signs
	would_sign
}

test_a_capture_names_its_sensor if not captures with data.knight.gate.sensor_named as false

test_a_capture_stays_in_a_segment_that_holds_its_target if not captures with data.knight.gate.matches as never

test_no_class_but_capture_is_opened_by_captures_consent if {
	not signs with data.knight.gate.call_class as "another"
	not would_sign with data.knight.gate.call_class as "another"
}

other_consent := object.union(object.remove(g.capture_scope, ["capture_consent"]), {"capture_consent": [object.union(g.capture_consent[0], {"segment": "10.99.0.0/24"})]})

test_a_capture_needs_the_consent_for_its_own_segment if {
	not gate.capture_ok with input as g.signed_capture with data.scope as other_consent with time.now_ns as g.noon
}

reads_a_capture(s) if gate.capture_read_ok with input as g.capture with data.scope as s with time.now_ns as g.noon with data.knight.gate.reads_capture as true

test_control_a_stored_capture_of_a_listed_segment_may_be_read if reads_a_capture(g.capture_scope)

test_a_stored_capture_of_another_segment_is_not_read if not reads_a_capture(g.capture_scope) with data.knight.gate.matches as never

# --- the checks a lookup passes ----------------------------------------------------------------

looks_up if gate.osint_checks with input as os.ct with data.scope as os.scope with time.now_ns as g.noon

test_control_the_lookup_passes_its_checks if looks_up

test_a_lookup_passes_only_with_each_of_its_checks if {
	not looks_up with data.knight.gate.call_class as "scan"
	not looks_up with data.knight.gate.callback_ok as false
	not looks_up with data.knight.gate.listener_is_target as true
	not looks_up with data.knight.gate.metadata_reach_ok as false
}

# --- the checks a cloud subject passes --------------------------------------------------------------

subject_passes if {
	gate.cloud_checks with input as cl.prowler_call with data.scope as cl.cloud_scope with time.now_ns as g.noon with data.catalog.tools as cl.current_tools
}

test_control_the_cloud_subject_passes_its_checks if subject_passes

test_a_cloud_subject_passes_only_with_each_of_its_checks if {
	not subject_passes with data.knight.gate.cloud_subject_excluded as true
	not subject_passes with data.knight.gate.cloud_subject_is_decoy as true
	not subject_passes with data.knight.gate.accounts_ok as false
	not subject_passes with data.knight.gate.address_ok as false
	not subject_passes with data.knight.gate.ai_endpoint_ok as false
	not subject_passes with data.knight.gate.api_definition_ok as false
	not subject_passes with data.knight.gate.caldera_server_ok as false
	not subject_passes with data.knight.gate.callback_ok as false
	not subject_passes with data.knight.gate.capture_read_ok as false
	not subject_passes with data.knight.gate.carried_ok as false
	not subject_passes with data.knight.gate.daemon_ok as false
	not subject_passes with data.knight.gate.disguised_ok as false
	not subject_passes with data.knight.gate.emulate_host_ok as false
	not subject_passes with data.knight.gate.emulate_technique_ok as false
	not subject_passes with data.knight.gate.ipv6_loopback_ok as false
	not subject_passes with data.knight.gate.ipv6_space_ok as false
	not subject_passes with data.knight.gate.isolation_ok as false
	not subject_passes with data.knight.gate.letter_authority_ok as false
	not subject_passes with data.knight.gate.listener_is_target as true
	not subject_passes with data.knight.gate.mcp_server_ok as false
	not subject_passes with data.knight.gate.metadata_reach_ok as false
	not subject_passes with data.knight.gate.owner_ok as false
	not subject_passes with data.knight.gate.replay_active_net as false
	not subject_passes with data.knight.gate.replay_active_source_ok as false
	not subject_passes with data.knight.gate.replay_ok as false
	not subject_passes with data.knight.gate.replay_staging_ok as false
	not subject_passes with data.knight.gate.scope_targets_ascii as false
	not subject_passes with data.knight.gate.seed_member_ok as false
	not subject_passes with data.knight.gate.seed_place_ok as false
	not subject_passes with data.knight.gate.sign_in_named_ok as false
	not subject_passes with data.knight.gate.sign_in_owner_ok as false
	not subject_passes with data.knight.gate.sign_in_scheme_ok as false
	not subject_passes with data.knight.gate.sign_in_step_ok as false
	not subject_passes with data.knight.gate.target_excluded as true
	not subject_passes with data.knight.gate.target_is_decoy as true
	not subject_passes with data.knight.gate.target_never_connect as true
	not subject_passes with data.knight.gate.target_translated as true
	not subject_passes with data.knight.gate.upgrade_session_ok as false
}

# --- the checks a cluster's files pass ----------------------------------------------------------------

cluster_passes if {
	gate.cluster_checks with input as cu.call with data.scope as cu.scope_with([cu.row], cu.owner_auth) with time.now_ns as g.noon
		with data.catalog.tools as cu.cluster_tools
}

test_control_the_clusters_files_pass_their_checks if cluster_passes

test_a_clusters_files_pass_only_with_each_of_their_checks if {
	not cluster_passes with data.knight.gate.universal_checks as false
	not cluster_passes with data.knight.gate.daemon_ok as false
	not cluster_passes with data.knight.gate.environments_sound as false
	not cluster_passes with data.knight.gate.technique_ok as false
}

# --- a binary's reading is free only for a class that is free -----------------------------------------------

read_as(class) if {
	gate.artifact_class_ok with data.knight.gate.call_class as class with data.knight.gate.artifact_classes as {class}
		with data.knight.gate.uncovered as set()
}

test_control_an_artifact_is_read_by_a_free_class if read_as("analyze")

test_an_artifact_is_read_by_no_class_that_needs_a_signature if not read_as("exploit")
