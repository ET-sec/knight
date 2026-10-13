package knight.gate_test

import rego.v1

import data.knight.gate

# Fixed clock for tests: 2026-10-15T12:00:00Z
noon := 1792065600000000000

# 2026-10-17T00:00:00Z, inside the window, after the approval expires
after_expiry := 1792195200000000000

# 2026-11-02T00:00:00Z, after the window closes
after_window := 1793577600000000000

scope := {
	"engagement": "lab-001",
	"operator": "operator-1",
	"halted": false,
	"targets": ["juice-shop", "keycloak", "10.20.0.0/24"],
	"excluded": ["tunnel", "10.20.0.16/28"],
	"flagged_decoys": ["keycloak"],
	"window": {"start": "2026-10-13T00:00:00Z", "end": "2026-10-20T00:00:00Z"},
}

recon := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "scout",
	"tool": "nmap",
	"target": "juice-shop",
}

allowed(i) if gate.allow with input as i with data.scope as scope with time.now_ns as noon

allowed_with(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as noon

reasons(i) := r if r := gate.deny with input as i with data.scope as scope with time.now_ns as noon

# --- baseline --------------------------------------------------------------

test_recon_in_scope_allowed if allowed(recon)

test_empty_input_denied if not allowed({})

# --- missing and malformed fields fail closed ------------------------------

test_missing_tool_denied if not allowed(object.remove(recon, ["tool"]))

test_missing_lane_denied if not allowed(object.remove(recon, ["lane"]))

test_missing_target_denied if not allowed(object.remove(recon, ["target"]))

test_missing_run_id_denied if not allowed(object.remove(recon, ["run_id"]))

test_missing_engagement_denied if not allowed(object.remove(recon, ["engagement"]))

test_non_string_target_denied if not allowed(object.union(recon, {"target": 42}))

test_missing_field_names_a_reason if {
	"missing or empty field \"target\"" in reasons(object.remove(recon, ["target"]))
}

# --- engagement, lanes, tools ----------------------------------------------

test_engagement_mismatch_denied if not allowed(object.union(recon, {"engagement": "other"}))

test_lane_cannot_borrow_another_lanes_tool if {
	not allowed(object.union(recon, {"lane": "web", "tool": "metasploit"}))
}

test_unknown_lane_denied if not allowed(object.union(recon, {"lane": "planner"}))

test_tool_missing_from_catalog_denied if not allowed(object.union(recon, {"tool": "newtool"}))

test_tool_without_class_denied if {
	tools := object.union(data.catalog.tools, {"newtool": {"lanes": ["scout"], "status": "current"}})
	not gate.allow with input as object.union(recon, {"tool": "newtool"})
		with data.scope as scope
		with time.now_ns as noon
		with data.catalog.tools as tools
}

test_retired_tool_denied if {
	tools := object.union(data.catalog.tools, {"nmap": object.union(data.catalog.tools.nmap, {"status": "retired"})})
	not gate.allow with input as recon
		with data.scope as scope
		with time.now_ns as noon
		with data.catalog.tools as tools
}

test_playwright_allowed_in_two_lanes if {
	allowed(object.union(recon, {"lane": "web", "tool": "playwright"}))
	allowed(object.union(recon, {"lane": "ai", "tool": "playwright"}))
}

# --- scope matching --------------------------------------------------------

test_out_of_scope_target_denied if not allowed(object.union(recon, {"target": "example.com"}))

test_mixed_case_in_scope_allowed if allowed(object.union(recon, {"target": "Juice-Shop"}))

test_trailing_dot_in_scope_allowed if allowed(object.union(recon, {"target": "juice-shop."}))

test_cidr_scope_allows_member if allowed(object.union(recon, {"target": "10.20.0.5"}))

test_cidr_exclusion_blocks_member if not allowed(object.union(recon, {"target": "10.20.0.20"}))

test_excluded_target_denied if {
	s := object.union(scope, {"targets": ["juice-shop", "tunnel"]})
	not allowed_with(object.union(recon, {"target": "tunnel"}), s)
}

test_flagged_decoy_stops_lane if not allowed(object.union(recon, {"target": "keycloak"}))

test_decoy_case_variant_still_blocked if not allowed(object.union(recon, {"target": "KEYCLOAK."}))

# --- time ------------------------------------------------------------------

test_outside_window_denied if {
	not gate.allow with input as recon with data.scope as scope with time.now_ns as after_window
}

test_caller_supplied_time_is_ignored if {
	# A backdated `now` in the input must not reopen a closed window.
	not gate.allow with input as object.union(recon, {"now": "2026-10-14T12:00:00Z"})
		with data.scope as scope
		with time.now_ns as after_window
}

# --- kill switch -----------------------------------------------------------

test_kill_switch_denies_everything if not allowed_with(recon, object.union(scope, {"halted": true}))

test_kill_switch_string_true if not allowed_with(recon, object.union(scope, {"halted": "true"}))

test_kill_switch_int_one if not allowed_with(recon, object.union(scope, {"halted": 1}))

test_kill_switch_missing_key_halts if not allowed_with(recon, object.remove(scope, ["halted"]))

# --- approvals -------------------------------------------------------------

exploit := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "infra",
	"tool": "metasploit",
	"target": "juice-shop",
	"args_sha256": "aaa",
}

signoff := {
	"signature_verified": true,
	"signed_by": "operator-1",
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "infra",
	"tool": "metasploit",
	"target": "juice-shop",
	"args_sha256": "aaa",
	"expires": "2026-10-16T00:00:00Z",
}

with_approval(a) := object.union(exploit, {"approval": a})

test_exploit_without_signoff_denied if not allowed(exploit)

test_exploit_with_signoff_allowed if allowed(with_approval(signoff))

test_unverified_signature_rejected if {
	not allowed(with_approval(object.union(signoff, {"signature_verified": false})))
}

test_missing_signature_flag_rejected if {
	not allowed(with_approval(object.remove(signoff, ["signature_verified"])))
}

test_signoff_from_another_run_rejected if {
	not allowed(with_approval(object.union(signoff, {"run_id": "r0"})))
}

test_signoff_by_wrong_signer_rejected if {
	not allowed(with_approval(object.union(signoff, {"signed_by": "knight"})))
}

test_signoff_for_other_arguments_rejected if {
	not allowed(object.union(with_approval(signoff), {"args_sha256": "bbb"}))
}

test_signoff_for_other_tool_rejected if {
	not allowed(with_approval(object.union(signoff, {"tool": "jwt_tool", "lane": "identity"})))
}

test_signoff_for_other_engagement_rejected if {
	not allowed(with_approval(object.union(signoff, {"engagement": "other"})))
}

test_expired_signoff_rejected if {
	not gate.allow with input as with_approval(signoff)
		with data.scope as scope
		with time.now_ns as after_expiry
}

test_every_denial_names_a_reason if {
	r := reasons(object.union(recon, {"lane": "web", "tool": "metasploit", "target": "example.com"}))
	count(r) == 3
}

test_proposed_tool_denied if not allowed(object.union(recon, {"tool": "subfinder"}))
