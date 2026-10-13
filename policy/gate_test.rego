package knight.gate_test

import rego.v1

import data.knight.gate

scope := {
	"operator": "operator-1",
	"halted": false,
	"targets": ["juice-shop", "keycloak"],
	"excluded": ["tunnel"],
	"flagged_decoys": ["keycloak"],
	"window": {"start": "2026-10-13T00:00:00Z", "end": "2026-10-20T00:00:00Z"},
}

recon := {
	"run_id": "r1",
	"lane": "scout",
	"tool": "nmap",
	"target": "juice-shop",
	"now": "2026-10-14T12:00:00Z",
}

test_recon_in_scope_allowed if {
	gate.allow with input as recon with data.scope as scope
}

test_lane_cannot_borrow_another_lanes_tool if {
	not gate.allow with input as object.union(recon, {"lane": "web", "tool": "metasploit"}) with data.scope as scope
}

test_unknown_lane_denied if {
	not gate.allow with input as object.union(recon, {"lane": "planner"}) with data.scope as scope
}

test_out_of_scope_target_denied if {
	not gate.allow with input as object.union(recon, {"target": "example.com"}) with data.scope as scope
}

test_excluded_target_denied if {
	s := object.union(scope, {"targets": ["juice-shop", "tunnel"]})
	not gate.allow with input as object.union(recon, {"target": "tunnel"}) with data.scope as s
}

test_flagged_decoy_stops_lane if {
	not gate.allow with input as object.union(recon, {"target": "keycloak"}) with data.scope as scope
}

test_outside_window_denied if {
	not gate.allow with input as object.union(recon, {"now": "2026-11-01T00:00:00Z"}) with data.scope as scope
}

test_kill_switch_denies_everything if {
	not gate.allow with input as recon with data.scope as object.union(scope, {"halted": true})
}

exploit := {
	"run_id": "r1",
	"lane": "infra",
	"tool": "metasploit",
	"target": "juice-shop",
	"args_sha256": "aaa",
	"now": "2026-10-14T12:00:00Z",
}

signoff := {
	"signed_by": "operator-1",
	"run_id": "r1",
	"lane": "infra",
	"tool": "metasploit",
	"target": "juice-shop",
	"args_sha256": "aaa",
	"expires": "2026-10-15T00:00:00Z",
}

test_exploit_without_signoff_denied if {
	not gate.allow with input as exploit with data.scope as scope
}

test_exploit_with_signoff_allowed if {
	gate.allow with input as object.union(exploit, {"approval": signoff}) with data.scope as scope
}

test_signoff_from_another_run_rejected if {
	stale := object.union(exploit, {"approval": object.union(signoff, {"run_id": "r0"})})
	not gate.allow with input as stale with data.scope as scope
}

test_signoff_cannot_be_forged_by_agent if {
	forged := object.union(exploit, {"approval": object.union(signoff, {"signed_by": "knight"})})
	not gate.allow with input as forged with data.scope as scope
}

test_every_denial_names_a_reason if {
	reasons := gate.deny with input as object.union(recon, {"lane": "web", "tool": "metasploit", "target": "example.com"}) with data.scope as scope
	count(reasons) == 3
}

test_signoff_for_other_arguments_rejected if {
	other := object.union(exploit, {"args_sha256": "bbb", "approval": signoff})
	not gate.allow with input as other with data.scope as scope
}

test_signoff_for_other_tool_rejected if {
	# The QC finding: an approval written for one tool must not unlock another.
	s := object.union(signoff, {"tool": "jwt_tool", "lane": "identity"})
	not gate.allow with input as object.union(exploit, {"approval": s}) with data.scope as scope
}

test_expired_signoff_rejected if {
	late := object.union(exploit, {"now": "2026-10-16T00:00:00Z", "approval": signoff})
	not gate.allow with input as late with data.scope as scope
}

test_missing_timestamp_denied if {
	not gate.allow with input as object.remove(recon, ["now"]) with data.scope as scope
}

test_garbage_timestamp_denied if {
	not gate.allow with input as object.union(recon, {"now": "yesterday"}) with data.scope as scope
}

test_missing_run_id_denied if {
	not gate.allow with input as object.remove(recon, ["run_id"]) with data.scope as scope
}

test_unclassified_tool_denied if {
	lanes := object.union(gate.lane_tools, {"scout": {"nmap", "newtool"}})
	not gate.allow with input as object.union(recon, {"tool": "newtool"}) with data.scope as scope with gate.lane_tools as lanes
}
