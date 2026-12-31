package knight.gate_capture_test

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

# A capture call runs only on the sensor the signed scope names for the segment its
# target is in, with the network owner's consent for that segment, keeping no more of each packet than that consent
# covers; and no other call runs on a sensor's daemon (beside net_refuses_lane). A sensor the scope
# names is a daemon the gate knows (known_daemons). gate_test's capture call and capture scope
# carry the sensor, the consent and the keep word, so each refused case here changes one of them, and each allowed
# case asserts an empty deny set, not just allow.

# The fixtures. Each test changes one of these. tshark's call names sensor-a, keep first_128_bytes and daemon sensor-a.
sensor := g.capture_sensor

consent := g.capture_consent[0]

reasons_with(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon

run_wide(i, s) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon

# A capture runs on its own signed approval alone, so every call here carries one.
signed := g.signed_capture

sensor_reason(name) := sprintf("\"tshark\" names capture sensor %v, which the scope does not name for a capture segment holding 10.20.0.5", [name])

consent_reason := "\"tshark\" captures 10.20.0.5, whose capture segment has no owner consent in the scope (capture_consent)"

keep_reason(keep) := sprintf("\"tshark\" asks to keep %v, which the owner's consent for the capture segment holding 10.20.0.5 does not cover", [keep])

wide_reason := "\"tshark\" would record a whole capture segment holding 10.20.0.5 that no one entry of the scope's targets holds"

off_sensor_reason(daemon) := sprintf("\"tshark\" captures traffic only on the capture sensor it names, sensor-a; the harness reports daemon %v", [daemon])

on_sensor_reason := "daemon sensor-a is a capture sensor the scope names, where only capture calls run; nmap is recon class work"

# --- allowed, each with an empty deny set ---

test_a_capture_call_on_its_segments_sensor_with_consent_is_allowed_with_no_reason if {
	g.allowed_with(signed, g.capture_scope)
	count(reasons_with(signed, g.capture_scope)) == 0
}

test_whole_packets_where_the_segments_consent_allows_them_are_allowed_with_no_reason if {
	s := object.union(g.capture_scope, {"capture_consent": [object.union(consent, {"keep": "full"})]})
	i := object.union(signed, {"keep": "full"})
	g.allowed_with(i, s)
	count(reasons_with(i, s)) == 0
}

test_a_consent_with_no_keep_word_covers_the_first_128_bytes_and_no_more if {
	s := object.union(g.capture_scope, {"capture_consent": [object.remove(consent, ["keep"])]})
	g.allowed_with(signed, s)
	count(reasons_with(signed, s)) == 0
	reasons_with(object.union(signed, {"keep": "full"}), s) == {keep_reason("full")}
}

# --- refused: a segment wider than every entry of targets ---

# Failed before: the gate judged the one address the call names, so one proven host opened a recording of every network
# that crosses the interface.
segment_scope(seg, targets) := object.union(g.capture_scope, {
	"targets": targets,
	"capture": [seg],
	"capture_sensors": [object.union(sensor, {"segments": [seg]})],
	"capture_consent": [object.union(consent, {"segment": seg})],
})

# The capture call with a signed approval of its own, so nothing but the segment decides.
segment_call := object.union(g.capture, {"args_sha256": "aaa", "approval": {
	"signature_verified": true,
	"signed_by": "operator-1",
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "capture",
	"tool": "tshark",
	"target": "10.20.0.5",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
	"expires": "2026-10-16T00:00:00Z",
}})

test_a_segment_no_one_targets_entry_holds_whole_is_refused_with_its_one_reason if {
	every seg in ["10.0.0.0/8", "0.0.0.0/0", "10.20.0.0/23"] {
		s := segment_scope(seg, g.capture_scope.targets)
		not g.allowed_with(segment_call, s)
		reasons_with(segment_call, s) == {wide_reason}
	}
}

# Each entry has a proof of its own, so two that hold the segment only together do not hold it.
test_two_targets_entries_that_hold_a_segment_only_together_do_not_hold_it if {
	s := segment_scope("10.20.0.0/24", ["10.20.0.0/25", "10.20.0.128/25"])
	not g.allowed_with(segment_call, s)
	wide_reason in reasons_with(segment_call, s)
}

test_a_segment_inside_an_entry_or_the_same_as_one_is_no_wider if {
	every seg in ["10.20.0.0/24", "10.20.0.0/28", "10.20.0.5", "10.20.0.5/32"] {
		s := segment_scope(seg, g.capture_scope.targets)
		not wide_reason in reasons_with(segment_call, s)
		g.allowed_with(segment_call, s)
	}
}

# --- refused: a segment held by an entry nobody proved ---

unproven_reason := "\"tshark\" would record a whole capture segment holding 192.0.2.10, and no entry of the scope's targets that holds the segment has its own owner proof"

# One proven host and the network around it, which nobody proved. Failed before: the rule took any entry that holds the segment, so the
# proof of one host opened a recording of its whole network.
beside := object.union(segment_call, {"target": "192.0.2.10", "resolved_address": "192.0.2.10", "approval": object.union(segment_call.approval, {"target": "192.0.2.10"})})

owned_as(mode, proofs) := object.union(
	object.remove(segment_scope("192.0.2.0/24", ["192.0.2.10", "192.0.2.0/24"]), ["authorization"]),
	{"authorization": object.union(object.remove(g.scope.authorization, ["domain_proofs", "mode"]), {"mode": mode, "approver": "a person", "ticket": "T-1", "domain_proofs": proofs, "address_proofs": {"192.0.2.10": {"verified": true, "bound": "address", "method": "reverse_zone", "strength": "address_bound"}}})},
)

segment_stands(s) if gate.capture_segment_held with input as beside with data.scope as s with time.now_ns as g.noon

strong := {"verified": true, "strength": "validated", "method": "dns"}

one_host := {"192.0.2.10": strong}

whole_net := {"192.0.2.0/24": strong}

test_a_segment_is_not_recorded_on_the_proof_of_one_host_inside_it if {
	every mode in ["letter", "internal"] {
		s := owned_as(mode, one_host)
		not segment_stands(s)
		not g.allowed_with(beside, s)
		reasons_with(beside, s) == {unproven_reason}
		g.allowed_with(beside, owned_as(mode, whole_net))
	}
}

test_a_segment_is_held_by_the_entry_whose_own_proof_holds_in_each_mode if {
	segment_stands(owned_as("letter", whole_net))
	segment_stands(owned_as("internal", whole_net))
	not segment_stands(owned_as("letter", {}))
	not segment_stands(owned_as("letter", {"192.0.2.0/24": object.union(strong, {"verified": false})}))

	# A proof too weak for a capture holds no segment for one.
	not segment_stands(owned_as("letter", {"192.0.2.0/24": {"verified": true}}))
}

private_segment := segment_scope("10.20.0.0/24", ["10.20.0.0/24"])

private_as(mode) := object.union(object.remove(private_segment, ["authorization"]), {"authorization": object.union(object.remove(g.scope.authorization, ["domain_proofs", "mode"]), {"mode": mode, "domain_proofs": {}})})

test_in_internal_mode_a_private_segment_needs_no_proof_and_in_letter_mode_it_does if {
	gate.capture_segment_held with input as segment_call with data.scope as private_as("internal") with time.now_ns as g.noon
	not gate.capture_segment_held with input as segment_call with data.scope as private_as("letter") with time.now_ns as g.noon
}

# The bundled practice lab is the operator's own: its scope is self_owned and proves nothing, and its capture still runs.
test_a_capture_of_the_operators_own_segment_still_needs_no_proof if {
	s := object.union(object.remove(g.capture_scope, ["authorization", "targets"]), {"targets": ["10.20.0.0/24"], "authorization": {
		"signature_verified": true, "mode": "self_owned", "owner_statement": "I own this lab.",
		"owned": [{"range": "10.20.0.0/24", "statement": "the lab's own network"}],
	}})
	g.allowed_with(signed, s)
	count(reasons_with(signed, s)) == 0
}

test_a_segment_written_as_a_name_is_held_by_the_same_name_alone if {
	named := object.union(segment_call, {"target": "juice-shop", "approval": object.union(segment_call.approval, {"target": "juice-shop"})})
	held := segment_scope("Juice-Shop.", ["juice-shop"])
	gate.capture_segment_held with input as named with data.scope as held with time.now_ns as g.noon
	other := segment_scope("juice-shop", ["keycloak", "10.20.0.0/24"])
	not gate.capture_segment_held with input as named with data.scope as other with time.now_ns as g.noon
}

# --- refused: the sensor, the consent and the keep word ---

test_capture_on_a_sensor_the_scope_does_not_name_denied if {
	i := object.union(signed, {"sensor_ref": "sensor-b", "daemon": "sensor-b"})
	not g.allowed_with(i, g.capture_scope)
	sensor_reason("sensor-b") in reasons_with(i, g.capture_scope)
}

test_capture_on_a_sensor_the_scope_names_for_another_segment_denied if {
	s := object.union(g.capture_scope, {"capture_sensors": [object.union(sensor, {"segments": ["10.20.1.0/24"]})], "capture": ["10.20.0.0/24", "10.20.1.0/24"]})
	not g.allowed_with(signed, s)
	sensor_reason("sensor-a") in reasons_with(signed, s)
}

test_a_capture_call_that_names_no_sensor_denied if {
	i := object.remove(signed, ["sensor_ref"])
	not g.allowed_with(i, g.capture_scope)
	sensor_reason("unnamed") in reasons_with(i, g.capture_scope)
}

test_capture_of_a_segment_without_consent_denied if {
	s := object.remove(g.capture_scope, ["capture_consent"])
	not g.allowed_with(signed, s)
	reasons_with(signed, s) == {consent_reason}
}

test_a_consent_for_another_segment_is_no_consent if {
	s := object.union(g.capture_scope, {"capture_consent": [object.union(consent, {"segment": "10.20.1.0/24"})]})
	reasons_with(signed, s) == {consent_reason}
}

test_capture_keeping_whole_packets_where_the_segment_allows_128_bytes_denied if {
	i := object.union(signed, {"keep": "full"})
	not g.allowed_with(i, g.capture_scope)
	reasons_with(i, g.capture_scope) == {keep_reason("full")}
}

test_a_capture_call_that_names_no_keep_word_is_read_as_whole_packets if {
	i := object.remove(signed, ["keep"])
	reasons_with(i, g.capture_scope) == {keep_reason("full")}
}

# --- the sensor's daemon ---

test_a_capture_call_runs_only_on_its_segments_sensor if {
	every daemon in ["lanes", "knight-net", "knight-re"] {
		i := object.union(signed, {"daemon": daemon})
		not g.allowed_with(i, g.capture_scope)
		off_sensor_reason(daemon) in reasons_with(i, g.capture_scope)
		run_wide(i, g.capture_scope)
	}
	s := object.union(g.capture_scope, {"capture_sensors": [sensor, object.union(sensor, {"name": "sensor-b", "segments": ["10.20.1.0/24"]})], "capture": ["10.20.0.0/24", "10.20.1.0/24"]})
	on_b := object.union(signed, {"daemon": "sensor-b"})
	off_sensor_reason("sensor-b") in reasons_with(on_b, s)
	not g.allowed_with(on_b, s)
	g.allowed_with(signed, s)
}

test_no_other_call_runs_on_a_sensor_daemon if {
	i := object.union(g.recon, {"daemon": "sensor-a"})
	not g.allowed_with(i, g.capture_scope)
	reasons_with(i, g.capture_scope) == {on_sensor_reason}
	run_wide(i, g.capture_scope)
	g.allowed_with(object.union(g.recon, {"daemon": "lanes"}), g.capture_scope)
}

# Where knight-net is wanted, the capture rules want nothing, so daemon_wanted keeps one value and the gate answers:
# a capture tool listed in the web lane of a scope that names knight-net, and a capture profile the catalog marks as a
# browser. Without either guard these evaluate to a conflict error, never a refusal.
web_capture_tools := object.union(data.catalog.tools, {"tshark": object.union(data.catalog.tools.tshark, {"lanes": ["capture", "web"]})})

browser_capture_tools := object.union(data.catalog.tools, {"tshark": object.union(data.catalog.tools.tshark, {"browser_profiles": ["record"]})})

# The scope lists the technique web/capture too, so nothing but the daemon stands between such a call and its allow.
web_capture_scope := object.union(g.capture_scope, {"web_daemon": "knight-net", "techniques": array.concat(g.techniques, ["web/capture"])})

test_a_web_lane_capture_call_where_the_scope_names_knight_net_wants_knight_net if {
	s := web_capture_scope
	i := object.union(signed, {"lane": "web"})
	gate.daemon_wanted == "knight-net" with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as web_capture_tools
	not gate.allow with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as web_capture_tools
}

# Failed before: on knight-net itself the same call was allowed, beside the reason that refuses it.
test_a_capture_on_knight_net_is_refused_where_knight_net_is_wanted_with_its_one_reason if {
	s := web_capture_scope
	i := object.union(signed, {"lane": "web", "daemon": "knight-net", "approval": {"lane": "web"}})
	not gate.allow with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as web_capture_tools
	not gate.needs_signature with input as object.remove(i, ["approval"]) with data.scope as s with time.now_ns as g.noon with data.catalog.tools as web_capture_tools
	reasons := gate.deny with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as web_capture_tools
	reasons == {off_sensor_reason("knight-net")}
}

test_a_capture_profile_marked_as_a_browser_wants_knight_net if {
	i := object.union(signed, {"profile": "record"})
	gate.daemon_wanted == "knight-net" with input as i with data.scope as g.capture_scope with time.now_ns as g.noon with data.catalog.tools as browser_capture_tools
	not gate.allow with input as i with data.scope as g.capture_scope with time.now_ns as g.noon with data.catalog.tools as browser_capture_tools
}

test_a_sensor_the_scope_names_is_a_known_daemon_and_another_name_is_not if {
	every r in reasons_with(signed, g.capture_scope) {
		not contains(r, "is not one of lanes")
	}
	reasons_with(object.union(g.recon, {"daemon": "sensor-z"}), g.capture_scope) == {"daemon sensor-z is not one of lanes, knight-net, knight-re and the capture sensors the scope names (sensor-a)"}
}

# --- a call that reads a stored capture ---

# Zeek's analyze call: free class work, on the lanes daemon, that names no sensor and records nothing.
reading := {"engagement": "lab-001", "run_id": "r1", "lane": "capture", "tool": "zeek", "target": "10.20.0.5", "exec_sha256": "eee"}

reading_reason := "\"zeek\" reads a stored capture of 10.20.0.5, whose capture segment has no owner consent in the scope (capture_consent)"

test_a_call_that_reads_a_capture_runs_while_the_scope_holds_the_segments_consent if {
	g.allowed_with(reading, g.capture_scope)
	count(reasons_with(reading, g.capture_scope)) == 0
}

test_a_call_that_reads_a_capture_is_refused_once_the_consent_is_gone if {
	gone := object.remove(g.capture_scope, ["capture_consent"])
	moved := object.union(g.capture_scope, {"capture_consent": [object.union(consent, {"segment": "10.20.1.0/24"})]})
	unlisted := object.union(g.capture_scope, {"capture": []})
	every s in [gone, moved, unlisted] {
		not g.allowed_with(reading, s)
		reasons_with(reading, s) == {reading_reason}

		# No signature stands in for the consent: the call is not even one a signature would let through.
		not gate.needs_signature with input as reading with data.scope as s with time.now_ns as g.noon
	}
}

test_the_consent_to_read_a_capture_is_asked_of_no_other_call if {
	s := object.remove(g.scope, ["capture_consent", "capture"])
	g.allowed_with(g.recon, s)
	count(reasons_with(g.recon, s)) == 0
}
