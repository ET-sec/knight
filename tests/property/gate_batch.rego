# A test-only wrapper that asks the gate about many calls in one OPA process.
#
# The property suite (tests/property) hands this file a list of cases, each a
# call, a scope and a clock reading, and reads back the gate's own answers. It
# lives outside policy/, so `opa test` and the coverage gate never load it,
# and it decides nothing: every value below is a rule of package knight.gate,
# read with the case's input, scope and time put in place by `with`.
package knight.gate_batch

import rego.v1

import data.knight.gate as g

# One verdict per case, in the order given: what gate.ask reads, plus the
# intermediate rules the suite's reference checks.
verdicts := [v |
	some c in input.cases
	v := verdict with input as c.input
		with data.scope as c.scope
		with time.now_ns as c.now_ns
]

# The same verdicts read on the real clock, the way gate.ask reads them.
verdicts_now := [v |
	some c in input.cases
	v := verdict with input as c.input
		with data.scope as c.scope
]

verdict := {
	"allow": g.allow,
	"deny": g.deny,
	"stop_lane": stop_lane,
	"run_wide": run_wide,
	"needs_signature": needs_signature,
	"approval_basis": g.approval_basis,
	"rules": {
		"single_host": single_host,
		"target_in_scope": target_in_scope,
		"target_excluded": target_excluded,
		"target_is_decoy": target_is_decoy,
		"target_translated": target_translated,
		"address_ok": address_ok,
		"scope_lists_sound": scope_lists_sound,
		"in_window": in_window,
		"halted": halted,
		"osint_port_ok": osint_port_ok,
		"osint_address_ok": osint_address_ok,
		"osint_subject_excluded": osint_subject_excluded,
		"osint_subject_is_decoy": osint_subject_is_decoy,
		"ipv6_loopback_ok": ipv6_loopback_ok,
		"ipv6_space_ok": ipv6_space_ok,
		"carried_ok": carried_ok,
		"ipv6_targets_narrow": ipv6_targets_narrow,
		"family_ok": family_ok,
		"technique_ok": technique_ok,
		"letter_authority_ok": letter_authority_ok,
		"admin_ranges": g.admin_ranges,
	},
}

# One answer per matching probe: a target, an optional resolved address and a
# scope, with the gate's reading of each entry the probe names.
matching := [m |
	some p in input.probes
	m := probe with input as p.input
		with data.scope as p.scope
]

probe := {
	"single_host": single_host,
	"is_ip": target_is_ip,
	"translated": target_translated,
	"address": resolved_address,
	"address_translated": address_translated,
	"target_excluded": target_excluded,
	"target_is_decoy": target_is_decoy,
	"address_excluded": address_excluded,
	"address_is_decoy": address_is_decoy,
	"scope_lists_sound": scope_lists_sound,
	"entries": [entry(e) | some e in input.probe_entries],
}

entry(e) := {
	"matches": entry_matches(e),
	"matches_entry_or_address": entry_or_address(e),
	"valid_entry": entry_valid(e),
	"address_in_entry_or_resolved": address_in(e),
}

stop_lane := true if g.stop_lane else := false

run_wide := true if g.run_wide else := false

needs_signature := true if g.needs_signature else := false

single_host := true if g.single_host else := false

target_in_scope := true if g.target_in_scope else := false

target_excluded := true if g.target_excluded else := false

target_is_decoy := true if g.target_is_decoy else := false

target_translated := true if g.target_translated else := false

address_ok := true if g.address_ok else := false

scope_lists_sound := true if g.scope_lists_sound else := false

in_window := true if g.in_window else := false

halted := true if g.halted else := false

osint_port_ok := true if g.osint_port_ok else := false

osint_address_ok := true if g.osint_address_ok else := false

osint_subject_excluded := true if g.osint_subject_excluded else := false

osint_subject_is_decoy := true if g.osint_subject_is_decoy else := false

ipv6_loopback_ok := true if g.ipv6_loopback_ok else := false

ipv6_space_ok := true if g.ipv6_space_ok else := false

carried_ok := true if g.carried_ok else := false

ipv6_targets_narrow := true if g.ipv6_targets_narrow else := false

family_ok := true if g.family_ok else := false

technique_ok := true if g.technique_ok else := false

letter_authority_ok := true if g.letter_authority_ok else := false

target_is_ip := true if g.is_ip(g.target) else := false

address_translated := true if g.translated(g.resolved_address) else := false

address_excluded := true if g.address_excluded(g.resolved_address) else := false

address_is_decoy := true if g.address_is_decoy(g.resolved_address) else := false

entry_matches(e) := true if g.matches(e) else := false

entry_or_address(e) := true if g.matches_entry_or_address(e) else := false

entry_valid(e) := true if g.valid_entry(e) else := false

address_in(e) := true if g.address_in_entry_or_resolved(e, g.resolved_address) else := false

# The gate's reading of the call's resolved address, or null when it reads none.
resolved_address := a if {
	a := g.resolved_address
} else := null
