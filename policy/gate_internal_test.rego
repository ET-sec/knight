package knight.gate_internal_test

# Internal mode and the never-connect list (decision 0030, OQ4). Internal mode
# reaches the private ranges (RFC 1918 and fc00::/7) and the ranges the
# administrator lists in the root owned /etc/knight/knight.toml with no owner's
# proof; any other address needs the proof letter mode needs. A name is judged
# at the address it resolves to. The never-connect list is refused in every
# mode, an administrator's range included.

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

internal_auth := {"signature_verified": true, "mode": "internal", "approver": "ciso", "ticket": "SEC-1"}

# An internal scope with these targets, no exclusions or decoys, and `extra` beside the approver and ticket.
in_scope(targets, extra) := object.union(
	object.remove(g.scope, ["authorization", "targets", "excluded", "flagged_decoys"]),
	{"targets": targets, "excluded": [], "flagged_decoys": [], "authorization": object.union(internal_auth, extra)},
)

scan(t) := object.union(g.recon, {"target": t})

at(t, a) := object.union(scan(t), {"resolved_address": a})

allowed(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon

run_wide(i, s) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon

validated := {"verified": true, "method": "dns", "strength": "validated"}

bound := {"verified": true, "method": "reverse_zone", "bound": "address", "strength": "address_bound"}

owner_msg(t, why) := sprintf("internal mode needs proof from the owner of %q, which is outside the private ranges and the administrator's list: %s", [t, why])

address_msg(a, why) := sprintf("internal mode needs the address %q, which is outside the private ranges and the administrator's list, proven by its owner: %s", [a, why])

never_target_msg(t, row) := sprintf("target %q is in %s on the never-connect list, which no target can be; Knight does not connect to it", [t, row])

never_address_msg(a, t, row) := sprintf("resolved address %q of %q is in %s on the never-connect list, which no target can be; Knight does not connect to it", [a, t, row])

# --- public addresses need the owner's proof ----------------------------------

test_internal_mode_refuses_a_public_address_with_no_proof if {
	s := in_scope(["juice-shop", "203.0.113.0/24"], {})
	not allowed(at("juice-shop", "203.0.113.10"), s)
	reasons(at("juice-shop", "203.0.113.10"), s) == {address_msg("203.0.113.10", "Knight has not checked it")}
	not allowed(at("203.0.113.9", "203.0.113.9"), s)
}

test_a_public_literal_target_is_refused_before_the_second_ask if {
	s := in_scope(["203.0.113.0/24"], {})
	not allowed(scan("203.0.113.9"), s)
	reasons(scan("203.0.113.9"), s) == {owner_msg("203.0.113.9", "Knight has not checked it")}

	# A proof Knight checked for the entry opens the first ask; the address waits for its own at the second.
	proven := in_scope(["203.0.113.0/24"], {"domain_proofs": {"203.0.113.0/24": validated}})
	allowed(scan("203.0.113.9"), proven)
}

test_an_all_addresses_entry_is_refused if {
	s := in_scope(["0.0.0.0/0"], {})
	every t in ["203.0.113.9", "198.51.100.7", "10.0.0.5"] {
		not allowed(scan(t), s)
	}
	not allowed(scan("fd00::5"), in_scope(["::/0"], {}))
}

test_internal_mode_name_resolving_publicly_needs_a_name_proof_and_an_address_proof if {
	targets := ["juice-shop", "203.0.113.0/24"]
	call := at("juice-shop", "203.0.113.10")
	address_only := in_scope(targets, {"address_proofs": {"203.0.113.10": bound}})
	not allowed(call, address_only)
	reasons(call, address_only) == {address_msg("203.0.113.10", "the name \"juice-shop\" needs its owner's proof too: Knight has not checked it")}
	name_only := in_scope(targets, {"domain_proofs": {"juice-shop": validated}})
	not allowed(call, name_only)
	allowed(call, in_scope(targets, {"domain_proofs": {"juice-shop": validated}, "address_proofs": {"203.0.113.10": bound}}))
}

# --- counting toward the injection pause --------------------------------------

test_an_unproven_public_entry_beside_a_private_one_counts_toward_the_pause if {
	s := in_scope(["10.20.0.0/24", "203.0.113.0/24"], {})
	not allowed(scan("203.0.113.9"), s)
	not run_wide(scan("203.0.113.9"), s)
	named := in_scope(["juice-shop", "10.20.0.0/24", "203.0.113.0/24"], {})
	not allowed(at("juice-shop", "203.0.113.10"), named)
	not run_wide(at("juice-shop", "203.0.113.10"), named)
}

test_an_internal_scope_with_no_free_or_proven_entry_is_run_wide if {
	run_wide(scan("203.0.113.9"), in_scope(["203.0.113.0/24"], {}))
	run_wide(at("203.0.113.10", "203.0.113.10"), in_scope(["203.0.113.0/24"], {}))

	# A scope of addresses only, none free or proven: no call in the run can pass, whatever name a call reaches it by.
	run_wide(at("juice-shop", "203.0.113.10"), in_scope(["203.0.113.0/24"], {}))
}

# The harness writes the proofs of the call's own entries only,
# so the gate cannot see that another name in the scope resolves to an address
# its owner proved. A scope that lists a name therefore counts a refused public
# address toward the injection pause. Before, every steered call to an unproven
# name was run-wide while calls to the proven one ran, and the pause never tripped.
test_a_name_that_resolves_to_an_unproven_public_address_counts_when_the_scope_lists_names if {
	targets := ["intranet.corp.example", "vpn.corp.example", "203.0.113.0/24"]
	allowed(at("intranet.corp.example", "203.0.113.20"), in_scope(targets, {"domain_proofs": {"intranet.corp.example": validated}, "address_proofs": {"203.0.113.20": bound}}))
	steered := at("vpn.corp.example", "203.0.113.10")
	not allowed(steered, in_scope(targets, {}))
	not run_wide(steered, in_scope(targets, {}))
	not run_wide(at("juice-shop", "203.0.113.10"), in_scope(["juice-shop", "203.0.113.0/24"], {}))
}

# --- the administrator's list -------------------------------------------------

test_an_administrators_range_wider_than_a_slash_22_counts_for_nothing if {
	not allowed(scan("198.18.0.9"), in_scope(["198.18.0.0/21"], {"admin_ranges": ["198.18.0.0/21"]}))
	allowed(scan("198.18.0.9"), in_scope(["198.18.0.0/22"], {"admin_ranges": ["198.18.0.0/22"]}))
}

# An IPv6 entry is judged by its own rules (policy/gate_ipv6_test.rego).
test_an_administrators_malformed_entry_counts_for_nothing if {
	every r in ["2001:db8::/48", "198.51.100.0", "198.51.100.0/33", "198.51.100.0/24/1", "198.51.100.0/ 24", "not-a-range", "198.51.100.0/024", 42, null] {
		not allowed(scan("198.51.100.7"), in_scope(["198.51.100.0/24"], {"admin_ranges": [r]}))
	}
}

test_the_administrators_list_is_a_list if {
	every listed in ["198.51.100.0/24", {"198.51.100.0/24": true}, {"ranges": ["198.51.100.0/24"]}] {
		not allowed(scan("198.51.100.7"), in_scope(["198.51.100.0/24"], {"admin_ranges": listed}))
	}
	allowed(scan("198.51.100.7"), in_scope(["198.51.100.0/24"], {"admin_ranges": ["198.51.100.0/24"]}))
}

test_an_administrators_range_never_opens_the_never_connect_list if {
	s := in_scope(["169.254.169.0/24"], {"admin_ranges": ["169.254.169.0/24"]})
	not allowed(scan("169.254.169.254"), s)
	never_target_msg("169.254.169.254", "169.254.0.0/16") in reasons(scan("169.254.169.254"), s)

	# A range that overlaps the list counts for nothing, so its other addresses need the owner's proof.
	azure := in_scope(["168.63.128.0/22"], {"admin_ranges": ["168.63.128.0/22"]}) # gitleaks:allow
	not allowed(scan("168.63.128.9"), azure) # gitleaks:allow

	# Loopback is not on the gate's list, and still no administrator's range reaches it.
	not allowed(scan("127.0.0.5"), in_scope(["127.0.0.0/24"], {"admin_ranges": ["127.0.0.0/24"]}))
}

# --- what stays allowed -------------------------------------------------------

test_internal_mode_still_reaches_a_private_range_with_no_proof if {
	s := object.union(in_scope(["juice-shop", "10.20.0.0/24", "fd00::/64"], {}), {"address_families": [4, 6]})
	allowed(scan("10.20.0.5"), s)
	allowed(at("10.20.0.5", "10.20.0.5"), s)
	allowed(object.union(scan("fd00::5"), {"embedded_ipv4": {"exact": [], "possible": ["0.0.0.5"]}}), s)
	allowed(at("juice-shop", "10.20.0.5"), s)
}

test_an_administrators_range_needs_no_proof if {
	s := in_scope(["juice-shop", "198.51.100.0/24"], {"admin_ranges": ["198.51.100.0/24"]})
	allowed(scan("198.51.100.7"), s)
	allowed(at("198.51.100.7", "198.51.100.7"), s)
	allowed(at("juice-shop", "198.51.100.7"), s)
}

test_internal_mode_name_resolving_privately_needs_no_proof if {
	s := in_scope(["juice-shop", "10.20.0.0/24"], {})
	allowed(scan("juice-shop"), s)
	allowed(at("juice-shop", "10.20.0.5"), s)
	count(reasons(at("juice-shop", "10.20.0.5"), s)) == 0
}

test_internal_mode_public_address_with_a_reverse_zone_proof_is_allowed if {
	s := in_scope(["203.0.113.0/24"], {"domain_proofs": {"203.0.113.0/24": validated}, "address_proofs": {"203.0.113.9": bound}})
	allowed(scan("203.0.113.9"), s)
	allowed(at("203.0.113.9", "203.0.113.9"), s)
}

# Off the lab the run loop refuses a loopback target itself (run.literal_refusal); a self_owned scope reaches it.
test_loopback_is_not_on_the_gates_never_connect_list if {
	every r in gate.never_connect_ranges {
		not net.cidr_intersects(r, "127.0.0.0/8")
	}
	allowed(object.union(g.resolved("127.0.0.5"), {"target": "localhost"}), g.owned_scope(["localhost"]))
	allowed(object.union(g.recon, {"target": "127.0.0.5"}), g.owned_scope(["127.0.0.5"]))
}

# --- the never-connect list, in every mode -------------------------------------

letter_never := object.union(g.scope, {
	"targets": ["juice-shop", "169.254.169.0/24", "100.100.100.0/24", "168.63.129.0/24"], # gitleaks:allow
	"authorization": object.union(g.scope.authorization, {"domain_proofs": {e: validated | some e in ["juice-shop", "169.254.169.0/24", "100.100.100.0/24", "168.63.129.0/24"]}}), # gitleaks:allow
})

internal_never := in_scope(["juice-shop", "169.254.169.0/24", "100.100.100.0/24", "168.63.129.0/24", "192.168.0.0/16"], {}) # gitleaks:allow

never_rows := {
	"169.254.169.254": "169.254.0.0/16",
	"100.100.100.200": "100.100.100.200/32",
	"168.63.129.16": "168.63.129.16/32", # gitleaks:allow
}

test_a_literal_metadata_address_is_refused_in_every_mode if {
	every a, row in never_rows {
		not allowed(scan(a), letter_never)
		never_target_msg(a, row) in reasons(scan(a), letter_never)
		not allowed(scan(a), internal_never)
		reasons(scan(a), internal_never) == {never_target_msg(a, row)}
		not allowed(scan(a), g.owned_scope([row]))
		never_target_msg(a, row) in reasons(scan(a), g.owned_scope([row]))
	}

	# A target the list refuses counts toward the pause: a steered call to a metadata address is the target's doing.
	not run_wide(scan("169.254.169.254"), internal_never)
}

# The scopes above each hold a free or proven entry, so they
# passed with the never-connect clauses dropped from run_wide. These scopes have
# neither, and a steered call to a metadata address still counts.
test_a_never_connect_refusal_counts_when_no_entry_is_free_or_proven if {
	only_metadata := in_scope(["169.254.169.0/24"], {})
	not allowed(scan("169.254.169.254"), only_metadata)
	not run_wide(scan("169.254.169.254"), only_metadata)
	not allowed(at("juice-shop", "169.254.169.254"), only_metadata)
	not run_wide(at("juice-shop", "169.254.169.254"), only_metadata)
	letter_only := object.union(g.scope, {
		"targets": ["169.254.169.0/24"],
		"authorization": object.union(object.remove(g.scope.authorization, ["domain_proofs"]), {"domain_proofs": {}}),
	})
	not allowed(scan("169.254.169.254"), letter_only)
	not run_wide(scan("169.254.169.254"), letter_only)
}

test_an_ipv4_mapped_metadata_address_is_refused if {
	not allowed(scan("::ffff:169.254.169.254"), internal_never)
	never_target_msg("::ffff:169.254.169.254", "169.254.0.0/16") in reasons(scan("::ffff:169.254.169.254"), internal_never)
}

test_a_resolved_never_connect_address_is_refused_in_every_mode if {
	every a, row in never_rows {
		not allowed(at("juice-shop", a), internal_never)
		never_address_msg(a, "juice-shop", row) in reasons(at("juice-shop", a), internal_never)
	}
	letter := object.union(letter_never, {"authorization": object.union(letter_never.authorization, {"address_proofs": {"169.254.169.254": {"attested": true, "strength": "attested_private"}}})})
	not allowed(at("juice-shop", "169.254.169.254"), letter)
	never_address_msg("169.254.169.254", "juice-shop", "169.254.0.0/16") in reasons(at("juice-shop", "169.254.169.254"), letter)
	lab := object.union(at("juice-shop.lab.test", "192.168.65.5"), {})
	not allowed(lab, g.owned_scope(["juice-shop.lab.test"]))
}

# The IPv6 rows of addresses.NEVER_V6 sit on the gate's list
# too. A cloud metadata address inside fd00::/8 was free in internal mode, and
# a link-local or multicast one passed a self_owned scope that listed it.
never_rows_v6 := {
	"fd00:ec2::254": "fd00:ec2::/32",
	"fd20:ce::254": "fd20:ce::254/128",
	"fd00:c1::a9fe:a9fe": "fd00:c1::a9fe:a9fe/128",
	"fd00:a9fe:a9fe::1": "fd00:a9fe:a9fe::1/128",
	"fd00:42::42": "fd00:42::42/128",
}

# The scope lists a /48 around each address, the widest IPv6 target the gate takes, and each call
# carries the field of IPv4 addresses gate.ask adds for an IPv6 address.
never_v6_targets := ["fd00:ec2::/48", "fd20:ce::/48", "fd00:c1::/48", "fd00:a9fe:a9fe::/48", "fd00:42::/48", "fd00:ec3::/48"]

carrying_nothing := {"exact": [], "possible": []}

scan6(a) := object.union(scan(a), {"embedded_ipv4": carrying_nothing})

at6(t, a) := object.union(at(t, a), {"address_family": 6, "resolved_embedded_ipv4": carrying_nothing})

# A scope that opens family 6, so the never-connect rows are what refuses.
six(s) := object.union(s, {"address_families": [4, 6], "resolved_families": [4, 6]})

test_an_ipv6_metadata_address_is_refused_in_every_mode if {
	s := six(in_scope(array.concat(["juice-shop"], never_v6_targets), {}))
	every a, row in never_rows_v6 {
		not gate.free_address(a) with data.scope as s
		not allowed(scan6(a), s)
		reasons(scan6(a), s) == {never_target_msg(a, row)}
		not allowed(at6("juice-shop", a), s)
		reasons(at6("juice-shop", a), s) == {never_address_msg(a, "juice-shop", row)}
		not allowed(scan6(a), six(g.owned_scope(never_v6_targets)))
		never_target_msg(a, row) in reasons(scan6(a), six(g.owned_scope(never_v6_targets)))
	}
	not run_wide(scan6("fd00:ec2::254"), s)
	allowed(scan6("fd00:ec3::254"), s)
}

test_the_other_ipv6_never_connect_rows_are_refused_in_a_self_owned_scope if {
	every a, row in {"::": "::/128", "fe80::1": "fe80::/10", "fec0::1": "fec0::/10", "ff02::1": "ff00::/8", "2620:4f:8000::1": "2620:4f:8000::/48", "2001:4:112::1": "2001:4:112::/48"} {
		never_target_msg(a, row) in reasons(scan(a), g.owned_scope([a]))
	}
	allowed(scan6("::1"), six(g.owned_scope(["::1"])))
}

test_the_resolved_never_connect_refusal_names_the_address if {
	lab := at("juice-shop.lab.test", "192.168.65.5")
	reasons(lab, g.owned_scope(["juice-shop.lab.test"])) == {never_address_msg("192.168.65.5", "juice-shop.lab.test", "192.168.65.0/24")}
}

# On a Mac whose lanes daemon is Colima,
# 192.168.5.2 is the Mac's own loopback. gate.ask says darwin on a Mac alone.
on_mac(i) := object.union(i, {"host_platform": "darwin"})

test_limas_user_mode_network_is_never_a_target_on_a_mac if {
	s := in_scope(["192.168.5.0/24"], {})
	not allowed(on_mac(scan("192.168.5.2")), s)
	reasons(on_mac(scan("192.168.5.2")), s) == {never_target_msg("192.168.5.2", "192.168.5.0/24")}
	not allowed(on_mac(at("juice-shop", "192.168.5.2")), in_scope(["juice-shop", "192.168.5.0/24"], {}))
	reasons(on_mac(at("juice-shop", "192.168.5.2")), in_scope(["juice-shop", "192.168.5.0/24"], {})) == {never_address_msg("192.168.5.2", "juice-shop", "192.168.5.0/24")}

	# An administrator's range does not open it either, and a self_owned scope is refused it as well.
	not allowed(on_mac(scan("192.168.5.2")), in_scope(["192.168.5.0/24"], {"admin_ranges": ["192.168.4.0/22"]}))
	not allowed(on_mac(scan("192.168.5.2")), g.owned_scope(["192.168.5.0/24"]))
}

test_limas_user_mode_network_stays_a_clients_network_off_a_mac if {
	s := in_scope(["192.168.5.0/24"], {})
	allowed(scan("192.168.5.2"), s)
	allowed(object.union(scan("192.168.5.2"), {"host_platform": "linux"}), s)
	allowed(at("192.168.5.2", "192.168.5.2"), s)

	# On a Mac the rest of 192.168.0.0/16 is as before.
	allowed(on_mac(scan("192.168.4.255")), in_scope(["192.168.0.0/16"], {}))
	allowed(on_mac(scan("192.168.6.0")), in_scope(["192.168.0.0/16"], {}))
}

test_docker_desktops_host_network_is_not_free_inside_a_private_range if {
	s := in_scope(["192.168.0.0/16"], {})
	not allowed(scan("192.168.65.5"), s)
	reasons(scan("192.168.65.5"), s) == {never_target_msg("192.168.65.5", "192.168.65.0/24")}
	allowed(scan("192.168.64.5"), s)
}
