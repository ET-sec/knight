package knight.gate_family_test

# The call's address family. A target-lane call connects over
# the family its `address_family` names, else family 6 for an IPv6 address
# target and family 4 for anything else. The scope opens family 6 only when
# its `address_families` is exactly [4, 6]; an IP address target and a
# resolved address must be of the call's family; and a family 6 call needs
# `resolved_families` [4, 6] once the scope excludes or flags a name. Each
# test failed before these rules but the pin, which holds what must not move.

import rego.v1

import data.knight.gate
import data.knight.gate_internal_test as gi

ula_carried := {"exact": [], "possible": ["0.0.0.5"]}

dual := {"address_families": [4, 6]}

# An internal scope with these targets that opens both families.
both(targets) := object.union(gi.in_scope(targets, {}), dual)

# An IPv6 address target, with the carried addresses the harness computes for it.
scan6(t) := object.union(gi.scan(t), {"embedded_ipv4": ula_carried})

# A name that resolved to an IPv6 address, with that address's carried addresses.
at6(t, a) := object.union(gi.at(t, a), {"resolved_embedded_ipv4": ula_carried})

family(i, s) := f if f := gate.call_family with input as i with data.scope as s

outside_msg(f, families) := sprintf("address family %v is outside the scope's address_families, which read %v; a scope opens family 6 only with address_families [4, 6]", [f, families])

literal_msg(t, lf, f) := sprintf("target %q is an IPv%v address, and the call names address family %v", [t, lf, f])

answer_msg(a, t, af, f) := sprintf("resolved address %q of %q is an IPv%v address, and the call names address family %v", [a, t, af, f])

unknown_msg(v) := sprintf("address_family %s is not 4 or 6", [json.marshal(v)])

resolved_msg := "address family 6 needs the scope's resolved_families to be [4, 6] when excluded or flagged_decoys lists a name, so the IPv6 addresses each name resolves to were looked up and signed"

# Pin: a call that names no family is family 4 under a scope with no address_families, and an IPv4 call keeps its
# verdict whatever the scope's families say.
test_an_absent_family_reads_4 if {
	s := gi.in_scope(["juice-shop", "10.20.0.0/24"], {})
	gi.allowed(gi.scan("10.20.0.5"), s)
	gi.allowed(gi.at("juice-shop", "10.20.0.5"), s)
	gi.allowed(gi.at("juice-shop", "10.20.0.5"), object.union(s, dual))
	gi.allowed(object.union(gi.at("juice-shop", "10.20.0.5"), {"address_family": 4}), s)
}

test_an_ipv6_literal_with_no_address_family_reads_family_6 if {
	s := both(["fd00::/64"])
	every t in ["fd00::5", "FD00:0:0::5", "fd00::5."] {
		family(scan6(t), s) == 6
	}
	every i in [gi.scan("juice-shop"), gi.scan("10.20.0.5"), gi.at("juice-shop", "fd00::5")] {
		family(i, s) == 4
	}
	gi.allowed(scan6("fd00::5"), s)
}

test_an_ipv4_mapped_literal_is_family_4 if {
	s := gi.in_scope(["10.20.0.0/24"], {})
	family(gi.scan("::ffff:10.20.0.5"), s) == 4
	gi.allowed(gi.scan("::ffff:10.20.0.5"), s)
	not gi.allowed(object.union(gi.scan("::ffff:10.20.0.5"), {"address_family": 6}), object.union(s, dual))
	gi.reasons(object.union(gi.scan("::ffff:10.20.0.5"), {"address_family": 6}), object.union(s, dual)) == {literal_msg("::ffff:10.20.0.5", 4, 6)}
}

test_a_scope_with_no_address_families_refuses_an_ipv6_literal_target if {
	s := gi.in_scope(["fd00::/64"], {})
	not gi.allowed(scan6("fd00::5"), s)
	gi.reasons(scan6("fd00::5"), s) == {outside_msg(6, [4])}
	not gi.run_wide(scan6("fd00::5"), s)
	gi.allowed(scan6("fd00::5"), object.union(s, dual))

	# A scope that does not open family 6 has no resolved_families gap, so an excluded name adds no run-wide reason.
	named := object.union(s, {"excluded": ["tunnel"]})
	gi.reasons(scan6("fd00::5"), named) == {outside_msg(6, [4])}
	not gi.run_wide(scan6("fd00::5"), named)
}

test_a_family_the_scope_leaves_out_is_refused if {
	s := object.union(gi.in_scope(["juice-shop", "fd00::/64"], {}), {"address_families": [4]})
	call := object.union(at6("juice-shop", "fd00::5"), {"address_family": 6})
	not gi.allowed(call, s)
	gi.reasons(call, s) == {outside_msg(6, [4])}
	gi.allowed(call, object.union(s, dual))
}

test_an_explicit_family_that_disagrees_with_the_literal_is_refused if {
	s := both(["fd00::/64", "10.20.0.0/24"])
	four := object.union(scan6("fd00::5"), {"address_family": 4})
	not gi.allowed(four, s)
	gi.reasons(four, s) == {literal_msg("fd00::5", 6, 4)}
	six := object.union(gi.scan("10.20.0.5"), {"address_family": 6})
	not gi.allowed(six, s)
	gi.reasons(six, s) == {literal_msg("10.20.0.5", 4, 6)}
	gi.allowed(object.union(scan6("fd00::5"), {"address_family": 6}), s)
}

test_a_resolved_address_of_the_other_family_is_refused if {
	s := both(["juice-shop", "fd00::/64", "10.20.0.0/24"])

	# A name with no family named is family 4, so an IPv6 answer is not its address.
	not gi.allowed(at6("juice-shop", "fd00::5"), s)
	gi.reasons(at6("juice-shop", "fd00::5"), s) == {answer_msg("fd00::5", "juice-shop", 6, 4)}
	six := object.union(gi.at("juice-shop", "10.20.0.5"), {"address_family": 6})
	not gi.allowed(six, s)
	gi.reasons(six, s) == {answer_msg("10.20.0.5", "juice-shop", 4, 6)}
	mapped := object.union(gi.at("juice-shop", "::ffff:10.20.0.5"), {"address_family": 6})
	gi.reasons(mapped, s) == {answer_msg("::ffff:10.20.0.5", "juice-shop", 4, 6)}
	gi.allowed(object.union(at6("juice-shop", "fd00::5"), {"address_family": 6}), s)
}

test_family_6_needs_resolved_families_when_names_are_excluded if {
	call := object.union(at6("juice-shop", "fd00::5"), {"address_family": 6})
	every key in ["excluded", "flagged_decoys"] {
		s := object.union(both(["juice-shop", "fd00::/64"]), {key: ["tunnel"]})
		not gi.allowed(call, s)
		gi.reasons(call, s) == {resolved_msg}
		gi.run_wide(call, s)
		gi.allowed(call, object.union(s, {"resolved_families": [4, 6]}))
		not gi.allowed(call, object.union(s, {"resolved_families": [4]}))
		not gi.allowed(call, object.union(s, {"resolved_families": [4, 6, 6]}))

		# An excluded address needs no lookup, and a family 4 call needs none either.
		gi.allowed(call, object.union(both(["juice-shop", "fd00::/64"]), {key: ["fd00::99", "fd00:1::/64", "FD00::99", "fd00:1::/64."]}))
		gi.allowed(gi.at("juice-shop", "10.20.0.5"), object.union(both(["juice-shop", "10.20.0.0/24"]), {key: ["tunnel"]}))
	}
}

test_a_malformed_address_families_reads_ipv4_only if {
	every bad in [[6], [6, 4], [4, 6, 6], [4, "6"], "4,6", {"4": 6}, null, true, [4], []] {
		s := object.union(gi.in_scope(["fd00::/64"], {}), {"address_families": bad})
		not gi.allowed(scan6("fd00::5"), s)
		gi.reasons(scan6("fd00::5"), s) == {outside_msg(6, [4])}
	}
}

# An unknown family on an IPv6 address target is that reason alone: the target is not read as the other family.
test_an_unknown_family_on_an_ipv6_literal_gives_one_reason if {
	s := both(["fd00::/64"])
	every bad in [5, "6"] {
		call := object.union(scan6("fd00::5"), {"address_family": bad})
		not gi.allowed(call, s)
		gi.reasons(call, s) == {unknown_msg(bad)}
	}
}

test_an_address_family_other_than_4_or_6_is_refused if {
	s := both(["juice-shop", "fd00::/64", "10.20.0.0/24"])
	every bad in [5, 0, "4", "6", true, null, [6], {"family": 6}, 6.5] {
		call := object.union(gi.at("juice-shop", "10.20.0.5"), {"address_family": bad})
		not gi.allowed(call, s)
		gi.reasons(call, s) == {unknown_msg(bad)}
		not gi.run_wide(call, s)
	}
}

# An OSINT call names no target and carries no family rule.
test_an_osint_call_gives_no_family_reason if {
	s := both(["juice-shop"])
	call := {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "crtsh", "target": "fd00::5", "address_family": "x"}
	every r in gi.reasons(call, s) {
		not contains(r, "address family")
		not contains(r, "address_family")
	}
}

# Neither a known family of the other kind nor a family 6 call under a scope that leaves resolved_families out gives
# an OSINT call a reason or makes its refusal the run's.
test_an_osint_call_gives_no_family_reason_for_a_known_family if {
	osint := {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "crtsh"}
	other := object.union(osint, {"target": "fd00::5", "address_family": 4})
	unresolved := object.union(osint, {"target": "juice-shop", "address_family": 6})
	every pair in [[other, both(["juice-shop"])], [unresolved, object.union(both(["juice-shop"]), {"excluded": ["tunnel"]})]] {
		every r in gi.reasons(pair[0], pair[1]) {
			not contains(r, "address family")
			not contains(r, "address_family")
		}
		not gi.run_wide(pair[0], pair[1])
	}
}
