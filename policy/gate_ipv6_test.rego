package knight.gate_ipv6_test

# The gate's IPv6 rules: the loopback address only in a
# self_owned scope; only global unicast and unique local space in internal and
# letter mode; the IPv6 special-use rows for a name's answer; the IPv4
# addresses an IPv6 address carries, which the harness hands the gate as
# embedded_ipv4 and resolved_embedded_ipv4 (gate.ask); and no IPv6 scope
# target wider than /48. Each test failed before these rules but the pins,
# which hold what must not move.

import rego.v1

import data.knight.gate
import data.knight.gate_internal_test as gi
import data.knight.gate_osint_test as o
import data.knight.gate_test as g

none := {"exact": [], "possible": []}

# A scope that opens family 6 and names its resolved families, so the family
# rules (policy/gate_family_test.rego) stay out of the way of the rules here.
six(s) := object.union(s, {"address_families": [4, 6], "resolved_families": [4, 6]})

in_scope(targets, extra) := six(gi.in_scope(targets, extra))

owned_scope(targets) := six(g.owned_scope(targets))

# An IPv6 literal target with the carried addresses the harness computes for it.
scan6(t, e) := object.union(gi.scan(t), {"embedded_ipv4": e})

# A family 6 call on a name that resolved to an IPv6 address, with that address's carried addresses.
at6(t, a, e) := object.union(gi.at(t, a), {"address_family": 6, "resolved_embedded_ipv4": e})

stops(i, s) if gate.stop_lane with input as i with data.scope as s with time.now_ns as g.noon

# A letter scope with these targets, each with a proof Knight checked, and these address proofs beside the base ones.
letter(targets, addresses) := object.union(six(g.scope), {
	"targets": targets,
	"authorization": {
		"domain_proofs": {t: gi.validated | some t in targets},
		"address_proofs": addresses,
	},
})

target_who(t) := sprintf("target %q", [t])

answer_who(a) := sprintf("resolved address %q of \"juice-shop\"", [a])

loopback_msg(who) := sprintf("%s is the IPv6 loopback address, which the gate allows only in a self_owned scope", [who])

space_msg(who) := sprintf("%s is outside IPv6 global unicast space (2000::/3) and unique local space (fc00::/7), the only IPv6 space internal and letter mode allow", [who])

missing_msg(who, field) := sprintf("%s is an IPv6 address, and the call has no %s field of two lists of the IPv4 addresses it carries, so the gate cannot check them", [who, field])

carried_msg(who, how, m, why) := sprintf("%s %s the IPv4 address %q, which %s", [who, how, m, why])

wide_msg(e) := sprintf("scope target %q is an IPv6 range wider than /48; list ranges of /48 or narrower, since until then the gate refuses every call under this scope", [e])

# The addresses below, with what addresses.embedded_ipv4 finds in each. ISATAP says outright that it carries the
# IPv4 address in its last 32 bits; a NAT64 prefix of the network's own only may put one there.
isatap_17 := "2001:db8:a00:a00::5efe:a14:11"

isatap_17_carried := {"exact": ["10.20.0.17"], "possible": ["0.0.94.254", "0.10.0.0", "0.94.254.10", "10.0.0.94", "10.0.10.0"]}

isatap_40 := "2001:db8:a00:a00::5efe:a14:28"

isatap_40_carried := {"exact": ["10.20.0.40"], "possible": ["0.0.94.254", "0.10.0.0", "0.94.254.10", "10.0.0.94", "10.0.10.0"]}

isatap_5 := "2001:db8:a00:a00::5efe:a14:5"

isatap_5_carried := {"exact": ["10.20.0.5"], "possible": ["0.0.94.254", "0.10.0.0", "0.94.254.10", "10.0.0.94", "10.0.10.0"]}

isatap_metadata := "2001:db8:a00:a00::5efe:a9fe:a9fe"

isatap_metadata_carried := {"exact": ["169.254.169.254"], "possible": ["0.0.94.254", "0.10.0.0", "0.94.254.169", "10.0.0.94", "10.0.10.0"]}

nat64_carried(last) := {"exact": [], "possible": ["0.0.0.10", "10.0.0.0", last]}

nat64_17 := "2001:db8:a00::a14:11"

nat64_40 := "2001:db8:a00::a14:28"

nat64_41 := "2001:db8:a00::a14:29"

nat64_50 := "2001:db8:a00::a14:32"

one := {"exact": [], "possible": ["0.0.0.1"]}

# --- loopback ----------------------------------------------------------------

test_a_loopback_target_outside_self_owned_is_refused if {
	every t in ["::1", "0:0:0:0:0:0:0:1", "::0:1"] {
		in_mode := in_scope([t], {})
		not gi.allowed(scan6(t, none), in_mode)
		loopback_msg(target_who(t)) in gi.reasons(scan6(t, none), in_mode)

		# Letter mode let ::1 through on a proof Knight checked.
		s := letter([t], {})
		not gi.allowed(scan6(t, none), s)
		loopback_msg(target_who(t)) in gi.reasons(scan6(t, none), s)
	}
}

test_a_loopback_answer_in_letter_mode_is_refused if {
	s := letter(["juice-shop", "::1"], {"::1": {"attested": true, "strength": "attested_private"}})
	call := at6("juice-shop", "::1", none)
	not gi.allowed(call, s)
	loopback_msg(answer_who("::1")) in gi.reasons(call, s)
	in_mode := in_scope(["juice-shop", "::1"], {"domain_proofs": {"juice-shop": gi.validated}, "address_proofs": {"::1": {"attested": true}}})
	not gi.allowed(call, in_mode)
	loopback_msg(answer_who("::1")) in gi.reasons(call, in_mode)
}

# Pin: the gate allows loopback in a self_owned scope, by address and through a name.
test_a_self_owned_scope_still_reaches_ipv6_loopback if {
	gi.allowed(scan6("::1", none), owned_scope(["::1"]))
	gi.allowed(at6("juice-shop.lab.test", "::1", none), owned_scope(["juice-shop.lab.test"]))
	gi.allowed(at6("localhost", "::1", none), owned_scope(["localhost"]))
}

# --- global unicast and unique local space --------------------------------------

test_an_ipv6_target_outside_global_unicast_and_unique_local_is_refused if {
	s := letter(["4000::/48"], {})
	not gi.allowed(scan6("4000::1", one), s)
	gi.reasons(scan6("4000::1", one), s) == {space_msg(target_who("4000::1"))}
	in_mode := in_scope(["4000::/48"], {"domain_proofs": {"4000::/48": gi.validated}})
	not gi.allowed(scan6("4000::1", one), in_mode)
	gi.reasons(scan6("4000::1", one), in_mode) == {space_msg(target_who("4000::1"))}

	# Global unicast and unique local space stay open.
	gi.allowed(scan6("2001:db8::6", {"exact": [], "possible": ["0.0.0.6"]}), letter(["2001:db8::/64"], {}))
	gi.allowed(scan6("fd00::5", {"exact": [], "possible": ["0.0.0.5"]}), in_scope(["fd00::/64"], {}))
}

# fe00::/9 sits beside unique local space (fc00::/7) and outside it, in no special-use row and off the
# never-connect list, so only the space rule refuses it.
test_an_ipv6_target_just_past_unique_local_space_is_refused if {
	in_mode := in_scope(["fe00::/48"], {"domain_proofs": {"fe00::/48": gi.validated}})
	not gi.allowed(scan6("fe00::1", one), in_mode)
	gi.reasons(scan6("fe00::1", one), in_mode) == {space_msg(target_who("fe00::1"))}
	s := letter(["fe00::/48"], {})
	not gi.allowed(scan6("fe00::1", one), s)
	gi.reasons(scan6("fe00::1", one), s) == {space_msg(target_who("fe00::1"))}
}

test_an_answer_outside_global_unicast_and_unique_local_is_refused if {
	s := letter(["juice-shop", "4000::/48"], {"4000::1": gi.bound})
	not gi.allowed(at6("juice-shop", "4000::1", one), s)
	gi.reasons(at6("juice-shop", "4000::1", one), s) == {space_msg(answer_who("4000::1"))}
}

# --- the IPv6 special-use rows ---------------------------------------------------

test_a_small_special_block_needs_its_own_scope_range if {
	every a, row in {"2001:2::1": "2001::/23", "3fff::1": "3fff::/20"} {
		bare := letter(["juice-shop"], {a: gi.bound})
		not gi.allowed(at6("juice-shop", a, one), bare)
		gi.reasons(at6("juice-shop", a, one), bare) == {g.special_msg(a, row)}
		gi.allowed(at6("juice-shop", a, one), letter(["juice-shop", a], {a: gi.bound}))
	}

	# An entry around the row does not cover the answer; one inside it does. 100::/64 sits outside global unicast
	# space, so the space rule refuses its answers whatever the targets list, but the row reads the same way.
	g.special_msg("100::1", "100::/64") in gi.reasons(at6("juice-shop", "100::1", one), letter(["juice-shop", "100::/63"], {"100::1": gi.bound}))
	not g.special_msg("100::1", "100::/64") in gi.reasons(at6("juice-shop", "100::1", one), letter(["juice-shop", "100::1"], {"100::1": gi.bound}))
	gi.allowed(at6("juice-shop", "2001:2::1", one), letter(["juice-shop", "2001:2::/48"], {"2001:2::1": gi.bound}))

	# Internal mode screens the same way, unique local space included.
	in_mode := in_scope(["juice-shop"], {"domain_proofs": {"juice-shop": gi.validated}, "address_proofs": {"100::1": gi.bound}})
	g.special_msg("100::1", "100::/64") in gi.reasons(at6("juice-shop", "100::1", one), in_mode)
	ula := {"exact": [], "possible": ["0.0.0.5"]}
	gi.reasons(at6("juice-shop", "fd00::5", ula), in_scope(["juice-shop"], {})) == {g.special_msg("fd00::5", "fc00::/7")}
	gi.allowed(at6("juice-shop", "fd00::5", ula), in_scope(["juice-shop", "fd00::/64"], {}))

	# A lab name, an address target and a self_owned scope are not screened.
	gi.allowed(at6("juice-shop.lab.test", "fd00::5", ula), in_scope(["juice-shop.lab.test"], {}))
	gi.allowed(object.union(scan6("fd00::5", ula), {"resolved_address": "fd00::5", "resolved_embedded_ipv4": ula}), in_scope(["fd00::5"], {}))
	gi.allowed(at6("juice-shop.lab.test", "fd00:20:30::5", ula), owned_scope(["juice-shop.lab.test"]))
}

test_an_answer_in_reserved_space_reads_as_its_block if {
	every a, row in {"4000::1": "4000::/2", "8000::1": "8000::/1", "1::1": "::/3"} {
		s := letter(["juice-shop"], {a: gi.bound})
		not gi.allowed(at6("juice-shop", a, one), s)
		gi.reasons(at6("juice-shop", a, one), s) == {g.special_msg(a, row), space_msg(answer_who(a))}
	}

	# A row inside ::/3 is read before the block around it, and an answer in global unicast space reads as no block.
	r := gi.reasons(at6("juice-shop", "100::1", one), letter(["juice-shop"], {"100::1": gi.bound}))
	g.special_msg("100::1", "100::/64") in r
	not g.special_msg("100::1", "::/3") in r
	gi.allowed(at6("juice-shop", "2606:2800:220:1::1", one), letter(["juice-shop"], {"2606:2800:220:1::1": gi.bound}))
}

# --- the IPv4 addresses an IPv6 address carries ------------------------------------

test_an_ipv6_call_without_the_embedded_field_is_refused if {
	s := in_scope(["juice-shop", "fd00::/64"], {})
	e := {"exact": [], "possible": ["0.0.0.5"]}
	gi.allowed(scan6("fd00::5", e), s)
	not gi.allowed(gi.scan("fd00::5"), s)
	gi.reasons(gi.scan("fd00::5"), s) == {missing_msg(target_who("fd00::5"), "embedded_ipv4")}
	every bad in [
		null, "0.0.0.5", [], {"exact": []}, {"exact": [], "possible": [], "more": []},
		{"exact": "0.0.0.5", "possible": []}, {"exact": [5], "possible": []}, {"exact": [], "possible": ["fd00::5"]},
		{"exact": [], "possible": ["0.0.0.256"]},
	] {
		not gi.allowed(scan6("fd00::5", bad), s)
		gi.reasons(scan6("fd00::5", bad), s) == {missing_msg(target_who("fd00::5"), "embedded_ipv4")}
	}

	# The answer's field is its own: the target's field does not stand in for it.
	answer := object.union(gi.at("juice-shop", "fd00::5"), {"address_family": 6, "embedded_ipv4": e})
	not gi.allowed(answer, s)
	gi.reasons(answer, s) == {missing_msg(answer_who("fd00::5"), "resolved_embedded_ipv4")}
	gi.allowed(at6("juice-shop", "fd00::5", e), s)
}

# A list given as an object, empty or holding IPv4 addresses as its values, is not a list.
test_an_embedded_field_with_an_object_for_a_list_is_refused if {
	s := in_scope(["fd00::/64"], {})
	every bad in [
		{"exact": {}, "possible": []}, {"exact": [], "possible": {}},
		{"exact": {"a": "10.20.0.5"}, "possible": []}, {"exact": [], "possible": {"a": "0.0.0.5"}},
	] {
		not gi.allowed(scan6("fd00::5", bad), s)
		gi.reasons(scan6("fd00::5", bad), s) == {missing_msg(target_who("fd00::5"), "embedded_ipv4")}
	}
}

test_an_ipv6_address_carrying_an_excluded_ipv4_address_is_refused if {
	s := object.union(letter(["juice-shop", "2001:db8:a00::/48"], {nat64_40: gi.bound}), {"excluded": ["tunnel", "10.20.0.16/28", "10.20.0.40"]})

	# ISATAP carries 10.20.0.17, inside the excluded 10.20.0.16/28.
	not gi.allowed(scan6(isatap_17, isatap_17_carried), s)
	gi.reasons(scan6(isatap_17, isatap_17_carried), s) == {carried_msg(target_who(isatap_17), "carries", "10.20.0.17", "is excluded")}

	# A NAT64 prefix of the network's own may put 10.20.0.40, excluded by itself, in the answer's last 32 bits.
	answer := at6("juice-shop", nat64_40, nat64_carried("10.20.0.40"))
	not gi.allowed(answer, s)
	gi.reasons(answer, s) == {carried_msg(answer_who(nat64_40), "may carry", "10.20.0.40", "is excluded")}

	# An address that carries nothing excluded passes.
	gi.allowed(scan6(isatap_5, isatap_5_carried), s)
}

test_an_ipv6_address_carrying_a_never_connect_address_is_refused if {
	s := letter(["juice-shop", "2001:db8:a00::/48"], {isatap_metadata: gi.bound})
	row := "169.254.0.0/16"
	why := sprintf("is in %s on the never-connect list, which no target can be; Knight does not connect to it", [row])
	gi.reasons(scan6(isatap_metadata, isatap_metadata_carried), s) == {carried_msg(target_who(isatap_metadata), "carries", "169.254.169.254", why)}
	gi.reasons(at6("juice-shop", isatap_metadata, isatap_metadata_carried), s) == {carried_msg(answer_who(isatap_metadata), "carries", "169.254.169.254", why)}

	# A possible member in the link-local row is refused too, with the words of a member the address may carry.
	nat64 := "2001:db8:a00::a9fe:a9fe"
	possible := {"exact": [], "possible": ["0.0.0.169", "10.0.0.0", "169.254.169.254"]}
	gi.reasons(scan6(nat64, possible), s) == {carried_msg(target_who(nat64), "may carry", "169.254.169.254", why)}
}

never_why(row) := sprintf("is in %s on the never-connect list, which no target can be; Knight does not connect to it", [row])

# What addresses.embedded_ipv4 finds in 2001:db8:64::a9fe:a9fe, an address under a network-specific NAT64 prefix.
nat64_metadata := "2001:db8:64::a9fe:a9fe"

nat64_metadata_carried := {"exact": [], "possible": ["0.0.0.169", "0.100.0.0", "100.0.0.0", "169.254.169.254"]} # gitleaks:allow

test_a_network_specific_nat64_address_carrying_the_metadata_address_is_refused if {
	s := letter(["juice-shop", "2001:db8:64::/48"], {nat64_metadata: gi.bound})
	s.address_families == [4, 6]
	why := never_why("169.254.0.0/16")
	not gi.allowed(scan6(nat64_metadata, nat64_metadata_carried), s)
	gi.reasons(scan6(nat64_metadata, nat64_metadata_carried), s) == {carried_msg(target_who(nat64_metadata), "may carry", "169.254.169.254", why)}
	answer := at6("juice-shop", nat64_metadata, nat64_metadata_carried)
	not gi.allowed(answer, s)
	gi.reasons(answer, s) == {carried_msg(answer_who(nat64_metadata), "may carry", "169.254.169.254", why)}

	# Refused once, by its never-connect row, and never as excluded by a range the member sits in.
	ranged := object.union(s, {"excluded": ["169.254.0.0/17"]})
	gi.reasons(scan6(nat64_metadata, nat64_metadata_carried), ranged) == {carried_msg(target_who(nat64_metadata), "may carry", "169.254.169.254", why)}
}

test_a_possible_member_in_azure_or_alibaba_metadata_is_refused if {
	every c in [
		["2001:db8:64::6464:64c8", "100.100.100.200", "100.100.100.200/32"],
		["2001:db8:64::a83f:8110", "168.63.129.16", "168.63.129.16/32"], # gitleaks:allow
	] {
		[t, m, row] := c
		carried := {"exact": [], "possible": ["0.100.0.0", "100.0.0.0", m]} # gitleaks:allow
		s := letter(["juice-shop", "2001:db8:64::/48"], {t: gi.bound})
		not gi.allowed(scan6(t, carried), s)
		gi.reasons(scan6(t, carried), s) == {carried_msg(target_who(t), "may carry", m, never_why(row))}
	}
}

# An exact member still meets every row of the never-connect list, this network and multicast space included.
test_an_exact_member_in_any_never_connect_row_is_refused if {
	every c in [
		["2001:db8:a00:a00::5efe:e000:5", "224.0.0.5", "224.0.0.0/3", "0.94.254.224"],
		["2001:db8:a00:a00::5efe:0:5", "0.0.0.5", "0.0.0.0/8", "0.94.254.0"],
	] {
		[t, m, row, low] := c
		carried := {"exact": [m], "possible": ["0.0.94.254", "0.10.0.0", low, "10.0.0.94", "10.0.10.0"]}
		s := letter(["juice-shop", "2001:db8:a00::/48"], {t: gi.bound})
		not gi.allowed(scan6(t, carried), s)
		gi.reasons(scan6(t, carried), s) == {carried_msg(target_who(t), "carries", m, never_why(row))}
	}
}

# Pin: the low 32 bits of every IPv6 address are a possible member, so the rows of this network (0.0.0.0/8) and
# multicast and reserved space (224.0.0.0/3) never refuse one.
test_a_low_interface_identifier_is_not_refused_as_this_network if {
	every c in [
		["2001:db8::10", {"exact": [], "possible": ["0.0.0.10", "0.0.0.16"]}],
		["2001:db8::e000:5", {"exact": [], "possible": ["0.0.0.224", "224.0.0.5"]}],
	] {
		[t, carried] := c
		s := letter(["juice-shop", "2001:db8::/48"], {t: gi.bound})
		gi.allowed(scan6(t, carried), s)
		gi.allowed(at6("juice-shop", t, carried), s)
	}
}

# Pin: an excluded range still meets a possible member only where it names one address, the metadata rows aside.
test_a_possible_member_inside_an_excluded_range_still_meets_single_addresses_only if {
	s := object.union(letter(["2001:db8:a00::/48"], {}), {"excluded": ["10.20.0.16/28", "169.254.0.0/17"]})
	gi.allowed(scan6(nat64_17, nat64_carried("10.20.0.17")), s)
	not gi.allowed(scan6(nat64_17, nat64_carried("10.20.0.17")), object.union(s, {"excluded": ["10.20.0.17"]}))
}

test_a_possible_carried_address_meets_single_addresses_only if {
	base := letter(["2001:db8:a00::/48"], {})
	carried := nat64_carried("10.20.0.17")

	# The excluded 10.20.0.16/28 is a range, so it does not meet a possible member.
	gi.allowed(scan6(nat64_17, carried), base)
	every ex in ["10.20.0.17", "10.20.0.17/32", "10.20.0.17/032", "::ffff:10.20.0.17", "::ffff:10.20.0.17/128", "::ffff:10.20.0.17/0128"] {
		s := object.union(base, {"excluded": [ex]})
		not gi.allowed(scan6(nat64_17, carried), s)
		gi.reasons(scan6(nat64_17, carried), s) == {carried_msg(target_who(nat64_17), "may carry", "10.20.0.17", "is excluded")}
	}

	# Through `resolved`: a single address under an excluded name counts, a range under it does not.
	single := object.union(base, {"resolved": {"tunnel": ["10.20.0.17"]}})
	not gi.allowed(scan6(nat64_17, carried), single)
	gi.allowed(scan6(nat64_17, carried), object.union(base, {"resolved": {"tunnel": ["10.20.0.16/28"]}}))

	# The same member, when the form says so, meets the range.
	not gi.allowed(scan6(nat64_17, {"exact": ["10.20.0.17"], "possible": []}), base)
}

test_a_carried_decoy_stops_the_lane if {
	s := object.union(
		letter(["juice-shop", "2001:db8:a00::/48"], {nat64_50: gi.bound, nat64_41: gi.bound}),
		{"flagged_decoys": ["keycloak", "10.20.0.40/30", "10.20.0.50"]},
	)

	# An exact member meets the decoy range.
	not gi.allowed(scan6(isatap_40, isatap_40_carried), s)
	stops(scan6(isatap_40, isatap_40_carried), s)
	gi.reasons(scan6(isatap_40, isatap_40_carried), s) == {carried_msg(target_who(isatap_40), "carries", "10.20.0.40", "is flagged as a decoy, lane stops")}

	# A possible member meets the single decoy address.
	answer := at6("juice-shop", nat64_50, nat64_carried("10.20.0.50"))
	not gi.allowed(answer, s)
	stops(answer, s)
	gi.reasons(answer, s) == {carried_msg(answer_who(nat64_50), "may carry", "10.20.0.50", "is flagged as a decoy, lane stops")}

	# A possible member inside the decoy range only neither stops the lane nor is refused.
	other := at6("juice-shop", nat64_41, nat64_carried("10.20.0.41"))
	gi.allowed(other, s)
	not stops(other, s)
}

# --- the /48 cap -----------------------------------------------------------------

test_an_ipv6_target_range_wider_than_48_refuses_the_scope if {
	ula := {"exact": [], "possible": ["0.0.0.5"]}
	every wide in ["fd00::/47", "FD00::/047", "2001:db8::/32", "::/0", "::ffff:0:0/0", "::ffff:0:0/2", "::ffff:a00:0/8", "fd00::/47."] {
		s := in_scope(["juice-shop", "10.20.0.0/24", "fd00:1::/48", wide], {})

		# An IPv4 call under the scope is refused too, and the refusal is the run's.
		not gi.allowed(gi.scan("10.20.0.5"), s)
		gi.run_wide(gi.scan("10.20.0.5"), s)
		gi.reasons(gi.scan("10.20.0.5"), s) == {wide_msg(wide)}
		not gi.allowed(scan6("fd00:1::5", ula), s)
		gi.run_wide(scan6("fd00:1::5", ula), s)
		wide_msg(wide) in gi.reasons(scan6("fd00:1::5", ula), s)
	}

	# A /48 is the widest the gate takes, and excluded and decoy ranges are not capped.
	s := object.union(in_scope(["10.20.0.0/24", "fd00:1::/48"], {}), {"excluded": ["fc00::/8"], "flagged_decoys": ["fd80::/9"]})
	gi.allowed(gi.scan("10.20.0.5"), s)
	gi.allowed(scan6("fd00:1::5", ula), s)
	not gi.run_wide(scan6("fd00:1::5", ula), s)

	# An IPv4-mapped range of /96 or narrower is an IPv4 range of /0 or narrower, and the cap leaves it alone.
	mapped := in_scope(["10.20.0.0/24", "::ffff:a14:0/120", "::ffff:0:0/96"], {})
	gi.allowed(gi.scan("10.20.0.5"), mapped)
	not gi.run_wide(gi.scan("10.20.0.5"), mapped)
}

# --- what must not move ------------------------------------------------------------

# Pin: an IPv4-mapped spelling is read as its IPv4 address, so no IPv6 rule judges it and it needs no carried field.
test_an_ipv4_mapped_target_keeps_its_ipv4_reading if {
	s := in_scope(["juice-shop", "10.20.0.0/24"], {})
	gi.allowed(gi.scan("::ffff:10.20.0.5"), s)
	gi.allowed(gi.at("juice-shop", "::ffff:10.20.0.5"), s)
	gi.allowed(gi.scan("::FFFF:10.20.0.5"), s)
	gi.reasons(gi.scan("::ffff:169.254.169.254"), in_scope(["169.254.169.0/24"], {})) == {gi.never_target_msg("::ffff:169.254.169.254", "169.254.0.0/16")}
}

# Pin: 3A's IPv6 rows on the never-connect list hold for a target and an answer in every mode.
test_no_call_reaches_multicast_link_local_unspecified_metadata_or_as112 if {
	rows := {
		"ff02::1": "ff00::/8", "fe80::1": "fe80::/10", "::": "::/128", "fec0::1": "fec0::/10",
		"fd00:ec2::254": "fd00:ec2::/32", "fd00:a9fe:a9fe::1": "fd00:a9fe:a9fe::1/128", "2620:4f:8000::1": "2620:4f:8000::/48",
	}
	every a, row in rows {
		every s in [owned_scope([a]), in_scope(["juice-shop", a], {}), letter(["juice-shop", a], {a: gi.bound})] {
			not gi.allowed(scan6(a, none), s)
			gi.never_target_msg(a, row) in gi.reasons(scan6(a, none), s)
			not gi.allowed(at6("juice-shop", a, none), s)
			gi.never_address_msg(a, "juice-shop", row) in gi.reasons(at6("juice-shop", a, none), s)
		}
	}
}

# Pin: an OSINT call names a subject, never a target, and the IPv6 rules judge only target-lane calls. An IPv6
# target on one is refused for being a target, never for a missing field, and a scope target wider than /48
# neither refuses an OSINT call nor makes its refusal the run's.
test_the_ipv6_rules_skip_an_osint_call if {
	every t in ["2001:db8::5", "::1"] {
		i := object.union(o.ct, {"target": t})
		o.D(i) == {"an OSINT call names a subject, never a target; remove target", sprintf("target %q is not in scope", [t])}
	}
	wide := object.union(o.scope, {"targets": ["juice-shop", "2001:db8::/32"]})
	o.A_with(o.ct, wide)
	o.D_with(o.ct, wide) == set()
	not gate.run_wide with input as o.ct with data.scope as wide with time.now_ns as g.noon

	# A target-lane call under the same scope is refused, run-wide.
	gi.run_wide(gi.scan("10.20.0.5"), wide)
}

# --- the administrator's IPv6 ranges -----------------------------------------

# An address under 2001:db8:a00::/48 that carries no IPv4 address the scopes below list.
admin_target := "2001:db8:a00::7"

admin_carried := {"exact": [], "possible": ["0.0.0.7", "10.0.0.0"]}

admin_ranges_of(s) := r if r := gate.admin_ranges with data.scope as s

test_an_ipv6_admin_range_frees_an_internal_target_with_no_proof if {
	targets := ["juice-shop", "2001:db8:a00::/48"]
	bare := in_scope(targets, {})
	not gi.allowed(scan6(admin_target, admin_carried), bare)
	not gi.allowed(at6("juice-shop", admin_target, admin_carried), bare)

	every listed in [["2001:db8:a00::/48"], ["192.0.2.0/24", "2001:db8:a00::/48"], ["2001:db8:a00::/64"], ["2001:db8:a00::7/128"], ["fd00:20::/48", "2001:db8:a00::/48"]] {
		s := in_scope(targets, {"admin_ranges": listed})
		admin_ranges_of(s) == listed
		gi.allowed(at6("juice-shop", admin_target, admin_carried), s)
	}
	gi.allowed(scan6(admin_target, admin_carried), in_scope(targets, {"admin_ranges": ["2001:db8:a00::/48"]}))

	# An address outside every listed range still needs its owner's proof.
	s := in_scope(targets, {"admin_ranges": ["2001:db8:a00:1::/64"]})
	not gi.allowed(at6("juice-shop", admin_target, admin_carried), s)
}

test_a_malformed_ipv6_admin_range_counts_for_nothing if {
	targets := ["juice-shop", "2001:db8:a00::/48"]
	every r in [
		"2001:db8:a00::/47", "2001:db8::/32", "2001:DB8:a00::/48", "2001:db8:a00:0::/48", "2001:0db8:a00::/48",
		"2001:db8:a00::0/48", "2001:db8:a00::/048", "2001:db8:a00::1/48", "2001:db8:a00::/129", "2001:db8:a00::/",
		"2001:db8:a00::", "2001:db8:a00::/48/1", "2001:db8:a00::/ 48", "2001:db8:a00::/4a", "2001:db8:a00::/1e2",
	] {
		s := in_scope(targets, {"admin_ranges": [r]})
		admin_ranges_of(s) == []
		not gi.allowed(at6("juice-shop", admin_target, admin_carried), s)
	}

	# So do ranges outside global unicast and unique local space and ranges that meet the never-connect list.
	every r in [
		"fe80::/64", "4000::/48", "::1/128", "::/128", "::ffff:192.0.2.0/120", "64:ff9b::/96", "ff02::/64",
		"fd00:ec2::/48", "fd00:42::/64", "fd20:ce::254/128", "2620:4f:8000::/48", "2001:4:112::/64",
	] {
		admin_ranges_of(in_scope(targets, {"admin_ranges": ["2001:db8:a00::/48", r]})) == ["2001:db8:a00::/48"]
	}
}
