package knight.gate_test

import rego.v1

import data.knight.gate

# --- addresses that carry another IPv4 address inside them (decision 0016) ---

internal_scope := with_auth({"signature_verified": true, "mode": "internal", "approver": "ciso", "ticket": "CHG-1", "domain_proofs": proofs})

# 10.20.0.17 sits in the excluded range 10.20.0.16/28, written five ways that each carry it.
excluded_carried := ["64:ff9b::a14:11", "64:ff9b:1::a14:11", "2002:a14:11::1", "::a14:11", "2001:0:4136:e378:8000:63bf:f5eb:ffee"]

test_every_carried_spelling_of_an_excluded_address_is_refused_in_internal_mode if {
	every a in excluded_carried {
		call := object.union(recon, {"resolved_address": a})
		not allowed_with(call, internal_scope)
		sprintf("resolved address %q of %q carries another IPv4 address inside it (NAT64, 6to4, Teredo or IPv4-compatible); scope that IPv4 address itself", [a, "juice-shop"]) in reasons_with(call, internal_scope)
	}
}

test_the_plain_excluded_address_is_refused_as_before if {
	"resolved address \"10.20.0.17\" of \"juice-shop\" is excluded" in reasons_with(object.union(recon, {"resolved_address": "10.20.0.17"}), internal_scope)
}

test_a_carried_target_is_refused_even_when_the_scope_lists_its_range if {
	s := object.union(object.remove(six(internal_scope), ["targets"]), {"targets": ["64:ff9b::/96"]})
	call := object.union(recon, {"target": "64:ff9b::a14:5"})
	not allowed_with(call, s)
	# The range is outside the private ranges, so internal mode asks for its owner's proof too (decision 0030), and
	# outside global unicast space, which internal mode reaches with unique local space only.
	reasons_with(call, s) == {
		"target \"64:ff9b::a14:5\" carries another IPv4 address inside it (NAT64, 6to4, Teredo or IPv4-compatible); scope that IPv4 address itself",
		"internal mode needs proof from the owner of \"64:ff9b::a14:5\", which is outside the private ranges and the administrator's list: Knight has not checked it",
		"target \"64:ff9b::a14:5\" is outside IPv6 global unicast space (2000::/3) and unique local space (fc00::/7), the only IPv6 space internal and letter mode allow",
	}
}

test_which_addresses_count_as_carried if {
	gate.translated("::a14:5")
	gate.translated("64:ff9b::a14:5")
	not gate.translated("::1")
	not gate.translated("::")
	not gate.translated("::ffff:10.20.0.5")
	not gate.translated("10.20.0.5")
	not gate.translated("fd00::1")
}

test_a_self_owned_scope_also_refuses_a_carried_address_as_not_private if {
	s := with_auth({"signature_verified": true, "mode": "self_owned", "owner_statement": "mine"})
	r := reasons_with(object.union(recon, {"resolved_address": "64:ff9b::a00:1"}), s)
	"resolved address \"64:ff9b::a00:1\" of \"juice-shop\" is not loopback or private, which a self_owned scope cannot reach" in r
	"resolved address \"64:ff9b::a00:1\" of \"juice-shop\" carries another IPv4 address inside it (NAT64, 6to4, Teredo or IPv4-compatible); scope that IPv4 address itself" in r
}

# --- an address must parse as one (decision 0016) -----------------------------

test_a_resolved_address_that_only_looks_like_one_is_refused_in_internal_mode if {
	every a in ["10.20.0.17.:22", "10.20.0.17:80", "1:::2", ":::", "10.20.0.300"] {
		call := object.union(recon, {"resolved_address": a})
		not allowed_with(call, internal_scope)
		sprintf("resolved_address %v is not an IP address", [a]) in reasons_with(call, internal_scope)
	}
}

test_a_well_formed_resolved_address_is_still_allowed if allowed_with(object.union(recon, {"resolved_address": "10.20.0.5"}), internal_scope)
