package knight.gate_address_test

# The address a call reaches in letter mode (decision 0014, OQ2). An attestation
# stands alone only for a private, loopback, link local or carrier shared
# address. A public address needs proof tied to it, which the harness writes as
# `verified` with what the proof is bound to: `address` (a record in the
# address's reverse zone) opens any call to it, and `host` (the scope's record
# served from the address for one name) opens only a web call to one port that
# names that host. Each test below that opens a call failed before its rule.

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

# A public name whose owner's record holds. Its address is a documentation
# address, so the scope also lists the block around it for the special-use screen.
name := "shop.example.test"

public := "203.0.113.10"

domain_proofs := object.union(g.proofs, {name: {"verified": true, "method": "dns", "strength": "validated"}, "203.0.113.0/24": {"verified": true, "method": "reverse_zone", "strength": "address_bound"}})

with_address_proofs(p) := object.union(object.remove(g.scope, ["authorization", "targets"]), {
	"targets": ["juice-shop", "keycloak", "10.20.0.0/24", name, "203.0.113.0/24", "100.64.0.0/24"],
	"authorization": object.union(object.remove(g.scope.authorization, ["domain_proofs", "address_proofs"]), {"domain_proofs": domain_proofs, "address_proofs": p}),
})

scan := {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": name, "resolved_address": public}

fetch := {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "scrapling", "profile": "fetch", "egress_port": 443, "target": name, "resolved_address": public}

allowed(i, p) if gate.allow with input as i with data.scope as with_address_proofs(p) with time.now_ns as g.noon

reasons(i, p) := r if r := gate.deny with input as i with data.scope as with_address_proofs(p) with time.now_ns as g.noon

run_wide(i, p) if gate.run_wide with input as i with data.scope as with_address_proofs(p) with time.now_ns as g.noon

address_bound := {"verified": true, "method": "reverse_zone", "bound": "address"}

host_bound(h) := {"verified": true, "method": "served", "bound": "host", "host": h, "port": 443}

address_msg(a, why) := sprintf("letter mode needs the address %q proven by its owner: %s", [a, why])

# --- an attestation does not prove a public address ---------------------------

test_attested_public_address_is_denied if {
	not allowed(scan, {public: {"attested": true, "range": "203.0.113.0/24"}})
	not allowed(fetch, {public: {"attested": true, "range": "203.0.113.0/24"}})
}

test_attested_public_address_says_what_it_needs if {
	r := reasons(scan, {public: {"attested": true, "range": "203.0.113.0/24"}})
	r == {address_msg(public, "an attestation proves only a private, loopback, link local or carrier shared address; a public address needs proof tied to it, a record in its reverse DNS zone or the scope's record served from it")}
}

test_the_harness_reason_for_a_public_address_reaches_the_refusal if {
	why := "the address 203.0.113.10 is public, so an attestation only supports it"
	reasons(scan, {public: {"attested": false, "reason": why}}) == {address_msg(public, why)}
}

test_attested_private_address_still_allowed if {
	call := object.union(scan, {"target": "juice-shop", "resolved_address": "10.20.0.5"})
	allowed(call, {"10.20.0.5": {"attested": true, "range": "10.20.0.0/24"}})
}

test_attested_carrier_address_still_allowed if {
	call := object.union(scan, {"resolved_address": "100.64.0.5"})
	allowed(call, {"100.64.0.5": {"attested": true, "range": "100.64.0.0/24"}})
}

# A scope entry that is a public range is not proven by its attestation either.
test_attested_public_target_entry_is_not_owner_proof if {
	s := object.union(with_address_proofs({}), {"authorization": {"domain_proofs": {"203.0.113.0/24": {"verified": false, "attested": true, "method": "attested"}}}})
	call := object.union(g.recon, {"target": public})
	not gate.allow with input as call with data.scope as s with time.now_ns as g.noon
	r := gate.deny with input as call with data.scope as s with time.now_ns as g.noon
	r == {"letter mode needs proof from the owner of \"203.0.113.10\": Knight has not checked it"}
}

test_attested_private_target_entry_still_proves_the_owner if {
	s := object.union(with_address_proofs({}), {"authorization": {"domain_proofs": {"10.20.0.0/24": {"verified": false, "attested": true, "method": "attested"}}}})
	gate.allow with input as object.union(g.recon, {"target": "10.20.0.5"}) with data.scope as s with time.now_ns as g.noon
}

# --- proof bound to the address -------------------------------------------------

test_address_bound_proof_opens_a_scan if {
	allowed(scan, {public: address_bound})
	allowed(fetch, {public: address_bound})
}

test_verified_must_be_the_boolean_true_for_an_address if {
	not allowed(scan, {public: object.union(address_bound, {"verified": "true"})})
}

test_an_unknown_bound_kind_opens_nothing if {
	not allowed(scan, {public: object.union(address_bound, {"bound": "range"})})
	not allowed(fetch, {public: object.union(address_bound, {"bound": "range"})})
	not allowed(scan, {public: object.remove(address_bound, ["bound"])})
	reasons(scan, {public: object.remove(address_bound, ["bound"])}) == {address_msg(public, "Knight has not checked it")}
}

# --- a token served from the address, for one host -------------------------------

test_served_token_opens_a_web_call_naming_the_host if {
	allowed(fetch, {public: host_bound(name)})
	allowed(object.union(fetch, {"target": "Shop.Example.Test."}), {public: host_bound(name)})
}

test_served_token_never_opens_a_scan_by_address if {
	not allowed(scan, {public: host_bound(name)})
	reasons(scan, {public: host_bound(name)}) == {address_msg(public, "a token served from the address opens web calls that name \"shop.example.test\" only")}
}

test_served_token_never_opens_a_web_call_to_every_port if {
	# A whole-address web profile of a tool, so the call names no port: the real Playwright entry with one more
	# profile, which is neither one-port nor a browser profile.
	entry := object.union(data.catalog.tools.playwright, {"profiles": {"trace": "scan"}})
	whole := object.union(object.remove(fetch, ["egress_port"]), {"tool": "playwright", "profile": "trace"})
	allowed(whole, {public: address_bound}) with data.catalog.tools.playwright as entry
	not allowed(whole, {public: host_bound(name)}) with data.catalog.tools.playwright as entry
}

# The file proves the HTTPS service it was served from, so another
# port on a shared address, a control panel or another tenant, stays shut.
test_served_token_opens_only_the_port_it_was_served_on if {
	other := object.union(fetch, {"egress_port": 2083})
	allowed(other, {public: address_bound})
	not allowed(other, {public: host_bound(name)})
	reasons(other, {public: host_bound(name)}) == {address_msg(public, "a token served from the address for \"shop.example.test\" opens web calls to port 443 only; this call reaches port 2083")}
	not allowed(fetch, {public: object.remove(host_bound(name), ["port"])})
}

test_served_token_for_another_host_opens_nothing if {
	not allowed(fetch, {public: host_bound("other.example.test")})
	not allowed(fetch, {public: object.remove(host_bound(name), ["host"])})
}

test_served_token_never_opens_a_web_call_that_names_an_address if {
	call := object.union(fetch, {"target": public})
	allowed(call, {public: address_bound})
	not allowed(call, {public: host_bound(public)})
}

# --- counting ---------------------------------------------------------------------

test_an_attested_public_address_in_a_failed_range_is_run_wide if {
	p := {"attested": true, "range_failed": true}
	not allowed(scan, {public: p})
	run_wide(scan, {public: p})
}
