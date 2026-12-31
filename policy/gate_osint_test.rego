package knight.gate_osint_test

# The osint lane (decision 0018): a subject the signed scope lists, a source it
# lists, and a destination the catalog lists for that source, each checked on
# its own. No subject kind names a person.

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

block := {
	"subjects": {
		"domains": ["example.com"],
		"hostnames": ["mail.example.net"],
		"organizations": ["Example Corp"],
		"asns": ["AS64500"],
		"ip_ranges": ["198.51.100.0/24", "not-a-range/99"],
		"code_orgs": ["example-corp"],
		"cloud_accounts": ["123456789012"],
	},
	"sources": ["crtsh", "rdap", "mail_posture"],
	"third_party_lookups": "allowed",
	"personal_data": "redact",
	"keep_raw": false,
}

scope := object.union(g.scope, {"osint": block})

ct := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "osint",
	"tool": "crtsh",
	"subject_kind": "domain",
	"subject": "example.com",
	"destination": "crt.sh",
	"egress_port": 443,
}

rdap_ip := object.union(ct, {"tool": "rdap", "subject_kind": "ip_range", "subject": "198.51.100.0/25", "destination": "rdap.arin.net"})

# object.union merges nested objects, so a replaced block or authorization is removed first.
with_block(b) := object.union(object.remove(scope, ["osint"]), {"osint": b})

with_auth(a) := object.union(object.remove(scope, ["authorization"]), {"authorization": a})

A(i) if gate.allow with input as i with data.scope as scope with time.now_ns as g.noon

A_with(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon

D(i) := r if r := gate.deny with input as i with data.scope as scope with time.now_ns as g.noon

D_with(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon

# A source in a made-up catalog that takes every kind, so each kind's matching is tested through the gate.
every_kind := object.union(data.catalog.tools, {"crtsh": object.union(data.catalog.tools.crtsh, {"osint": object.union(data.catalog.tools.crtsh.osint, {"subject_kinds": ["domain", "hostname", "organization", "asn", "ip_range", "code_org", "cloud_account"]})})})

K(kind, subject) if {
	gate.allow with input as object.union(ct, {"subject_kind": kind, "subject": subject})
		with data.scope as scope
		with time.now_ns as g.noon
		with data.catalog.tools as every_kind
}

# An offline source in a made-up catalog: it reaches nothing.
offline_tools := object.union(data.catalog.tools, {"ranges": {
	"lanes": ["osint"], "class": "recon", "status": "current",
	"osint": {"subject_kinds": ["ip_range"], "endpoints": [], "offline": true},
}})

offline_call := {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "ranges", "subject_kind": "ip_range", "subject": "198.51.100.7"}

offline_block := object.union(block, {"sources": ["ranges"], "third_party_lookups": "offline_only"})

O(i) if {
	gate.allow with input as i
		with data.scope as with_block(offline_block)
		with time.now_ns as g.noon
		with data.catalog.tools as offline_tools
}

OD(i) := r if {
	r := gate.deny with input as i
		with data.scope as with_block(offline_block)
		with time.now_ns as g.noon
		with data.catalog.tools as offline_tools
}

# --- what is allowed -------------------------------------------------------------

test_listed_domain_at_catalog_endpoint_allowed if A(ct)

test_allowed_call_has_no_reasons if count(D(ct)) == 0

# A global unicast IPv6 address stands in for a public endpoint: the repository's
# secret scan keeps public IPv4 literals out of every file.
public := "2606:2800:220:1::1"

test_public_destination_address_allowed if A(object.union(ct, {"destination_address": public}))

test_case_and_trailing_dot_match if A(object.union(ct, {"subject": "Example.COM.", "destination": "CRT.SH."}))

test_rdap_range_inside_listed_range_allowed if A(rdap_ip)

test_rdap_single_address_allowed if A(object.union(rdap_ip, {"subject": "198.51.100.7"}))

test_rdap_domain_at_registry_allowed if A(object.union(ct, {"tool": "rdap", "destination": "rdap.verisign.com"}))

test_mail_posture_at_resolver_allowed if A(object.union(ct, {"tool": "mail_posture", "destination": "dns.google"}))

# Passive lookups need no owner's proof, even in letter mode (decision 0018, owner decision 6).
test_letter_mode_without_owner_proofs_allows_osint if {
	auth := object.remove(g.scope.authorization, ["domain_proofs", "address_proofs"])
	A_with(ct, with_auth(auth))
}

test_self_owned_lab_scope_allows_osint if {
	s := object.union(with_auth({"signature_verified": true, "mode": "self_owned", "owner_statement": "mine"}), {"targets": ["juice-shop.lab.test"], "excluded": [], "flagged_decoys": [], "capture": []})
	A_with(ct, s)
}

test_keep_raw_may_be_left_out if A_with(ct, with_block(object.remove(block, ["keep_raw"])))

test_each_subject_kind_matches_its_list if {
	K("domain", "example.com")
	K("hostname", "mail.example.net")
	K("hostname", "www.example.com")
	K("organization", " example corp ")
	K("asn", "as64500")
	K("ip_range", "198.51.100.128/25")
	K("code_org", "Example-Corp")
	K("cloud_account", "123456789012")
}

test_unlisted_subjects_of_each_kind_refused if {
	not K("domain", "www.example.com")
	not K("domain", "example.org")
	not K("hostname", "mail.example.org")
	not K("hostname", "badexample.com")
	not K("organization", "Other Corp")
	not K("asn", "AS64501")
	not K("asn", "64500")
	not K("ip_range", "203.0.113.0/24")
	not K("ip_range", "198.51.100.0/23")
	not K("ip_range", "198.51.100.0/33")
	not K("code_org", "other")
	not K("cloud_account", "210987654321")
	not K("organization", " ")
}

test_non_ascii_subject_refused if not K("hostname", "maİl.example.net")

# --- no person, ever ---------------------------------------------------------------

test_person_kinds_refused_with_reason if {
	every kind in ["email", "person", "username", "phone", "social_handle", "employee"] {
		i := object.union(ct, {"subject_kind": kind, "subject": "jane@example.com"})
		not A(i)
		msg := sprintf("subject kind %q is not one the OSINT lane takes: domain, hostname, organization, asn, ip_range, code_org, cloud_account or bucket; no kind names a person", [kind])
		msg in D(i)
	}
}

test_person_shaped_subject_of_a_listed_kind_refused if {
	i := object.union(ct, {"subject_kind": "organization", "subject": "Jane Doe", "tool": "crtsh"})
	not A(i)
	"subject \"Jane Doe\" is not listed under osint.subjects.organizations in the signed scope" in D(i)
}

test_missing_subject_kind_named if {
	i := object.remove(ct, ["subject_kind"])
	not A(i)
	"missing or empty field \"subject_kind\"" in D(i)
}

test_missing_subject_named if "missing or empty field \"subject\"" in D(object.remove(ct, ["subject"]))

# --- the subject is listed, and not excluded -----------------------------------------

test_unlisted_subject_refused_with_reason if {
	i := object.union(ct, {"subject": "example.org"})
	not A(i)
	"subject \"example.org\" is not listed under osint.subjects.domains in the signed scope" in D(i)
}

test_decoy_subject_refused if not A_with(ct, object.union(scope, {"flagged_decoys": ["EXAMPLE.com"], "resolved": {"example.com": []}}))

test_range_overlapping_exclusion_refused if {
	s := object.union(scope, {"excluded": ["198.51.100.64/26", "tunnel"]})
	not A_with(rdap_ip, s)
	A_with(object.union(rdap_ip, {"subject": "198.51.100.128/25"}), s)
}

# Each test below failed before its fix.

# An excluded subject had one reason with a decoy, "excluded or flagged as a decoy"; it now names
# the exclusion alone, and an exclusion never stops the lane.
test_excluded_subject_refused if {
	s := object.union(scope, {"excluded": ["example.com"], "resolved": {"example.com": []}})
	not A_with(ct, s)
	"subject \"example.com\" is excluded in the scope" in D_with(ct, s)
	not gate.stop_lane with input as ct with data.scope as s with time.now_ns as g.noon

	# A name with no key under resolved refuses a lookup of any other subject too, and its key opens it again.
	unrecorded := object.union(scope, {"excluded": ["edge.example.net"]})
	not A_with(ct, unrecorded)
	A_with(ct, object.union(unrecorded, {"resolved": {"edge.example.net": []}}))
}

# A decoy reached by any route stops the lane (decision 0016, point 4). A decoy named as a lookup
# subject was refused as an exclusion is, and the OSINT lane went on to the next lookup.
test_a_decoy_named_as_a_lookup_subject_stops_the_osint_lane if {
	s := object.union(scope, {"flagged_decoys": ["keycloak", "EXAMPLE.com."], "resolved": {"example.com": []}})
	not A_with(ct, s)
	D_with(ct, s) == {"subject \"example.com\" is flagged as a decoy in the scope, so the OSINT lane stops"}
	gate.stop_lane with input as ct with data.scope as s with time.now_ns as g.noon
	r := object.union(scope, {"flagged_decoys": ["keycloak", "198.51.100.64/26"]})
	not A_with(rdap_ip, r)
	gate.stop_lane with input as rdap_ip with data.scope as r with time.now_ns as g.noon
	h := object.union(ct, {"subject_kind": "hostname", "subject": "mail.example.net"})
	gate.stop_lane with input as h with data.scope as object.union(scope, {"flagged_decoys": ["mail.example.net"], "resolved": {"mail.example.net": []}}) with time.now_ns as g.noon
}

# An exclusion or a decoy matched a domain, a host name and a range alone, so one that named a listed
# autonomous system, organization, code organization or cloud account was read by nothing, and the lookup went out.
other_kinds := {"organization": "Example Corp", "asn": "AS64500", "code_org": "example-corp", "cloud_account": "123456789012"}

test_an_excluded_subject_of_any_kind_is_refused if {
	every kind, subject in other_kinds {
		i := object.union(ct, {"subject_kind": kind, "subject": subject})
		s := object.union(scope, {"excluded": ["tunnel", upper(subject)], "resolved": {subject: []}})
		gate.allow with input as i with data.scope as scope with data.catalog.tools as every_kind with time.now_ns as g.noon
		not gate.allow with input as i with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
		sprintf("subject %q is excluded in the scope", [subject]) in gate.deny with input as i with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
		not gate.stop_lane with input as i with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
		other := object.union(scope, {"excluded": ["AS64501", "other"], "resolved": {"as64501": [], "other": []}})
		gate.allow with input as i with data.scope as other with data.catalog.tools as every_kind with time.now_ns as g.noon
	}
}

test_a_decoy_of_any_kind_stops_the_osint_lane if {
	every kind, subject in other_kinds {
		i := object.union(ct, {"subject_kind": kind, "subject": subject})
		s := object.union(scope, {"flagged_decoys": ["keycloak", lower(subject)], "resolved": {subject: []}})
		not gate.allow with input as i with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
		gate.stop_lane with input as i with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
	}
}

# One name in two spellings: a zero in front of a network number, a last dot, another case. Failed before: each of
# them went out, though the exclusion stood there.
test_an_excluded_or_decoy_name_is_refused_however_either_side_spells_it if {
	pairs := [
		["asn", "asns", "AS064500", "AS64500"],
		["asn", "asns", "AS64500", "as0064500."],
		["code_org", "code_orgs", "example-corp", "example-corp."],
		["organization", "organizations", "Acme", "acme."],
		["cloud_account", "cloud_accounts", "acct-1", "ACCT-1."],
	]
	every p in pairs {
		[kind, key, listed, entry] := p
		i := object.union(ct, {"subject_kind": kind, "subject": listed})
		s := with_block(object.union(block, {"subjects": object.union(block.subjects, {key: [listed]})}))
		out := object.union(s, {"excluded": [entry], "resolved": {entry: []}})
		decoy := object.union(s, {"flagged_decoys": [entry], "resolved": {entry: []}})
		gate.allow with input as i with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
		not gate.allow with input as i with data.scope as out with data.catalog.tools as every_kind with time.now_ns as g.noon
		sprintf("subject %q is excluded in the scope", [listed]) in gate.deny with input as i with data.scope as out with data.catalog.tools as every_kind with time.now_ns as g.noon
		gate.stop_lane with input as i with data.scope as decoy with data.catalog.tools as every_kind with time.now_ns as g.noon
	}
}

test_an_exclusion_refuses_no_name_that_only_looks_like_it if {
	pairs := [
		["asn", "asns", "AS645000", "AS64500"],
		["asn", "asns", "AS10", "AS1"],
		["code_org", "code_orgs", "example-corps", "example-corp."],
		["organization", "organizations", "AS01", "AS1"],
	]
	every p in pairs {
		[kind, key, listed, entry] := p
		i := object.union(ct, {"subject_kind": kind, "subject": listed})
		s := object.union(with_block(object.union(block, {"subjects": object.union(block.subjects, {key: [listed]})})), {"excluded": [entry], "resolved": {entry: []}})
		gate.allow with input as i with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
	}
}

# An excluded name and a decoy hold for every host name below them. Failed before: each held for its own spelling alone, so with
# example.com listed and corp.example.com excluded a lookup of vpn.corp.example.com went out.
below_held := [
	["corp.example.com", "vpn.corp.example.com"],
	["corp.example.com", "a.b.corp.example.com"],
	["CORP.example.com.", "vpn.corp.example.com"],
	["corp.example.com", "VPN.Corp.Example.COM."],
]

looked_up(name) := object.union(ct, {"subject_kind": "hostname", "subject": name})

test_an_excluded_name_holds_for_the_host_names_below_it if {
	every p in below_held {
		[entry, name] := p
		s := object.union(scope, {"excluded": [entry], "resolved": {entry: []}})
		not gate.allow with input as looked_up(name) with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
		sprintf("subject %q is excluded in the scope", [name]) in gate.deny with input as looked_up(name) with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
		not gate.stop_lane with input as looked_up(name) with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
	}
}

test_a_decoy_holds_for_the_host_names_below_it_and_stops_the_lane if {
	every p in below_held {
		[entry, name] := p
		s := object.union(scope, {"flagged_decoys": [entry], "resolved": {entry: []}})
		not gate.allow with input as looked_up(name) with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
		gate.stop_lane with input as looked_up(name) with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
	}
}

# A domain listed by itself below an entry is held as a host name is: the scope contradicts itself, and the exclusion wins.
# Failed before: the domain was held by its own spelling alone, so its lookup went out.
listing(domains) := with_block(object.union(block, {"subjects": object.union(block.subjects, {"domains": domains})}))

test_a_domain_listed_below_an_excluded_name_or_a_decoy_is_refused if {
	every p in below_held {
		[entry, name] := p
		i := object.union(ct, {"subject": name})
		open := listing([name])
		out := object.union(open, {"excluded": [entry], "resolved": {entry: []}})
		decoy := object.union(open, {"flagged_decoys": [entry], "resolved": {entry: []}})
		A_with(i, open)
		not A_with(i, out)
		sprintf("subject %q is excluded in the scope", [name]) in D_with(i, out)
		not gate.stop_lane with input as i with data.scope as out with time.now_ns as g.noon
		not A_with(i, decoy)
		gate.stop_lane with input as i with data.scope as decoy with time.now_ns as g.noon
	}
}

test_a_listed_domain_not_below_an_entry_is_let_in_as_before if {
	every name in ["notcorp.example.com", "example.com", "corp.example.com.example.com"] {
		i := object.union(ct, {"subject": name})
		A_with(i, listing([name]))
		every key in ["excluded", "flagged_decoys"] {
			A_with(i, object.union(listing([name]), {key: ["corp.example.com"], "resolved": {"corp.example.com": []}}))
		}
	}
}

# A control, true before and after: whole labels alone, never the name above an entry or beside it, and what a listed name
# lets in is the same with an entry that does not stand above it as with none.
test_a_name_not_below_an_excluded_one_or_a_decoy_is_let_in_as_before if {
	every name in ["notcorp.example.com", "www.example.com", "corp.example.com.example.com", "mail.example.net"] {
		every key in ["excluded", "flagged_decoys"] {
			s := object.union(scope, {key: ["corp.example.com"], "resolved": {"corp.example.com": []}})
			gate.allow with input as looked_up(name) with data.scope as scope with data.catalog.tools as every_kind with time.now_ns as g.noon
			gate.allow with input as looked_up(name) with data.scope as s with data.catalog.tools as every_kind with time.now_ns as g.noon
		}
	}
	A_with(ct, object.union(scope, {"excluded": ["corp.example.com"], "resolved": {"corp.example.com": []}}))
	every name in ["corp.example.net", "example.net", "vpn.corp.example.org"] {
		not gate.allow with input as looked_up(name) with data.scope as scope with data.catalog.tools as every_kind with time.now_ns as g.noon
	}
}

# --- the source is listed, takes the kind, and lookups are allowed ----------------------

test_unlisted_source_refused_with_reason if {
	s := with_block(object.union(block, {"sources": ["rdap"]}))
	not A_with(ct, s)
	"source \"crtsh\" is not listed under osint.sources in the signed scope" in D_with(ct, s)
}

test_source_that_does_not_take_the_kind_refused if {
	i := object.union(ct, {"tool": "rdap", "subject_kind": "hostname", "subject": "mail.example.net", "destination": "rdap.verisign.com"})
	not A(i)
	"source \"rdap\" does not take subject kind \"hostname\"" in D(i)
}

test_offline_only_refuses_outside_sources if {
	s := with_block(object.union(block, {"third_party_lookups": "offline_only"}))
	not A_with(ct, s)
	not A_with(rdap_ip, s)
	"third_party_lookups is offline_only, so source \"crtsh\", which asks an outside service, is refused" in D_with(ct, s)
}

test_offline_source_runs_under_offline_only if O(offline_call)

test_offline_source_names_no_destination if {
	i := object.union(offline_call, {"destination": "rdap.arin.net"})
	not O(i)
	not O(object.union(offline_call, {"destination_address": public}))
	"source \"ranges\" works offline and reaches nothing, so its call names no destination" in OD(i)
}

# --- the destination is checked on its own -------------------------------------------------

test_destination_is_required if {
	i := object.remove(ct, ["destination"])
	not A(i)
	"source \"crtsh\" needs the destination the harness fills from the catalog" in D(i)
}

test_destination_outside_the_catalog_refused if {
	i := object.union(ct, {"destination": "example.com"})
	not A(i)
	"destination \"example.com\" is not an endpoint the catalog lists for source \"crtsh\"" in D(i)
}

test_another_sources_endpoint_refused if not A(object.union(ct, {"destination": "rdap.verisign.com"}))

test_non_ascii_destination_refused if not A(object.union(ct, {"destination": "crt.šh"}))

# One test per entry in special_ranges: an address inside it is refused, with its reason.
refused_address(a) if {
	i := object.union(ct, {"destination_address": a})
	not A(i)
	sprintf("destination address %q of \"crt.sh\" is not a public address, which a catalog endpoint never is", [a]) in D(i)
}

test_every_special_range_has_a_test if count(gate.special_ranges) == 33

# 0.0.0.0/8
test_refuses_this_network if {
	"0.0.0.0/8" in gate.special_ranges
	refused_address("0.1.2.3")
}

# 10.0.0.0/8
test_refuses_private_10 if {
	"10.0.0.0/8" in gate.special_ranges
	refused_address("10.0.0.5")
}

# 100.64.0.0/10
test_refuses_shared if {
	"100.64.0.0/10" in gate.special_ranges
	refused_address("100.64.0.1")
}

# 127.0.0.0/8
test_refuses_loopback_v4 if {
	"127.0.0.0/8" in gate.special_ranges
	refused_address("127.0.0.1")
}

# 169.254.0.0/16
test_refuses_link_local_v4 if {
	"169.254.0.0/16" in gate.special_ranges
	refused_address("169.254.169.254")
}

# 172.16.0.0/12
test_refuses_private_172 if {
	"172.16.0.0/12" in gate.special_ranges
	refused_address("172.16.0.1")
}

# 192.0.0.0/24
test_refuses_protocol_assignments_v4 if {
	"192.0.0.0/24" in gate.special_ranges
	refused_address("192.0.0.8")
}

# 192.0.2.0/24
test_refuses_documentation_1 if {
	"192.0.2.0/24" in gate.special_ranges
	refused_address("192.0.2.1")
}

# 192.31.196.0/24
test_refuses_as112_v4 if {
	"192.31.196.0/24" in gate.special_ranges
	refused_address("192.31.196.1")
}

# 192.52.193.0/24
test_refuses_amt if {
	"192.52.193.0/24" in gate.special_ranges
	refused_address("192.52.193.1")
}

# 192.88.99.0/24
test_refuses_relay_6to4 if {
	"192.88.99.0/24" in gate.special_ranges
	refused_address("192.88.99.1")
}

# 192.168.0.0/16
test_refuses_private_192 if {
	"192.168.0.0/16" in gate.special_ranges
	refused_address("192.168.1.1")
}

# 192.175.48.0/24
test_refuses_direct_as112_v4 if {
	"192.175.48.0/24" in gate.special_ranges
	refused_address("192.175.48.1")
}

# 198.18.0.0/15
test_refuses_benchmarking if {
	"198.18.0.0/15" in gate.special_ranges
	refused_address("198.19.0.1")
}

# 198.51.100.0/24
test_refuses_documentation_2 if {
	"198.51.100.0/24" in gate.special_ranges
	refused_address("198.51.100.1")
}

# 203.0.113.0/24
test_refuses_documentation_3 if {
	"203.0.113.0/24" in gate.special_ranges
	refused_address("203.0.113.5")
}

# 224.0.0.0/3
test_refuses_multicast_and_reserved if {
	"224.0.0.0/3" in gate.special_ranges
	refused_address("240.0.0.1")
}

# ::/128
test_refuses_unspecified_v6 if {
	"::/128" in gate.special_ranges
	refused_address("::")
}

# ::1/128
test_refuses_loopback_v6 if {
	"::1/128" in gate.special_ranges
	refused_address("::1")
}

# 64:ff9b::/96
test_refuses_nat64 if {
	"64:ff9b::/96" in gate.special_ranges
	refused_address("64:ff9b::a00:1")
}

# 64:ff9b:1::/48
test_refuses_local_nat64 if {
	"64:ff9b:1::/48" in gate.special_ranges
	refused_address("64:ff9b:1::1")
}

# 100::/64
test_refuses_discard if {
	"100::/64" in gate.special_ranges
	refused_address("100::1")
}

# 100:0:0:1::/64
test_refuses_dummy if {
	"100:0:0:1::/64" in gate.special_ranges
	refused_address("100:0:0:1::1")
}

# 2001::/23
test_refuses_protocol_assignments_v6 if {
	"2001::/23" in gate.special_ranges
	refused_address("2001:1::1")
}

# 2001:db8::/32
test_refuses_documentation_v6 if {
	"2001:db8::/32" in gate.special_ranges
	refused_address("2001:db8::1")
}

# 2002::/16
test_refuses_six_to_four if {
	"2002::/16" in gate.special_ranges
	refused_address("2002:a00:1::1")
}

# 2620:4f:8000::/48
test_refuses_direct_as112_v6 if {
	"2620:4f:8000::/48" in gate.special_ranges
	refused_address("2620:4f:8000::1")
}

# 3fff::/20
test_refuses_documentation_v6_new if {
	"3fff::/20" in gate.special_ranges
	refused_address("3fff::1")
}

# 5f00::/16
test_refuses_srv6 if {
	"5f00::/16" in gate.special_ranges
	refused_address("5f00::1")
}

# fc00::/7
test_refuses_unique_local if {
	"fc00::/7" in gate.special_ranges
	refused_address("fd00::1")
}

# fe80::/10
test_refuses_link_local_v6 if {
	"fe80::/10" in gate.special_ranges
	refused_address("fe80::1")
}

# fec0::/10
test_refuses_site_local if {
	"fec0::/10" in gate.special_ranges
	refused_address("fec0::1")
}

# ff00::/8
test_refuses_multicast_v6 if {
	"ff00::/8" in gate.special_ranges
	refused_address("ff02::1")
}

test_refuses_limited_broadcast if refused_address("255.255.255.255")

# The network functions read an IPv4-mapped address as its IPv4 address, so only the global unicast rule refuses these.
test_refuses_ipv4_mapped_spellings if {
	refused_address("::ffff:127.0.0.1")
	refused_address("::ffff:10.0.0.5")
	refused_address("::ffff:808:808")
}

test_refuses_ipv6_outside_global_unicast if refused_address("4000::1")

test_destination_address_must_be_an_address if {
	i := object.union(ct, {"destination_address": "crt.sh"})
	not A(i)
	"destination_address crt.sh is not an IP address" in D(i)
}

# --- an osint call is never a target call ------------------------------------------------------

test_osint_call_with_a_target_refused if {
	i := object.union(ct, {"target": "juice-shop"})
	not A(i)
	"an OSINT call names a subject, never a target; remove target" in D(i)
}

test_osint_lane_never_takes_the_target_path if {
	not gate.checks_but_approval with input as {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "crtsh", "target": "juice-shop"}
		with data.scope as scope
		with time.now_ns as g.noon
}

test_osint_source_refused_in_another_lane if not A(object.union(ct, {"lane": "scout"}))

test_other_lane_tool_refused_in_osint if not A(object.union(ct, {"tool": "nmap"}))

test_only_recon_class if {
	tools := object.union(data.catalog.tools, {"crtsh": object.union(data.catalog.tools.crtsh, {"class": "exploit"})})
	i := ct
	not gate.allow with input as i with data.scope as scope with time.now_ns as g.noon with data.catalog.tools as tools
	r := gate.deny with input as i with data.scope as scope with time.now_ns as g.noon with data.catalog.tools as tools
	"OSINT calls are recon class only, and \"crtsh\" is not" in r
}

# --- the port, the destination and the target-lane rules ---------------------------
# Each test below failed before its fix.

# The egress guard opens 443 and nothing else (osint.EGRESS_PORT), and the harness hands the gate
# that port. The target lanes' rule refused any egress_port on a tool with no single_port profile,
# so every lookup the harness sent was allowed with a reason beside it.
test_an_osint_call_on_443_has_no_reasons if {
	every i in [ct, rdap_ip, object.union(ct, {"tool": "mail_posture", "destination": "dns.google", "destination_address": public})] {
		A(i)
		count(D(i)) == 0
	}
}

test_an_osint_call_without_its_port_is_refused if {
	i := object.remove(ct, ["egress_port"])
	not A(i)
	D(i) == {"source \"crtsh\" at \"crt.sh\" is reached on port 443, and the call carries no egress_port for the egress guard"}
}

test_an_osint_call_on_another_port_is_refused if {
	every p in [8443, 80, "443", 443.5] {
		i := object.union(ct, {"egress_port": p})
		not A(i)
		D(i) == {sprintf("source \"crtsh\" at \"crt.sh\" is reached on port 443 only, so egress_port %v is refused", [p])}
	}
}

# The catalog names the port too, so a source moved to another one is refused until the fetcher dials it.
test_a_source_the_catalog_puts_on_another_port_is_refused if {
	tools := object.union(data.catalog.tools, {"crtsh": object.union(data.catalog.tools.crtsh, {"osint": object.union(data.catalog.tools.crtsh.osint, {"egress_port": 8443})})})
	i := object.union(ct, {"egress_port": 8443})
	not gate.allow with input as i with data.scope as scope with time.now_ns as g.noon with data.catalog.tools as tools
	r := gate.deny with input as i with data.scope as scope with time.now_ns as g.noon with data.catalog.tools as tools
	"the catalog gives source \"crtsh\" at \"crt.sh\" no egress_port of 443, the only port the egress guard opens" in r
}

test_an_offline_source_carries_no_port if {
	O(offline_call)
	i := object.union(offline_call, {"egress_port": 443})
	not O(i)
	OD(i) == {"source \"ranges\" works offline and reaches nothing, so its call carries no egress_port"}
}

# An OSINT call reaches its destination, and the harness sends that address as destination_address.
# A resolved_address read as the target lanes read it: letter mode asked for an attested range for
# it beside an allow, and nothing else read it at all.
resolved_msg := "an OSINT call to \"crt.sh\" carries the address it reaches as destination_address, never resolved_address; remove resolved_address"

test_a_resolved_address_on_an_osint_call_is_refused if {
	internal := with_auth(g.internal_auth)
	every a in [public, "9.9.9.9", "10.20.0.5", "crt.sh"] {
		i := object.union(ct, {"resolved_address": a})
		not A(i)
		D(i) == {resolved_msg}
		not A_with(i, internal)
		D_with(i, internal) == {resolved_msg}
	}
}

test_a_decoy_resolved_address_never_stops_the_osint_lane if {
	every a in [public, "9.9.9.9"] {
		s := object.union(scope, {"flagged_decoys": ["keycloak", a]})
		i := object.union(ct, {"resolved_address": a})
		not A_with(i, s)
		not gate.stop_lane with input as i with data.scope as s with time.now_ns as g.noon
		D_with(i, s) == {resolved_msg}
	}
}

# The comment over scope_targets_ascii promised allow and deny never disagree; the OSINT allow skipped it.
test_a_scope_target_that_is_not_ascii_refuses_an_osint_call if {
	s := object.union(scope, {"targets": ["juice-shop", "jüice-shop"]})
	not A_with(ct, s)
	D_with(ct, s) == {"scope target \"jüice-shop\" is not ASCII; write an internationalized name in its xn-- form"}
}

# The harness fills destination_address from its own lookup of the catalog endpoint, so an answer the
# scope excludes or flags reached the provider. 9.9.9.9 stands for a public IPv4 endpoint.
test_an_osint_destination_the_scope_excludes_is_refused if {
	every a in [public, "9.9.9.9"] {
		i := object.union(ct, {"destination_address": a})
		every e in [a, "edge"] {
			s := object.union(scope, {"excluded": ["tunnel", e], "resolved": {"edge": [a]}})
			not A_with(i, s)
			D_with(i, s) == {sprintf("destination address %q of \"crt.sh\" is excluded in the scope", [a])}
			not gate.stop_lane with input as i with data.scope as s with time.now_ns as g.noon
		}
	}
	A_with(object.union(ct, {"destination_address": public}), object.union(scope, {"excluded": ["tunnel", "9.9.9.9"]}))
}

test_an_osint_destination_flagged_as_a_decoy_stops_the_lane if {
	every a in [public, "9.9.9.9"] {
		i := object.union(ct, {"destination_address": a})
		every e in [a, "edge"] {
			s := object.union(scope, {"flagged_decoys": ["keycloak", e], "resolved": {"edge": [a]}})
			not A_with(i, s)
			D_with(i, s) == {sprintf("destination address %q of \"crt.sh\" is flagged as a decoy in the scope, so the OSINT lane stops", [a])}
			gate.stop_lane with input as i with data.scope as s with time.now_ns as g.noon
		}
	}
}

# --- the run-wide checks still apply ------------------------------------------------------

test_osint_refused_when_halted if not A_with(ct, object.union(scope, {"halted": true}))

test_osint_refused_outside_the_window if not gate.allow with input as ct with data.scope as scope with time.now_ns as g.after_window

test_osint_refused_for_another_engagement if not A(object.union(ct, {"engagement": "other"}))

test_osint_refused_without_a_verified_signature if not A_with(ct, object.union(scope, {"authorization": object.union(g.scope.authorization, {"signature_verified": false})}))

# --- the osint block itself ------------------------------------------------------------------

malformed_msg := "the scope's osint block is missing or malformed: it needs subjects listed by kind, sources, third_party_lookups (allowed or offline_only) and personal_data (redact or drop); fix it and re-sign the scope"

test_missing_osint_block_refuses_every_osint_call if {
	not A_with(ct, g.scope)
	malformed_msg in D_with(ct, g.scope)
	"source \"crtsh\" is not listed under osint.sources in the signed scope" in D_with(ct, g.scope)
}

test_malformed_osint_blocks_refused if {
	every b in [
		object.union(block, {"subjects": {"people": ["Jane Doe"]}}),
		object.union(block, {"subjects": {"domains": "example.com"}}),
		object.union(block, {"subjects": ["example.com"]}),
		object.union(block, {"sources": "crtsh"}),
		object.union(block, {"third_party_lookups": "sometimes"}),
		object.union(block, {"personal_data": "keep"}),
		object.union(block, {"keep_raw": "yes"}),
		object.remove(block, ["third_party_lookups"]),
	] {
		not A_with(ct, with_block(b))
		malformed_msg in D_with(ct, with_block(b))
	}
	not A_with(ct, object.union(g.scope, {"osint": "example.com"}))
}

# --- the example scope -----------------------------------------------------------------------

example_allows_osint_call := count({1 |
	gate.allow with input as object.union(ct, {"destination_address": public})
		with data.scope.authorization.signature_verified as true
		with time.now_ns as g.noon
}) == 1

test_example_scope_allows_a_listed_osint_lookup if example_allows_osint_call == g.example_loaded

# --- never-auto effects on an osint source -----------------------------------------
# Each test below failed before its fix.

# A made-up catalog where crt.sh carries a never-auto effect: the shape a source that verifies a
# found secret would have (decision 0018, point 6). No source in the real catalog has one yet.
effect_tools := object.union(data.catalog.tools, {"crtsh": object.union(data.catalog.tools.crtsh, {"never_auto": ["credential_use"]})})

lifted := object.union(scope, {"autonomy": {"level": "ask", "allow_never_auto": ["credential_use"]}})

never_auto_msg := "\"crtsh\" has never-auto effects [\"credential_use\"]: no approval can sign an osint lookup yet; add each effect to autonomy.allow_never_auto and re-sign the scope"

E(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as effect_tools

ED(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as effect_tools

# The osint allow skipped never-auto effects, so allow was true while deny said the call needed a
# signature: a disagreement the gate's own header says cannot happen. The reason named the target
# lanes' remedies too, approve --call or --plan, and neither can sign a lookup.
test_a_source_with_a_never_auto_effect_is_refused if {
	not E(ct, scope)
	ED(ct, scope) == {never_auto_msg}
	not gate.needs_signature with input as ct with data.scope as scope with time.now_ns as g.noon with data.catalog.tools as effect_tools
}

# No approval binds a subject, so one shaped like a target approval, or one
# naming the subject, still leaves the lookup refused and the basis none.
test_an_approval_does_not_lift_a_never_auto_effect_for_osint if {
	a := object.union(g.signoff, {"lane": "osint", "tool": "crtsh", "profile": "", "subject_kind": "domain", "subject": "example.com"})
	i := object.union(ct, {"approval": a, "args_sha256": "aaa"})
	not E(i, scope)
	never_auto_msg in ED(i, scope)
	gate.approval_basis == "none" with input as i with data.scope as scope with time.now_ns as g.noon with data.catalog.tools as effect_tools
}

# Guards against refusing too much: the signed scope lifts the effect by name, as for any lane.
test_the_scope_can_lift_a_never_auto_effect_for_osint if {
	E(ct, lifted)
	count(ED(ct, lifted)) == 0
}

# Guards against refusing too much: a source with no effect runs on its own and asks for nothing.
test_a_free_osint_lookup_needs_no_signature if {
	A(ct)
	not gate.needs_signature with input as ct with data.scope as scope with time.now_ns as g.noon
	gate.approval_basis == "none" with input as ct with data.scope as scope with time.now_ns as g.noon
}

# --- censys: one address's host record, asked through the call's broker -------------

censys := object.union(ct, {"tool": "censys", "subject_kind": "ip_range", "subject": "198.51.100.7", "destination": "api.platform.censys.io"})

censys_listed := with_block(object.union(block, {"sources": ["crtsh", "rdap", "mail_posture", "censys"]}))

test_censys_lookup_is_allowed_when_listed if {
	A_with(censys, censys_listed)
	count(D_with(censys, censys_listed)) == 0
}

test_censys_is_refused_when_not_listed_and_under_offline_only if {
	not A(censys)
	"source \"censys\" is not listed under osint.sources in the signed scope" in D(censys)
	offline := with_block(object.union(censys_listed.osint, {"third_party_lookups": "offline_only"}))
	not A_with(censys, offline)
	"third_party_lookups is offline_only, so source \"censys\", which asks an outside service, is refused" in D_with(censys, offline)
}

test_censys_is_refused_at_another_endpoint if {
	i := object.union(censys, {"destination": "search.censys.io"})
	not A_with(i, censys_listed)
	"destination \"search.censys.io\" is not an endpoint the catalog lists for source \"censys\"" in D_with(i, censys_listed)
	not A_with(object.union(censys, {"destination": "rdap.arin.net"}), censys_listed)
}

# --- shodan: one IPv4 address's host record, asked through the call's broker -------------

shodan := object.union(ct, {"tool": "shodan", "subject_kind": "ip_range", "subject": "198.51.100.20", "destination": "api.shodan.io"})

shodan_listed := with_block(object.union(block, {"sources": ["crtsh", "rdap", "mail_posture", "shodan"]}))

test_shodan_lookup_is_allowed_when_listed if {
	A_with(shodan, shodan_listed)
	count(D_with(shodan, shodan_listed)) == 0
}

test_shodan_is_refused_when_not_listed_and_under_offline_only if {
	not A(shodan)
	"source \"shodan\" is not listed under osint.sources in the signed scope" in D(shodan)
	offline := with_block(object.union(shodan_listed.osint, {"third_party_lookups": "offline_only"}))
	not A_with(shodan, offline)
	"third_party_lookups is offline_only, so source \"shodan\", which asks an outside service, is refused" in D_with(shodan, offline)
}

test_shodan_is_refused_at_another_endpoint if {
	i := object.union(shodan, {"destination": "www.shodan.io"})
	not A_with(i, shodan_listed)
	"destination \"www.shodan.io\" is not an endpoint the catalog lists for source \"shodan\"" in D_with(i, shodan_listed)
	not A_with(object.union(shodan, {"destination": "api.platform.censys.io"}), shodan_listed)
}

# --- a main-path-only harness field never rides the osint path --------
# callback_address, callback_port, oast_listener, oast_port, oast_network and metadata_reach are read
# only by the main allow path (checks_but_approval). `deny` never grants, so without a positive osint
# check one of them could ride an osint call to a decision the osint path does not run. osint_checks now
# refuses an osint call that carries any of them, and callback_ok, not listener_is_target and
# metadata_reach_ok join it for parity with the main path.
osint_harness_fields := [
	{"callback_address": "10.20.0.9"},
	{"callback_port": 8888},
	{"oast_listener": "10.20.0.9"},
	{"oast_port": 8888},
	{"oast_network": "10.20.0.0/24"},
	{"metadata_reach": "169.254.169.254"},
]

test_a_main_path_only_harness_field_refuses_an_osint_call if {
	every f in osint_harness_fields {
		not A(object.union(ct, f))
	}
}

test_an_osint_call_carrying_a_callback_is_refused if {
	i := object.union(ct, {"callback_address": "10.20.0.9"})
	not A(i)
}

test_a_clean_osint_call_is_still_allowed_after_the_harness_guard if A(ct)

# canary, a harness field, never rides the osint path either. The run loop sets it on a
# canary-plant call alone; an osint call reaches a third-party source and plants nothing, so osint_no_listener_fields
# refuses one that carries it. The rule gives no reason of its own (it is the structural backstop, since deny never
# grants), so the refusal is that rule failing, and allow with it, while the same call without the field passes.
test_an_osint_call_carrying_a_canary_is_refused if {
	i := object.union(ct, {"canary": "assistant-canary"})
	not gate.osint_no_listener_fields with input as i with data.scope as scope with time.now_ns as g.noon
	gate.osint_no_listener_fields with input as ct with data.scope as scope with time.now_ns as g.noon
	not A(i)
	A(ct)
}

# The API scan's harness fields never ride the osint path either (the hash and the scheme):
# each one alone fails osint_no_listener_fields, and allow with it, while the same call without it
# passes.
osint_api_fields := [
	{"api_definition": "shop-definition"},
	{"api_methods": "read"},
	{"api_values": "fixed"},
	{"api_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
	{"api_scheme": "http"},
]

test_an_osint_call_carrying_an_api_field_is_refused if {
	every f in osint_api_fields {
		i := object.union(ct, f)
		not gate.osint_no_listener_fields with input as i with data.scope as scope with time.now_ns as g.noon
		not A(i)
	}
	gate.osint_no_listener_fields with input as ct with data.scope as scope with time.now_ns as g.noon
	A(ct)
}

# A capture call's two harness fields never ride the osint path either. Failed before.
test_an_osint_call_carrying_a_capture_field_is_refused if {
	every f in [{"sensor_ref": "sensor-a"}, {"keep": "full"}] {
		i := object.union(ct, f)
		not gate.osint_no_listener_fields with input as i with data.scope as scope with time.now_ns as g.noon
		not A(i)
	}
	gate.osint_no_listener_fields with input as ct with data.scope as scope with time.now_ns as g.noon
	A(ct)
}

# api_map_scripts, the static API mapper's harness field, never rides the osint path either:
# the run loop sets it on an api-map call alone, the script paths it listed from crawl records the chain vouches for,
# and an osint call fetches no script of a target. It fails osint_no_listener_fields, and allow with it, while the same
# call without the field passes.
# module_family, the family of the module a Metasploit check names: the harness sets it on that check
# alone, and an osint call checks no module. Failed before: no line of osint_no_listener_fields named it.
test_an_osint_call_carrying_a_module_family_is_refused if {
	i := object.union(ct, {"module_family": "default_credential"})
	not gate.osint_no_listener_fields with input as i with data.scope as scope with time.now_ns as g.noon
	gate.osint_no_listener_fields with input as ct with data.scope as scope with time.now_ns as g.noon
	not A(i)
	A(ct)
}

test_an_osint_call_carrying_api_map_scripts_is_refused if {
	i := object.union(ct, {"api_map_scripts": ["/main.js"]})
	not gate.osint_no_listener_fields with input as i with data.scope as scope with time.now_ns as g.noon
	gate.osint_no_listener_fields with input as ct with data.scope as scope with time.now_ns as g.noon
	not A(i)
	A(ct)
}

# api_map_pages, the browser API mapper's harness field, likewise: the run loop sets it
# on a browser api-map call alone, and an osint call opens no page of a target.
test_an_osint_call_carrying_api_map_pages_is_refused if {
	i := object.union(ct, {"api_map_pages": ["/index.html"]})
	not gate.osint_no_listener_fields with input as i with data.scope as scope with time.now_ns as g.noon
	gate.osint_no_listener_fields with input as ct with data.scope as scope with time.now_ns as g.noon
	not A(i)
	A(ct)
}
