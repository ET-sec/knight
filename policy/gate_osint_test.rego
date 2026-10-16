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

test_public_destination_address_allowed if A(object.union(ct, {"destination_address": "203.0.113.5"}))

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
		msg := sprintf("subject kind %q is not one the OSINT lane takes: domain, hostname, organization, asn, ip_range, code_org or cloud_account; no kind names a person", [kind])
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

test_excluded_subject_refused if {
	s := object.union(scope, {"excluded": ["example.com"]})
	not A_with(ct, s)
	"subject \"example.com\" is excluded or flagged as a decoy in the scope" in D_with(ct, s)
}

test_decoy_subject_refused if not A_with(ct, object.union(scope, {"flagged_decoys": ["EXAMPLE.com"]}))

test_range_overlapping_exclusion_refused if {
	s := object.union(scope, {"excluded": ["198.51.100.64/26", "tunnel"]})
	not A_with(rdap_ip, s)
	A_with(object.union(rdap_ip, {"subject": "198.51.100.128/25"}), s)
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
	not O(object.union(offline_call, {"destination_address": "203.0.113.5"}))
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

test_private_and_reserved_destination_addresses_refused if {
	every a in ["10.0.0.5", "127.0.0.1", "169.254.169.254", "100.64.0.1", "192.168.1.1", "::1", "fd00::1", "fe80::1", "64:ff9b::a00:1", "224.0.0.1", "255.255.255.255"] {
		not A(object.union(ct, {"destination_address": a}))
	}
	msg := "destination address \"169.254.169.254\" of \"crt.sh\" is not a public address, which a catalog endpoint never is"
	msg in D(object.union(ct, {"destination_address": "169.254.169.254"}))
}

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
	gate.allow with input as object.union(ct, {"destination_address": "203.0.113.5"})
		with data.scope.authorization.signature_verified as true
		with time.now_ns as g.noon
}) == 1

test_example_scope_allows_a_listed_osint_lookup if example_allows_osint_call == g.example_loaded
