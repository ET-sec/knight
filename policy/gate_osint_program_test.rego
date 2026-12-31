package knight.gate_osint_program_test

# A program of another maker in the osint lane: which outside service may learn the client's name is a list in the signed
# scope, osint.may_hear. Each entry names one row of the program's own catalog entry and holds the SHA-256 of that row, and of
# what every program asks the service, as the signer read them. One call lets the program speak to one service.

import rego.v1

import data.knight.gate
import data.knight.gate_osint_test as o
import data.knight.gate_test as g

row := {
	"run_by": "Example Certificates",
	"hosts": ["api.ct.example.com", "ct.example.com"],
	"port": 443,
	"clear_text": false,
	"hears": "the domain asked about and the operator's IP address",
	"key": "none",
	"rate": {"requests": 5, "per_seconds": 60},
	"terms": "allowed",
	"terms_seen": "2026-12-27",
	"listed": "may",
	"why": "",
}

clear := object.union(row, {"hosts": ["old.example.org"], "port": 80, "clear_text": true})

barred := object.union(row, {"hosts": ["leaks.example.org"], "listed": "never", "why": "it serves leaked data"})

services := {"ct": row, "old": clear, "leaks": barred}

finder := {
	"lanes": ["osint"],
	"class": "recon",
	"status": "current",
	"osint": {"subject_kinds": ["domain"], "program": true},
}

# The catalog with the program in it, whose rows are `t`.
tools(t) := object.union(data.catalog.tools, {"finder": object.union(finder, {"osint": {"services": t}})})

# The hash of a row and of what the programs `asked` ask that service.
sha(r, asked) := crypto.sha256(json.marshal({"asked_by": asked, "row": r}))

# A program whose entry here names no word and no question of its own.
silent(kind) := {"asks": null, "forms": null, "subject_kinds": [kind]}

entry_of(name, r, asked) := {"service": name, "row_sha256": sha(r, asked)}

entry(name, r) := entry_of(name, r, {"finder": silent("domain")})

# The lab scope in letter mode, with the proof of the owner of the domain the calls ask about.
hears(list) := object.union(
	o.with_block(object.union(o.block, {"may_hear": list})),
	{"authorization": {"domain_proofs": {"example.com": {"verified": true, "strength": "validated"}}}},
)

all_three := hears([entry("ct", row), entry("old", clear), entry("leaks", barred)])

call := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "osint",
	"tool": "finder",
	"service": "ct",
	"subject_kind": "domain",
	"subject": "example.com",
	"destination": "api.ct.example.com",
	"egress_port": 443,
}

old_call := object.union(call, {"service": "old", "destination": "old.example.org", "egress_port": 80})

allowed(i, s, t) if gate.allow with input as i with data.scope as s with data.catalog.tools as tools(t) with time.now_ns as g.noon

reasons(i, s, t) := r if r := gate.deny with input as i with data.scope as s with data.catalog.tools as tools(t) with time.now_ns as g.noon

refused(i, s, t, why) if {
	not allowed(i, s, t)
	why in reasons(i, s, t)
}

test_a_program_may_ask_a_service_the_signed_scope_lists if {
	allowed(call, all_three, services)
	allowed(object.union(call, {"destination": "ct.example.com", "destination_address": o.public}), all_three, services)
	count(reasons(call, all_three, services)) == 0
}

test_no_list_and_an_empty_one_let_a_program_ask_nobody if {
	why := `service "ct" may not learn the client's name: osint.may_hear in the signed scope does not list it`
	refused(call, o.scope, services, why)
	refused(call, hears([]), services, why)
	refused(call, hears([entry("old", clear)]), services, why)
}

test_a_name_under_osint_sources_lets_no_program_ask if {
	s := o.with_block(object.union(o.block, {"sources": ["crtsh", "finder", "ct"]}))
	not allowed(call, s, services)
}

test_a_row_that_changed_since_it_was_signed_is_refused if {
	why := `the row of service "ct", or what a program asks it, changed since the scope was signed: look at it again with knight osint services and sign the scope again`
	every change in [{"hosts": ["api.ct.example.com", "new.example.net"]}, {"terms": "forbidden"}, {"run_by": "Somebody Else"}, {"clear_text": true, "port": 80}, {"hears": "more"}, {"rate": {"requests": 60, "per_seconds": 60}}] {
		refused(call, all_three, object.union(services, {"ct": object.union(row, change)}), why)
	}
}

# The questions stand beside the rows in the program's entry. Failed before its fix: the hash covered the row alone, so an update
# that asked a listed service something else ran under the old signature.
test_a_question_that_changed_since_it_was_signed_is_refused if {
	why := `the row of service "ct", or what a program asks it, changed since the scope was signed: look at it again with knight osint services and sign the scope again`
	base := object.union(tools(services), {"finder": {"osint": {"asks": {"ct": "ct"}, "forms": {"ct": ["/q?d={domain}&all=1"]}}}})
	signed := hears([entry_of("ct", row, {"finder": {"asks": "ct", "forms": ["/q?d={domain}&all=1"], "subject_kinds": ["domain"]}})])
	gate.allow with input as call with data.scope as signed with data.catalog.tools as base with time.now_ns as g.noon
	every change in [
		{"finder": {"osint": {"forms": {"ct": ["/q?d={domain}&all=1", "/people?d={domain}"]}}}},
		{"finder": {"osint": {"asks": {"ct": "other"}}}},
		{"finder": {"osint": {"subject_kinds": ["domain", "hostname"]}}},
		{"second": object.union(finder, {"osint": {"services": services, "forms": {"ct": ["/people?d={domain}"]}}})},
	] {
		moved := object.union(base, change)
		not gate.allow with input as call with data.scope as signed with data.catalog.tools as moved with time.now_ns as g.noon
		why in gate.deny with input as call with data.scope as signed with data.catalog.tools as moved with time.now_ns as g.noon
	}

	# A program that cannot ask this service, and a question to another one, change nothing here.
	every change in [
		{"second": object.union(finder, {"osint": {"services": {"old": clear}, "forms": {"old": ["/x?d={domain}"]}}})},
		{"finder": {"osint": {"forms": {"old": ["/x?d={domain}"]}}}},
	] {
		same := object.union(base, change)
		gate.allow with input as call with data.scope as signed with data.catalog.tools as same with time.now_ns as g.noon
	}
}

test_a_service_listed_twice_is_refused if {
	not allowed(call, hears([entry("ct", row), entry("ct", row)]), services)
	not allowed(call, hears([entry("ct", row), {"service": "ct", "row_sha256": "0"}]), services)
}

test_a_service_no_scope_may_list_is_refused_though_signed if {
	i := object.union(call, {"service": "leaks", "destination": "leaks.example.org"})
	refused(i, all_three, services, `service "leaks" is never asked: it serves leaked data`)
}

test_a_row_that_does_not_say_may_is_refused if {
	every word in ["never", "", "yes", null, true] {
		r := object.union(row, {"listed": word})
		not allowed(call, hears([entry("ct", r)]), {"ct": r})
	}
	bare := object.remove(row, ["listed"])
	not allowed(call, hears([entry("ct", bare)]), {"ct": bare})
}

test_a_program_call_names_one_service_of_its_own_entry if {
	refused(object.remove(call, ["service"]), all_three, services, `program "finder" names no service, and one call lets it speak to one: name a row of its services in the catalog`)
	refused(object.union(call, {"service": "nobody"}), all_three, services, `service "nobody" is no service of program "finder" in the catalog`)
	every odd in ["", null, 3, ["ct"], {"ct": true}] {
		not allowed(object.union(object.remove(call, ["service"]), {"service": odd}), all_three, services)
	}
	not allowed(call, all_three, {})
}

# The scope of the call in another mode, with `proofs` as the harness wrote them beside each name.
in_mode(mode, proofs) := object.union(object.remove(all_three, ["authorization"]), {"authorization": {
	"signature_verified": true, "mode": mode, "letter_sha256": "f00d", "domain_proofs": proofs,
	"approver": "white cell", "ticket": "T-1", "authority_check": {"confirmed": true},
}})

unproven := `letter mode lets a program ask about "example.com" only with proof from its owner: Knight has not checked it`

test_in_letter_mode_a_program_asks_only_about_a_domain_its_owner_proved if {
	refused(call, in_mode("letter", {}), services, unproven)
	allowed(call, in_mode("letter", {"example.com": {"verified": true, "strength": "validated"}}), services)
	# A lookup is recon, which the weaker proofs open as well, for a target too.
	allowed(call, in_mode("letter", {"example.com": {"verified": true, "strength": "unsigned"}}), services)
	allowed(call, in_mode("letter", {"example.com": {"verified": true}}), services)
	# The spelling of the call's subject is the gate's own.
	allowed(object.union(call, {"subject": "EXAMPLE.com"}), in_mode("letter", {"example.com": {"verified": true}}), services)
}

test_a_proof_that_does_not_hold_or_is_of_another_name_lets_no_program_ask if {
	gone := "the record of example.com was taken away"
	refused(call, in_mode("letter", {"example.com": {"verified": false, "reason": gone}}), services, concat("", [`letter mode lets a program ask about "example.com" only with proof from its owner: `, gone]))
	refused(call, in_mode("letter", {"www.example.com": {"verified": true, "strength": "validated"}}), services, unproven)
	# The operator's own word proves a private range and never a name.
	refused(call, in_mode("letter", {"example.com": {"attested": true, "strength": "attested_private"}}), services, unproven)
	strange := `letter mode lets a program ask about "example.com" only with proof from its owner: the owner's proof for "example.com" has the strength "made up", which Knight does not know, so it opens no class`
	refused(call, in_mode("letter", {"example.com": {"verified": true, "strength": "made up"}}), services, strange)
	not allowed(call, in_mode("letter", {"example.com": true}), services)
	not allowed(call, in_mode("letter", ["example.com"]), services)
}

# The scope of a letter whose owner's proof holds, with `check` as what the harness found of the call back.
called_back(check) := object.union(
	object.remove(all_three, ["authorization"]),
	{"authorization": object.union(object.remove(in_mode("letter", {"example.com": {"verified": true}}).authorization, ["authority_check"]), check)},
)

test_in_letter_mode_a_program_asks_only_once_the_call_back_confirmed_the_letter if {
	allowed(call, called_back({"authority_check": {"confirmed": true}}), services)
	refused(call, called_back({}), services, "letter mode lets a program ask only once the client confirmed the letter by a call back: Knight did not look for one")
	gone := "the last answer in the chain is a no"
	refused(call, called_back({"authority_check": {"confirmed": false, "reason": gone}}), services, concat("", ["letter mode lets a program ask only once the client confirmed the letter by a call back: ", gone]))
	not allowed(call, called_back({"authority_check": {"confirmed": "true"}}), services)
	# Knight's own lookups wait for no call back, as before.
	gate.allow with input as o.ct with data.scope as called_back({}) with data.catalog.tools as tools(services) with time.now_ns as g.noon
}

test_the_other_modes_and_knights_own_lookups_ask_for_no_such_proof if {
	allowed(call, in_mode("internal", {}), services)
	allowed(call, all_three, services)
	gate.allow with input as o.ct with data.scope as in_mode("letter", {}) with data.catalog.tools as tools(services) with time.now_ns as g.noon
}

test_a_service_of_another_programs_entry_is_refused if {
	# The scope lists it by its right hash, and another program can ask it: this one cannot.
	t := object.union(tools({"old": clear}), {"other": object.union(finder, {"osint": {"services": {"ct": row}}})})
	s := hears([entry_of("ct", row, {"other": silent("domain")})])
	not gate.allow with input as call with data.scope as s with data.catalog.tools as t with time.now_ns as g.noon
	gate.allow with input as object.union(call, {"tool": "other"}) with data.scope as s with data.catalog.tools as t with time.now_ns as g.noon
}

test_the_destination_is_a_host_of_that_services_own_row if {
	every host in ["old.example.org", "crt.sh", "example.com", "api.ct.example.com.evil.example", ""] {
		not allowed(object.union(call, {"destination": host}), all_three, services)
	}
	refused(object.union(call, {"destination": "old.example.org"}), all_three, services, `destination "old.example.org" is not a host of service "ct"`)
	not allowed(object.remove(call, ["destination"]), all_three, services)
}

test_the_address_of_a_service_is_held_as_every_lookups_is if {
	every a in ["10.0.0.5", "127.0.0.1", "169.254.169.254", "198.51.100.7", "::ffff:10.0.0.5", "no address"] {
		not allowed(object.union(call, {"destination_address": a}), all_three, services)
	}
}

test_clear_text_goes_to_port_80_and_only_where_the_row_says_so if {
	allowed(old_call, all_three, services)
	why := `service "ct" is asked on port 443, and the call carries another`
	refused(object.union(call, {"egress_port": 80}), all_three, services, why)
	refused(object.remove(call, ["egress_port"]), all_three, services, why)
	# Each reason names the service, and none of Knight's own lookups' reasons, which know port 443 alone, speaks beside it.
	reasons(object.remove(old_call, ["egress_port"]), all_three, services) == {`service "old" is asked on port 80, and the call carries another`}
	reasons(object.union(old_call, {"egress_port": 443}), all_three, services) == {`service "old" is asked on port 80, and the call carries another`}
	not allowed(object.union(old_call, {"egress_port": 443}), all_three, services)
	every odd in [{"port": 80, "clear_text": false}, {"port": 443, "clear_text": true}, {"port": 8080, "clear_text": true}, {"port": "443"}] {
		r := object.union(row, odd)
		i := object.union(call, {"egress_port": r.port})
		not allowed(i, hears([entry("ct", r)]), {"ct": r})
	}
}

test_a_covert_engagement_lets_no_program_ask if {
	s := o.with_block(object.union(o.block, {"may_hear": [entry("ct", row)], "third_party_lookups": "offline_only"}))
	refused(call, s, services, `third_party_lookups is offline_only, so program "finder", which asks an outside service, is refused`)
}

test_a_program_marked_offline_is_no_offline_source if {
	t := object.union(tools(services), {"finder": object.union(finder, {"osint": {"offline": true, "services": services}})})
	i := object.remove(call, ["destination", "egress_port", "service"])
	not gate.allow with input as i with data.scope as all_three with data.catalog.tools as t with time.now_ns as g.noon
}

test_the_subject_is_held_as_every_lookups_is if {
	not allowed(object.union(call, {"subject": "example.net"}), all_three, services)
	not allowed(object.union(call, {"subject_kind": "ip_range", "subject": "198.51.100.0/25"}), all_three, services)
	out := object.union(object.remove(all_three, ["excluded"]), {"excluded": ["example.com"]})
	not allowed(call, out, services)
	trap := object.union(object.remove(all_three, ["flagged_decoys"]), {"flagged_decoys": ["example.com"]})
	not allowed(call, trap, services)
}

test_knights_own_lookup_names_no_service if {
	i := object.union(o.ct, {"service": "ct"})
	refused(i, all_three, services, `source "crtsh" is Knight's own lookup and names no service; remove service`)
	allowed(o.ct, all_three, services)
}

test_a_list_out_of_form_refuses_every_lookup if {
	every bad in ["ct", {"ct": true}, ["ct"], [{"service": "ct"}], [{"service": "ct", "row_sha256": 3}], [{"service": 3, "row_sha256": "x"}], [object.union(entry("ct", row), {"note": "x"})], null] {
		s := o.with_block(object.union(o.block, {"may_hear": bad}))
		not allowed(call, s, services)
		not allowed(o.ct, s, services)
	}
}
