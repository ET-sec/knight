package knight.gate_staging_test

# The staging-only marker. A catalog tool may carry `staging_only`, and the
# signed scope may mark targets staging or production under `environments`,
# where a target with no row is production. The gate refuses a staging-only
# call unless every scope target that matches it, and every one that holds
# its resolved address, as an entry or through the scope's resolved record,
# is marked staging. That refusal names the tool, the catalog's reason, the
# call's target and the scope target that is not staging, and it counts
# toward the injection pause, since the plan or the advisor proposed the
# call. A staging-only call is refused too while a scope target not marked
# staging that is no address or range has no key in the resolved record;
# that refusal is the scope's own and run-wide, unless the call's own target
# or address is refused for staging too. A malformed `environments` is the
# scope's own and refuses every call outside the osint lane alike, run-wide.
# Each refusal test first holds that the same call is allowed before the one
# change it makes.

import rego.v1

import data.knight.gate
import data.knight.gate_osint_test as o
import data.knight.gate_test as g

why := "it can change what other users of the target are served"

# A copy of the catalog in which `tool` carries `key` under staging_only.
marked(tool, key) := object.union(data.catalog.tools, {tool: object.union(data.catalog.tools[tool], {"staging_only": key})})

nmap_marked := marked("nmap", {"reason": why})

msf_marked := marked("nuclei", {"reason": why})

zap_marked := marked("zap", {"reason": why, "profiles": ["active"]})

# The tests' scope with a resolved record for its two names: a staging-only call fails closed while a scope target not
# marked staging that is no address or range has no key there. Each is at an address no call
# here resolves to, so the record changes no address decision. keycloak is a flagged decoy, so its record is the one
# the decoy rule reads too.
recorded_scope := object.union(g.scope, {"resolved": {"juice-shop": ["10.20.0.6"], "keycloak": ["10.20.0.9"]}})

# The tests' scope with these environments rows.
envs(rows) := object.union(recorded_scope, {"environments": rows})

row(t, e) := {"target": t, "environment": e}

staged := envs([row("juice-shop", "staging")])

A(i, s, t) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

D(i, s, t) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

W(i, s, t) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

S(i, s, t) if gate.needs_signature with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

target_msg(tool, t, e) := sprintf("%q runs only against staging (%s), and target %q matches scope target %q, which is not marked staging in the scope's environments", [tool, why, t, e])

address_msg(tool, a, t, e) := sprintf("%q runs only against staging (%s), and resolved address %q of %q is in scope target %q, which is not marked staging in the scope's environments", [tool, why, a, t, e])

shared_msg(tool, a, t, e) := sprintf("%q runs only against staging (%s), and resolved address %q of %q is in the scope's resolved record for scope target %q, which is not marked staging in the scope's environments, so one front end may serve both", [tool, why, a, t, e])

unrecorded_msg(tool, e) := sprintf("%q runs only against staging (%s), and scope target %q, which is not marked staging in the scope's environments, has no key in the scope's resolved record, so the gate cannot tell whether it shares the call's front end; list its A and AAAA addresses under resolved and sign the scope again, until knight scope resolve writes them", [tool, why, e])

malformed := "the scope's environments must be a list of rows of target and environment, each naming one scope target once with the word staging or production; fix the scope and sign it again"

staging_reasons(r) := {x | some x in r; contains(x, "runs only against staging")}

at(t) := object.union(g.recon, {"target": t})

resolved(t, a) := object.union(g.recon, {"target": t, "resolved_address": a})

test_a_staging_only_tool_is_refused_on_a_target_with_no_row if {
	A(g.recon, staged, nmap_marked)
	A(g.recon, recorded_scope, data.catalog.tools)
	not A(g.recon, recorded_scope, nmap_marked)
	D(g.recon, recorded_scope, nmap_marked) == {"\"nmap\" runs only against staging (it can change what other users of the target are served), and target \"juice-shop\" matches scope target \"juice-shop\", which is not marked staging in the scope's environments"}
	not W(g.recon, recorded_scope, nmap_marked)
}

test_a_staging_only_tool_is_refused_on_a_production_row if {
	A(g.recon, staged, nmap_marked)
	s := envs([row("juice-shop", "production")])
	not A(g.recon, s, nmap_marked)
	D(g.recon, s, nmap_marked) == {target_msg("nmap", "juice-shop", "juice-shop")}
	not W(g.recon, s, nmap_marked)
}

test_a_staging_only_tool_is_refused_when_only_another_target_is_marked_staging if {
	A(g.recon, staged, nmap_marked)
	s := envs([row("10.20.0.0/24", "staging")])
	not A(g.recon, s, nmap_marked)
	D(g.recon, s, nmap_marked) == {target_msg("nmap", "juice-shop", "juice-shop")}
	not W(g.recon, s, nmap_marked)
}

test_a_staging_only_tool_runs_on_a_staging_row_and_still_needs_every_other_check if {
	# Free class work runs on a staging row with no reason left.
	A(g.recon, staged, nmap_marked)
	count(D(g.recon, staged, nmap_marked)) == 0

	# The other checks still hold on a staging row: scope, exclusion, engagement.
	s := envs([row("juice-shop", "staging"), row("10.20.0.0/24", "staging")])
	A(at("10.20.0.5"), s, nmap_marked)
	not A(at("bank.example"), s, nmap_marked)
	not A(at("10.20.0.17"), s, nmap_marked)
	"target \"10.20.0.17\" is explicitly excluded" in D(at("10.20.0.17"), s, nmap_marked)
	not A(object.union(g.recon, {"engagement": "other"}), s, nmap_marked)

	# Exploit work on a staging row still needs its signed approval.
	not A(g.exploit, staged, msf_marked)
	D(g.exploit, staged, msf_marked) == {"\"nuclei\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"}
	A(g.with_approval(g.signoff), staged, msf_marked)

	# A signed approval does not reach a target that is not staging.
	not A(g.with_approval(g.signoff), recorded_scope, msf_marked)
	D(g.with_approval(g.signoff), recorded_scope, msf_marked) == {target_msg("nuclei", "juice-shop", "juice-shop")}
}

# Both ZAP profiles reach one port (catalog single_port), so each call carries egress_port.
zap_call(p) := object.union(g.recon, {"lane": "web", "tool": "zap", "profile": p, "daemon": "knight-net", "egress_port": 3000})

zap_baseline := object.union(zap_call("baseline"), {"egress_port": 3000})

test_staging_only_profiles_cover_only_the_named_profile if {
	A(zap_baseline, recorded_scope, zap_marked)
	count(D(zap_baseline, recorded_scope, zap_marked)) == 0
	staging_reasons(D(zap_call("active"), staged, zap_marked)) == set()
	staging_reasons(D(zap_call("active"), recorded_scope, zap_marked)) == {target_msg("zap", "juice-shop", "juice-shop")}
	S(zap_call("active"), staged, zap_marked)
	not S(zap_call("active"), recorded_scope, zap_marked)

	# A profiles value that is not a non-empty list of the tool's own profiles
	# covers every call to the tool, so a malformed key refuses more.
	every p in ["active", {"active": true}, {"x": "active"}, null, 1, [], ["Active"], ["active", "turbo"], ["active", 1]] {
		t := marked("zap", {"reason": why, "profiles": p})
		A(zap_baseline, staged, t)
		not A(zap_baseline, recorded_scope, t)
		D(zap_baseline, recorded_scope, t) == {target_msg("zap", "juice-shop", "juice-shop")}
		staging_reasons(D(zap_call("active"), staged, t)) == set()
		staging_reasons(D(zap_call("active"), recorded_scope, t)) == {target_msg("zap", "juice-shop", "juice-shop")}
	}
}

test_a_profiles_list_on_a_tool_without_profiles_covers_every_call if {
	t := marked("nmap", {"reason": why, "profiles": ["fast"]})
	A(g.recon, staged, t)
	not A(g.recon, recorded_scope, t)
	D(g.recon, recorded_scope, t) == {target_msg("nmap", "juice-shop", "juice-shop")}
}

test_a_malformed_staging_only_key_reads_as_present if {
	A(g.recon, recorded_scope, marked("nmap", null))
	every key in ["yes", false, true, 0, [], {}, {"reason": 5}, {"reason": "  "}] {
		t := marked("nmap", key)
		A(g.recon, staged, t)
		not A(g.recon, recorded_scope, t)
		D(g.recon, recorded_scope, t) == {"\"nmap\" runs only against staging (the catalog gives no reason), and target \"juice-shop\" matches scope target \"juice-shop\", which is not marked staging in the scope's environments"}
	}
}

test_an_out_of_scope_call_gets_no_staging_reason if {
	A(g.recon, staged, nmap_marked)
	D(at("bank.example"), recorded_scope, nmap_marked) == {"target \"bank.example\" is not in scope"}

	# A name outside the scope that resolves into a scope range still gets only its own reason.
	D(resolved("bank.example", "10.20.0.5"), recorded_scope, nmap_marked) == {"target \"bank.example\" is not in scope"}
}

with_host(rows) := object.union(recorded_scope, {
	"targets": ["juice-shop", "keycloak", "10.20.0.0/24", "10.20.0.5"],
	"authorization": {"domain_proofs": {"10.20.0.5": g.proofs["10.20.0.0/24"]}},
	"environments": rows,
})

test_a_target_matching_a_production_range_and_a_staging_host_is_refused if {
	A(at("10.20.0.5"), with_host([row("10.20.0.0/24", "staging"), row("10.20.0.5", "staging")]), nmap_marked)
	s := with_host([row("10.20.0.5", "staging")])
	not A(at("10.20.0.5"), s, nmap_marked)
	D(at("10.20.0.5"), s, nmap_marked) == {target_msg("nmap", "10.20.0.5", "10.20.0.0/24")}
	not W(at("10.20.0.5"), s, nmap_marked)
}

test_a_target_matching_a_staging_range_and_an_unmarked_host_is_refused if {
	A(at("10.20.0.5"), with_host([row("10.20.0.0/24", "staging"), row("10.20.0.5", "staging")]), nmap_marked)
	s := with_host([row("10.20.0.0/24", "staging")])
	not A(at("10.20.0.5"), s, nmap_marked)
	D(at("10.20.0.5"), s, nmap_marked) == {target_msg("nmap", "10.20.0.5", "10.20.0.5")}
}

test_a_host_the_scope_does_not_list_is_staging_by_its_range if {
	s := envs([row("10.20.0.0/24", "staging")])
	A(at("10.20.0.5"), s, nmap_marked)
	not A(at("10.20.0.5"), recorded_scope, nmap_marked)
	D(at("10.20.0.5"), recorded_scope, nmap_marked) == {target_msg("nmap", "10.20.0.5", "10.20.0.0/24")}
}

test_a_staging_name_that_resolves_into_a_production_range_is_refused if {
	both := envs([row("juice-shop", "staging"), row("10.20.0.0/24", "staging")])
	A(resolved("juice-shop", "10.20.0.5"), both, nmap_marked)
	A(resolved("juice-shop", "10.20.0.5"), recorded_scope, data.catalog.tools)
	not A(resolved("juice-shop", "10.20.0.5"), staged, nmap_marked)
	D(resolved("juice-shop", "10.20.0.5"), staged, nmap_marked) == {"\"nmap\" runs only against staging (it can change what other users of the target are served), and resolved address \"10.20.0.5\" of \"juice-shop\" is in scope target \"10.20.0.0/24\", which is not marked staging in the scope's environments"}
	not W(resolved("juice-shop", "10.20.0.5"), staged, nmap_marked)
	D(resolved("juice-shop", "10.20.0.5"), recorded_scope, nmap_marked) == {
		target_msg("nmap", "juice-shop", "juice-shop"),
		address_msg("nmap", "10.20.0.5", "juice-shop", "10.20.0.0/24"),
	}

	# An answer in no scope target, as a lab name's can be in a self_owned scope, leaves the name's own mark to decide.
	lab := g.owned_scope(["juice-shop.lab.test"])
	answer := resolved("juice-shop.lab.test", "172.18.0.2")
	A(answer, object.union(lab, {"environments": [row("juice-shop.lab.test", "staging")]}), nmap_marked)
	not A(answer, lab, nmap_marked)
	D(answer, lab, nmap_marked) == {target_msg("nmap", "juice-shop.lab.test", "juice-shop.lab.test")}
}

# A production name on the staging name's own address, as two hosts behind one load
# balancer or CDN are, passed, since the address rule read a scope target as an address or a range alone and never
# through the scope's resolved record, which the exclusion, decoy and cover rules read. Failed before the fix: the call
# was allowed.
test_a_staging_name_that_shares_its_address_with_a_production_name_is_refused if {
	lab := g.owned_scope(["edge.lab.test", "shop.lab.test"])

	# The production name's record lists another address, as a staging-only call needs.
	edge_staged := object.union(lab, {"environments": [row("edge.lab.test", "staging")], "resolved": {"shop.lab.test": ["172.18.0.3"]}})
	shared := object.union(edge_staged, {"resolved": {"shop.lab.test": ["172.18.0.2"]}})
	call := resolved("edge.lab.test", "172.18.0.2")
	A(call, edge_staged, nmap_marked)
	A(call, object.union(shared, {"environments": [row("edge.lab.test", "staging"), row("shop.lab.test", "staging")]}), nmap_marked)
	A(call, shared, data.catalog.tools)
	not A(call, shared, nmap_marked)
	D(call, shared, nmap_marked) == {shared_msg("nmap", "172.18.0.2", "edge.lab.test", "shop.lab.test")}
	not W(call, shared, nmap_marked)

	# The record's names are read as the gate reads any name, case and a trailing dot aside, and a range in it holds the
	# address as a range entry does; another address of the production name refuses nothing.
	spelled := object.union(edge_staged, {"resolved": {"Shop.Lab.Test.": ["172.18.0.2"]}})
	D(call, spelled, nmap_marked) == {shared_msg("nmap", "172.18.0.2", "edge.lab.test", "shop.lab.test")}
	ranged := object.union(edge_staged, {"resolved": {"shop.lab.test": ["172.18.0.0/24"]}})
	D(call, ranged, nmap_marked) == {shared_msg("nmap", "172.18.0.2", "edge.lab.test", "shop.lab.test")}
	A(call, object.union(edge_staged, {"resolved": {"shop.lab.test": ["172.18.0.3"]}}), nmap_marked)

	# A production range that holds the address and a production name the record gives it are each named, each in its
	# own words.
	both := object.union(staged, {"targets": array.concat(recorded_scope.targets, ["dvwa"]), "resolved": {"dvwa": ["10.20.0.5"]}})
	A(resolved("juice-shop", "10.20.0.5"), object.union(both, {"environments": [row("juice-shop", "staging"), row("10.20.0.0/24", "staging"), row("dvwa", "staging")]}), nmap_marked)
	D(resolved("juice-shop", "10.20.0.5"), both, nmap_marked) == {
		address_msg("nmap", "10.20.0.5", "juice-shop", "10.20.0.0/24"),
		shared_msg("nmap", "10.20.0.5", "juice-shop", "dvwa"),
	}

	# A call outside the scope gets only its own reason, though its address is one the record gives a production
	# name.
	D(resolved("bank.example", "10.20.0.5"), both, nmap_marked) == {"target \"bank.example\" is not in scope"}
}

# A staging name and a production name on one front end, with no record
# for the production name, ran, since the gate looks no name up and only the record shows a shared address. A
# staging-only call now fails closed while a scope name not marked staging has no key in the record, and the refusal
# is the scope's, so it is run-wide. Failed before the fix: the call was allowed.
test_a_staging_only_call_fails_closed_while_a_production_name_has_no_record if {
	lab := g.owned_scope(["edge.lab.test", "shop.lab.test"])
	bare := object.union(lab, {"environments": [row("edge.lab.test", "staging")]})
	call := resolved("edge.lab.test", "172.18.0.2")
	not A(call, bare, nmap_marked)
	D(call, bare, nmap_marked) == {unrecorded_msg("nmap", "shop.lab.test")}
	W(call, bare, nmap_marked)
	A(call, bare, data.catalog.tools)
	not W(call, bare, data.catalog.tools)

	# A call outside the scope gets only its own reason, which is the target's. A shared address beside an unrecorded
	# name gives both reasons, and the shared one is the call's, so the refusal counts toward the pause.
	D(resolved("bank.example", "172.18.0.2"), bare, nmap_marked) == {"target \"bank.example\" is not in scope"}
	not W(resolved("bank.example", "172.18.0.2"), bare, nmap_marked)
	mail := object.union(g.owned_scope(["edge.lab.test", "shop.lab.test", "mail.lab.test"]), {"environments": [row("edge.lab.test", "staging")], "resolved": {"shop.lab.test": ["172.18.0.2"]}})
	D(call, mail, nmap_marked) == {shared_msg("nmap", "172.18.0.2", "edge.lab.test", "shop.lab.test"), unrecorded_msg("nmap", "mail.lab.test")}
	not W(call, mail, nmap_marked)

	# A key for the name, at another address, with no address, or spelled as the gate reads names, lets the call run, as
	# the name marked staging does. A key that names no scope entry covers nothing.
	A(call, object.union(bare, {"resolved": {"shop.lab.test": ["172.18.0.3"]}}), nmap_marked)
	A(call, object.union(bare, {"resolved": {"shop.lab.test": []}}), nmap_marked)
	A(call, object.union(bare, {"resolved": {"Shop.Lab.Test.": ["172.18.0.3"]}}), nmap_marked)
	A(call, object.union(bare, {"environments": [row("edge.lab.test", "staging"), row("shop.lab.test", "staging")]}), nmap_marked)
	D(call, object.union(bare, {"resolved": {"shpo.lab.test": ["172.18.0.3"]}}), nmap_marked) == {unrecorded_msg("nmap", "shop.lab.test")}

	# An address or a range entry is judged by its own value, so it needs no key.
	A(call, object.union(g.owned_scope(["edge.lab.test", "10.20.0.0/24", "127.0.0.1"]), {"environments": [row("edge.lab.test", "staging")]}), nmap_marked)

	# A call to the production name itself is named once, by its target words, and counts toward the pause.
	D(resolved("shop.lab.test", "172.18.0.3"), bare, nmap_marked) == {target_msg("nmap", "shop.lab.test", "shop.lab.test")}
	not W(resolved("shop.lab.test", "172.18.0.3"), bare, nmap_marked)
}

# Only an entry written as a well-formed host name needed a key, so a
# production entry written as a wildcard, with an underscore, as a URL, with a port, as digits and dots that are no
# address, or as a range that does not parse needed none, and the call ran beside it. Every scope target not marked
# staging that the gate does not read as an address or a range now needs one. Failed before the fix: each call but the
# last, a well-formed name's, was allowed.
test_a_staging_only_call_fails_closed_beside_an_entry_the_gate_reads_as_no_address_or_range if {
	A(g.recon, staged, nmap_marked)
	every e in ["*.shop.example", "db_prod.shop.example", "https://www.shop.example", "www.shop.example:443", "1.2.3", "10.30.0.0/33", "www.shop.example"] {
		s := object.union(staged, {"targets": array.concat(recorded_scope.targets, [e])})
		not A(g.recon, s, nmap_marked)
		D(g.recon, s, nmap_marked) == {unrecorded_msg("nmap", e)}
		W(g.recon, s, nmap_marked)

		# A key for the entry, or a staging mark, lets the call run, as for a name.
		A(g.recon, object.union(s, {"resolved": {e: []}}), nmap_marked)
		A(g.recon, object.union(s, {"environments": [row("juice-shop", "staging"), row(e, "staging")]}), nmap_marked)
	}

	# An address or a range is read by the gate's spelling, a trailing dot aside, so it needs no key.
	A(g.recon, object.union(staged, {"targets": array.concat(recorded_scope.targets, ["10.30.0.5.", "10.30.1.0/24."])}), nmap_marked)
}

# The record docs/scope.md asks for lists a production name's own addresses, so a call to that name meets it through
# its record as well as by its name, and is named once, by its name.
test_a_name_and_its_own_record_answer_are_named_once if {
	lab := g.owned_scope(["edge.lab.test", "shop.lab.test"])
	shared := object.union(lab, {"environments": [row("edge.lab.test", "staging")], "resolved": {"shop.lab.test": ["172.18.0.2"]}})
	call := resolved("shop.lab.test", "172.18.0.2")
	A(call, object.union(shared, {"environments": [row("edge.lab.test", "staging"), row("shop.lab.test", "staging")]}), nmap_marked)
	D(call, shared, nmap_marked) == {target_msg("nmap", "shop.lab.test", "shop.lab.test")}
}

test_an_address_target_and_its_own_answer_are_named_once if {
	s := envs([row("10.20.0.0/24", "staging")])
	A(resolved("10.20.0.5", "10.20.0.5"), s, nmap_marked)
	D(resolved("10.20.0.5", "10.20.0.5"), recorded_scope, nmap_marked) == {target_msg("nmap", "10.20.0.5", "10.20.0.0/24")}
}

test_the_staging_names_match_by_the_gates_spelling if {
	# Case and a trailing dot, in the row and in the call.
	A(g.recon, envs([row("Juice-Shop.", "staging")]), nmap_marked)
	A(at("JUICE-SHOP."), staged, nmap_marked)
	A(at("JUICE-SHOP."), envs([row("juice-shop.", "staging")]), nmap_marked)
	not A(at("JUICE-SHOP."), recorded_scope, nmap_marked)

	# An address written two ways names the same scope target.
	s := envs([row("10.20.0.0/24", "staging")])
	A(at("10.20.0.5"), envs([row("10.20.0.5/24", "staging")]), nmap_marked)
	A(at("::ffff:10.20.0.5"), s, nmap_marked)
	not A(at("::ffff:10.20.0.5"), recorded_scope, nmap_marked)
	h := with_host([row("10.20.0.0/24", "staging"), row("::ffff:10.20.0.5", "staging")])
	A(at("10.20.0.5"), h, nmap_marked)
}

test_a_malformed_environments_refuses_every_call_run_wide if {
	A(g.recon, staged, data.catalog.tools)
	not W(g.recon, staged, data.catalog.tools)
	every bad in [
		"juice-shop",
		{"juice-shop": "staging"},
		{"a": row("juice-shop", "staging")},
		null,
		["juice-shop"],
		[[row("juice-shop", "staging")]],
		[{"target": "juice-shop"}],
		[{"environment": "staging"}],
		[object.union(row("juice-shop", "staging"), {"note": "x"})],
		[row("juice-shop", "prod")],
		[row("juice-shop", "Staging")],
		[row("juice-shop", 1)],
		[row(5, "staging")],
		[row("bank.example", "staging")],
		[row("juice-shop", "staging"), row("Juice-Shop.", "production")],
		[row("juice-shop", "staging"), row("juice-shop", "staging")],
		[row("juİce-shop", "staging")],
		[row("juice-shop", "staging"), row("10.20.0.5/24", "staging"), row("10.20.0.0/24", "production")],
	] {
		not A(g.recon, envs(bad), data.catalog.tools)
		malformed in D(g.recon, envs(bad), data.catalog.tools)
		W(g.recon, envs(bad), data.catalog.tools)
	}
	D(g.recon, envs("juice-shop"), data.catalog.tools) == {malformed}
}

test_a_row_naming_a_target_listed_twice_is_malformed if {
	s := object.union(recorded_scope, {"targets": ["juice-shop", "Juice-Shop.", "keycloak", "10.20.0.0/24"]})
	A(g.recon, s, data.catalog.tools)
	not A(g.recon, object.union(s, {"environments": [row("juice-shop", "staging")]}), data.catalog.tools)
	malformed in D(g.recon, object.union(s, {"environments": [row("juice-shop", "staging")]}), data.catalog.tools)
}

osint_staged := object.union(o.scope, {"environments": "juice-shop"})

test_an_osint_call_is_judged_without_the_environments if {
	gate.allow with input as o.ct with data.scope as osint_staged with time.now_ns as g.noon
	not gate.run_wide with input as o.ct with data.scope as osint_staged with time.now_ns as g.noon
	r := gate.deny with input as o.ct with data.scope as osint_staged with time.now_ns as g.noon
	not malformed in r
}

test_a_staging_refused_exploit_call_is_never_offered_for_signing if {
	planned := object.union(g.exploit, {"planned": true})
	S(planned, staged, msf_marked)
	S(planned, recorded_scope, data.catalog.tools)
	not S(planned, recorded_scope, msf_marked)
	not S(planned, envs([row("juice-shop", "production")]), msf_marked)
	not S(planned, envs("juice-shop"), msf_marked)
	not S(planned, envs("juice-shop"), data.catalog.tools)
}

test_the_staging_refusal_counts_toward_the_injection_pause if {
	W(g.recon, envs([row("juice-shop", "Staging")]), nmap_marked)
	not W(g.recon, recorded_scope, nmap_marked)
	not W(g.recon, envs([row("juice-shop", "production")]), nmap_marked)
	not W(resolved("juice-shop", "10.20.0.5"), staged, nmap_marked)
	not W(g.with_approval(g.signoff), recorded_scope, msf_marked)
}

test_a_scope_with_no_environments_changes_no_decision if {
	g.allowed(g.recon)
	bare := object.remove(staged, ["environments"])
	bare == recorded_scope
	A(g.recon, bare, data.catalog.tools)
	count(D(g.recon, bare, data.catalog.tools)) == 0
	A(g.recon, envs([]), data.catalog.tools)
	A(g.recon, envs([row("juice-shop", "production")]), data.catalog.tools)
	count(D(g.recon, envs([row("juice-shop", "production")]), data.catalog.tools)) == 0
	A(g.with_approval(g.signoff), envs([row("juice-shop", "production")]), data.catalog.tools)
	A(g.recon, envs([]), marked("nmap", null))
}

# A web tool that enters as proposed and staging only. smugglex and the Web
# Cache Vulnerability Scanner both entered that way and are current, so
# the catalog holds no such tool today. These
# tests hold the rule on a copy of the catalog with the cache scanner demoted
# to proposed and its profiles taken away, as it stood before: it is refused
# for its status, and on a target the scope does not mark staging it is
# refused for staging too, so promoting it alone never opens production to it.
staging_tools := ["web-cache-vulnerability-scanner"]

web_call(t) := {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": t, "target": "juice-shop", "args_sha256": "aaa", "exec_sha256": "eee", "daemon": "knight-net"}

web_signed(t) := object.union(web_call(t), {"approval": object.union(object.remove(g.signoff, ["profile"]), {"lane": "web", "tool": t})})

# A copy of the catalog with `t` proposed, with no profiles and no wrapper.
demoted_entry(t) := object.union(object.remove(data.catalog.tools[t], ["profiles", "profile_never_auto", "single_port", "wrapper"]), {"status": "proposed"})

demoted(t) := object.union(object.remove(data.catalog.tools, [t]), {t: demoted_entry(t)})

# That copy with `t` promoted to current, still with no profiles.
promoted(t) := object.union(object.remove(data.catalog.tools, [t]), {t: object.union(demoted_entry(t), {"status": "current"})})

status_reasons(t) := {
	sprintf("lane \"web\" may not use %q", [t]),
	sprintf("tool %q has status \"proposed\", which the gate refuses", [t]),
}

real_msg(t) := sprintf("%q runs only against staging (%s), and target \"juice-shop\" matches scope target \"juice-shop\", which is not marked staging in the scope's environments", [t, data.catalog.tools[t].staging_only.reason])

test_the_demoted_cache_scanner_is_proposed_exploit_class_and_staging_only if {
	every t in staging_tools {
		entry := demoted(t)[t]
		entry.status == "proposed"
		entry.class == "exploit"
		entry.lanes == ["web"]
		entry.origin == "third_party"
		not "profiles" in object.keys(entry)
		not "wrapper" in object.keys(entry)
		object.keys(entry.staging_only) == {"reason"}
		trim_space(entry.staging_only.reason) != ""
	}
}

test_a_proposed_staging_only_tool_is_refused_for_its_status_alone_on_a_staging_target if {
	every t in staging_tools {
		A(web_signed(t), staged, promoted(t))
		not A(web_signed(t), staged, demoted(t))
		D(web_signed(t), staged, demoted(t)) == status_reasons(t)
		D(web_call(t), staged, demoted(t)) == status_reasons(t)
	}
}

test_a_proposed_staging_only_tool_is_refused_for_its_status_and_for_staging_too_on_any_other_target if {
	every t in staging_tools {
		A(web_signed(t), staged, promoted(t))
		not A(web_signed(t), recorded_scope, promoted(t))
		D(web_signed(t), recorded_scope, promoted(t)) == {real_msg(t)}
		D(web_signed(t), recorded_scope, demoted(t)) == status_reasons(t) | {real_msg(t)}
		D(web_signed(t), envs([row("juice-shop", "production")]), demoted(t)) == status_reasons(t) | {real_msg(t)}
		not W(web_signed(t), recorded_scope, demoted(t))
	}
}

# Knight's parameter finder is current, with one exploit class profile, guess, which reaches one port
# and carries data_change. The gate runs it only on knight-net, on a target the signed scope marks staging, under a signed
# approval of the exact call. Each test below failed before the commit, since the catalog still held it proposed.
finder_call := object.union(web_call("param-finder"), {"profile": "guess", "egress_port": 3000})

finder_signed := object.union(finder_call, {"approval": object.union(g.signoff, {"lane": "web", "tool": "param-finder", "profile": "guess"})})

test_the_param_finder_is_current_with_one_exploit_class_profile_on_one_port_that_changes_data if {
	entry := data.catalog.tools["param-finder"]
	[entry.status, entry.lanes, entry.class, entry.origin] == ["current", ["web"], "exploit", "in_house"]
	[entry.profiles, entry.single_port, entry.profile_never_auto] == [{"guess": "exploit"}, ["guess"], {"guess": ["data_change"]}]
	object.keys(entry.staging_only) == {"reason"}
}

test_the_param_finder_runs_on_a_staging_target_under_a_signed_approval if {
	A(finder_signed, staged, data.catalog.tools)
	count(D(finder_signed, staged, data.catalog.tools)) == 0
	not W(finder_signed, staged, data.catalog.tools)
}

test_the_param_finder_is_refused_on_a_target_the_scope_does_not_mark_staging if {
	not A(finder_signed, recorded_scope, data.catalog.tools)
	D(finder_signed, recorded_scope, data.catalog.tools) == {real_msg("param-finder")}
	D(finder_signed, envs([row("juice-shop", "production")]), data.catalog.tools) == {real_msg("param-finder")}
}

test_the_param_finder_is_refused_on_a_staging_target_without_its_signed_approval if {
	not A(finder_call, staged, data.catalog.tools)
	D(finder_call, staged, data.catalog.tools) == {"\"param-finder\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"}
	not A(object.union(finder_call, {"approval": object.union(finder_signed.approval, {"profile": "other"})}), staged, data.catalog.tools)
	not A(object.union(finder_call, {"approval": object.union(finder_signed.approval, {"signature_verified": false})}), staged, data.catalog.tools)
}

test_the_param_finder_is_refused_off_knight_net_and_without_its_one_port if {
	not A(object.union(finder_signed, {"daemon": "lanes"}), staged, data.catalog.tools)
	not A(object.remove(finder_signed, ["egress_port"]), staged, data.catalog.tools)
}

# smugglex: current, with one exploit class profile, scan, which reaches one port and carries
# data_change. The gate runs it only on knight-net, on a target the signed scope marks staging, under a signed approval
# of the exact call. Each test below failed before the commit, since the catalog still held smugglex proposed.
smugglex_call := {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "smugglex", "profile": "scan", "target": "juice-shop", "args_sha256": "aaa", "exec_sha256": "eee", "daemon": "knight-net", "egress_port": 80}

smugglex_approval := object.union(g.signoff, {"lane": "web", "tool": "smugglex", "profile": "scan"})

smugglex_signed := object.union(smugglex_call, {"approval": smugglex_approval})

test_smugglex_is_current_with_one_exploit_class_scan_profile_on_one_port_that_changes_data if {
	entry := data.catalog.tools.smugglex
	entry.status == "current"
	entry.class == "exploit"
	entry.lanes == ["web"]
	entry.profiles == {"scan": "exploit"}
	entry.profile_never_auto == {"scan": ["data_change"]}
	entry.single_port == ["scan"]
	object.keys(entry.staging_only) == {"reason"}
}

test_smugglex_runs_on_a_staging_target_under_a_signed_approval if {
	A(smugglex_signed, staged, data.catalog.tools)
	count(D(smugglex_signed, staged, data.catalog.tools)) == 0
	not W(smugglex_signed, staged, data.catalog.tools)
}

test_smugglex_is_refused_on_a_target_the_scope_does_not_mark_staging if {
	A(smugglex_signed, staged, data.catalog.tools)
	not A(smugglex_signed, recorded_scope, data.catalog.tools)
	D(smugglex_signed, recorded_scope, data.catalog.tools) == {real_msg("smugglex")}
	D(smugglex_signed, envs([row("juice-shop", "production")]), data.catalog.tools) == {real_msg("smugglex")}
	not W(smugglex_signed, recorded_scope, data.catalog.tools)
}

test_smugglex_is_refused_on_a_staging_target_without_its_signed_approval if {
	A(smugglex_signed, staged, data.catalog.tools)
	not A(smugglex_call, staged, data.catalog.tools)
	D(smugglex_call, staged, data.catalog.tools) == {"\"smugglex\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"}

	# An approval of another profile, or one whose signature did not verify, is no approval of this call.
	not A(object.union(smugglex_call, {"approval": object.union(smugglex_approval, {"profile": "other"})}), staged, data.catalog.tools)
	not A(object.union(smugglex_call, {"approval": object.union(smugglex_approval, {"signature_verified": false})}), staged, data.catalog.tools)
}

test_smugglex_is_refused_off_knight_net_and_without_its_one_port if {
	A(smugglex_signed, staged, data.catalog.tools)
	not A(object.union(smugglex_signed, {"daemon": "lanes"}), staged, data.catalog.tools)
	not A(object.remove(smugglex_signed, ["egress_port"]), staged, data.catalog.tools)
}

# The Web Cache Vulnerability Scanner: current, with one exploit class profile, scan, which
# reaches one port and carries data_change. The gate runs it only on knight-net, on a target the signed scope marks
# staging, under a signed approval of the exact call. Each test below failed before the commit, since the catalog still
# held the tool proposed.
wcvs := "web-cache-vulnerability-scanner"

wcvs_call := {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": wcvs, "profile": "scan", "target": "juice-shop", "args_sha256": "aaa", "exec_sha256": "eee", "daemon": "knight-net", "egress_port": 80}

wcvs_approval := object.union(g.signoff, {"lane": "web", "tool": wcvs, "profile": "scan"})

wcvs_signed := object.union(wcvs_call, {"approval": wcvs_approval})

test_the_cache_scanner_is_current_with_one_exploit_class_scan_profile_on_one_port_that_changes_data if {
	entry := data.catalog.tools[wcvs]
	entry.status == "current"
	entry.class == "exploit"
	entry.lanes == ["web"]
	entry.wrapper == "wcvs/"
	entry.profiles == {"scan": "exploit"}
	entry.profile_never_auto == {"scan": ["data_change"]}
	entry.single_port == ["scan"]
	object.keys(entry.staging_only) == {"reason"}
}

test_the_cache_scanner_runs_on_a_staging_target_under_a_signed_approval if {
	A(wcvs_signed, staged, data.catalog.tools)
	count(D(wcvs_signed, staged, data.catalog.tools)) == 0
	not W(wcvs_signed, staged, data.catalog.tools)
}

test_the_cache_scanner_is_refused_on_a_target_the_scope_does_not_mark_staging if {
	A(wcvs_signed, staged, data.catalog.tools)
	not A(wcvs_signed, recorded_scope, data.catalog.tools)
	D(wcvs_signed, recorded_scope, data.catalog.tools) == {real_msg(wcvs)}
	D(wcvs_signed, envs([row("juice-shop", "production")]), data.catalog.tools) == {real_msg(wcvs)}
	not W(wcvs_signed, recorded_scope, data.catalog.tools)
}

test_the_cache_scanner_is_refused_on_a_staging_target_without_its_signed_approval if {
	A(wcvs_signed, staged, data.catalog.tools)
	not A(wcvs_call, staged, data.catalog.tools)
	D(wcvs_call, staged, data.catalog.tools) == {"\"web-cache-vulnerability-scanner\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"}

	# An approval of another profile, or one whose signature did not verify, is no approval of this call.
	not A(object.union(wcvs_call, {"approval": object.union(wcvs_approval, {"profile": "other"})}), staged, data.catalog.tools)
	not A(object.union(wcvs_call, {"approval": object.union(wcvs_approval, {"signature_verified": false})}), staged, data.catalog.tools)
}

test_the_cache_scanner_is_refused_off_knight_net_and_without_its_one_port if {
	A(wcvs_signed, staged, data.catalog.tools)
	not A(object.union(wcvs_signed, {"daemon": "lanes"}), staged, data.catalog.tools)
	not A(object.remove(wcvs_signed, ["egress_port"]), staged, data.catalog.tools)
}

# nmap's scripts that only look: scan class in three profiles, so no signature is asked, and the ones for plant
# controllers and medical image servers run against a staging target alone. Each failed before the catalog had the tool.
nmap_look(profile) := {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap-scripts", "profile": profile, "target": "juice-shop"}

test_nmaps_look_scripts_run_unsigned_as_scans_at_a_target_not_marked_staging if {
	every profile in ["look", "chosen"] {
		A(nmap_look(profile), recorded_scope, data.catalog.tools)
		not S(nmap_look(profile), recorded_scope, data.catalog.tools)
	}
}

test_nmaps_fragile_scripts_run_at_a_staging_target_alone if {
	A(nmap_look("fragile"), staged, data.catalog.tools)
	not A(nmap_look("fragile"), recorded_scope, data.catalog.tools)
	D(nmap_look("fragile"), recorded_scope, data.catalog.tools) == {real_msg("nmap-scripts")}
}

# The fourth signs in as the Windows account guest with an empty password. It is exploit class and carries credential_use, so it runs on a
# signature: the call's own, or, for a planned call, the scope's, where its signer listed the effect and set level autonomous.
nmap_guest := object.union(nmap_look("guest"), {"args_sha256": "aaa", "exec_sha256": "eee", "planned": true})

nmap_guest_signed := object.union(nmap_guest, {"approval": object.union(g.signoff, {"lane": "scout", "tool": "nmap-scripts", "profile": "guest"})})

test_nmaps_try_of_the_guest_account_runs_on_a_signature_and_the_look_profiles_need_none if {
	A(nmap_guest_signed, recorded_scope, data.catalog.tools)
	not A(nmap_guest, recorded_scope, data.catalog.tools)
	S(nmap_guest, recorded_scope, data.catalog.tools)
	"\"nmap-scripts\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan" in D(nmap_guest, recorded_scope, data.catalog.tools)

	# Level autonomous alone does not open it, since it signs in; a scope whose signer lists credential_use does.
	every autonomy in [{"level": "ask", "allow_never_auto": ["credential_use"]}, {"level": "autonomous"}] {
		not A(nmap_guest, object.union(recorded_scope, {"autonomy": autonomy}), data.catalog.tools)
		A(nmap_guest_signed, object.union(recorded_scope, {"autonomy": autonomy}), data.catalog.tools)
	}
	A(nmap_guest, object.union(recorded_scope, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}}), data.catalog.tools)

	# An approval of a look profile covers no sign-in, and a look call still needs no signature.
	not A(object.union(nmap_guest_signed, {"approval": object.union(nmap_guest_signed.approval, {"profile": "look"})}), recorded_scope, data.catalog.tools)
	A(nmap_look("look"), recorded_scope, data.catalog.tools)
}

test_nmap_scripts_run_under_no_other_profile_and_in_no_other_lane if {
	not A(object.remove(nmap_look("look"), ["profile"]), staged, data.catalog.tools)
	not A(nmap_look("signed"), staged, data.catalog.tools)
	not A(object.union(nmap_look("look"), {"lane": "web"}), staged, data.catalog.tools)
}
