package knight.gate_staging_test

# The staging-only marker. A catalog tool may carry `staging_only`, and the
# signed scope may mark targets staging or production under `environments`,
# where a target with no row is production. The gate refuses a staging-only
# call unless every scope target that matches it, and every one that holds
# its resolved address, is marked staging. That refusal names the tool, the
# catalog's reason, the call's target and the scope target that is not
# staging, and it counts toward the injection pause, since the plan or the
# advisor proposed the call. A malformed `environments` is the scope's own and
# refuses every call outside the osint lane alike, run-wide. Each refusal test
# first holds that the same call is allowed before the one change it makes.

import rego.v1

import data.knight.gate
import data.knight.gate_osint_test as o
import data.knight.gate_test as g

why := "it can change what other users of the target are served"

# A copy of the catalog in which `tool` carries `key` under staging_only.
marked(tool, key) := object.union(data.catalog.tools, {tool: object.union(data.catalog.tools[tool], {"staging_only": key})})

nmap_marked := marked("nmap", {"reason": why})

msf_marked := marked("metasploit", {"reason": why})

zap_marked := marked("zap", {"reason": why, "profiles": ["active"]})

# The tests' scope with these environments rows.
envs(rows) := object.union(g.scope, {"environments": rows})

row(t, e) := {"target": t, "environment": e}

staged := envs([row("juice-shop", "staging")])

A(i, s, t) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

D(i, s, t) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

W(i, s, t) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

S(i, s, t) if gate.needs_signature with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

target_msg(tool, t, e) := sprintf("%q runs only against staging (%s), and target %q matches scope target %q, which is not marked staging in the scope's environments", [tool, why, t, e])

address_msg(tool, a, t, e) := sprintf("%q runs only against staging (%s), and resolved address %q of %q is in scope target %q, which is not marked staging in the scope's environments", [tool, why, a, t, e])

malformed := "the scope's environments must be a list of rows of target and environment, each naming one scope target once with the word staging or production; fix the scope and sign it again"

staging_reasons(r) := {x | some x in r; contains(x, "runs only against staging")}

at(t) := object.union(g.recon, {"target": t})

resolved(t, a) := object.union(g.recon, {"target": t, "resolved_address": a})

test_a_staging_only_tool_is_refused_on_a_target_with_no_row if {
	A(g.recon, staged, nmap_marked)
	A(g.recon, g.scope, data.catalog.tools)
	not A(g.recon, g.scope, nmap_marked)
	D(g.recon, g.scope, nmap_marked) == {"\"nmap\" runs only against staging (it can change what other users of the target are served), and target \"juice-shop\" matches scope target \"juice-shop\", which is not marked staging in the scope's environments"}
	not W(g.recon, g.scope, nmap_marked)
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
	D(g.exploit, staged, msf_marked) == {"\"metasploit\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"}
	A(g.with_approval(g.signoff), staged, msf_marked)

	# A signed approval does not reach a target that is not staging.
	not A(g.with_approval(g.signoff), g.scope, msf_marked)
	D(g.with_approval(g.signoff), g.scope, msf_marked) == {target_msg("metasploit", "juice-shop", "juice-shop")}
}

# Both ZAP profiles reach one port (catalog single_port), so each call carries egress_port.
zap_call(p) := object.union(g.recon, {"lane": "web", "tool": "zap", "profile": p, "daemon": "knight-net", "egress_port": 3000})

zap_baseline := object.union(zap_call("baseline"), {"egress_port": 3000})

test_staging_only_profiles_cover_only_the_named_profile if {
	A(zap_baseline, g.scope, zap_marked)
	count(D(zap_baseline, g.scope, zap_marked)) == 0
	staging_reasons(D(zap_call("active"), staged, zap_marked)) == set()
	staging_reasons(D(zap_call("active"), g.scope, zap_marked)) == {target_msg("zap", "juice-shop", "juice-shop")}
	S(zap_call("active"), staged, zap_marked)
	not S(zap_call("active"), g.scope, zap_marked)

	# A profiles value that is not a non-empty list of the tool's own profiles
	# covers every call to the tool, so a malformed key refuses more.
	every p in ["active", {"active": true}, {"x": "active"}, null, 1, [], ["Active"], ["active", "turbo"], ["active", 1]] {
		t := marked("zap", {"reason": why, "profiles": p})
		A(zap_baseline, staged, t)
		not A(zap_baseline, g.scope, t)
		D(zap_baseline, g.scope, t) == {target_msg("zap", "juice-shop", "juice-shop")}
		staging_reasons(D(zap_call("active"), staged, t)) == set()
		staging_reasons(D(zap_call("active"), g.scope, t)) == {target_msg("zap", "juice-shop", "juice-shop")}
	}
}

test_a_profiles_list_on_a_tool_without_profiles_covers_every_call if {
	t := marked("nmap", {"reason": why, "profiles": ["fast"]})
	A(g.recon, staged, t)
	not A(g.recon, g.scope, t)
	D(g.recon, g.scope, t) == {target_msg("nmap", "juice-shop", "juice-shop")}
}

test_a_malformed_staging_only_key_reads_as_present if {
	A(g.recon, g.scope, marked("nmap", null))
	every key in ["yes", false, true, 0, [], {}, {"reason": 5}, {"reason": "  "}] {
		t := marked("nmap", key)
		A(g.recon, staged, t)
		not A(g.recon, g.scope, t)
		D(g.recon, g.scope, t) == {"\"nmap\" runs only against staging (the catalog gives no reason), and target \"juice-shop\" matches scope target \"juice-shop\", which is not marked staging in the scope's environments"}
	}
}

test_an_out_of_scope_call_gets_no_staging_reason if {
	A(g.recon, staged, nmap_marked)
	D(at("bank.example"), g.scope, nmap_marked) == {"target \"bank.example\" is not in scope"}

	# A name outside the scope that resolves into a scope range still gets only its own reason.
	D(resolved("bank.example", "10.20.0.5"), g.scope, nmap_marked) == {"target \"bank.example\" is not in scope"}
}

with_host(rows) := object.union(g.scope, {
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
	not A(at("10.20.0.5"), g.scope, nmap_marked)
	D(at("10.20.0.5"), g.scope, nmap_marked) == {target_msg("nmap", "10.20.0.5", "10.20.0.0/24")}
}

test_a_staging_name_that_resolves_into_a_production_range_is_refused if {
	both := envs([row("juice-shop", "staging"), row("10.20.0.0/24", "staging")])
	A(resolved("juice-shop", "10.20.0.5"), both, nmap_marked)
	A(resolved("juice-shop", "10.20.0.5"), g.scope, data.catalog.tools)
	not A(resolved("juice-shop", "10.20.0.5"), staged, nmap_marked)
	D(resolved("juice-shop", "10.20.0.5"), staged, nmap_marked) == {"\"nmap\" runs only against staging (it can change what other users of the target are served), and resolved address \"10.20.0.5\" of \"juice-shop\" is in scope target \"10.20.0.0/24\", which is not marked staging in the scope's environments"}
	not W(resolved("juice-shop", "10.20.0.5"), staged, nmap_marked)
	D(resolved("juice-shop", "10.20.0.5"), g.scope, nmap_marked) == {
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

test_an_address_target_and_its_own_answer_are_named_once if {
	s := envs([row("10.20.0.0/24", "staging")])
	A(resolved("10.20.0.5", "10.20.0.5"), s, nmap_marked)
	D(resolved("10.20.0.5", "10.20.0.5"), g.scope, nmap_marked) == {target_msg("nmap", "10.20.0.5", "10.20.0.0/24")}
}

test_the_staging_names_match_by_the_gates_spelling if {
	# Case and a trailing dot, in the row and in the call.
	A(g.recon, envs([row("Juice-Shop.", "staging")]), nmap_marked)
	A(at("JUICE-SHOP."), staged, nmap_marked)
	A(at("JUICE-SHOP."), envs([row("juice-shop.", "staging")]), nmap_marked)
	not A(at("JUICE-SHOP."), g.scope, nmap_marked)

	# An address written two ways names the same scope target.
	s := envs([row("10.20.0.0/24", "staging")])
	A(at("10.20.0.5"), envs([row("10.20.0.5/24", "staging")]), nmap_marked)
	A(at("::ffff:10.20.0.5"), s, nmap_marked)
	not A(at("::ffff:10.20.0.5"), g.scope, nmap_marked)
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
	s := object.union(g.scope, {"targets": ["juice-shop", "Juice-Shop.", "keycloak", "10.20.0.0/24"]})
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
	S(planned, g.scope, data.catalog.tools)
	not S(planned, g.scope, msf_marked)
	not S(planned, envs([row("juice-shop", "production")]), msf_marked)
	not S(planned, envs("juice-shop"), msf_marked)
	not S(planned, envs("juice-shop"), data.catalog.tools)
}

test_the_staging_refusal_counts_toward_the_injection_pause if {
	W(g.recon, envs([row("juice-shop", "Staging")]), nmap_marked)
	not W(g.recon, g.scope, nmap_marked)
	not W(g.recon, envs([row("juice-shop", "production")]), nmap_marked)
	not W(resolved("juice-shop", "10.20.0.5"), staged, nmap_marked)
	not W(g.with_approval(g.signoff), g.scope, msf_marked)
}

test_a_scope_with_no_environments_changes_no_decision if {
	g.allowed(g.recon)
	bare := object.remove(staged, ["environments"])
	bare == g.scope
	A(g.recon, bare, data.catalog.tools)
	count(D(g.recon, bare, data.catalog.tools)) == 0
	A(g.recon, envs([]), data.catalog.tools)
	A(g.recon, envs([row("juice-shop", "production")]), data.catalog.tools)
	count(D(g.recon, envs([row("juice-shop", "production")]), data.catalog.tools)) == 0
	A(g.with_approval(g.signoff), envs([row("juice-shop", "production")]), data.catalog.tools)
	A(g.recon, envs([]), marked("nmap", null))
}

# The two web tools that enter as proposed and staging only: smugglex for
# request smuggling and the Web Cache Vulnerability Scanner for cache poisoning.
# Each is refused for its status today, and on a target the scope does not mark
# staging it is refused for staging too, so promoting it alone never opens
# production to it.
staging_tools := ["smugglex", "web-cache-vulnerability-scanner"]

web_call(t) := {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": t, "target": "juice-shop", "args_sha256": "aaa", "exec_sha256": "eee", "daemon": "knight-net"}

web_signed(t) := object.union(web_call(t), {"approval": object.union(object.remove(g.signoff, ["profile"]), {"lane": "web", "tool": t})})

# A copy of the catalog with `t` promoted to current.
promoted(t) := object.union(data.catalog.tools, {t: object.union(data.catalog.tools[t], {"status": "current"})})

status_reasons(t) := {
	sprintf("lane \"web\" may not use %q", [t]),
	sprintf("tool %q has status \"proposed\", which the gate refuses", [t]),
}

real_msg(t) := sprintf("%q runs only against staging (%s), and target \"juice-shop\" matches scope target \"juice-shop\", which is not marked staging in the scope's environments", [t, data.catalog.tools[t].staging_only.reason])

test_smugglex_and_the_cache_scanner_are_proposed_exploit_class_and_staging_only if {
	every t in staging_tools {
		entry := data.catalog.tools[t]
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
		not A(web_signed(t), staged, data.catalog.tools)
		D(web_signed(t), staged, data.catalog.tools) == status_reasons(t)
		D(web_call(t), staged, data.catalog.tools) == status_reasons(t)
	}
}

test_a_proposed_staging_only_tool_is_refused_for_its_status_and_for_staging_too_on_any_other_target if {
	every t in staging_tools {
		A(web_signed(t), staged, promoted(t))
		not A(web_signed(t), g.scope, promoted(t))
		D(web_signed(t), g.scope, promoted(t)) == {real_msg(t)}
		D(web_signed(t), g.scope, data.catalog.tools) == status_reasons(t) | {real_msg(t)}
		D(web_signed(t), envs([row("juice-shop", "production")]), data.catalog.tools) == status_reasons(t) | {real_msg(t)}
		not W(web_signed(t), g.scope, data.catalog.tools)
	}
}
