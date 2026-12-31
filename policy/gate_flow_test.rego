package knight.gate_flow_test

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

# Oidcflow, a small tool of Knight's own, walks one OpenID Connect
# authorization code flow on the lab's issuer with no browser, and ends holding the issuer's tokens, so it signs in.
# Its flow profile is identity exploit work, which runs on knight-net alone as jwt_tool's live profile does, and the
# gate's browser rules and decision 0044 do not move.
#
# credential_use under profile_never_auto alone is waived when the signed
# scope lists it under autonomy.allow_never_auto, and then a planned flow would run at level autonomous, or on a
# standing entry, with no signature. So every exploit class call of oidcflow is signed only, by a rule of its own that
# goes by the tool and the class, as nuclei's does, and no scope can lift it.
#
# The catalog calls the tool current. The first two tests read its shipped row, and the others give the gate a stand-in
# of it, so the rule is what each tests. The call reaches juice-shop,
# the target every gate test signs for, standing in for the lab's issuer.

reason := "it signs in at the issuer and holds its live tokens"

row := {
	"lanes": ["identity"],
	"class": "exploit",
	"status": "current",
	"origin": "in_house",
	"profiles": {"flow": "exploit"},
	"profile_never_auto": {"flow": ["credential_use"]},
	"single_port": ["flow"],
	"staging_only": {"reason": reason, "profiles": ["flow"]},
}

# A staging-only call is refused while a scope target that is not marked staging has no key in the resolved record, so the
# tests' scope records its two names, as gate_staging_test's does.
staging := object.union(g.scope, {"resolved": {"juice-shop": ["10.20.0.6"], "keycloak": ["10.20.0.9"]}, "environments": [{"target": "juice-shop", "environment": "staging"}]})

flow := object.union(g.recon, {"lane": "identity", "tool": "oidcflow", "profile": "flow", "daemon": "knight-net", "egress_port": 8080, "planned": true, "args_sha256": "aaa", "exec_sha256": "eee"})

signed := object.union(flow, {"approval": object.union(g.signoff, {"lane": "identity", "tool": "oidcflow", "profile": "flow"})})

entry := {"lane": "identity", "tool": "oidcflow", "profile": "flow", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-16T00:00:00Z"}

# A scope at this level that grants all it can: every never-auto effect by name, and a standing entry over the call.
widest(level) := object.union(staging, {"autonomy": {"level": level, "allow_never_auto": [e | some e in gate.never_auto]}, "standing_approvals": [entry]})

allowed(i, s) if gate.allow with input as i with data.scope as s with data.catalog.tools.oidcflow as row with time.now_ns as g.noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with data.catalog.tools.oidcflow as row with time.now_ns as g.noon

needs_approval := "\"oidcflow\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

signed_alone := "oidcflow/flow is exploit class work of oidcflow, which signs in at the issuer and holds its tokens, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval"

identity_reason(daemon) := sprintf("oidcflow/flow is exploit class identity work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon %v", [daemon])

test_the_catalog_lists_oidcflow_as_a_current_identity_tool_that_signs_in if {
	t := data.catalog.tools.oidcflow
	t.status == "current"
	t.origin == "in_house"
	t.lanes == ["identity"]
	t.profiles == {"flow": "exploit"}
	t.profile_never_auto.flow == ["credential_use"]
	t.single_port == ["flow"]
	t.staging_only.profiles == ["flow"]
	t.staging_only.reason == reason
	not "browser_profiles" in object.keys(t)
}

test_the_shipped_row_runs_a_signed_walk_and_a_proposed_one_is_refused_whatever_is_signed if {
	gate.allow with input as signed with data.scope as staging with time.now_ns as g.noon
	not gate.allow with input as flow with data.scope as staging with time.now_ns as g.noon
	waiting := object.union(row, {"status": "proposed"})
	not gate.allow with input as signed with data.scope as staging with data.catalog.tools.oidcflow as waiting with time.now_ns as g.noon
}

# M1. Failed before: at level autonomous with credential_use allowed by name, the planned flow ran with no signature, and
# at level standing the entry ran it too.
test_every_exploit_call_of_oidcflow_runs_only_on_its_own_signature_at_every_level if {
	every level in ["standing", "autonomous"] {
		s := widest(level)
		every call in [flow, object.remove(flow, ["planned"])] {
			not allowed(call, s)
			reasons(call, s) == {needs_approval, signed_alone}
			not gate.approved with input as call with data.scope as s with data.catalog.tools.oidcflow as row with time.now_ns as g.noon
			gate.needs_signature with input as call with data.scope as s with data.catalog.tools.oidcflow as row with time.now_ns as g.noon
		}
		allowed(signed, s)
		basis := gate.approval_basis with input as signed with data.scope as s with data.catalog.tools.oidcflow as row with time.now_ns as g.noon
		basis == "signed"
	}
}

# The rule goes by the tool and the class and names no profile: one the catalog gains tomorrow is covered on its first day.
test_an_exploit_profile_oidcflow_gains_is_signed_only_on_its_first_day if {
	more := object.union(row, {"profiles": {"flow": "exploit", "refresh": "exploit"}, "single_port": ["flow", "refresh"], "staging_only": {"reason": reason}})
	call := object.union(flow, {"profile": "refresh"})
	every level in ["standing", "autonomous"] {
		s := object.union(widest(level), {"standing_approvals": [object.union(entry, {"profile": "refresh"})]})
		not gate.allow with input as call with data.scope as s with data.catalog.tools.oidcflow as more with time.now_ns as g.noon
		said := gate.deny with input as call with data.scope as s with data.catalog.tools.oidcflow as more with time.now_ns as g.noon
		said == {needs_approval, "oidcflow/refresh is exploit class work of oidcflow, which signs in at the issuer and holds its tokens, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval"}
	}
}

test_a_signed_flow_on_knight_net_against_staging_runs if {
	allowed(signed, staging)
	count(reasons(signed, staging)) == 0
	gate.daemon_wanted == "knight-net" with input as signed with data.scope as staging with data.catalog.tools.oidcflow as row with time.now_ns as g.noon
	not gate.browser_call with input as signed with data.scope as staging with data.catalog.tools.oidcflow as row with time.now_ns as g.noon
}

# Off knight-net it reads the identity exploit words alone: it drives no browser.
# On knight-re a second rule speaks beside it: that machine runs artifact work alone.
also_refused("lanes") := set()

also_refused("knight-re") := {"lane identity never runs on knight-re, which runs artifact work only"}

test_the_flow_off_knight_net_is_refused_as_identity_exploit_work if {
	every daemon in ["lanes", "knight-re"] {
		call := object.union(signed, {"daemon": daemon})
		not allowed(call, staging)
		reasons(call, staging) == {identity_reason(daemon)} | also_refused(daemon)
	}
}

# Its row lists the identity lane alone, and the gate refuses a lane the row does not list.
test_the_flow_in_another_lane_is_refused if {
	every lane in ["web", "ai", "scout"] {
		call := object.union(signed, {"lane": lane, "approval": object.union(signed.approval, {"lane": lane})})
		not allowed(call, staging)
		not gate.lane_may_use_tool with input as call with data.scope as staging with data.catalog.tools.oidcflow as row with time.now_ns as g.noon
	}
}

# Beside run.py's wall off the lab, the operator's word: a target the scope does not mark staging is refused.
test_the_flow_against_a_target_not_marked_staging_is_refused if {
	unmarked := object.remove(staging, ["environments"])
	not allowed(signed, unmarked)
	reasons(signed, unmarked) == {sprintf("%q runs only against staging (%s), and target %q matches scope target %q, which is not marked staging in the scope's environments", ["oidcflow", reason, "juice-shop", "juice-shop"])}
}

# The flow is not web exploit work, so decision D9's signed-only rule never reads it.
test_the_flow_is_neither_web_exploit_nor_d9_signed_only if {
	not gate.web_exploit with input as signed with data.scope as staging with data.catalog.tools.oidcflow as row with time.now_ns as g.noon
	not gate.d9_signed_only with input as signed with data.scope as staging with data.catalog.tools.oidcflow as row with time.now_ns as g.noon
	gate.identity_exploit with input as signed with data.scope as staging with data.catalog.tools.oidcflow as row with time.now_ns as g.noon
	gate.signed_only with input as signed with data.scope as staging with data.catalog.tools.oidcflow as row with time.now_ns as g.noon
}
