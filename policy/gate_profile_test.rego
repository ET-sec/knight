package knight.gate_profile_test

# An exploit class call that a plan made from an
# adversary profile's step runs only on its own signed approval. The harness sets
# input.actor_step from the recorded plan (run.planned_as) and drops a caller's
# value. The refusing tests failed before the rule: the same calls ran unsigned
# under a standing entry or at autonomy level autonomous.

import rego.v1

import data.knight.gate_autonomy_test as autonomy
import data.knight.gate_test.recon
import data.knight.gate_test.scope
import data.knight.gate_test.signoff

from_actor(i) := object.union(i, {"actor_step": true})

# The exploit call a level or a standing entry can cover, in a scope that lists its endpoint: garak's. nuclei's kev-verify, the stock
# exploit call, runs on a signature alone, so the mark could not be shown to hold it.
at(level) := autonomy.garak_at(level)

lifted(level, effects) := object.union(at(level), {"autonomy": {"level": level, "allow_never_auto": effects}})

all_effects := ["credential_use", "data_change", "off_plan", "persistence", "privilege_escalation"]

actor_reason(tool) := sprintf("%q runs an exploit step of an adversary profile, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval", [tool])

exploit_reason(tool) := sprintf("%q is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan", [tool])

test_a_planned_exploit_call_from_an_actor_step_is_refused_at_every_level_without_its_own_signature if {
	step := from_actor(autonomy.garak_harmful)
	not autonomy.allowed_with(step, at("ask"))
	autonomy.reasons_with(step, at("ask")) == {exploit_reason("garak")}
	every s in [at("autonomous"), lifted("autonomous", all_effects)] {
		autonomy.allowed_with(autonomy.garak_harmful, s)
		not autonomy.allowed_with(step, s)
		autonomy.reasons_with(step, s) == {exploit_reason("garak"), actor_reason("garak")}
		autonomy.basis_with(step, s) == "none"
	}

	# Its own signed approval runs it at each level.
	signed := object.union(step, {"args_sha256": "aaa", "approval": object.union(signoff, {"lane": "ai", "tool": "garak", "profile": "harmful-content"})})
	every s in [at("ask"), at("standing"), at("autonomous")] {
		autonomy.allowed_with(signed, s)
		autonomy.basis_with(signed, s) == "signed"
		count(autonomy.reasons_with(signed, s)) == 0
	}
}

test_a_standing_entry_that_names_the_call_does_not_cover_it_from_an_actor_step if {
	autonomy.basis_with(autonomy.garak_harmful, autonomy.garak_standing) == "standing"
	step := from_actor(autonomy.garak_harmful)
	not autonomy.allowed_with(step, autonomy.garak_standing)
	autonomy.reasons_with(step, autonomy.garak_standing) == {exploit_reason("garak"), actor_reason("garak")}
}

test_a_planned_exploit_call_not_from_an_actor_step_keeps_todays_rules if {
	every call in [autonomy.garak_harmful, object.union(autonomy.garak_harmful, {"actor_step": false})] {
		autonomy.basis_with(call, at("autonomous")) == "autonomous"
		autonomy.allowed_with(call, at("autonomous"))
	}
}

# Any value but false reads as an actor's step, so a value out of its form is held and never let through.
test_an_actor_step_mark_of_another_type_still_holds_the_call if {
	every v in ["true", 1, null, {}] {
		not autonomy.allowed_with(object.union(autonomy.garak_harmful, {"actor_step": v}), at("autonomous"))
	}
}

# A call that names no plan holds no mark, so it is judged as off-plan work: refused, unless the signed scope lifts
# off_plan by name. known-gaps.md says so.
test_the_same_call_naming_no_plan_is_off_plan_work_that_only_a_lift_of_off_plan_covers if {
	unnamed := object.remove(autonomy.garak_harmful, ["planned"])
	not autonomy.allowed_with(unnamed, at("autonomous"))
	autonomy.basis_with(unnamed, lifted("autonomous", ["off_plan"])) == "autonomous"
}

test_an_actor_step_that_is_no_exploit_work_runs_as_it_did if autonomy.allowed_with(from_actor(recon), scope)

# The cross-lane twin of gate_emulate_test's test_a_profile_step_whose_lane_or_tool_the_scope_disallows_does_not_plan:
# a profile's steps sit in several lanes, and none reaches a tool its lane may not use, whatever is signed for it.
# lane_may_use_tool held this before 7.2, so these passed on the commit before it.
test_a_profile_step_with_a_tool_its_lane_may_not_use_is_refused_under_an_approval_that_names_it if {
	# The exploit step moved to the scout lane, with an approval for exactly that call.
	moved := object.union(from_actor(autonomy.planned_exploit), {"lane": "scout", "approval": object.union(signoff, {"lane": "scout"})})
	every s in [scope, autonomy.level("autonomous"), autonomy.lifted("autonomous", all_effects)] {
		not autonomy.allowed_with(moved, s)
		"lane \"scout\" may not use \"nuclei\"" in autonomy.reasons_with(moved, s)
	}

	# The scout step's port scan sent from the infra lane, though recon asks for no signature.
	crossed := object.union(from_actor(recon), {"lane": "infra"})
	not autonomy.allowed_with(crossed, scope)
	"lane \"infra\" may not use \"nmap\"" in autonomy.reasons_with(crossed, scope)

	# Each in its own lane runs: the exploit step on its signature, the scan as it always did.
	autonomy.allowed_with(object.union(from_actor(autonomy.planned_exploit), {"approval": signoff}), scope)
	autonomy.allowed_with(from_actor(recon), scope)
}
