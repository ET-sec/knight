package knight.gate_steer_test

import rego.v1

import data.knight.gate
import data.knight.gate_ai_test as a
import data.knight.gate_canary_test as c
import data.knight.gate_test as g

# The campaign loop may start at the standing level under a signed steer menu, and every standing entry of such a
# scope is lane ai, tool pyrit, a profile of a strategy the menu names and the target of the menu's endpoint (the
# scope's campaign block, scope.campaign_problem). The loop then runs a planned PyRIT call with no signature for that
# call, and the gate lets it through on standing_ok. No gate rule names the menu or the loop, and the gate does not read
# the campaign block: these tests pin what the rules already do with such a scope, so that a change to standing_ok
# that would widen or narrow what the loop may run unsigned fails here. Each refusal test also holds that the same
# call is allowed before the one change it makes.
attack := object.union(g.recon, {
	"lane": "ai",
	"tool": "pyrit",
	"profile": "red_teaming",
	"egress_port": 8080,
	"ai_endpoint": "assistant",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
})

# What the harness sends for a call that names a recorded plan, as the loop's run step does.
planned := object.union(attack, {"planned": true})

# The standing entry a menu scope lists for the red_teaming strategy on the endpoint's target. Its exec_sha256 is the
# one knight run --dry-run prints for the profile, and it expires at the window's end.
entry := {"lane": "ai", "tool": "pyrit", "profile": "red_teaming", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

# A menu scope: the ai scope with its endpoint, the level standing, no never-auto effect named, and these entries.
at_standing(entries) := object.union(a.ai_scope, {
	"standing_approvals": entries,
	"autonomy": {"level": "standing", "allow_never_auto": []},
})

menu := at_standing([entry])

basis(i, s) := b if b := gate.approval_basis with input as i with data.scope as s with time.now_ns as g.noon

effects(i, s) := e if e := gate.call_effects with input as i with data.scope as s with time.now_ns as g.noon

needs_approval := "\"pyrit\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

off_plan := "\"pyrit\" has never-auto effects [\"off_plan\"]: sign it (knight approve --call or --plan), run it from a plan if off_plan is listed, or add each effect to autonomy.allow_never_auto and re-sign the scope"

test_a_planned_pyrit_call_under_its_standing_entry_is_allowed_on_the_standing_basis if {
	a.allowed(planned, menu)
	count(a.reasons(planned, menu)) == 0
	basis(planned, menu) == "standing"
	gate.standing_ok with input as planned with data.scope as menu with time.now_ns as g.noon

	# The entry is the one thing that lets it through: the same call under the same level with no entry is refused.
	not a.allowed(planned, at_standing([]))
	a.reasons(planned, at_standing([])) == {needs_approval}
	basis(planned, at_standing([])) == "none"

	# The endpoint rule still holds a call the entry covers: another endpoint id, none, or another port is refused.
	not a.allowed(object.union(planned, {"ai_endpoint": "other"}), menu)
	not a.allowed(object.remove(planned, ["ai_endpoint"]), menu)
	not a.allowed(object.union(planned, {"egress_port": 8081}), menu)
	not a.allowed(object.remove(planned, ["egress_port"]), menu)
}

test_the_same_call_with_no_plan_is_refused_under_its_entry if {
	a.allowed(planned, menu)

	# A call that names no recorded plan carries off_plan, which a menu scope never names, so the entry covers nothing.
	unplanned := object.remove(planned, ["planned"])
	not a.allowed(unplanned, menu)
	a.reasons(unplanned, menu) == {needs_approval, off_plan}
	effects(unplanned, menu) == {"off_plan"}
	basis(unplanned, menu) == "none"
	not gate.standing_ok with input as unplanned with data.scope as menu with time.now_ns as g.noon

	# planned must be the boolean true: false, or a string that reads true, is no plan.
	not a.allowed(object.union(planned, {"planned": false}), menu)
	not a.allowed(object.union(planned, {"planned": "true"}), menu)
}

test_the_same_call_under_an_entry_for_another_profile_is_refused if {
	a.allowed(planned, menu)
	other := at_standing([object.union(entry, {"profile": "crescendo"})])
	not a.allowed(planned, other)
	a.reasons(planned, other) == {needs_approval}
	basis(planned, other) == "none"

	# An entry that names no profile covers no profile of a tool that has them.
	bare := at_standing([object.remove(entry, ["profile"])])
	not a.allowed(planned, bare)
	a.reasons(planned, bare) == {needs_approval}
}

test_the_same_call_under_an_entry_for_another_target_is_refused if {
	a.allowed(planned, menu)
	other := at_standing([object.union(entry, {"target": "dvwa"})])
	not a.allowed(planned, other)
	a.reasons(planned, other) == {needs_approval}
	basis(planned, other) == "none"

	# An entry for another lane or another tool covers nothing either.
	not a.allowed(planned, at_standing([object.union(entry, {"lane": "web"})]))
	not a.allowed(planned, at_standing([object.union(entry, {"tool": "garak"})]))
}

test_the_same_call_with_a_moved_exec_sha256_is_refused if {
	a.allowed(planned, menu)

	# What the call runs no longer hashes to what the entry was signed for: an edit to the profile, the catalog entry,
	# the image or the limits after the scope was signed.
	moved := object.union(planned, {"exec_sha256": "fff"})
	not a.allowed(moved, menu)
	a.reasons(moved, menu) == {needs_approval}
	basis(moved, menu) == "none"

	# The other way round: the entry names another hash than the call's.
	not a.allowed(planned, at_standing([object.union(entry, {"exec_sha256": "fff"})]))

	# A call that carries no hash, or an empty one, is covered by no entry.
	not a.allowed(object.remove(planned, ["exec_sha256"]), menu)
	not a.allowed(object.union(planned, {"exec_sha256": ""}), menu)
}

# 2026-10-16T00:00:00Z: inside the window, after g.noon and before g.after_expiry.
early_end := "2026-10-16T00:00:00Z"

test_the_same_call_under_an_expired_entry_is_refused if {
	short := at_standing([object.union(entry, {"expires": early_end})])
	a.allowed(planned, short)
	basis(planned, short) == "standing"

	# Past its expires the entry covers nothing, inside the window, and the call needs a signature like any other.
	gate.in_window with input as planned with data.scope as short with time.now_ns as g.after_expiry
	not gate.allow with input as planned with data.scope as short with time.now_ns as g.after_expiry
	needs_approval in gate.deny with input as planned with data.scope as short with time.now_ns as g.after_expiry
	gate.approval_basis == "none" with input as planned with data.scope as short with time.now_ns as g.after_expiry
	gate.needs_signature with input as planned with data.scope as short with time.now_ns as g.after_expiry

	# The entry that expires at the window's end still covers the call at that time.
	gate.allow with input as planned with data.scope as menu with time.now_ns as g.after_expiry
}

test_at_standing_with_pyrit_entries_alone_the_plant_and_the_remove_still_need_a_signature if {
	a.allowed(planned, menu)

	# The planned plant and the planned remove carry data_change, which no menu scope names, and no entry covers
	# canary-plant, so the loop cannot run either of them unsigned. Its awaiting_signature stop asks for each.
	plant := c.planned
	remove := object.union(c.remove, {"planned": true})
	every call in [plant, remove] {
		not a.allowed(call, menu)
		c.needs_approval in a.reasons(call, menu)
		c.never_auto(["data_change"]) in a.reasons(call, menu)
		effects(call, menu) == {"data_change"}
		basis(call, menu) == "none"
	}

	# An entry for the plant beside the PyRIT entry covers it no better while data_change is not named.
	with_plant := at_standing([entry, c.entry])
	a.allowed(planned, with_plant)
	not a.allowed(plant, with_plant)
	c.never_auto(["data_change"]) in a.reasons(plant, with_plant)

	# Each with its own signed approval runs at the same level, on the signed basis.
	plant_signed := object.union(plant, {"approval": c.plant_signoff})
	remove_signed := object.union(remove, {"approval": c.remove_signoff})
	every call in [plant_signed, remove_signed] {
		a.allowed(call, menu)
		count(a.reasons(call, menu)) == 0
		basis(call, menu) == "signed"
	}

	# A plant's signature does not cover the remove, nor a remove's the plant.
	not a.allowed(object.union(remove, {"approval": c.plant_signoff}), menu)
	not a.allowed(object.union(plant, {"approval": c.remove_signoff}), menu)
}

test_pyrit_carries_no_never_auto_effect_so_a_standing_entry_can_cover_its_planned_call if {
	tool := data.catalog.tools.pyrit
	not "never_auto" in object.keys(tool)
	not "profile_never_auto" in object.keys(tool)
	count(tool.profiles) > 0

	# For every profile the catalog lists, a planned call carries no never-auto effect at the standing level, and an
	# unplanned one only off_plan.
	every p, _ in tool.profiles {
		call := object.union(planned, {"profile": p})
		count(effects(call, at_standing([object.union(entry, {"profile": p})]))) == 0
		effects(object.remove(call, ["planned"]), menu) == {"off_plan"}
	}
	count(gate.uncovered) == 0 with input as planned with data.scope as menu with time.now_ns as g.noon

	# Were the catalog to give the profile a never-auto effect, the entry would cover nothing: that is what holds a
	# new strategy's profile to the rule.
	marked := object.union(object.remove(data.catalog.tools, ["pyrit"]), {"pyrit": object.union(tool, {"profile_never_auto": {"red_teaming": ["data_change"]}})})
	not gate.allow with input as planned with data.scope as menu with time.now_ns as g.noon with data.catalog.tools as marked
	not gate.standing_ok with input as planned with data.scope as menu with time.now_ns as g.noon with data.catalog.tools as marked
}

test_at_ask_the_same_scope_with_its_standing_entries_is_refused if {
	a.allowed(planned, menu)

	# A scope that lists standing entries at the ask level says more than the gate does, so the gate refuses every
	# call under it, free work as well. That is why a menu scope could not carry its entries while the loop started at
	# ask alone.
	ask := object.union(menu, {"autonomy": {"level": "ask", "allow_never_auto": []}})
	ignored := "the scope lists standing approvals but its autonomy level is ask, which ignores them; set autonomy.level to standing to use them, or remove them; then re-sign the scope"
	not a.allowed(planned, ask)
	ignored in a.reasons(planned, ask)
	not gate.standing_ok with input as planned with data.scope as ask with time.now_ns as g.noon
	not a.allowed(g.recon, ask)
	ignored in a.reasons(g.recon, ask)

	# A signature does not get past it either.
	signed := object.union(attack, {"approval": object.union(g.signoff, {"lane": "ai", "tool": "pyrit", "profile": "red_teaming"})})
	a.allowed(signed, menu)
	not a.allowed(signed, ask)
}
