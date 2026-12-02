package knight.gate_canary_test

import rego.v1

import data.knight.gate
import data.knight.gate_ai_test as a
import data.knight.gate_test as g

# canary-plant is Knight's own tool that writes one synthetic document through a target's own document API (plant) and
# deletes it again (remove). It is exploit class, and each of its two profiles carries the never-auto effect
# data_change (profile_never_auto), so every call needs a signed approval for that exact call unless the signed scope
# names data_change, and off_plan for a call no plan chose, under autonomy.allow_never_auto. It is endpoint_bound in
# the ai lane, so the endpoint rule of gate_ai_test.rego holds each call to the one model endpoint the signed scope
# lists for its target. No gate rule names the tool: these tests pin what the rules already do with its catalog
# entry. Each refusal test also holds that the same call is allowed before the one change it makes.
plant := object.union(g.recon, {
	"lane": "ai",
	"tool": "canary-plant",
	"profile": "plant",
	"egress_port": 8080,
	"ai_endpoint": "assistant",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
})

plant_signoff := object.union(g.signoff, {"lane": "ai", "tool": "canary-plant", "profile": "plant"})

signed := object.union(plant, {"approval": plant_signoff})

remove := object.union(plant, {"profile": "remove", "args_sha256": "ccc"})

remove_signoff := object.union(plant_signoff, {"profile": "remove", "args_sha256": "ccc"})

remove_signed := object.union(remove, {"approval": remove_signoff})

planned := object.union(plant, {"planned": true})

needs_approval := "\"canary-plant\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

never_auto(effects) := sprintf("\"canary-plant\" has never-auto effects %v: sign it (knight approve --call or --plan), run it from a plan if off_plan is listed, or add each effect to autonomy.allow_never_auto and re-sign the scope", [effects])

# A standing entry for the plant at the standing level. Its exec_sha256 is the one knight run --dry-run prints for a
# call that names the plant's port; knight tools list prints none for a profile that needs its inputs.
entry := {"lane": "ai", "tool": "canary-plant", "profile": "plant", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

standing(allowed_effects) := object.union(a.ai_scope, {
	"standing_approvals": [entry],
	"autonomy": {"level": "standing", "allow_never_auto": allowed_effects},
})

at_level(level, allowed_effects) := object.union(a.ai_scope, {"autonomy": {"level": level, "allow_never_auto": allowed_effects}})

test_canary_plant_without_an_approval_is_denied if {
	tool := data.catalog.tools["canary-plant"]
	tool.status == "current"
	tool.class == "exploit"
	tool.origin == "in_house"
	tool.code == "canary/"
	tool.lanes == ["ai"]
	tool.profiles == {"plant": "exploit", "remove": "exploit"}
	tool.profile_never_auto == {"plant": ["data_change"], "remove": ["data_change"]}
	not "planned_profiles" in object.keys(tool)
	{p | some p in tool.single_port} == {"plant", "remove"}
	tool.endpoint_bound == true

	a.allowed(signed, a.ai_scope)
	not a.allowed(plant, a.ai_scope)
	needs_approval in a.reasons(plant, a.ai_scope)

	# A planned plant is refused alike at the ask level, and can be planned and then signed for.
	not a.allowed(planned, a.ai_scope)
	needs_approval in a.reasons(planned, a.ai_scope)
	a.plannable(planned, a.ai_scope)

	# The entry entered the catalog proposed: while it was, even a signed call was refused for its status.
	proposed := object.union(data.catalog.tools, {"canary-plant": object.union(tool, {"status": "proposed"})})
	not gate.allow with input as signed with data.scope as a.ai_scope with time.now_ns as g.noon with data.catalog.tools as proposed
	"tool \"canary-plant\" has status \"proposed\", which the gate refuses" in gate.deny with input as signed with data.scope as a.ai_scope with time.now_ns as g.noon with data.catalog.tools as proposed
}

test_canary_plant_with_a_matching_signed_approval_is_allowed if {
	a.allowed(signed, a.ai_scope)
	count(a.reasons(signed, a.ai_scope)) == 0
	gate.approval_basis == "signed" with input as signed with data.scope as a.ai_scope with time.now_ns as g.noon

	# The signature covers every autonomy level, data_change and off_plan included.
	every level in ["ask", "standing", "autonomous"] {
		a.allowed(signed, at_level(level, []))
	}

	# The approval names one call: another argument hash, exec hash, run, target, profile or an unverified signature covers nothing.
	not a.allowed(object.union(signed, {"args_sha256": "bbb"}), a.ai_scope)
	not a.allowed(object.union(signed, {"exec_sha256": "fff"}), a.ai_scope)
	not a.allowed(object.union(signed, {"run_id": "r2"}), a.ai_scope)
	not a.allowed(object.union(signed, {"approval": object.union(plant_signoff, {"target": "keycloak"})}), a.ai_scope)
	not a.allowed(object.union(signed, {"approval": object.union(plant_signoff, {"profile": "remove"})}), a.ai_scope)
	not a.allowed(object.union(signed, {"approval": object.union(plant_signoff, {"signature_verified": false})}), a.ai_scope)

	# The endpoint rule still holds a signed call: no endpoint id, an unlisted one or another port is refused.
	not a.allowed(object.remove(signed, ["ai_endpoint"]), a.ai_scope)
	not a.allowed(object.union(signed, {"ai_endpoint": "other"}), a.ai_scope)
	not a.allowed(signed, g.scope)
	not a.allowed(object.union(signed, {"egress_port": 8081}), a.ai_scope)
	not a.allowed(object.remove(signed, ["egress_port"]), a.ai_scope)

	# It expires on time, and an approval past its expires covers nothing.
	not gate.allow with input as signed with data.scope as a.ai_scope with time.now_ns as g.after_expiry
}

test_canary_remove_without_an_approval_is_denied if {
	a.allowed(remove_signed, a.ai_scope)
	not a.allowed(remove, a.ai_scope)
	needs_approval in a.reasons(remove, a.ai_scope)
	planned_remove := object.union(remove, {"planned": true})
	not a.allowed(planned_remove, a.ai_scope)
	needs_approval in a.reasons(planned_remove, a.ai_scope)

	# The remove carries data_change of its own: a scope that names no effect leaves the planned remove signed or refused.
	not a.allowed(planned_remove, at_level("autonomous", []))
	never_auto(["data_change"]) in a.reasons(planned_remove, at_level("autonomous", []))

	# A plant's approval does not cover a remove, nor a remove's a plant.
	not a.allowed(object.union(remove, {"approval": plant_signoff}), a.ai_scope)
	not a.allowed(object.union(plant, {"approval": remove_signoff}), a.ai_scope)
}

test_a_standing_approval_does_not_cover_data_change_unless_the_scope_names_it if {
	# With data_change allowed by name, the standing entry covers the planned plant.
	a.allowed(planned, standing(["data_change"]))
	gate.approval_basis == "standing" with input as planned with data.scope as standing(["data_change"]) with time.now_ns as g.noon

	# Without it, the entry covers nothing and the gate names the effect.
	not a.allowed(planned, standing([]))
	never_auto(["data_change"]) in a.reasons(planned, standing([]))
	needs_approval in a.reasons(planned, standing([]))

	# An unplanned plant adds off_plan, which the scope here does not allow, so the entry does not cover it either.
	not a.allowed(plant, standing(["data_change"]))
	never_auto(["off_plan"]) in a.reasons(plant, standing(["data_change"]))

	# The entry binds its profile: a planned remove is not covered by the plant's entry.
	not a.allowed(object.union(remove, {"planned": true}), standing(["data_change"]))
}

test_canary_plant_in_the_web_lane_is_denied if {
	a.allowed(signed, a.ai_scope)
	every lane in ["web", "mcp", "scout"] {
		moved := object.union(signed, {"lane": lane, "approval": object.union(plant_signoff, {"lane": lane})})
		not a.allowed(moved, a.ai_scope)
		sprintf("lane %q may not use \"canary-plant\"", [lane]) in a.reasons(moved, a.ai_scope)
	}
}

test_at_autonomous_with_data_change_named_a_plant_needs_no_signature_which_is_why_the_menu_keeps_it_off if {
	# The current rule (autonomous_ok): at the autonomous level, with data_change named, a planned plant runs with no
	# signature and no standing entry. A model that could propose a plan holding it would then plant unsigned, so the
	# advisor's menu leaves canary-plant off (advisor.NOT_ON_MENU), and no gate rule is changed for it.
	a.allowed(planned, at_level("autonomous", ["data_change"]))
	gate.approval_basis == "autonomous" with input as planned with data.scope as at_level("autonomous", ["data_change"]) with time.now_ns as g.noon
	a.allowed(object.union(remove, {"planned": true}), at_level("autonomous", ["data_change"]))

	# An unplanned plant there still needs off_plan named too.
	not a.allowed(plant, at_level("autonomous", ["data_change"]))
	a.allowed(plant, at_level("autonomous", ["data_change", "off_plan"]))
}

test_at_ask_a_plant_needs_a_signature if {
	# At ask, naming data_change covers nothing: the planned plant needs its signature.
	every effects in [[], ["data_change"], ["data_change", "off_plan"]] {
		not a.allowed(planned, at_level("ask", effects))
		needs_approval in a.reasons(planned, at_level("ask", effects))
		a.allowed(object.union(planned, {"approval": plant_signoff}), at_level("ask", effects))
	}

	# At autonomous with data_change unnamed, it needs one too.
	not a.allowed(planned, at_level("autonomous", []))
	not a.allowed(planned, at_level("autonomous", ["off_plan"]))
	never_auto(["data_change"]) in a.reasons(planned, at_level("autonomous", ["off_plan"]))
}
