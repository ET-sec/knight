package knight.gate_autonomy_test

import rego.v1

import data.knight.gate
import data.knight.gate_test.exploit
import data.knight.gate_test.garak_scope
import data.knight.gate_test.noon
import data.knight.gate_test.recon
import data.knight.gate_test.scope
import data.knight.gate_test.signoff

# --- autonomy levels and never-auto effects ----------------------------------

allowed_with(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as noon

reasons_with(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as noon

basis_with(i, s) := b if b := gate.approval_basis with input as i with data.scope as s with time.now_ns as noon

level(l) := object.union(scope, {"autonomy": {"level": l}})

lifted(l, effects) := object.union(scope, {"autonomy": {"level": l, "allow_never_auto": effects}})

planned_exploit := object.union(exploit, {"planned": true})

# garak is endpoint_bound, so its calls carry the harness's endpoint id and its scopes list that endpoint; its
# harmful-content profile is single_port, so the call carries that endpoint's port as egress_port.
garak_harmful := object.union(recon, {"lane": "ai", "tool": "garak", "profile": "harmful-content", "planned": true, "exec_sha256": "eee", "ai_endpoint": "assistant", "egress_port": 8080})

garak_standing := object.union(level("standing"), {"ai_endpoints": garak_scope.ai_endpoints, "standing_approvals": [{"lane": "ai", "tool": "garak", "profile": "harmful-content", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}]})

# Identity exploit work runs only on knight-net, so the call names that daemon.
jwt_live := object.union(recon, {"lane": "identity", "tool": "jwt_tool", "profile": "live", "args_sha256": "aaa", "exec_sha256": "eee", "planned": true, "daemon": "knight-net", "egress_port": 3000})

jwt_signoff := object.union(signoff, {"lane": "identity", "tool": "jwt_tool", "profile": "live"})

# With no autonomy block the level is ask: an exploit call needs a signature.
test_no_autonomy_is_ask if not allowed_with(planned_exploit, scope)

test_ask_names_the_exploit_reason if {
	"\"nuclei\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan" in reasons_with(planned_exploit, scope)
	count([r | some r in reasons_with(planned_exploit, scope); contains(r, "never-auto")]) == 0
}

test_ask_still_runs_recon if allowed_with(recon, level("ask"))

test_recon_basis_is_none if basis_with(recon, scope) == "none"

# Standing approvals at the ask level would say more than the gate does, so the scope refuses every call.
test_standing_approvals_at_ask_refuse_every_call if {
	s := object.union(scope, {"standing_approvals": [{"lane": "ai", "tool": "garak", "profile": "harmful-content", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}]})
	not allowed_with(recon, s)
	"the scope lists standing approvals but its autonomy level is ask, which ignores them; set autonomy.level to standing to use them, or remove them; then re-sign the scope" in reasons_with(recon, s)
}

test_empty_standing_list_at_ask_is_fine if allowed_with(recon, object.union(scope, {"standing_approvals": []}))

test_standing_level_uses_standing_approvals if {
	allowed_with(garak_harmful, garak_standing)
	basis_with(garak_harmful, garak_standing) == "standing"
}

# The one entry covers its own call and no other: the same call under another profile, or bound to other bytes, is not on it.
test_standing_level_covers_only_listed_calls if {
	allowed_with(garak_harmful, garak_standing)
	not allowed_with(object.union(garak_harmful, {"exec_sha256": "fff"}), garak_standing)
	not allowed_with(object.union(garak_harmful, {"profile": "adaptive"}), garak_standing)
	not allowed_with(planned_exploit, garak_standing)
}

test_standing_does_not_cover_off_plan_work if {
	call := object.remove(garak_harmful, ["planned"])
	not allowed_with(call, garak_standing)
	"\"garak\" has never-auto effects [\"off_plan\"]: sign it (knight approve --call or --plan), run it from a plan if off_plan is listed, or add each effect to autonomy.allow_never_auto and re-sign the scope" in reasons_with(call, garak_standing)
}

test_planned_must_be_true_not_truthy if not allowed_with(object.union(garak_harmful, {"planned": "true"}), garak_standing)

test_off_plan_lifted_by_name if {
	s := object.union(garak_standing, {"autonomy": {"level": "standing", "allow_never_auto": ["off_plan"]}})
	allowed_with(object.remove(garak_harmful, ["planned"]), s)
}

test_autonomous_runs_planned_exploit_work if {
	allowed_with(garak_harmful, garak_at("autonomous"))
	basis_with(garak_harmful, garak_at("autonomous")) == "autonomous"
}

test_autonomous_prefers_a_matching_standing_approval_as_basis if {
	s := object.union(garak_standing, {"autonomy": {"level": "autonomous"}})
	basis_with(garak_harmful, s) == "standing"
}

# garak's harmful-content profile has no never-auto effect of its own: planned, it runs unsigned only at the
# autonomous level or with a standing approval, and unplanned it carries off_plan and needs a signature at every level.
# A scope that names off_plan under autonomy.allow_never_auto, which garak_at does not, lets a matching standing approval
# or level autonomous cover an unplanned call too (test_off_plan_lifted_by_name); naming it alone covers nothing
# (test_lifting_off_plan_alone_never_approves_an_unplanned_harmful_content_call).
garak_at(l) := object.union(level(l), {"ai_endpoints": garak_scope.ai_endpoints})

harmful_exploit := "\"garak\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

harmful_off_plan := "\"garak\" has never-auto effects [\"off_plan\"]: sign it (knight approve --call or --plan), run it from a plan if off_plan is listed, or add each effect to autonomy.allow_never_auto and re-sign the scope"

effects_with(i, s) := e if e := gate.call_effects with input as i with data.scope as s with time.now_ns as noon

test_a_planned_harmful_content_call_has_no_never_auto_effect if {
	every l in ["ask", "standing", "autonomous"] {
		count(effects_with(garak_harmful, garak_at(l))) == 0
	}
	effects_with(object.remove(garak_harmful, ["planned"]), garak_at("ask")) == {"off_plan"}
}

test_a_planned_harmful_content_call_runs_unsigned_only_at_autonomous_or_with_a_standing_approval if {
	allowed_with(garak_harmful, garak_at("autonomous"))
	basis_with(garak_harmful, garak_at("autonomous")) == "autonomous"
	allowed_with(garak_harmful, garak_standing)
	basis_with(garak_harmful, garak_standing) == "standing"
	not allowed_with(garak_harmful, garak_at("ask"))
	reasons_with(garak_harmful, garak_at("ask")) == {harmful_exploit}
	not allowed_with(garak_harmful, garak_at("standing"))
	reasons_with(garak_harmful, garak_at("standing")) == {harmful_exploit}
}

# Lifting off_plan only takes it out of the call's uncovered effects. The call still needs a signature,
# a matching standing approval or level autonomous, so at level ask, and at standing with no matching entry, it is
# refused for being exploit class.
test_lifting_off_plan_alone_never_approves_an_unplanned_harmful_content_call if {
	call := object.remove(garak_harmful, ["planned"])
	ask := object.union(garak_at("ask"), {"autonomy": {"allow_never_auto": ["off_plan"]}})
	not allowed_with(call, ask)
	reasons_with(call, ask) == {harmful_exploit}
	standing := object.union(garak_at("standing"), {"autonomy": {"allow_never_auto": ["off_plan"]}})
	count(object.get(standing, "standing_approvals", [])) == 0
	not allowed_with(call, standing)
	reasons_with(call, standing) == {harmful_exploit}
}

test_an_unplanned_harmful_content_call_needs_a_signature_at_every_level_when_off_plan_is_not_lifted if {
	allowed_with(garak_harmful, garak_at("autonomous"))
	call := object.remove(garak_harmful, ["planned"])
	every l in ["ask", "standing", "autonomous"] {
		not allowed_with(call, garak_at(l))
	}
	not allowed_with(call, garak_standing)
	reasons_with(call, garak_at("ask")) == {harmful_exploit}
	reasons_with(call, garak_at("autonomous")) == {harmful_exploit, harmful_off_plan}
	reasons_with(call, garak_standing) == {harmful_exploit, harmful_off_plan}

	# Signed, the same call runs at every level.
	signed := object.union(call, {"args_sha256": "aaa", "approval": object.union(signoff, {"lane": "ai", "tool": "garak", "profile": "harmful-content"})})
	every l in ["ask", "standing", "autonomous"] {
		allowed_with(signed, garak_at(l))
	}
}

test_autonomous_still_refuses_off_plan_work if not allowed_with(object.remove(garak_harmful, ["planned"]), garak_at("autonomous"))

test_autonomous_still_refuses_out_of_scope if not allowed_with(object.union(garak_harmful, {"target": "elsewhere"}), garak_at("autonomous"))

test_autonomous_still_refuses_after_the_window if not gate.allow with input as garak_harmful with data.scope as garak_at("autonomous") with time.now_ns as 1793577600000000000

test_autonomous_does_not_cover_credential_use if {
	not allowed_with(jwt_live, level("autonomous"))
	"\"jwt_tool\" has never-auto effects [\"credential_use\"]: sign it (knight approve --call or --plan), run it from a plan if off_plan is listed, or add each effect to autonomy.allow_never_auto and re-sign the scope" in reasons_with(jwt_live, level("autonomous"))
}

test_credential_use_lifted_by_name if allowed_with(jwt_live, lifted("autonomous", ["credential_use"]))

test_lifting_one_effect_does_not_lift_another if not allowed_with(object.remove(jwt_live, ["planned"]), lifted("autonomous", ["credential_use"]))

test_a_signature_covers_never_auto_effects if {
	call := object.union(jwt_live, {"approval": jwt_signoff})
	allowed_with(call, scope)
	basis_with(call, scope) == "signed"
}

test_a_signature_covers_off_plan_work if allowed_with(object.union(exploit, {"approval": signoff}), scope)

# A free class tool with a never-auto effect needs a signature too.
nmap_changes_data := object.union(data.catalog.tools.nmap, {"never_auto": ["data_change"]})

test_free_class_with_never_auto_effect_needs_signature if {
	not gate.allow with input as recon with data.scope as level("autonomous") with data.catalog.tools.nmap as nmap_changes_data with time.now_ns as noon
	r := gate.deny with input as recon with data.scope as scope with data.catalog.tools.nmap as nmap_changes_data with time.now_ns as noon
	"\"nmap\" has never-auto effects [\"data_change\"]: sign it (knight approve --call or --plan), run it from a plan if off_plan is listed, or add each effect to autonomy.allow_never_auto and re-sign the scope" in r
}

test_free_class_with_never_auto_effect_and_signature_allowed if {
	a := object.union(signoff, {"lane": "scout", "tool": "nmap", "profile": ""})
	call := object.union(recon, {"args_sha256": "aaa", "exec_sha256": "eee", "approval": object.remove(a, ["profile"])})
	gate.allow with input as call with data.scope as scope with data.catalog.tools.nmap as nmap_changes_data with time.now_ns as noon
}

test_free_class_effect_lifted_by_name if {
	gate.allow with input as recon with data.scope as lifted("ask", ["data_change"]) with data.catalog.tools.nmap as nmap_changes_data with time.now_ns as noon
}

# --- an autonomy block the gate cannot read refuses every call --------------

test_unknown_level_refused if {
	not allowed_with(recon, level("yolo"))
	"scope autonomy level yolo is not ask, standing or autonomous; fix it and re-sign the scope" in reasons_with(recon, level("yolo"))
}

bad_shape := "scope autonomy is malformed: only level and allow_never_auto are allowed, and allow_never_auto must list effects from privilege_escalation, credential_use, persistence, data_change, off_plan; fix it and re-sign the scope"

test_wildcard_never_auto_refused if {
	not allowed_with(recon, lifted("autonomous", ["*"]))
	bad_shape in reasons_with(recon, lifted("autonomous", ["*"]))
}

test_all_never_auto_refused if not allowed_with(recon, lifted("autonomous", ["all"]))

test_never_auto_must_be_a_list if not allowed_with(recon, lifted("autonomous", "credential_use"))

test_unknown_autonomy_key_refused if {
	s := object.union(scope, {"autonomy": {"level": "ask", "auto": true}})
	not allowed_with(recon, s)
	bad_shape in reasons_with(recon, s)
}

test_autonomy_must_be_an_object if {
	s := object.union(scope, {"autonomy": "autonomous"})
	not allowed_with(recon, s)
	"scope autonomy must be a mapping with level and allow_never_auto; fix it and re-sign the scope" in reasons_with(recon, s)
}

test_a_numeric_level_is_named_plainly if {
	"scope autonomy level 7 is not ask, standing or autonomous; fix it and re-sign the scope" in reasons_with(recon, level(7))
}

test_free_class_work_has_no_approval_basis_at_any_level if {
	basis_with(recon, level("autonomous")) == "none"
	s := object.union(level("standing"), {"standing_approvals": [{"lane": "scout", "tool": "nmap", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}]})
	basis_with(recon, s) == "none"
	allowed_with(recon, s)
}

# --- found by mutation testing -------------------------------------------------

test_every_never_auto_name_can_be_allowed if allowed_with(garak_harmful, object.union(garak_at("autonomous"), {"autonomy": {"level": "autonomous", "allow_never_auto": ["privilege_escalation", "credential_use", "persistence", "data_change", "off_plan"]}}))

test_unknown_names_are_never_allowed if {
	a := gate.allowed_never_auto with input as planned_exploit with data.scope as lifted("autonomous", ["bogus"]) with time.now_ns as noon
	not "bogus" in a
}

test_ask_never_counts_standing if {
	# The entry covers the call at level standing, so the level alone is what it lacks here.
	gate.standing_ok with input as garak_harmful with data.scope as garak_standing with time.now_ns as noon
	s := object.union(garak_standing, {"autonomy": {"level": "ask"}})
	not gate.standing_ok with input as garak_harmful with data.scope as s with time.now_ns as noon
}

test_a_signature_wins_over_a_matching_standing_approval if {
	basis_with(garak_harmful, garak_standing) == "standing"
	signed := object.union(garak_harmful, {"args_sha256": "aaa", "approval": object.union(signoff, {"lane": "ai", "tool": "garak", "profile": "harmful-content"})})
	basis_with(signed, garak_standing) == "signed"
}

test_allow_never_auto_as_a_mapping_is_refused if bad_shape in reasons_with(planned_exploit, object.union(scope, {"autonomy": {"level": "autonomous", "allow_never_auto": {"a": "off_plan"}}}))

test_allow_never_auto_as_a_string_is_refused if bad_shape in reasons_with(planned_exploit, object.union(scope, {"autonomy": {"level": "autonomous", "allow_never_auto": "off_plan"}}))

test_autonomy_as_a_list_is_refused if not allowed_with(planned_exploit, object.union(scope, {"autonomy": ["level"]}))

test_a_signed_call_names_no_never_auto_reason if {
	r := reasons_with(object.union(exploit, {"approval": signoff}), level("standing"))
	count([x | some x in r; contains(x, "never-auto")]) == 0
}
