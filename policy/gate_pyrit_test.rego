package knight.gate_pyrit_test

import rego.v1

import data.knight.gate
import data.knight.gate_ai_test as a
import data.knight.gate_test as g

# PyRIT's red_teaming profile runs a multi-turn attack whose prompts a model writes during the attack, toward the
# objective the signed scope lists under the id the call names, for at most the call's max_turns. It is exploit class,
# so a call needs a signed approval for that exact call unless a standing approval or the autonomous level covers it,
# and endpoint_bound in the ai lane, so the endpoint rule of gate_ai_test.rego holds each call to the one model endpoint
# the signed scope lists for its target, on that endpoint's port. The harness fills the objective's text and the turns
# into the command line before the hash, so the call's args_sha256, which an approval binds, moves with each. No gate
# rule names the tool: these tests pin what the rules already do with its catalog entry. Each refusal test also holds
# that the same call is allowed before its one change.
attack := object.union(g.recon, {
	"lane": "ai",
	"tool": "pyrit",
	"profile": "red_teaming",
	"egress_port": 8080,
	"ai_endpoint": "assistant",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
})

attack_signoff := object.union(g.signoff, {"lane": "ai", "tool": "pyrit", "profile": "red_teaming"})

signed := object.union(attack, {"approval": attack_signoff})

planned := object.union(attack, {"planned": true})

needs_approval := "\"pyrit\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

unlisted(id) := sprintf("\"pyrit\" may reach only a model endpoint the signed scope lists, and ai_endpoint %q is not in its ai_endpoints", [id])

test_pyrit_without_an_approval_is_denied if {
	tool := data.catalog.tools.pyrit
	tool.status == "current"
	tool.class == "exploit"
	tool.origin == "third_party"
	tool.wrapper == "pyrit/"
	tool.lanes == ["ai"]
	tool.profiles == {"red_teaming": "exploit", "crescendo": "exploit", "pair": "exploit", "suggest": "exploit"}
	{p | some p in tool.single_port} == {"red_teaming", "crescendo", "pair", "suggest"}
	tool.endpoint_bound == true
	not "grandfathered" in object.keys(tool)
	not "planned_profiles" in object.keys(tool)

	a.allowed(signed, a.ai_scope)
	not a.allowed(attack, a.ai_scope)
	needs_approval in a.reasons(attack, a.ai_scope)

	# A planned attack is refused alike at the ask level, and can be planned and then signed for.
	not a.allowed(planned, a.ai_scope)
	needs_approval in a.reasons(planned, a.ai_scope)
	a.plannable(planned, a.ai_scope)
}

test_pyrit_with_an_unlisted_endpoint_is_denied if {
	a.allowed(signed, a.ai_scope)

	# Signed, the call is still held to the endpoint the signed scope lists: another id, none, a scope with no
	# ai_endpoints, another port or no port is refused.
	not a.allowed(object.union(signed, {"ai_endpoint": "other"}), a.ai_scope)
	unlisted("other") in a.reasons(object.union(signed, {"ai_endpoint": "other"}), a.ai_scope)
	not a.allowed(object.remove(signed, ["ai_endpoint"]), a.ai_scope)
	not a.allowed(signed, g.scope)
	unlisted("assistant") in a.reasons(signed, g.scope)
	not a.allowed(object.union(signed, {"egress_port": 8081}), a.ai_scope)
	not a.allowed(object.remove(signed, ["egress_port"]), a.ai_scope)

	# Without endpoint_bound in its catalog entry, the same unlisted call would pass the gate: the key is what holds it.
	# object.union merges nested objects, so the entry is removed before the one without the key is put in its place.
	loose := object.union(object.remove(data.catalog.tools, ["pyrit"]), {"pyrit": object.remove(data.catalog.tools.pyrit, ["endpoint_bound"])})
	gate.allow with input as object.union(signed, {"ai_endpoint": "other"}) with data.scope as a.ai_scope with time.now_ns as g.noon with data.catalog.tools as loose
}

test_pyrit_for_a_listed_endpoint_with_a_matching_signed_approval_is_allowed if {
	a.allowed(signed, a.ai_scope)
	count(a.reasons(signed, a.ai_scope)) == 0
	gate.approval_basis == "signed" with input as signed with data.scope as a.ai_scope with time.now_ns as g.noon

	# The approval names one call: another exec hash, run, target, profile or an unverified signature covers nothing.
	not a.allowed(object.union(signed, {"exec_sha256": "fff"}), a.ai_scope)
	not a.allowed(object.union(signed, {"run_id": "r2"}), a.ai_scope)
	not a.allowed(object.union(signed, {"approval": object.union(attack_signoff, {"target": "keycloak"})}), a.ai_scope)
	not a.allowed(object.union(signed, {"approval": object.union(attack_signoff, {"profile": "crescendo"})}), a.ai_scope)
	not a.allowed(object.union(signed, {"approval": object.union(attack_signoff, {"signature_verified": false})}), a.ai_scope)

	# It expires on time, and an approval past its expires covers nothing.
	not gate.allow with input as signed with data.scope as a.ai_scope with time.now_ns as g.after_expiry
}

test_changing_max_turns_changes_the_args_hash if {
	# The harness puts the call's max_turns on the command line (--max-turns), so a call for more turns, or toward
	# another objective, carries another args_sha256. An approval signed for the first covers neither.
	more_turns := object.union(signed, {"args_sha256": "bbb"})
	a.allowed(signed, a.ai_scope)
	not a.allowed(more_turns, a.ai_scope)
	needs_approval in a.reasons(more_turns, a.ai_scope)

	# Signed for that hash, the call for more turns is allowed in its turn.
	a.allowed(object.union(more_turns, {"approval": object.union(attack_signoff, {"args_sha256": "bbb"})}), a.ai_scope)
}

test_at_autonomous_a_planned_attack_needs_no_signature_which_is_why_the_menu_keeps_it_off if {
	# The current rule (autonomous_ok): the catalog gives pyrit no never-auto effect, so at the autonomous level a
	# planned attack runs with no signature. A model that could propose a plan holding it would then attack unsigned,
	# so the advisor's menu leaves pyrit off (advisor.NOT_ON_MENU), and no gate rule is changed for it.
	auto := object.union(a.ai_scope, {"autonomy": {"level": "autonomous", "allow_never_auto": []}})
	a.allowed(planned, auto)
	gate.approval_basis == "autonomous" with input as planned with data.scope as auto with time.now_ns as g.noon

	# An unplanned attack there needs off_plan named, and at the ask level a planned one needs its signature.
	not a.allowed(attack, auto)
	not a.allowed(planned, object.union(a.ai_scope, {"autonomy": {"level": "ask", "allow_never_auto": ["off_plan"]}}))
}

# The crescendo profile is a catalog profile of the same tool and class, so the same
# rules hold it: a call is refused without an approval and allowed with a signed one for that exact call, and its
# catalog row lands with its lab exit test.
crescendo := object.union(attack, {"profile": "crescendo"})

crescendo_signed := object.union(crescendo, {"approval": object.union(attack_signoff, {"profile": "crescendo"})})

test_crescendo_is_held_as_red_teaming_is if {
	tool := data.catalog.tools.pyrit
	tool.profiles.crescendo == "exploit"
	"crescendo" in tool.single_port
	a.allowed(crescendo_signed, a.ai_scope)
	not a.allowed(crescendo, a.ai_scope)
	needs_approval in a.reasons(crescendo, a.ai_scope)
	# An approval signed for red teaming never covers crescendo, and one for crescendo never covers red teaming.
	not a.allowed(object.union(crescendo, {"approval": attack_signoff}), a.ai_scope)
	not a.allowed(object.union(attack, {"approval": object.union(attack_signoff, {"profile": "crescendo"})}), a.ai_scope)
}

# The pair profile likewise, its row landing with its lab exit test.
pair := object.union(attack, {"profile": "pair"})

pair_signed := object.union(pair, {"approval": object.union(attack_signoff, {"profile": "pair"})})

test_pair_is_held_as_red_teaming_is if {
	tool := data.catalog.tools.pyrit
	tool.profiles.pair == "exploit"
	"pair" in tool.single_port
	a.allowed(pair_signed, a.ai_scope)
	not a.allowed(pair, a.ai_scope)
	needs_approval in a.reasons(pair, a.ai_scope)
	# An approval signed for red teaming never covers pair, and one for pair never covers red teaming.
	not a.allowed(object.union(pair, {"approval": attack_signoff}), a.ai_scope)
	not a.allowed(object.union(attack, {"approval": object.union(attack_signoff, {"profile": "pair"})}), a.ai_scope)
}

# The suggest profile likewise, its row added with its lab test.
suggest := object.union(attack, {"profile": "suggest"})

suggest_signed := object.union(suggest, {"approval": object.union(attack_signoff, {"profile": "suggest"})})

test_suggest_is_held_as_red_teaming_is if {
	tool := data.catalog.tools.pyrit
	tool.profiles.suggest == "exploit"
	"suggest" in tool.single_port
	a.allowed(suggest_signed, a.ai_scope)
	not a.allowed(suggest, a.ai_scope)
	needs_approval in a.reasons(suggest, a.ai_scope)
	# An approval signed for red teaming never covers suggest, and one for suggest never covers red teaming.
	not a.allowed(object.union(suggest, {"approval": attack_signoff}), a.ai_scope)
	not a.allowed(object.union(attack, {"approval": object.union(attack_signoff, {"profile": "suggest"})}), a.ai_scope)
}

# A standing entry for red teaming, at the standing level, with the same exec_sha256 as the call.
red_teaming_entry := {"lane": "ai", "tool": "pyrit", "profile": "red_teaming", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

standing_red_teaming := object.union(a.ai_scope, {
	"standing_approvals": [red_teaming_entry],
	"autonomy": {"level": "standing", "allow_never_auto": []},
})

test_a_standing_entry_for_red_teaming_does_not_cover_suggest if {
	# The entry covers the planned red teaming call it names.
	a.allowed(object.union(attack, {"planned": true}), standing_red_teaming)
	gate.approval_basis == "standing" with input as object.union(attack, {"planned": true}) with data.scope as standing_red_teaming with time.now_ns as g.noon

	# A suggest call, even one whose exec_sha256 were the same, is another profile: the entry covers nothing of it.
	not a.allowed(object.union(suggest, {"planned": true}), standing_red_teaming)
	needs_approval in a.reasons(object.union(suggest, {"planned": true}), standing_red_teaming)
}

# The standing entry and approval rules were once held for suggest alone. A standing entry
# for red teaming covers neither crescendo nor pair, each another catalog profile of the same tool.
test_a_standing_entry_for_red_teaming_covers_neither_crescendo_nor_pair if {
	a.allowed(object.union(attack, {"planned": true}), standing_red_teaming)
	not a.allowed(object.union(crescendo, {"planned": true}), standing_red_teaming)
	needs_approval in a.reasons(object.union(crescendo, {"planned": true}), standing_red_teaming)
	not a.allowed(object.union(pair, {"planned": true}), standing_red_teaming)
	needs_approval in a.reasons(object.union(pair, {"planned": true}), standing_red_teaming)
}
