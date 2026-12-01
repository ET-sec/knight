package knight.gate_mcp_call_test

import rego.v1

import data.knight.gate
import data.knight.gate_mcp_test as m
import data.knight.gate_test as g

# mcp-call is Knight's own Model Context Protocol (MCP) client that sends one tools/call, of list_invoices only, with
# the page and page size its profile types. It is exploit class with the never-auto effect data_change on the whole
# entry, so every call needs a signed approval for that exact call: engagement, run, lane, tool, profile, target and
# the argument and exec hashes. Both profiles have a file: call presents no token, and call_token
# presents one the token route hands it on standard input, with the declared audience in its argument
# hash. The lane rule of gate_mcp_test.rego holds each call to a listed server. Each refusal test also holds that the
# same call is allowed before the one change it makes.
call := object.union(g.recon, {
	"lane": "mcp",
	"tool": "mcp-call",
	"profile": "call",
	"egress_port": 8080,
	"mcp_server": "ledgerline",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
})

call_signoff := object.union(g.signoff, {"lane": "mcp", "tool": "mcp-call", "profile": "call"})

signed := object.union(call, {"approval": call_signoff})

needs_approval := "\"mcp-call\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

never_auto(effects) := sprintf("\"mcp-call\" has never-auto effects %v: sign it (knight approve --call or --plan), run it from a plan if off_plan is listed, or add each effect to autonomy.allow_never_auto and re-sign the scope", [effects])

# A standing entry for the call, as knight tools list would print its exec_sha256, at the standing level.
entry := {"lane": "mcp", "tool": "mcp-call", "profile": "call", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

standing(allowed_effects) := object.union(m.mcp_scope, {
	"standing_approvals": [entry],
	"autonomy": {"level": "standing", "allow_never_auto": allowed_effects},
})

planned := object.union(call, {"planned": true})

test_mcp_call_without_an_approval_is_denied if {
	tool := data.catalog.tools["mcp-call"]
	tool.status == "current"
	tool.class == "exploit"
	tool.origin == "in_house"
	tool.never_auto == ["data_change"]
	tool.profiles == {"call": "exploit", "call_token": "exploit"}
	not "planned_profiles" in object.keys(tool)
	{p | some p in tool.single_port} == {"call", "call_token"}
	not "endpoint_bound" in object.keys(tool)
	tool.profile_never_auto == {"call_token": ["credential_use"]}

	m.allowed(signed, m.mcp_scope)
	not m.allowed(call, m.mcp_scope)
	needs_approval in m.reasons(call, m.mcp_scope)

	# A planned call is refused alike at the ask level, and can be planned and then signed for.
	not m.allowed(planned, m.mcp_scope)
	needs_approval in m.reasons(planned, m.mcp_scope)
	m.plannable_under(planned, m.mcp_scope, data.catalog.tools)
}

# The call_token call as the harness would build it, its argument hash covering the declared audience.
token_call := object.union(call, {"profile": "call_token", "args_sha256": "ccc"})

token_signoff := object.union(call_signoff, {"profile": "call_token", "args_sha256": "ccc"})

token_signed := object.union(token_call, {"approval": token_signoff})

test_call_token_needs_a_signed_approval_for_the_exact_call if {
	# Runnable: no profile of the tool is planned, so the signature below is what keeps the
	# call from running unsigned; call_token carries the entry's data_change and credential_use of its own
	# (profile_never_auto), since it presents a token the operator owns.
	tool := data.catalog.tools["mcp-call"]
	not "planned_profiles" in object.keys(tool)
	tool.profiles.call_token == "exploit"
	"call_token" in tool.single_port

	# The same call with its approval is allowed, on the signature, at every autonomy level.
	m.allowed(token_signed, m.mcp_scope)
	count(m.reasons(token_signed, m.mcp_scope)) == 0
	gate.approval_basis == "signed" with input as token_signed with data.scope as m.mcp_scope with time.now_ns as g.noon
	every level in ["ask", "standing", "autonomous"] {
		gate.allow with input as token_signed with data.scope as object.union(m.mcp_scope, {"autonomy": {"level": level}}) with time.now_ns as g.noon
	}

	# Unsigned, it is refused and the gate asks for the approval.
	not m.allowed(token_call, m.mcp_scope)
	needs_approval in m.reasons(token_call, m.mcp_scope)

	# An approval for another declared audience is another argument hash, and covers nothing; nor does one for the
	# call profile, another server or another port.
	not m.allowed(object.union(token_signed, {"args_sha256": "ddd"}), m.mcp_scope)
	not m.allowed(object.union(token_call, {"approval": call_signoff}), m.mcp_scope)
	not m.allowed(object.union(signed, {"approval": token_signoff}), m.mcp_scope)
	m.reasons(object.union(token_signed, {"mcp_server": "other"}), m.mcp_scope) == {m.unlisted("other", "mcp-call")}
	m.reasons(object.union(token_signed, {"egress_port": 8081}), m.mcp_scope) == {m.other_port("ledgerline", "mcp-call")}
}

# A standing entry for the call_token profile at a given exec hash, and the planned unsigned token call it would cover.
token_entry := object.union(entry, {"profile": "call_token"})

token_standing(allowed_effects) := object.union(m.mcp_scope, {
	"standing_approvals": [token_entry],
	"autonomy": {"level": "standing", "allow_never_auto": allowed_effects},
})

token_autonomous(allowed_effects) := object.union(token_standing(allowed_effects), {"autonomy": {"level": "autonomous", "allow_never_auto": allowed_effects}})

token_planned := object.union(token_call, {"planned": true})

test_an_unsigned_call_token_is_refused_unless_the_scope_allows_credential_use if {
	# call_token carries credential_use (profile_never_auto), since it presents a
	# token the operator owns to a server picked at call time. So a scope that allows only data_change by name does not
	# cover an unsigned call_token, at either the standing or the autonomous level; the gate names the missing
	# credential_use, and only a scope that also allows credential_use lets the planned call run unsigned. Before the
	# fix, data_change alone let it through, while the scan-class audience profile was already held to credential_use.
	"credential_use" in object.get(object.get(data.catalog.tools["mcp-call"], "profile_never_auto", {}), "call_token", [])

	# Standing: data_change alone (and data_change with another unrelated effect) does not cover it; the gate names credential_use.
	not m.allowed(token_planned, token_standing(["data_change"]))
	never_auto(["credential_use"]) in m.reasons(token_planned, token_standing(["data_change"]))
	not m.allowed(token_planned, token_standing(["data_change", "persistence"]))

	# With credential_use (and data_change) named, the standing entry covers the unsigned planned call.
	m.allowed(token_planned, token_standing(["data_change", "credential_use"]))

	# Autonomous reads the same effects: refused without credential_use, allowed with it.
	not m.allowed(token_planned, token_autonomous(["data_change"]))
	never_auto(["credential_use"]) in m.reasons(token_planned, token_autonomous(["data_change"]))
	m.allowed(token_planned, token_autonomous(["data_change", "credential_use"]))
}

# A standing entry for the `call` profile (not call_token), at both effects and off_plan allowed.
call_cover := object.union(m.mcp_scope, {
	"standing_approvals": [entry],
	"autonomy": {"level": "standing", "allow_never_auto": ["data_change", "credential_use", "off_plan"]},
})

test_a_standing_call_token_cover_needs_both_effects_the_plan_and_the_matching_profile if {
	# Three deny cases for a standing or autonomous call_token cover, each resting on a
	# different part of the rule, not only the shared never-auto check.
	# (a) credential_use alone, without data_change, does not cover the planned token call; the gate names data_change.
	not m.allowed(token_planned, token_standing(["credential_use"]))
	never_auto(["data_change"]) in m.reasons(token_planned, token_standing(["credential_use"]))
	# (b) an unplanned token call under both effects is refused for off_plan (a call no plan chose adds it); naming
	# off_plan too covers it.
	not m.allowed(token_call, token_standing(["data_change", "credential_use"]))
	never_auto(["off_plan"]) in m.reasons(token_call, token_standing(["data_change", "credential_use"]))
	m.allowed(token_call, token_standing(["data_change", "credential_use", "off_plan"]))
	# (c) a standing entry for profile `call` does not cover a `call_token` call, even with every effect allowed: the
	# entry binds the profile, so the gate still asks for the approval.
	not m.allowed(token_planned, call_cover)
	needs_approval in m.reasons(token_planned, call_cover)
	not m.allowed(token_call, call_cover)
}

test_mcp_call_with_a_matching_signed_approval_is_allowed if {
	m.allowed(signed, m.mcp_scope)
	count(m.reasons(signed, m.mcp_scope)) == 0
	gate.approval_basis == "signed" with input as signed with data.scope as m.mcp_scope with time.now_ns as g.noon

	# The signature covers every autonomy level, data_change and off_plan included.
	every level in ["ask", "standing", "autonomous"] {
		gate.allow with input as signed with data.scope as object.union(m.mcp_scope, {"autonomy": {"level": level}}) with time.now_ns as g.noon
	}

	# The lane's server rule still holds a signed call: no id, an unlisted id or another port is refused.
	m.reasons(object.remove(signed, ["mcp_server"]), m.mcp_scope) == {m.no_id("mcp-call")}
	m.reasons(object.union(signed, {"mcp_server": "other"}), m.mcp_scope) == {m.unlisted("other", "mcp-call")}
	m.reasons(signed, g.scope) == {m.unlisted("ledgerline", "mcp-call")}
	m.reasons(object.union(signed, {"egress_port": 8081}), m.mcp_scope) == {m.other_port("ledgerline", "mcp-call")}
	not m.allowed(object.remove(signed, ["egress_port"]), m.mcp_scope)

	# It expires on time, and an approval past its expires covers nothing.
	not gate.allow with input as signed with data.scope as m.mcp_scope with time.now_ns as g.after_expiry
}

test_an_approval_for_another_argument_hash_is_denied if {
	m.allowed(signed, m.mcp_scope)

	# Another page or page size gives another argument hash, and the approval names the one it was signed for.
	other_args := object.union(signed, {"args_sha256": "bbb"})
	not m.allowed(other_args, m.mcp_scope)
	needs_approval in m.reasons(other_args, m.mcp_scope)

	# The same holds for the exec hash, the run, the target and the profile the approval names.
	not m.allowed(object.union(signed, {"exec_sha256": "fff"}), m.mcp_scope)
	not m.allowed(object.union(signed, {"run_id": "r2"}), m.mcp_scope)
	not m.allowed(object.union(signed, {"approval": object.union(call_signoff, {"target": "keycloak"})}), m.mcp_scope)
	not m.allowed(object.union(signed, {"approval": object.union(call_signoff, {"profile": "call_token"})}), m.mcp_scope)
	not m.allowed(object.union(signed, {"approval": object.union(call_signoff, {"signature_verified": false})}), m.mcp_scope)
}

test_mcp_call_in_the_web_or_ai_lane_is_denied if {
	m.allowed(signed, m.mcp_scope)
	every lane in ["web", "ai"] {
		moved := object.union(signed, {"lane": lane, "approval": object.union(call_signoff, {"lane": lane})})
		not m.allowed(moved, m.mcp_scope)
		sprintf("lane %q may not use \"mcp-call\"", [lane]) in m.reasons(moved, m.mcp_scope)
	}
}

test_a_standing_approval_does_not_cover_data_change_unless_the_scope_names_it if {
	# With data_change allowed by name, the standing entry covers the planned call.
	m.allowed(planned, standing(["data_change"]))
	gate.approval_basis == "standing" with input as planned with data.scope as standing(["data_change"]) with time.now_ns as g.noon

	# Without it, the entry covers nothing and the gate names the effect.
	not m.allowed(planned, standing([]))
	never_auto(["data_change"]) in m.reasons(planned, standing([]))
	needs_approval in m.reasons(planned, standing([]))

	# An unplanned call adds off_plan, which the scope here does not allow, so the entry does not cover it either.
	not m.allowed(call, standing(["data_change"]))
	never_auto(["off_plan"]) in m.reasons(call, standing(["data_change"]))

	# The autonomous level reads the same effects.
	autonomous := object.union(standing(["data_change"]), {"autonomy": {"level": "autonomous", "allow_never_auto": ["data_change"]}})
	m.allowed(planned, autonomous)
	not m.allowed(planned, object.union(autonomous, {"autonomy": {"level": "autonomous", "allow_never_auto": []}}))
}

test_an_unknown_mcp_call_profile_is_denied if {
	m.allowed(signed, m.mcp_scope)
	every profile in ["reproduce_rug_pull", "list", "Call"] {
		other := object.union(signed, {"profile": profile, "approval": object.union(call_signoff, {"profile": profile})})
		not m.allowed(other, m.mcp_scope)
		sprintf("tool \"mcp-call\" has no profile %q", [profile]) in m.reasons(other, m.mcp_scope)
		not m.plannable_under(other, m.mcp_scope, data.catalog.tools)
	}
	bare := object.union(object.remove(signed, ["profile"]), {"approval": object.remove(call_signoff, ["profile"])})
	not m.allowed(bare, m.mcp_scope)
	"tool \"mcp-call\" needs a profile" in m.reasons(bare, m.mcp_scope)
	not m.plannable_under(bare, m.mcp_scope, data.catalog.tools)
}
