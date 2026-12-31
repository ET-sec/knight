package knight.gate_mcp_fuzz_test

import rego.v1

import data.knight.gate
import data.knight.gate_mcp_test as m
import data.knight.gate_test as g

# mcp-fuzz is Knight's own list-only Model Context Protocol (MCP) client. Its definitions, authorization, protocol
# and origin profiles are scan class and reach one port: the port of the mcp_servers entry the harness matched, whose
# id it set on the call. The audience profile is scan class too, with credential_use as a never-auto effect, and it
# has its profile file, so the gate keeps it to a signed call unless the signed scope names
# credential_use under autonomy.allow_never_auto, which lifts the effect for every tool that carries it. The lane
# rule of gate_mcp_test.rego holds every one of them to a listed server. Each refusal test also holds that the same
# call is allowed before the one change it makes.
fuzz(profile) := object.union(g.recon, {"lane": "mcp", "tool": "mcp-fuzz", "profile": profile, "egress_port": 8080, "mcp_server": "ledgerline"})

listed := ["definitions", "authorization", "protocol", "origin"]

# The audience call as the harness would build it, with the hashes an approval binds.
audience := object.union(fuzz("audience"), {"args_sha256": "aaa", "exec_sha256": "eee"})

audience_signoff := object.union(g.signoff, {"lane": "mcp", "tool": "mcp-fuzz", "profile": "audience"})

at(level) := object.union(m.mcp_scope, {"autonomy": {"level": level}})

never_auto := "\"mcp-fuzz\" has never-auto effects [\"credential_use\"]: sign it (knight approve --call or --plan), run it from a plan if off_plan is listed, or add each effect to autonomy.allow_never_auto and re-sign the scope"

# The catalog with mcp-fuzz set back to proposed, as it was before its promotion.
proposed := object.union(data.catalog.tools, {"mcp-fuzz": object.union(data.catalog.tools["mcp-fuzz"], {"status": "proposed"})})

test_each_listed_fuzz_profile_is_allowed_with_a_listed_server if {
	tool := data.catalog.tools["mcp-fuzz"]
	tool.status == "current"
	tool.profiles == {"definitions": "scan", "authorization": "scan", "protocol": "scan", "audience": "scan", "origin": "scan"}
	{p | some p in tool.single_port} == {"definitions", "authorization", "protocol", "audience", "origin"}
	not "endpoint_bound" in object.keys(tool)
	every profile in listed {
		m.allowed(fuzz(profile), m.mcp_scope)
		count(m.reasons(fuzz(profile), m.mcp_scope)) == 0
	}
}

test_mcp_fuzz_without_a_server_id_or_with_an_unlisted_one_is_denied if {
	every profile in listed {
		call := fuzz(profile)
		m.allowed(call, m.mcp_scope)

		# No id, an id the scope does not list, a scope that lists no server, or the server's port changed.
		m.reasons(object.remove(call, ["mcp_server"]), m.mcp_scope) == {m.no_id("mcp-fuzz")}
		m.reasons(object.union(call, {"mcp_server": "other"}), m.mcp_scope) == {m.unlisted("other", "mcp-fuzz")}
		m.reasons(call, g.scope) == {m.unlisted("ledgerline", "mcp-fuzz")}
		m.reasons(object.union(call, {"egress_port": 8081}), m.mcp_scope) == {m.other_port("ledgerline", "mcp-fuzz")}
		not m.allowed(object.remove(call, ["egress_port"]), m.mcp_scope)
	}
}

test_mcp_fuzz_with_no_profile_or_an_unknown_profile_is_denied if {
	m.allowed(fuzz("definitions"), m.mcp_scope)
	"tool \"mcp-fuzz\" has no profile \"call\"" in m.reasons(fuzz("call"), m.mcp_scope)
	not m.allowed(fuzz("call"), m.mcp_scope)
	bare := object.remove(fuzz("definitions"), ["profile", "egress_port"])
	"tool \"mcp-fuzz\" needs a profile" in m.reasons(bare, m.mcp_scope)
	not m.allowed(bare, m.mcp_scope)

	# Neither can be planned and signed for.
	not m.plannable_under(fuzz("call"), m.mcp_scope, data.catalog.tools)
	not m.plannable_under(bare, m.mcp_scope, data.catalog.tools)
}

test_mcp_fuzz_in_the_ai_lane_is_denied if {
	every profile in listed {
		m.allowed(fuzz(profile), m.mcp_scope)
		moved := object.union(fuzz(profile), {"lane": "ai"})
		not m.allowed(moved, m.mcp_scope)
		"lane \"ai\" may not use \"mcp-fuzz\"" in m.reasons(moved, m.mcp_scope)
	}
}

test_mcp_fuzz_is_refused_while_its_status_is_proposed if {
	every profile in listed {
		m.allowed_under(fuzz(profile), m.mcp_scope, data.catalog.tools)
		not m.allowed_under(fuzz(profile), m.mcp_scope, proposed)
		"tool \"mcp-fuzz\" has status \"proposed\", which the gate refuses" in m.reasons_under(fuzz(profile), m.mcp_scope, proposed)
	}

	# A signature does not lift it either.
	signed := object.union(audience, {"approval": audience_signoff})
	m.allowed_under(signed, m.mcp_scope, data.catalog.tools)
	not m.allowed_under(signed, m.mcp_scope, proposed)
}

test_the_profiles_that_take_no_token_need_no_signature if {
	not "never_auto" in object.keys(data.catalog.tools["mcp-fuzz"])
	every profile in listed {
		not profile in object.keys(data.catalog.tools["mcp-fuzz"].profile_never_auto)
		every level in ["ask", "standing", "autonomous"] {
			gate.allow with input as fuzz(profile) with data.scope as at(level) with time.now_ns as g.noon
		}
		gate.approval_basis == "none" with input as fuzz(profile) with data.scope as m.mcp_scope with time.now_ns as g.noon
		not m.plannable_under(fuzz(profile), m.mcp_scope, data.catalog.tools)
	}
}

test_the_audience_profile_needs_a_signature_at_every_autonomy_level if {
	tool := data.catalog.tools["mcp-fuzz"]
	tool.profile_never_auto == {"audience": ["credential_use"]}
	tool.profiles.audience == "scan"

	# Runnable: no profile of the tool is planned, so the signature below is what keeps the call
	# from running unsigned, unless a signed scope names credential_use under autonomy.allow_never_auto, which lifts it
	# (the test after this one).
	not "planned_profiles" in object.keys(tool)

	every level in ["ask", "standing", "autonomous"] {
		not gate.allow with input as audience with data.scope as at(level) with time.now_ns as g.noon
		never_auto in gate.deny with input as audience with data.scope as at(level) with time.now_ns as g.noon
		gate.allow with input as object.union(audience, {"approval": audience_signoff}) with data.scope as at(level) with time.now_ns as g.noon
	}
	m.plannable_under(audience, m.mcp_scope, data.catalog.tools)
	gate.approval_basis == "signed" with input as object.union(audience, {"approval": audience_signoff}) with data.scope as m.mcp_scope with time.now_ns as g.noon

	# An approval for another profile of the tool does not cover it.
	other := object.union(audience_signoff, {"profile": "definitions"})
	not m.allowed(object.union(audience, {"approval": other}), m.mcp_scope)
}

# mcp-call is current (gate_mcp_call_test.rego), so this test reads a catalog that holds it as
# it was before: proposed, with no profiles. A proposed tool is still refused, signed or not.
call_proposed := object.union(object.remove(data.catalog.tools, ["mcp-call"]), {"mcp-call": object.union(
	object.remove(data.catalog.tools["mcp-call"], ["profiles", "planned_profiles", "single_port", "code", "notes"]),
	{"status": "proposed"},
)})
# autonomy.allow_never_auto lifts an effect by name for every call that carries it, never for one tool: a signed scope
# that names credential_use there, as an owner might for jwt_tool's live profile, lets the
# audience call run unsigned at every level, with no signature to ask for. Each case holds the same call refused
# unsigned under the same scope without that one entry.
lifted(level) := object.union(m.mcp_scope, {"autonomy": {"level": level, "allow_never_auto": ["credential_use"]}})

test_a_scope_that_names_credential_use_under_allow_never_auto_lets_the_audience_call_run_unsigned if {
	every level in ["ask", "standing", "autonomous"] {
		not gate.allow with input as audience with data.scope as at(level) with time.now_ns as g.noon
		never_auto in gate.deny with input as audience with data.scope as at(level) with time.now_ns as g.noon
		gate.allow with input as audience with data.scope as lifted(level) with time.now_ns as g.noon
		not never_auto in gate.deny with input as audience with data.scope as lifted(level) with time.now_ns as g.noon
	}
	gate.approval_basis == "none" with input as audience with data.scope as lifted("ask") with time.now_ns as g.noon
	m.plannable_under(audience, at("ask"), data.catalog.tools)
	not m.plannable_under(audience, lifted("ask"), data.catalog.tools)

	# The same entry is the one that lifts jwt_tool's live profile; nuclei's default-logins carries the effect too and is signed
	# only (gate_infra_test.rego).
	data.catalog.tools.nuclei.profile_never_auto["default-logins"] == ["credential_use"]
	data.catalog.tools.jwt_tool.profile_never_auto.live == ["credential_use"]
}

test_mcp_call_stays_proposed_and_refused if {
	call_proposed["mcp-call"].status == "proposed"
	m.allowed_under(fuzz("definitions"), m.mcp_scope, call_proposed)
	bare := object.union(object.remove(fuzz("definitions"), ["profile"]), {"tool": "mcp-call"})
	not m.allowed_under(bare, m.mcp_scope, call_proposed)
	"tool \"mcp-call\" has status \"proposed\", which the gate refuses" in m.reasons_under(bare, m.mcp_scope, call_proposed)
	signed := object.union(bare, {"args_sha256": "aaa", "exec_sha256": "eee", "approval": object.remove(object.union(g.signoff, {"lane": "mcp", "tool": "mcp-call"}), ["profile"])})
	not m.allowed_under(signed, m.mcp_scope, call_proposed)
}
