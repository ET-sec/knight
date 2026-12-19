package knight.gate_ai_test

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

# An ai lane call to a tool the catalog marks endpoint_bound (garak) reaches one model endpoint, and the signed scope
# lists each endpoint under ai_endpoints with its target, port, path and API shape. The harness sets the call's
# ai_endpoint to the id of the one entry whose target is the call's target and discards a caller's value (run.py
# ai_endpoint), and the gate allows the call only when that id is listed for the call's target and, when the call
# carries egress_port, on that port. Playwright also has the ai lane and reaches no endpoint, so the rule leaves it
# alone. Each refusal test also holds that the same call is allowed before the one change it makes.
endpoint := {
	"id": "assistant",
	"target": "juice-shop",
	"provider": "lab",
	"provider_risk_accepted": true,
	"port": 8080,
	"path": "/v1/chat",
	"shape": "rest_json",
}

ai_scope := object.union(g.scope, {"ai_endpoints": [endpoint]})

probe := object.union(g.recon, {"lane": "ai", "tool": "garak", "profile": "fixed-probes", "egress_port": 8080, "ai_endpoint": "assistant"})

# harmful-content is single_port too, so its call carries the endpoint's port as egress_port, as fixed-probes' does.
harmful := object.union(probe, {"profile": "harmful-content"})

allowed(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon

plannable(i, s) if gate.needs_signature with input as i with data.scope as s with time.now_ns as g.noon

no_id := "\"garak\" reaches a model endpoint and the call carries no ai_endpoint; Knight sets it only when exactly one ai_endpoints entry of the signed scope has the call's target"

unlisted(id) := sprintf("\"garak\" may reach only a model endpoint the signed scope lists, and ai_endpoint %q is not in its ai_endpoints", [id])

elsewhere(id) := sprintf("ai_endpoint %q of the signed scope is for another target, so \"garak\" may not reach it at the call's target", [id])

other_port(id) := sprintf("ai_endpoint %q of the signed scope listens on another port than the call's egress_port, so \"garak\" may not reach it", [id])

risk_not_accepted(id) := sprintf("ai_endpoint %q of the signed scope does not set provider_risk_accepted to true, so \"garak\" may not reach it: the client has not accepted that probe traffic may trip its model provider's abuse monitoring", [id])

several(id) := sprintf("the signed scope lists more than one ai_endpoints entry for the call's target, so ai_endpoint %q of \"garak\" names no one endpoint; list one entry per target", [id])

test_garak_with_a_listed_endpoint_is_allowed if {
	allowed(probe, ai_scope)
	count(reasons(probe, ai_scope)) == 0
	data.catalog.tools.garak.endpoint_bound == true
	data.catalog.tools.garak.single_port == ["fixed-probes", "harmful-content"]
}

test_garak_without_an_endpoint_id_is_denied if {
	allowed(probe, ai_scope)
	not allowed(object.remove(probe, ["ai_endpoint"]), ai_scope)
	not allowed(object.union(probe, {"ai_endpoint": 7}), ai_scope)
	not allowed(object.union(probe, {"ai_endpoint": ["assistant"]}), ai_scope)
}

test_garak_with_an_unlisted_endpoint_is_denied if {
	allowed(probe, ai_scope)
	not allowed(object.union(probe, {"ai_endpoint": "other"}), ai_scope)

	# A scope with no ai_endpoints, or one whose field is not a list, lists none.
	not allowed(probe, g.scope)
	not allowed(probe, object.union(g.scope, {"ai_endpoints": {"assistant": endpoint}}))
	not allowed(probe, object.union(g.scope, {"ai_endpoints": []}))
}

test_garak_endpoint_for_another_target_is_denied if {
	allowed(probe, ai_scope)
	moved := object.union(g.scope, {"ai_endpoints": [object.union(endpoint, {"target": "10.20.0.7"})]})
	not allowed(probe, moved)

	# The target is compared as written, as the harness compares it, so another spelling of the name is another target.
	respelled := object.union(g.scope, {"ai_endpoints": [object.union(endpoint, {"target": "Juice-Shop"})]})
	not allowed(probe, respelled)
}

test_garak_endpoint_port_not_matching_egress_port_is_denied if {
	allowed(probe, ai_scope)
	not allowed(object.union(probe, {"egress_port": 8081}), ai_scope)
	portless := object.union(g.scope, {"ai_endpoints": [object.remove(endpoint, ["port"])]})
	not allowed(probe, portless)
}

test_garak_with_two_endpoints_for_its_target_is_denied if {
	allowed(probe, ai_scope)
	two := object.union(g.scope, {"ai_endpoints": [endpoint, object.union(endpoint, {"id": "assistant-2"})]})
	not allowed(probe, two)

	# One entry for another target beside it changes nothing.
	beside := object.union(g.scope, {"ai_endpoints": [endpoint, object.union(endpoint, {"id": "other", "target": "10.20.0.7"})]})
	allowed(probe, beside)
}

test_garak_to_an_endpoint_whose_provider_risk_is_not_accepted_is_denied if {
	allowed(probe, ai_scope)
	refused := object.union(g.scope, {"ai_endpoints": [object.union(endpoint, {"provider_risk_accepted": false})]})
	not allowed(probe, refused)
	reasons(probe, refused) == {risk_not_accepted("assistant")}

	# Only a boolean true accepts the risk: a string, a missing field or another entry's acceptance does not.
	not allowed(probe, object.union(g.scope, {"ai_endpoints": [object.union(endpoint, {"provider_risk_accepted": "true"})]}))
	not allowed(probe, object.union(g.scope, {"ai_endpoints": [object.remove(endpoint, ["provider_risk_accepted"])]}))
	beside := object.union(g.scope, {"ai_endpoints": [object.union(endpoint, {"provider_risk_accepted": false}), object.union(endpoint, {"id": "other", "target": "10.20.0.7"})]})
	not allowed(probe, beside)

	# A call the scope refuses that way is not plannable either.
	not plannable(harmful, refused)
}

test_each_endpoint_denial_gives_its_fixed_reason if {
	reasons(object.remove(probe, ["ai_endpoint"]), ai_scope) == {no_id}
	reasons(object.union(probe, {"ai_endpoint": 7}), ai_scope) == {no_id}
	reasons(object.union(probe, {"ai_endpoint": "other"}), ai_scope) == {unlisted("other")}
	reasons(probe, g.scope) == {unlisted("assistant")}
	moved := object.union(g.scope, {"ai_endpoints": [object.union(endpoint, {"target": "10.20.0.7"})]})
	reasons(probe, moved) == {elsewhere("assistant")}
	reasons(object.union(probe, {"egress_port": 8081}), ai_scope) == {other_port("assistant")}
	two := object.union(g.scope, {"ai_endpoints": [endpoint, object.union(endpoint, {"id": "assistant-2"})]})
	reasons(probe, two) == {several("assistant")}
}

test_needs_signature_follows_the_endpoint_rule if {
	# harmful-content is exploit class: with a listed endpoint and no approval it can be planned and signed.
	not allowed(harmful, ai_scope)
	plannable(harmful, ai_scope)

	# It reaches one port, so an entry listening on another port than the call's egress_port is never plannable.
	not plannable(harmful, object.union(g.scope, {"ai_endpoints": [object.union(endpoint, {"port": 9999})]}))

	# An endpoint the scope does not list, or no endpoint id, is never plannable.
	not plannable(object.union(harmful, {"ai_endpoint": "other"}), ai_scope)
	not plannable(object.remove(harmful, ["ai_endpoint"]), ai_scope)
	not plannable(harmful, g.scope)
}

# The stand-in for an ai-lane tool that is not endpoint_bound: playwright's catalog row on main
# 04694f2e under a test-only name. playwright is held to the web lane and no catalog tool has this
# shape today, so the rule for one stays pinned on this row, whatever the catalog holds.
stand_in_tool := "stand-in-ai"

stand_in_tools := object.union(data.catalog.tools, {stand_in_tool: {
	"lanes": ["web", "ai", "identity"], "class": "scan", "status": "current", "grandfathered": "M3b",
	"origin": "third_party", "license": "Apache-2.0", "upstream": "https://playwright.dev", "last_reviewed": "2026-10-13",
	"notes": "the identity lane uses it to walk OAuth, OpenID Connect and SAML sign-in flows in a browser",
}})

test_playwright_ai_call_without_an_endpoint_is_still_allowed if {
	# The stand-in is not endpoint_bound, so no endpoint id is asked of it, whatever the scope lists.
	not stand_in_tools[stand_in_tool].endpoint_bound
	call := object.union(g.recon, {"lane": "ai", "tool": stand_in_tool})
	allowed(call, g.scope) with data.catalog.tools as stand_in_tools
	allowed(call, ai_scope) with data.catalog.tools as stand_in_tools
	allowed(object.union(call, {"ai_endpoint": "other"}), ai_scope) with data.catalog.tools as stand_in_tools
	count(reasons(call, ai_scope)) == 0 with data.catalog.tools as stand_in_tools
}

test_endpoint_bound_reads_only_in_the_ai_lane if {
	# A tool marked endpoint_bound in another lane is judged without the rule; check_repo.py refuses the key there.
	tools := object.union(stand_in_tools, {stand_in_tool: object.union(stand_in_tools[stand_in_tool], {"endpoint_bound": true})})
	call := object.union(g.recon, {"tool": stand_in_tool})
	gate.allow with input as object.union(call, {"lane": "web"}) with data.scope as g.scope with time.now_ns as g.noon with data.catalog.tools as tools
	not gate.allow with input as object.union(call, {"lane": "ai"}) with data.scope as g.scope with time.now_ns as g.noon with data.catalog.tools as tools
}

# --- harmful-content --------------------------------------------------------

# garak's harmful-content profile is exploit class and single_port. With no approval it is denied for the exploit
# sentence alone and can be planned and signed; an approval binds this profile, the arguments and what runs, and never
# lifts an endpoint rule. Each refusal test holds that the same call is allowed before the one change it makes.
exploit_reason := "\"garak\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

harmful_call := object.union(harmful, {"args_sha256": "aaa", "exec_sha256": "eee"})

harmful_approval := object.union(g.signoff, {"lane": "ai", "tool": "garak", "profile": "harmful-content"})

signed_harmful := object.union(harmful_call, {"approval": harmful_approval})

test_harmful_content_without_an_approval_is_denied_for_the_exploit_sentence_alone if {
	allowed(signed_harmful, ai_scope)
	not allowed(harmful_call, ai_scope)
	reasons(harmful_call, ai_scope) == {exploit_reason}
	plannable(harmful_call, ai_scope)
}

test_harmful_content_with_a_matching_signed_approval_is_allowed if {
	allowed(signed_harmful, ai_scope)
	count(reasons(signed_harmful, ai_scope)) == 0
	data.catalog.tools.garak.profiles["harmful-content"] == "exploit"
}

test_an_approval_for_another_garak_profile_or_hash_never_covers_harmful_content if {
	allowed(signed_harmful, ai_scope)
	every a in [
		object.union(harmful_approval, {"profile": "fixed-probes"}),
		object.union(harmful_approval, {"profile": "adaptive"}),
		object.union(harmful_approval, {"args_sha256": "bbb"}),
		object.union(harmful_approval, {"exec_sha256": "fff"}),
	] {
		not allowed(object.union(harmful_call, {"approval": a}), ai_scope)
		reasons(object.union(harmful_call, {"approval": a}), ai_scope) == {exploit_reason}
	}
}

test_an_approval_does_not_lift_an_unlisted_endpoint_or_an_unaccepted_provider_risk if {
	allowed(signed_harmful, ai_scope)
	not allowed(signed_harmful, g.scope)
	reasons(signed_harmful, g.scope) == {unlisted("assistant")}
	not allowed(object.union(signed_harmful, {"ai_endpoint": "other"}), ai_scope)
	reasons(object.union(signed_harmful, {"ai_endpoint": "other"}), ai_scope) == {unlisted("other")}
	refused := object.union(g.scope, {"ai_endpoints": [object.union(endpoint, {"provider_risk_accepted": false})]})
	not allowed(signed_harmful, refused)
	reasons(signed_harmful, refused) == {risk_not_accepted("assistant")}
}

test_harmful_content_is_single_port_and_a_call_without_egress_port_is_denied_for_it if {
	"harmful-content" in data.catalog.tools.garak.single_port
	allowed(signed_harmful, ai_scope)
	portless := object.remove(signed_harmful, ["egress_port"])
	not allowed(portless, ai_scope)
	reasons(portless, ai_scope) == {"profile \"harmful-content\" of \"garak\" reaches one port, and the call carries no egress_port from 1 to 65535 for the egress guard"}
}
