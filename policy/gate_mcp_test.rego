package knight.gate_mcp_test

import rego.v1

import data.knight.gate
import data.knight.gate_ai_test as ai_test
import data.knight.gate_test as g

# Every call in lane mcp reaches one Model Context Protocol (MCP) server, and the signed scope lists each server under
# mcp_servers with its target, scheme, port, path and transport. The harness sets the call's mcp_server to the id of
# the one entry whose target is the call's target and whose port is the call's egress_port, and discards a caller's
# value (profile.py mcp_server). The gate allows a lane mcp call only when that id is listed for the call's target and
# egress_port with transport streamable_http, whatever the tool and whatever its catalog keys. Each refusal test also
# holds that the same call is allowed before the one change it makes.
server := {
	"id": "ledgerline",
	"target": "juice-shop",
	"scheme": "http",
	"port": 8080,
	"path": "/mcp",
	"transport": "streamable_http",
}

mcp_scope := object.union(g.scope, {"mcp_servers": [server]})

inspect := object.union(g.recon, {"lane": "mcp", "tool": "mcp-scan", "profile": "inspect", "egress_port": 8080, "mcp_server": "ledgerline"})

allowed(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon

plannable_under(i, s, t) if gate.needs_signature with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

allowed_under(i, s, t) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

reasons_under(i, s, t) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

with_servers(entries) := object.union(g.scope, {"mcp_servers": entries})

no_id(tool) := sprintf("%q reaches an MCP server and the call carries no mcp_server; Knight sets it only when exactly one mcp_servers entry of the signed scope has the call's target and egress_port", [tool])

unlisted(id, tool) := sprintf("%q may reach only an MCP server the signed scope lists, and mcp_server %q is not in its mcp_servers", [tool, id])

elsewhere(id, tool) := sprintf("mcp_server %q of the signed scope is for another target, so %q may not reach it at the call's target", [id, tool])

other_port(id, tool) := sprintf("mcp_server %q of the signed scope listens on another port than the call's egress_port, so %q may not reach it", [id, tool])

several(id, tool) := sprintf("the signed scope lists more than one mcp_servers entry for the call's target and egress_port, so mcp_server %q of %q names no one server; list one entry per target and port", [id, tool])

not_streamable(id, tool) := sprintf("mcp_server %q of the signed scope does not use the transport streamable_http, so %q may not reach it: Knight reaches an MCP server over Streamable HTTP alone and never starts a stdio server", [id, tool])

# A second current tool in lane mcp, with the keys mcp-scan has and no other: the rule reads no catalog key to decide
# that it applies, so a tool added to the lane later is held to it with nothing to remember.
second_tool := object.union(data.catalog.tools, {"mcp-other": data.catalog.tools["mcp-scan"]})

test_mcp_scan_inspect_with_a_listed_server_is_allowed if {
	allowed(inspect, mcp_scope)
	count(reasons(inspect, mcp_scope)) == 0
	data.catalog.tools["mcp-scan"].profiles == {"inspect": "scan"}
	data.catalog.tools["mcp-scan"].single_port == ["inspect"]
	not "endpoint_bound" in object.keys(data.catalog.tools["mcp-scan"])
}

test_mcp_scan_without_an_id_with_an_unlisted_id_for_another_target_or_with_a_wrong_port_is_denied if {
	allowed(inspect, mcp_scope)

	# No id, or one that is not text.
	not allowed(object.remove(inspect, ["mcp_server"]), mcp_scope)
	not allowed(object.union(inspect, {"mcp_server": 7}), mcp_scope)
	not allowed(object.union(inspect, {"mcp_server": ["ledgerline"]}), mcp_scope)

	# An id the scope does not list, and a scope that lists none or whose field is not a list.
	not allowed(object.union(inspect, {"mcp_server": "other"}), mcp_scope)
	not allowed(inspect, g.scope)
	not allowed(inspect, with_servers([]))
	not allowed(inspect, object.union(g.scope, {"mcp_servers": {"ledgerline": server}}))

	# The entry is for another target; the target is compared as written, as the harness compares it.
	not allowed(inspect, with_servers([object.union(server, {"target": "10.20.0.7"})]))
	not allowed(inspect, with_servers([object.union(server, {"target": "Juice-Shop"})]))

	# The entry listens on another port than the call's egress_port, or names no port.
	not allowed(object.union(inspect, {"egress_port": 8081}), mcp_scope)
	not allowed(inspect, with_servers([object.union(server, {"port": 8081})]))
	not allowed(inspect, with_servers([object.remove(server, ["port"])]))
}

test_two_entries_for_one_target_are_denied if {
	allowed(inspect, mcp_scope)
	two := with_servers([server, object.union(server, {"id": "ledgerline-2"})])
	not allowed(inspect, two)
	not allowed(object.union(inspect, {"mcp_server": "ledgerline-2"}), two)

	# Two entries with one id for the same target and port are two entries too.
	not allowed(inspect, with_servers([server, server]))

	# An entry for another target, or for another port of the same target, beside it changes nothing.
	allowed(inspect, with_servers([server, object.union(server, {"id": "other", "target": "10.20.0.7"})]))
	allowed(inspect, with_servers([server, object.union(server, {"id": "other", "port": 9090})]))
}

test_a_stdio_shaped_entry_is_denied_at_the_gate if {
	allowed(inspect, mcp_scope)

	# The schema refuses each of these entries; one that reached the gate anyway is refused there too.
	stdio := object.union(object.remove(server, ["port", "path", "scheme"]), {"transport": "stdio", "command": "python3", "args": ["-m", "server"], "env": {}})
	not allowed(inspect, with_servers([stdio]))
	not allowed(inspect, with_servers([object.union(server, {"transport": "stdio"})]))
	not allowed(inspect, with_servers([object.union(server, {"transport": "sse"})]))
	not allowed(inspect, with_servers([object.remove(server, ["transport"])]))
	reasons(inspect, with_servers([object.union(server, {"transport": "stdio", "command": "python3"})])) == {not_streamable("ledgerline", "mcp-scan")}
}

test_each_mcp_denial_gives_its_fixed_reason if {
	count(reasons(inspect, mcp_scope)) == 0
	reasons(object.remove(inspect, ["mcp_server"]), mcp_scope) == {no_id("mcp-scan")}
	reasons(object.union(inspect, {"mcp_server": 7}), mcp_scope) == {no_id("mcp-scan")}
	reasons(object.union(inspect, {"mcp_server": "other"}), mcp_scope) == {unlisted("other", "mcp-scan")}
	reasons(inspect, g.scope) == {unlisted("ledgerline", "mcp-scan")}
	reasons(inspect, with_servers([object.union(server, {"target": "10.20.0.7"})])) == {elsewhere("ledgerline", "mcp-scan")}
	reasons(object.union(inspect, {"egress_port": 8081}), mcp_scope) == {other_port("ledgerline", "mcp-scan")}
	reasons(inspect, with_servers([server, object.union(server, {"id": "ledgerline-2"})])) == {several("ledgerline", "mcp-scan")}
	reasons(inspect, with_servers([object.union(server, {"transport": "stdio"})])) == {not_streamable("ledgerline", "mcp-scan")}
}

test_mcp_scan_with_the_analysis_profile_or_no_profile_is_denied if {
	allowed(inspect, mcp_scope)

	# Only inspect is classed, so the analysis mode, any other profile and no profile have no class.
	not allowed(object.union(inspect, {"profile": "analyze"}), mcp_scope)
	not allowed(object.union(inspect, {"profile": "scan"}), mcp_scope)
	not allowed(object.remove(inspect, ["profile"]), mcp_scope)
	not allowed(object.remove(inspect, ["profile", "egress_port"]), mcp_scope)
	"tool \"mcp-scan\" has no profile \"analyze\"" in reasons(object.union(inspect, {"profile": "analyze"}), mcp_scope)
	"tool \"mcp-scan\" needs a profile" in reasons(object.remove(inspect, ["profile", "egress_port"]), mcp_scope)

	# None of them can be planned and signed for either.
	not plannable_under(object.union(inspect, {"profile": "analyze"}), mcp_scope, data.catalog.tools)
	not plannable_under(object.remove(inspect, ["profile", "egress_port"]), mcp_scope, data.catalog.tools)
}

test_a_second_mcp_lane_tool_with_no_catalog_key_is_denied_without_a_listed_server if {
	call := object.union(inspect, {"tool": "mcp-other"})
	allowed_under(call, mcp_scope, second_tool)
	not allowed_under(object.remove(call, ["mcp_server"]), mcp_scope, second_tool)
	reasons_under(object.remove(call, ["mcp_server"]), mcp_scope, second_tool) == {no_id("mcp-other")}
	not allowed_under(call, g.scope, second_tool)
	reasons_under(call, g.scope, second_tool) == {unlisted("ledgerline", "mcp-other")}
	not allowed_under(object.union(call, {"egress_port": 8081}), mcp_scope, second_tool)
}

test_mcp_scan_is_denied_without_a_server_whatever_its_catalog_keys if {
	bare := object.remove(inspect, ["mcp_server"])
	every keys in [{"endpoint_bound": true}, {"endpoint_bound": false}, {"isolation_min": "runc"}, {"class": "recon"}] {
		tools := object.union(data.catalog.tools, {"mcp-scan": object.union(data.catalog.tools["mcp-scan"], keys)})
		allowed_under(inspect, mcp_scope, tools)
		not allowed_under(bare, mcp_scope, tools)
		not allowed_under(inspect, g.scope, tools)
	}

	# Without the grandfathered key, as from 4.4, nothing changes either.
	ungrandfathered := object.union(data.catalog.tools, {"mcp-scan": object.remove(data.catalog.tools["mcp-scan"], ["grandfathered"])})
	allowed_under(inspect, mcp_scope, ungrandfathered)
	not allowed_under(bare, mcp_scope, ungrandfathered)
}

test_two_servers_on_two_ports_of_one_host_each_resolve_by_port if {
	a := object.union(server, {"id": "ledger-a", "port": 8080})
	b := object.union(server, {"id": "ledger-b", "port": 9090, "path": "/b"})
	both := with_servers([a, b])
	to_a := object.union(inspect, {"egress_port": 8080, "mcp_server": "ledger-a"})
	to_b := object.union(inspect, {"egress_port": 9090, "mcp_server": "ledger-b"})
	allowed(to_a, both)
	allowed(to_b, both)

	# Each id holds only on its own port.
	not allowed(object.union(to_a, {"mcp_server": "ledger-b"}), both)
	reasons(object.union(to_a, {"mcp_server": "ledger-b"}), both) == {other_port("ledger-b", "mcp-scan")}
	not allowed(object.union(to_b, {"mcp_server": "ledger-a"}), both)

	# A third port of the same host has no entry.
	not allowed(object.union(to_a, {"egress_port": 7070}), both)
	not allowed(object.union(to_b, {"egress_port": 7070}), both)
}

test_an_ai_lane_call_is_unchanged_by_the_mcp_rule if {
	# garak's call is judged by its own rule alone: an mcp_servers list beside it, or an mcp_server on the call, changes nothing.
	endpoint := {"id": "assistant", "target": "juice-shop", "provider": "lab", "provider_risk_accepted": true, "port": 8080, "path": "/v1/chat", "shape": "rest_json"}
	probe := object.union(g.recon, {"lane": "ai", "tool": "garak", "profile": "fixed-probes", "egress_port": 8080, "ai_endpoint": "assistant"})
	ai_scope := object.union(g.scope, {"ai_endpoints": [endpoint]})
	allowed(probe, ai_scope)
	allowed(probe, object.union(ai_scope, {"mcp_servers": [server]}))
	allowed(object.union(probe, {"mcp_server": "other"}), ai_scope)
	count(reasons(probe, object.union(ai_scope, {"mcp_servers": [server]}))) == 0

	# An ai-lane call of a tool that is not endpoint_bound (the stand-in of gate_ai_test, for playwright's ai
	# lane, which it no longer has) and nmap's scout call carry no server and need none.
	stand_in := object.union(g.recon, {"lane": "ai", "tool": ai_test.stand_in_tool})
	allowed(stand_in, g.scope) with data.catalog.tools as ai_test.stand_in_tools
	allowed(stand_in, mcp_scope) with data.catalog.tools as ai_test.stand_in_tools
	allowed(g.recon, mcp_scope)
	allowed(object.union(g.recon, {"mcp_server": "ledgerline"}), g.scope)
}

test_mcp_scan_in_lane_ai_is_denied if {
	allowed(inspect, mcp_scope)
	moved := object.union(inspect, {"lane": "ai"})
	not allowed(moved, mcp_scope)
	"lane \"ai\" may not use \"mcp-scan\"" in reasons(moved, mcp_scope)
}

test_needs_signature_follows_the_mcp_server_rule if {
	# A scan class call is allowed outright, so it never needs a signature; one the rule refuses is not plannable either.
	allowed(inspect, mcp_scope)
	not plannable_under(inspect, mcp_scope, data.catalog.tools)
	not plannable_under(object.remove(inspect, ["mcp_server"]), mcp_scope, data.catalog.tools)
	not plannable_under(inspect, g.scope, data.catalog.tools)
	exploit := object.union(data.catalog.tools, {"mcp-scan": object.union(data.catalog.tools["mcp-scan"], {"profiles": {"inspect": "exploit"}})})
	plannable_under(inspect, mcp_scope, exploit)
	not plannable_under(object.remove(inspect, ["mcp_server"]), mcp_scope, exploit)
	not plannable_under(inspect, g.scope, exploit)
	not plannable_under(object.union(inspect, {"egress_port": 8081}), mcp_scope, exploit)
}

# The several reason names the call's mcp_server, so it applies only to a call that carries one as text: a call with
# none, or with one of another type, beside two entries for its target and port gets the no id reason alone.
test_a_call_with_no_text_id_beside_two_entries_gets_the_no_id_reason_alone if {
	two := with_servers([server, object.union(server, {"id": "ledgerline-2"})])
	reasons(inspect, two) == {several("ledgerline", "mcp-scan")}
	reasons(object.remove(inspect, ["mcp_server"]), two) == {no_id("mcp-scan")}
	reasons(object.union(inspect, {"mcp_server": 7}), two) == {no_id("mcp-scan")}
	reasons(object.union(inspect, {"mcp_server": ["ledgerline"]}), two) == {no_id("mcp-scan")}
}
