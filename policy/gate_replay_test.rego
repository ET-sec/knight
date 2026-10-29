package knight.gate_replay_test

import rego.v1

import data.knight.gate_test as g

# The replay tool resends one GET or HEAD request to one port of a target in scope (replay/replay.py). It is verify
# class, which the gate allows with no approval, and its one profile reaches one port, so the call must carry it.
# Each refusal test also holds that the same call is allowed before the one change it makes.
replay := object.union(g.recon, {"lane": "web", "tool": "replay", "profile": "request", "egress_port": 3000})

test_a_replay_runs_on_one_port_with_no_approval if {
	g.allowed(replay)
	g.scope.standing_approvals == []
	not replay.approval
	data.catalog.tools.replay.single_port == ["request"]
	data.catalog.tools.replay.profiles == {"request": "verify"}
}

test_a_replay_off_scope_is_refused if {
	off := object.union(replay, {"target": "dvwa"})
	g.allowed(replay)
	not g.allowed(off)
	"target \"dvwa\" is not in scope" in g.reasons(off)
}

test_a_replay_without_its_port_is_refused if {
	bare := object.remove(replay, ["egress_port"])
	g.allowed(replay)
	not g.allowed(bare)
	"profile \"request\" of \"replay\" reaches one port, and the call carries no egress_port from 1 to 65535 for the egress guard" in g.reasons(bare)
}

test_a_replay_stays_in_the_web_lane if {
	g.allowed(replay)
	every lane in ["ai", "capture", "cicd", "cloud-audit", "emulate", "identity", "infra", "mcp", "osint", "re", "scout"] {
		elsewhere := object.union(replay, {"lane": lane})
		not g.allowed(elsewhere)
		sprintf("lane %q may not use \"replay\"", [lane]) in g.reasons(elsewhere)
	}
}
