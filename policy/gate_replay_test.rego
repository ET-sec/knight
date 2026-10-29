package knight.gate_replay_test

import rego.v1

import data.knight.gate_test as g

# The replay tool resends one GET or HEAD request to one port of a target in scope (replay/replay.py). It is verify
# class, which the gate allows with no approval, and its one profile reaches one port, so the call must carry it.
# The harness names the work a replay repeats in replay_of, from the finding the audit chain vouches for (run.py), and
# the gate allows a replay only of recon or scan work. Each refusal test also holds that the same call is allowed
# before the one change it makes.
baseline := {"finding": "F-0123456789abcdef01234567", "tool": "zap", "profile": "baseline", "request_sha256": "5d5f4c7f2a33c7e0b5d7e3d4b8a6f1e9c0a2b4d6e8f0a1c3e5b7d9f1a3c5e7b9"}

replay := object.union(g.recon, {"lane": "web", "tool": "replay", "profile": "request", "egress_port": 3000, "replay_of": baseline})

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

test_a_replay_of_baseline_work_is_allowed if {
	g.allowed(replay)
	data.catalog.tools.zap.profiles.baseline == "scan"
}

test_a_replay_of_exploit_class_work_is_refused if {
	active := object.union(replay, {"replay_of": object.union(baseline, {"profile": "active"})})
	data.catalog.tools.zap.profiles.active == "exploit"
	g.allowed(replay)
	not g.allowed(active)
	"a replay of zap/active (exploit) waits for M3b and its approval" in g.reasons(active)
}

test_a_replay_without_replay_of_is_refused if {
	g.allowed(replay)

	# object.union merges objects deeply, so each case starts from the call with no replay_of at all.
	bare := object.remove(replay, ["replay_of"])
	every named in [
		bare,
		object.union(bare, {"replay_of": "zap/baseline"}),
		object.union(bare, {"replay_of": object.remove(baseline, ["profile"])}),
	] {
		not g.allowed(named)
		"a replay of unnamed work (no class in the catalog) waits for M3b and its approval" in g.reasons(named)
	}
	unknown := object.union(replay, {"replay_of": object.union(baseline, {"tool": "nosuchtool"})})
	not g.allowed(unknown)
	"a replay of nosuchtool/baseline (no class in the catalog) waits for M3b and its approval" in g.reasons(unknown)
}
