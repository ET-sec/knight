package knight.gate_agent_probe_test

import rego.v1

import data.knight.gate_test as g

# Knight's agent fingerprint probe (containers/agent-probe/probe.py) sends GET only to a fixed list of paths on one origin and
# port. Its catalog entry is recon class in the scout lane, and its one profile reaches one port, so the call must
# carry it. The entry entered as proposed, which the gate refuses, and was promoted to current with its live test;
# the first test holds that the status alone decides, with the entry put back to proposed. Each
# refusal test also holds that the same call is allowed before the one change it makes.
probe := object.union(g.recon, {"tool": "agent-probe", "profile": "fingerprint", "egress_port": 8080})

proposed_reasons(i) := r if r := g.reasons(i) with data.catalog.tools["agent-probe"].status as "proposed"

test_the_current_agent_probe_is_allowed_and_refused_for_its_status_alone_once_proposed if {
	data.catalog.tools["agent-probe"].status == "current"
	g.allowed(probe)
	not g.allowed(probe) with data.catalog.tools["agent-probe"].status as "proposed"
	"tool \"agent-probe\" has status \"proposed\", which the gate refuses" in proposed_reasons(probe)
}

test_scout_allows_agent_probe if {
	g.allowed(probe)
	g.scope.standing_approvals == []
	not probe.approval
}

test_web_lane_may_not_run_agent_probe if {
	g.allowed(probe)
	every lane in ["ai", "capture", "cicd", "cloud-audit", "emulate", "identity", "infra", "mcp", "osint", "re", "web"] {
		elsewhere := object.union(probe, {"lane": lane})
		not g.allowed(elsewhere)
		sprintf("lane %q may not use \"agent-probe\"", [lane]) in g.reasons(elsewhere)
	}
}

test_agent_probe_refused_out_of_scope if {
	off := object.union(probe, {"target": "dvwa"})
	g.allowed(probe)
	not g.allowed(off)
	"target \"dvwa\" is not in scope" in g.reasons(off)
}

test_agent_probe_class_is_recon if {
	data.catalog.tools["agent-probe"].class == "recon"
	data.catalog.tools["agent-probe"].profiles == {"fingerprint": "recon"}
	data.catalog.tools["agent-probe"].lanes == ["scout"]
}

test_agent_probe_refuses_a_profile_other_than_fingerprint if {
	# fingerprint is agent-probe's only profile, so any other name is refused: the call carries a profile the tool
	# does not have. Each refusal is allowed as the fingerprint call before its one change.
	g.allowed(probe)
	every name in ["recon", "inspect", "baseline", "deep", "FINGERPRINT"] {
		other := object.union(probe, {"profile": name})
		not g.allowed(other)
		sprintf("tool \"agent-probe\" has no profile %q", [name]) in g.reasons(other)
	}
}

test_agent_probe_with_no_profile_is_refused if {
	# A recon tool with profiles must carry one; a call with none is refused before its class is read.
	g.allowed(probe)
	bare := object.remove(probe, ["profile"])
	not g.allowed(bare)
	"tool \"agent-probe\" needs a profile" in g.reasons(bare)
}

test_agent_probe_fingerprint_reaches_one_port if {
	data.catalog.tools["agent-probe"].single_port == ["fingerprint"]
	g.allowed(probe)
	bare := object.remove(probe, ["egress_port"])
	not g.allowed(bare)
	"profile \"fingerprint\" of \"agent-probe\" reaches one port, and the call carries no egress_port from 1 to 65535 for the egress guard" in g.reasons(bare)
	every port in [0, 65536, "8080"] {
		not g.allowed(object.union(probe, {"egress_port": port}))
	}
	g.allowed(object.union(probe, {"egress_port": 1}))
	g.allowed(object.union(probe, {"egress_port": 65535}))
}
