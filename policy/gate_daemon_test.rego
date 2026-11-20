package knight.gate_daemon_test

import rego.v1

import data.knight.gate
import data.knight.gate_osint_test as o
import data.knight.gate_test as g

# The harness names the daemon a call runs on in `daemon`: at the first ask the one the signed scope plans for the
# call's lane (daemons.planned_role), at the second the one the call's identity names by socket (daemons.role). Web
# exploit class work, and every web call of an engagement whose scope names knight-net as its web daemon, runs only
# on knight-net (decision 0020, as amended); no other lane runs there. Each refusal is Knight's own configuration,
# never a target's, so it is run-wide. Each refusal test also holds that the same call is allowed on the daemon the
# rule wants.

active := object.union(g.zap, {"profile": "active", "args_sha256": "aaa", "exec_sha256": "eee"})

active_signoff := object.union(g.signoff, {"lane": "web", "tool": "zap", "profile": "active"})

signed_active := object.union(active, {"approval": active_signoff})

baseline := object.union(g.zap, {"profile": "baseline", "egress_port": 3000})

net_scope := object.union(g.scope, {"web_daemon": "knight-net"})

on(call, daemon) := object.union(call, {"daemon": daemon})

exploit_reason(daemon) := sprintf("zap/active is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon %s", [daemon])

scope_reason(daemon) := sprintf("the scope names knight-net as the web daemon of engagement lab-001, and the harness reports daemon %s", [daemon])

run_wide(i, s) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon

needs_signature(i) if gate.needs_signature with input as i with data.scope as g.scope with time.now_ns as g.noon

test_web_exploit_on_lanes_is_refused_with_its_reason if {
	data.catalog.tools.zap.profiles.active == "exploit"
	g.allowed(on(signed_active, "knight-net"))
	every daemon in ["lanes", "knight-re"] {
		not g.allowed(on(signed_active, daemon))
		g.reasons(on(signed_active, daemon)) == {exploit_reason(daemon)}
	}

	# Unsigned, the call is one a signature would let through only on knight-net.
	needs_signature(on(active, "knight-net"))
	not needs_signature(on(active, "lanes"))
}

test_web_exploit_with_no_daemon_is_refused if {
	g.allowed(on(signed_active, "knight-net"))
	not g.allowed(signed_active)
	g.reasons(signed_active) == {exploit_reason("unnamed")}
}

test_signed_web_exploit_on_knight_net_is_allowed if {
	g.allowed(on(signed_active, "knight-net"))
	count(g.reasons(on(signed_active, "knight-net"))) == 0
	g.allowed_with(on(signed_active, "knight-net"), net_scope)
	count(g.reasons_with(on(signed_active, "knight-net"), net_scope)) == 0
	gate.approval_basis == "signed" with input as on(signed_active, "knight-net") with data.scope as g.scope with time.now_ns as g.noon
}

test_a_knight_net_scope_refuses_a_baseline_on_lanes if {
	g.allowed(on(baseline, "lanes"))
	g.allowed_with(on(baseline, "knight-net"), net_scope)
	count(g.reasons_with(on(baseline, "knight-net"), net_scope)) == 0
	every daemon in ["lanes", "knight-re"] {
		not g.allowed_with(on(baseline, daemon), net_scope)
		g.reasons_with(on(baseline, daemon), net_scope) == {scope_reason(daemon)}
	}
	not g.allowed_with(baseline, net_scope)
	g.reasons_with(baseline, net_scope) == {scope_reason("unnamed")}

	# Exploit work under such a scope names both rules it fails.
	g.reasons_with(on(signed_active, "lanes"), net_scope) == {exploit_reason("lanes"), scope_reason("lanes")}
}

test_a_scout_call_on_knight_net_is_refused if {
	g.allowed(on(g.recon, "lanes"))
	every s in [g.scope, net_scope] {
		g.allowed_with(on(g.recon, "lanes"), s)
		not g.allowed_with(on(g.recon, "knight-net"), s)
		g.reasons_with(on(g.recon, "knight-net"), s) == {"lane scout never runs on knight-net, which runs web work only"}
	}
	infra := on(object.union(g.exploit, {"approval": g.signoff}), "knight-net")
	g.allowed(on(object.union(g.exploit, {"approval": g.signoff}), "lanes"))
	not g.allowed(infra)
	g.reasons(infra) == {"lane infra never runs on knight-net, which runs web work only"}
}

test_an_unknown_daemon_is_refused if {
	g.allowed(on(g.recon, "lanes"))
	g.allowed(on(baseline, "lanes"))
	every daemon in ["docker-desktop", "", "Lanes"] {
		not g.allowed(on(g.recon, daemon))
		g.reasons(on(g.recon, daemon)) == {sprintf("daemon %s is not one of lanes, knight-net and knight-re", [daemon])}
		not g.allowed(on(baseline, daemon))
	}
	every daemon in [7, null, true, ["lanes"], {"name": "lanes"}] {
		not g.allowed(on(g.recon, daemon))
		g.reasons(on(g.recon, daemon)) == {sprintf("daemon %v is not one of lanes, knight-net and knight-re", [daemon])}
	}
}

test_every_daemon_refusal_is_run_wide if {
	not run_wide(on(signed_active, "knight-net"), g.scope)
	not run_wide(on(baseline, "knight-net"), net_scope)
	not run_wide(on(g.recon, "lanes"), g.scope)
	run_wide(on(signed_active, "lanes"), g.scope)
	run_wide(signed_active, g.scope)
	run_wide(on(baseline, "lanes"), net_scope)
	run_wide(baseline, net_scope)
	run_wide(on(g.recon, "knight-net"), g.scope)
	run_wide(on(g.recon, "docker-desktop"), g.scope)
	run_wide(on(g.recon, 7), g.scope)
}

test_a_baseline_under_a_lanes_scope_needs_no_daemon if {
	not "web_daemon" in object.keys(g.scope)
	every call in [baseline, on(baseline, "lanes"), on(baseline, "knight-net"), on(baseline, "knight-re")] {
		g.allowed(call)
		count(g.reasons(call)) == 0
		not run_wide(call, g.scope)
	}
	g.allowed_with(baseline, object.union(g.scope, {"web_daemon": "lanes"}))
}

# The unknown-daemon refusal fires only when the field is present, so an OSINT ask,
# which names no daemon, and a scan ask naming the planned lanes role read as they did before the daemon rule.
test_an_osint_ask_with_no_daemon_is_unaffected if {
	not "daemon" in object.keys(o.ct)
	o.A(o.ct)
	count(o.D(o.ct)) == 0
	not run_wide(o.ct, o.scope)
	o.A_with(o.ct, object.union(o.scope, {"web_daemon": "knight-net"}))
}

test_a_scan_ask_with_the_planned_lanes_role_is_unaffected if {
	scan := on(g.recon, "lanes")
	g.allowed(g.recon)
	g.allowed(scan)
	g.reasons(scan) == g.reasons(g.recon)
	count(g.reasons(scan)) == 0
	not run_wide(scan, g.scope)
	g.allowed_with(scan, net_scope)
	count(g.reasons_with(scan, net_scope)) == 0
}
