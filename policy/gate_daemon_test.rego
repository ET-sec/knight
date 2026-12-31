package knight.gate_daemon_test

import rego.v1

import data.knight.gate
import data.knight.gate_osint_test as o
import data.knight.gate_replay_test as r
import data.knight.gate_test as g

# The harness names the daemon a call runs on in `daemon`: at the first ask the one the signed scope plans for the
# call's lane (daemons.planned_role), at the second the one the call's identity names by socket (daemons.role). Web
# exploit class work, and every web call of an engagement whose scope names knight-net as its web daemon, runs only
# on knight-net (decision 0020, as amended), and so does identity exploit class work; no other work runs
# there. Each refusal is Knight's own configuration, never a target's, so it is run-wide. Each refusal test also holds
# that the same call is allowed on the daemon the rule wants.

# ZAP's active profile reaches one port (catalog single_port), so the call carries egress_port.
active := object.union(g.zap, {"profile": "active", "args_sha256": "aaa", "exec_sha256": "eee", "egress_port": 3000})

active_signoff := object.union(g.signoff, {"lane": "web", "tool": "zap", "profile": "active"})

signed_active := object.union(active, {"approval": active_signoff})

baseline := object.union(g.zap, {"profile": "baseline", "egress_port": 3000})

net_scope := object.union(g.scope, {"web_daemon": "knight-net"})

on(call, daemon) := object.union(call, {"daemon": daemon})

# What the daemon rule adds for a call outside lane re that names knight-re, which runs artifact work alone, and for
# a call on any other daemon: nothing.
off_re(daemon, lane) := {sprintf("lane %s never runs on knight-re, which runs artifact work only", [lane])} if {
	daemon == "knight-re"
} else := set()

exploit_reason(daemon) := sprintf("zap/active is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon %s", [daemon])

scope_reason(daemon) := sprintf("the scope names knight-net as the web daemon of engagement lab-001, and the harness reports daemon %s", [daemon])

run_wide(i, s) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon

needs_signature(i) if gate.needs_signature with input as i with data.scope as g.scope with time.now_ns as g.noon

test_web_exploit_on_lanes_is_refused_with_its_reason if {
	data.catalog.tools.zap.profiles.active == "exploit"
	g.allowed(on(signed_active, "knight-net"))
	every daemon in ["lanes", "knight-re"] {
		not g.allowed(on(signed_active, daemon))
		g.reasons(on(signed_active, daemon)) == {exploit_reason(daemon)} | off_re(daemon, "web")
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
		g.reasons_with(on(baseline, daemon), net_scope) == {scope_reason(daemon)} | off_re(daemon, "web")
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
		g.reasons_with(on(g.recon, "knight-net"), s) == {"lane scout never runs on knight-net, which runs web work and identity exploit work only"}
	}
	infra := on(object.union(g.exploit, {"approval": g.signoff}), "knight-net")
	g.allowed(on(object.union(g.exploit, {"approval": g.signoff}), "lanes"))
	not g.allowed(infra)
	g.reasons(infra) == {"lane infra never runs on knight-net, which runs web work and identity exploit work only"}
}

# Identity exploit work joins web exploit work on knight-net.
# jwt_tool's live profile is identity lane work of exploit class. It runs only on knight-net, under a scope that names
# knight-net as its web daemon or not, and every other daemon, or none named, refuses it with its own words, run-wide.
# Identity work below exploit, jwt_tool's offline profile among it, stays off knight-net. Decision D9's signed-only
# rule stays web's, so a standing approval still covers jwt_tool's live profile there. Each test below failed before
# the gate took identity exploit work on knight-net.
identity_live := object.union(g.recon, {"lane": "identity", "tool": "jwt_tool", "profile": "live", "args_sha256": "aaa", "exec_sha256": "eee", "egress_port": 3000})

signed_identity_live := object.union(identity_live, {"approval": object.union(g.signoff, {"lane": "identity", "tool": "jwt_tool", "profile": "live"})})

identity_offline := object.union(g.recon, {"lane": "identity", "tool": "jwt_tool", "profile": "offline"})

identity_reason(daemon) := sprintf("jwt_tool/live is exploit class identity work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon %s", [daemon])

identity_below_reason := "jwt_tool/offline is not exploit class, and identity work runs on knight-net only when it is"

# On knight-re a second rule speaks beside it: that machine runs artifact work alone.
also_refused("lanes") := set()

also_refused("knight-re") := {"lane identity never runs on knight-re, which runs artifact work only"}

test_identity_exploit_runs_only_on_knight_net if {
	data.catalog.tools.jwt_tool.lanes == ["identity"]
	data.catalog.tools.jwt_tool.profiles.live == "exploit"
	every s in [g.scope, net_scope] {
		g.allowed_with(on(signed_identity_live, "knight-net"), s)
		count(g.reasons_with(on(signed_identity_live, "knight-net"), s)) == 0
		every daemon in ["lanes", "knight-re"] {
			not g.allowed_with(on(signed_identity_live, daemon), s)
			g.reasons_with(on(signed_identity_live, daemon), s) == {identity_reason(daemon)} | also_refused(daemon)
		}
		not g.allowed_with(signed_identity_live, s)
		g.reasons_with(signed_identity_live, s) == {identity_reason("unnamed")}
	}
	not run_wide(on(signed_identity_live, "knight-net"), g.scope)
	run_wide(on(signed_identity_live, "lanes"), g.scope)
	run_wide(signed_identity_live, g.scope)

	# Unsigned, the call is one a signature would let through only on knight-net.
	needs_signature(on(identity_live, "knight-net"))
	not needs_signature(on(identity_live, "lanes"))
}

test_identity_work_below_exploit_stays_off_knight_net if {
	data.catalog.tools.jwt_tool.profiles.offline == "analyze"
	every s in [g.scope, net_scope] {
		g.allowed_with(on(identity_offline, "lanes"), s)
		count(g.reasons_with(on(identity_offline, "lanes"), s)) == 0
		g.allowed_with(identity_offline, s)
		not g.allowed_with(on(identity_offline, "knight-net"), s)
		g.reasons_with(on(identity_offline, "knight-net"), s) == {identity_below_reason}
	}
	run_wide(on(identity_offline, "knight-net"), g.scope)
	not gate.daemon_wanted with input as on(identity_offline, "lanes") with data.scope as net_scope with time.now_ns as g.noon
}

# The D9 guard: identity exploit work never joins web_exploit, which d9_signed_only reads, so jwt_tool's live profile,
# whose never-auto effect is credential_use, runs on knight-net under a standing approval the scope signs.
test_identity_exploit_is_not_signed_only if {
	data.catalog.tools.jwt_tool.profile_never_auto.live == ["credential_use"]
	planned := on(g.jwt_live, "knight-net")
	g.allowed_with(planned, g.standing)
	gate.approval_basis == "standing" with input as planned with data.scope as g.standing with time.now_ns as g.noon
	not gate.d9_signed_only with input as planned with data.scope as g.standing with time.now_ns as g.noon
	not gate.signed_only with input as planned with data.scope as g.standing with time.now_ns as g.noon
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
	every call in [baseline, on(baseline, "lanes"), on(baseline, "knight-net")] {
		g.allowed(call)
		count(g.reasons(call)) == 0
		not run_wide(call, g.scope)
	}

	# knight-re runs artifact work alone: a baseline there is refused, run-wide, by that rule alone.
	not g.allowed(on(baseline, "knight-re"))
	g.reasons(on(baseline, "knight-re")) == off_re("knight-re", "web")
	run_wide(on(baseline, "knight-re"), g.scope)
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

# The daemon rules never judge an OSINT ask, which runs on no daemon: one naming a daemon, knight-net or one Knight does
# not know among them, is judged as the same ask naming none (before this test, the `not osint_call`
# of the off-lane words had no test, and neither had the unknown daemon's).
test_an_osint_ask_naming_a_daemon_is_judged_as_one_naming_none if {
	unlisted := object.union(o.ct, {"subject": "example.org"})
	every daemon in ["lanes", "knight-net", "knight-re", "no-such-daemon", 7] {
		o.A(on(o.ct, daemon))
		count(o.D(on(o.ct, daemon))) == 0
		not run_wide(on(o.ct, daemon), o.scope)
		o.D(on(unlisted, daemon)) == o.D(unlisted)
	}
}

# A daemon, lane or tool that is not a string reads as written in the daemon words, never as a format error: they
# name it with %v, where %s printed "%!s(int64=7)".
test_the_daemon_words_name_a_value_that_is_not_a_string_as_written if {
	identity_reason("7") in g.reasons(on(signed_identity_live, 7))
	exploit_reason("7") in g.reasons(on(signed_active, 7))
	scope_reason("7") in g.reasons_with(on(baseline, 7), net_scope)
	r.active_net_reason("7") in g.reasons(on(r.signed_active, 7))
	"lane 7 never runs on knight-net, which runs web work and identity exploit work only" in g.reasons(object.union(on(g.recon, "knight-net"), {"lane": 7}))
	"7/offline is not exploit class, and identity work runs on knight-net only when it is" in g.reasons(object.union(on(identity_offline, "knight-net"), {"tool": 7}))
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

# Decision D9: exploit class web work whose never-auto effects include data_change or credential_use is signed-only.
# zap/active changes data, so no autonomy level, no allow_never_auto entry, no standing entry and no plan lets it run
# without its own signed approval.
active_entry := {"lane": "web", "tool": "zap", "profile": "active", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

lifted(l) := object.union(g.scope, {"autonomy": {"level": l, "allow_never_auto": ["data_change", "off_plan"]}, "standing_approvals": [active_entry]})

planned_active := on(object.union(active, {"planned": true}), "knight-net")

test_zap_active_is_signed_only_at_every_autonomy_level if {
	data.catalog.tools.zap.profile_never_auto.active == ["data_change"]
	every l in ["standing", "autonomous"] {
		g.allowed_with(object.union(planned_active, {"approval": active_signoff}), lifted(l))
		gate.approval_basis == "signed" with input as object.union(planned_active, {"approval": active_signoff}) with data.scope as lifted(l) with time.now_ns as g.noon
		not g.allowed_with(planned_active, lifted(l))
		"\"zap\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan" in g.reasons_with(planned_active, lifted(l))
		gate.approval_basis == "none" with input as planned_active with data.scope as lifted(l) with time.now_ns as g.noon
		not gate.standing_ok with input as planned_active with data.scope as lifted(l) with time.now_ns as g.noon
		not gate.autonomous_ok with input as planned_active with data.scope as lifted(l) with time.now_ns as g.noon
	}
}

test_zap_active_signed_on_knight_net_is_allowed if {
	signed := object.union(planned_active, {"approval": active_signoff})
	every s in [g.scope, net_scope, lifted("autonomous")] {
		g.allowed_with(signed, s)
		count(g.reasons_with(signed, s)) == 0
	}
}

# A refused signed-only call was told to add its effects to
# autonomy.allow_never_auto, which never runs it. At ask an unsigned zap/active keeps the one exploit reason. At standing
# and autonomous it also gets the D9 reason, which says why neither level covers it and names no command. Each test
# below failed before its fix.
exploit_needs_approval := "\"zap\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

d9_reason := "zap/active changes data or uses credentials, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval"

all_effects := ["credential_use", "data_change", "off_plan", "persistence", "privilege_escalation"]

# The ask level refuses every call under a scope that lists standing approvals, so it lists none.
d9_entries("ask") := []

d9_entries(l) := [active_entry] if l != "ask"

# Each level with no allow_never_auto and with every never-auto effect listed in it.
d9_scopes(l) := [object.union(g.scope, {"autonomy": a, "standing_approvals": d9_entries(l)}) |
	some a in [{"level": l}, {"level": l, "allow_never_auto": all_effects}]
]

d9_reasons("ask") := {exploit_needs_approval}

d9_reasons(l) := {exploit_needs_approval, d9_reason} if l != "ask"

test_an_unsigned_zap_active_gets_only_reasons_a_signature_answers if {
	every l in ["ask", "standing", "autonomous"] {
		every s in d9_scopes(l) {
			every call in [planned_active, on(active, "knight-net")] {
				not g.allowed_with(call, s)
				g.reasons_with(call, s) == d9_reasons(l)

				# Its own signed approval, the one thing either reason asks for, clears every reason.
				g.allowed_with(object.union(call, {"approval": active_signoff}), s)
				count(g.reasons_with(object.union(call, {"approval": active_signoff}), s)) == 0
				gate.approval_basis == "signed" with input as object.union(call, {"approval": active_signoff}) with data.scope as s with time.now_ns as g.noon
			}
		}
	}
}

test_listing_every_effect_in_allow_never_auto_never_runs_a_signed_only_call if {
	s := object.union(g.scope, {"autonomy": {"level": "autonomous", "allow_never_auto": all_effects}, "standing_approvals": [active_entry]})
	not g.allowed_with(planned_active, s)
	g.reasons_with(planned_active, s) == {exploit_needs_approval, d9_reason}

	# With no data_change effect the same call is not signed-only, and the level runs it, so only the D9 rule refuses it.
	g.allowed_with(planned_active, s) with data.catalog.tools.zap.profile_never_auto.active as []
}

# A copy of the gate without credential_use in D9 once passed every test, since no catalog profile is
# exploit class web work whose effect is credential_use. With zap/active's only never-auto effect made credential_use,
# no standing entry, autonomy level or allow_never_auto entry naming credential_use runs it: each refuses it with the
# D9 reason, and its own signed approval runs it.
test_a_web_exploit_call_whose_only_never_auto_effect_is_credential_use_is_signed_only if {
	every l in ["standing", "autonomous"] {
		every s in d9_scopes(l) {
			every call in [planned_active, on(active, "knight-net")] {
				not g.allowed_with(call, s) with data.catalog.tools.zap.profile_never_auto.active as ["credential_use"]
				g.reasons_with(call, s) == d9_reasons(l) with data.catalog.tools.zap.profile_never_auto.active as ["credential_use"]
				not gate.standing_ok with input as call with data.scope as s with time.now_ns as g.noon
					with data.catalog.tools.zap.profile_never_auto.active as ["credential_use"]
				not gate.autonomous_ok with input as call with data.scope as s with time.now_ns as g.noon
					with data.catalog.tools.zap.profile_never_auto.active as ["credential_use"]
				g.allowed_with(object.union(call, {"approval": active_signoff}), s) with data.catalog.tools.zap.profile_never_auto.active as ["credential_use"]
			}
		}
	}

	# allow_never_auto naming credential_use alone, at the autonomous level with a standing entry, still refuses it.
	s := object.union(g.scope, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use", "off_plan"]}, "standing_approvals": [active_entry]})
	not g.allowed_with(planned_active, s) with data.catalog.tools.zap.profile_never_auto.active as ["credential_use"]
	d9_reason in g.reasons_with(planned_active, s) with data.catalog.tools.zap.profile_never_auto.active as ["credential_use"]
}

# An exploit call refused on the lanes daemon
# is refused run-wide even when its target is out of scope too, identity's as web's, so the injection pause, which counts
# only target_caused refusals that are not run-wide, does not count it; the run credential does, and the run stops.
# docs/engineering/known-gaps.md says so. A change that counts it as the target's changes this test and that row together.
test_an_exploit_call_refused_on_lanes_is_run_wide_with_its_target_out_of_scope if {
	away := object.union(on(signed_identity_live, "lanes"), {"target": "example.com"})
	not g.allowed(away)
	identity_reason("lanes") in g.reasons(away)
	"target \"example.com\" is not in scope" in g.reasons(away)
	run_wide(away, g.scope)
	web_away := object.union(on(signed_active, "lanes"), {"target": "example.com"})
	exploit_reason("lanes") in g.reasons(web_away)
	run_wide(web_away, g.scope)

	# On knight-net, with no daemon refusal, the same out-of-scope call's refusal is the target's.
	"target \"example.com\" is not in scope" in g.reasons(on(object.union(signed_identity_live, {"target": "example.com"}), "knight-net"))
	not run_wide(on(object.union(signed_identity_live, {"target": "example.com"}), "knight-net"), g.scope)
}
