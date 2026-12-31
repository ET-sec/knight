package knight.gate_replay_test

import rego.v1

import data.knight.gate
import data.knight.gate_daemon_test as d
import data.knight.gate_test as g

# The replay tool resends one GET or HEAD request to one port of a target in scope (containers/replay/replay.py). It is verify
# class, which the gate allows with no approval, and its one profile reaches one port, so the call must carry it.
# The harness names the work a replay repeats in replay_of, from the finding the audit chain vouches for (run.py), and
# the gate allows a replay only of recon, scan or exploit work. A replay of exploit work is exploit class itself, so
# it runs only on knight-net and only with its own signed approval. Each refusal test also holds that the same call is
# allowed before the one change it makes.
baseline := {"finding": "F-0123456789abcdef01234567", "tool": "zap", "profile": "baseline", "request_sha256": "5d5f4c7f2a33c7e0b5d7e3d4b8a6f1e9c0a2b4d6e8f0a1c3e5b7d9f1a3c5e7b9"}

replay := object.union(g.recon, {"lane": "web", "tool": "replay", "profile": "request", "egress_port": 3000, "replay_of": baseline})

test_a_replay_runs_on_one_port_with_no_approval if {
	g.allowed(replay)
	g.scope.standing_approvals == []
	not replay.approval
	data.catalog.tools.replay.single_port == ["request", "active", "send", "race"]
	data.catalog.tools.replay.profiles == {"request": "verify", "active": "verify", "send": "exploit", "race": "exploit"}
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
	needs_own_signature in g.reasons(active)
}

# The non-proxied replay.active profile (a web active-scan finding's replay) runs on knight-net alone.
# A signed replay.active of ZAP's active scan is allowed on knight-net and refused on any other daemon. Failing-first:
# without replay_active_net the call is allowed on lanes and knight-re; the profile rule refuses it there.
replay_active := object.union(replay, {"profile": "active"})

active_net_reason(daemon) := sprintf("the replay.active profile is not request-pinned to the egress proxy, so it runs only on knight-net; the harness reports daemon %s", [daemon])

# A replay.active of ZAP's active scan as the harness asks for it: profile active, a zap/active source (exploit class),
# from a plan, on knight-net, with the hashes a signed approval for this replay.active call binds.
active_signoff := object.union(g.signoff, {"lane": "web", "tool": "replay", "profile": "active"})

signed_active := object.union(replay_active, {
	"replay_of": object.union(baseline, {"profile": "active"}),
	"planned": true,
	"args_sha256": "aaa",
	"exec_sha256": "eee",
	"daemon": "knight-net",
	"approval": active_signoff,
})

test_replay_active_off_knight_net_is_refused if {
	g.allowed(signed_active)
	every daemon in ["lanes", "knight-re"] {
		not g.allowed(object.union(signed_active, {"daemon": daemon}))
		active_net_reason(daemon) in g.reasons(object.union(signed_active, {"daemon": daemon}))
	}
}

# replay.active replays a ZAP active-scan finding, so the gate refuses it for any other source,
# even on knight-net with the daemon right. A baseline-source replay.active is a hand-built call the verifier never
# plans. Failing-first: without the source rule the verify-class call is allowed on knight-net.
not_active_scan_reason(name) := sprintf("the replay.active profile replays a finding from ZAP's active scan or its API scan, so its replay_of must be zap/active or zap/api, not %s", [name])

test_replay_active_of_a_non_active_scan_source_is_refused if {
	# A baseline source is refused on knight-net (only the source is wrong) and off it (the daemon rule refuses it too).
	every daemon in ["knight-net", "lanes"] {
		call := object.union(replay_active, {"daemon": daemon})
		not g.allowed(call)
		not_active_scan_reason("zap/baseline") in g.reasons(call)
	}

	# The two cases the rule's comment names. A replay.active with no replay_of at all, and one whose
	# replay_of is not two strings (here a tool with no profile), each fall to the default "unnamed work" name and are
	# refused, even on knight-net with the daemon right.
	bare := object.remove(replay_active, ["replay_of"])
	every named in [
		object.union(bare, {"daemon": "knight-net"}),
		object.union(bare, {"daemon": "knight-net", "replay_of": object.remove(baseline, ["profile"])}),
	] {
		not g.allowed(named)
		not_active_scan_reason("unnamed work") in g.reasons(named)
	}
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
		refused_source("unnamed work", "no class in the catalog") in g.reasons(named)
	}
	unknown := object.union(replay, {"replay_of": object.union(baseline, {"tool": "nosuchtool"})})
	not g.allowed(unknown)
	refused_source("nosuchtool/baseline", "no class in the catalog") in g.reasons(unknown)
}

refused_source(name, class) := sprintf("a replay of %s (%s) is refused: only recon, scan and exploit work is replayed", [name, class])

needs_own_signature := "a replay of zap/active is exploit class work and needs its own signed approval: knight approve --call for this replay; a standing approval never covers it"

exploit_needs_approval := "\"replay\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

# A replay of ZAP's active work as the harness asks for it: from a plan, on knight-net, with the hashes a signed
# approval binds.
exploit_replay := object.union(replay, {
	"replay_of": object.union(baseline, {"profile": "active"}),
	"planned": true,
	"args_sha256": "aaa",
	"exec_sha256": "eee",
	"daemon": "knight-net",
})

replay_signoff := object.union(g.signoff, {"lane": "web", "tool": "replay", "profile": "request"})

signed_replay := object.union(exploit_replay, {"approval": replay_signoff})

replay_entry := {"lane": "web", "tool": "replay", "profile": "request", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

# A scope at each autonomy level that lifts off_plan and, above ask, lists a standing entry for the replay, so nothing
# but the signed-only rule stands between an unsigned replay of exploit work and the gate. The ask level refuses every
# call under a scope that lists standing approvals, so it lists none.
entries("ask") := []

entries(l) := [replay_entry] if l != "ask"

level(l) := object.union(g.scope, {"autonomy": {"level": l, "allow_never_auto": ["off_plan"]}, "standing_approvals": entries(l)})

# The same with no allow_never_auto: the replay comes from a plan, so it has no never-auto effect to lift.
planned_level(l) := object.union(g.scope, {"autonomy": {"level": l}, "standing_approvals": entries(l)})

basis(i, s) := b if b := gate.approval_basis with input as i with data.scope as s with time.now_ns as g.noon

class_of(i) := c if c := gate.call_class with input as i with data.scope as g.scope with time.now_ns as g.noon

test_a_signed_replay_of_zap_active_on_knight_net_is_allowed if {
	class_of(signed_replay) == "exploit"
	g.allowed(signed_replay)
	g.allowed_with(signed_replay, object.union(g.scope, {"web_daemon": "knight-net"}))
	every l in ["ask", "standing", "autonomous"] {
		g.allowed_with(signed_replay, level(l))
		count(g.reasons_with(signed_replay, level(l))) == 0
		basis(signed_replay, level(l)) == "signed"
		g.allowed_with(signed_replay, planned_level(l))
		basis(signed_replay, planned_level(l)) == "signed"
	}
}

test_an_unsigned_replay_of_zap_active_is_refused_with_its_reason if {
	g.allowed(signed_replay)
	not g.allowed(exploit_replay)
	g.reasons(exploit_replay) == {needs_own_signature}

	# Only the signature is missing, so knight plan can still offer it for signing.
	gate.needs_signature with input as exploit_replay with data.scope as g.scope with time.now_ns as g.noon

	# An approval for another call signs nothing here.
	other := object.union(exploit_replay, {"approval": object.union(replay_signoff, {"args_sha256": "bbb"})})
	not g.allowed(other)
	needs_own_signature in g.reasons(other)
}

test_a_standing_approval_never_covers_a_replay_of_exploit_work if {
	every s in [level("standing"), planned_level("standing")] {
		g.allowed_with(signed_replay, s)
		not g.allowed_with(exploit_replay, s)
		needs_own_signature in g.reasons_with(exploit_replay, s)
		not gate.standing_ok with input as exploit_replay with data.scope as s with time.now_ns as g.noon
	}
}

test_no_autonomy_level_covers_a_replay_of_exploit_work if {
	every s in [level("autonomous"), planned_level("autonomous")] {
		g.allowed_with(signed_replay, s)
		not g.allowed_with(exploit_replay, s)
		needs_own_signature in g.reasons_with(exploit_replay, s)
		not gate.autonomous_ok with input as exploit_replay with data.scope as s with time.now_ns as g.noon
	}
}

test_a_signed_only_call_never_has_a_standing_or_autonomous_basis if {
	every l in ["ask", "standing", "autonomous"] {
		every s in [level(l), planned_level(l)] {
			basis(exploit_replay, s) == "none"
			basis(signed_replay, s) == "signed"
		}
	}
}

test_a_replay_of_exploit_work_on_lanes_is_refused_by_the_daemon_rule if {
	g.allowed(signed_replay)
	every daemon in ["lanes", "knight-re"] {
		call := object.union(signed_replay, {"daemon": daemon})
		not g.allowed(call)
		g.reasons(call) == {sprintf("replay/request is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon %s", [daemon])} | d.off_re(daemon, "web")
	}
	bare := object.remove(signed_replay, ["daemon"])
	not g.allowed(bare)
	g.reasons(bare) == {"replay/request is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon unnamed"}
}

# No current catalog profile is capture class, so the test gives ZAP's active profile that class.
test_a_replay_of_capture_work_stays_refused if {
	g.allowed(signed_replay)
	every s in [g.scope, level("autonomous")] {
		not g.allowed_with(signed_replay, s) with data.catalog.tools.zap.profiles.active as "capture"
		refused_source("zap/active", "capture") in g.reasons_with(signed_replay, s) with data.catalog.tools.zap.profiles.active as "capture"
	}

	# The catalog gives tshark capture class but no profiles, so a replay of its work names no class.
	data.catalog.tools.tshark.class == "capture"
	tshark := object.union(signed_replay, {"replay_of": {"tool": "tshark", "profile": "capture"}})
	not g.allowed(tshark)
	refused_source("tshark/capture", "no class in the catalog") in g.reasons(tshark)
}

test_a_replay_of_scan_work_is_unchanged if {
	class_of(replay) == "verify"
	every l in ["ask", "standing", "autonomous"] {
		every s in [level(l), planned_level(l)] {
			g.allowed_with(replay, s)
			count(g.reasons_with(replay, s)) == 0
			basis(replay, s) == "none"
		}
	}
}

# An unsigned replay of exploit work also got the generic exploit
# reason, which offers knight approve --plan though no plan holds a replay, and above ask the never-auto reason, which
# offers allow_never_auto, which never runs it. It now gets its own reason alone, at every level, planned or not, with
# or without its effects in allow_never_auto. Failed before its fix.
lifted_level(l) := object.union(g.scope, {
	"autonomy": {"level": l, "allow_never_auto": ["credential_use", "data_change", "off_plan", "persistence", "privilege_escalation"]},
	"standing_approvals": entries(l),
})

test_an_unsigned_replay_of_exploit_work_gets_its_own_reason_alone if {
	every l in ["ask", "standing", "autonomous"] {
		every s in [level(l), planned_level(l), lifted_level(l)] {
			every call in [exploit_replay, object.remove(exploit_replay, ["planned"])] {
				not g.allowed_with(call, s)
				g.reasons_with(call, s) == {needs_own_signature}
				not exploit_needs_approval in g.reasons_with(call, s)

				# Its own signed approval, the one thing the reason asks for, clears it.
				g.allowed_with(object.union(call, {"approval": replay_signoff}), s)
				count(g.reasons_with(object.union(call, {"approval": replay_signoff}), s)) == 0
			}
		}
	}
}

# The send profile resends one state-changing request. The catalog classes it exploit and gives it
# the never-auto effect data_change, so it is exploit class web work that changes data, and decision D9's signed-only
# rule (gate.rego d9_signed_only) covers it with no rule of its own: it runs only on its own signed approval, on
# knight-net. Every test below failed before the catalog named send, but the two whose comment says otherwise.
send := object.union(replay, {"profile": "send", "planned": true, "args_sha256": "aaa", "exec_sha256": "eee", "daemon": "knight-net"})

unplanned_send := object.remove(send, ["planned"])

send_of_active := object.union(send, {"replay_of": object.union(baseline, {"profile": "active"})})

send_signoff := object.union(g.signoff, {"lane": "web", "tool": "replay", "profile": "send"})

send_entry := {"lane": "web", "tool": "replay", "profile": "send", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

send_d9_reason := "replay/send changes data or uses credentials, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval"

# The ask level refuses every call under a scope that lists standing approvals, so it lists none.
send_entries("ask") := []

send_entries(l) := [send_entry] if l != "ask"

# Each level with a standing entry for the send above ask and both of its never-auto effects allowed by name, so
# nothing but the signed-only rule stands between an unsigned send and the gate.
send_scope(l) := object.union(g.scope, {"autonomy": {"level": l, "allow_never_auto": ["data_change", "off_plan"]}, "standing_approvals": send_entries(l)})

# The same level with nothing allowed by name.
bare_send_scope(l) := object.union(g.scope, {"autonomy": {"level": l}, "standing_approvals": send_entries(l)})

effects_of(i) := e if e := gate.call_effects with input as i with data.scope as g.scope with time.now_ns as g.noon

send_reasons("ask") := {exploit_needs_approval}

send_reasons(l) := {exploit_needs_approval, send_d9_reason} if l != "ask"

says_it_changes_data("ask", _)

says_it_changes_data(l, texts) if {
	l != "ask"
	some text in texts
	contains(text, "changes data")
}

test_replay_send_is_exploit_class_with_the_data_change_effect if {
	data.catalog.tools.replay.profiles.send == "exploit"
	data.catalog.tools.replay.profile_never_auto == {"send": ["data_change"], "race": ["data_change"]}
	class_of(send) == "exploit"
	effects_of(send) == {"data_change"}

	# A send no plan chose is off plan too, as every exploit class call is.
	effects_of(unplanned_send) == {"data_change", "off_plan"}
	gate.d9_signed_only with input as send with data.scope as g.scope with time.now_ns as g.noon
	gate.signed_only with input as send with data.scope as g.scope with time.now_ns as g.noon
}

# At ask a signed-only call is given the exploit reason alone: the never-auto reason offers a plan and
# allow_never_auto, and neither runs it (gate.rego, the reason above never_auto_blocked).
test_an_unsigned_replay_send_at_ask_gets_the_exploit_approval_reason_alone if {
	every call in [send, unplanned_send] {
		not g.allowed(call)
		g.reasons(call) == {exploit_needs_approval}
		count({text | some text in g.reasons(call); contains(text, "never-auto effects")}) == 0
		gate.needs_signature with input as call with data.scope as g.scope with time.now_ns as g.noon
	}

	# A send of a finding from exploit work gets the replay's own reason in the exploit reason's place.
	not g.allowed(send_of_active)
	g.reasons(send_of_active) == {needs_own_signature}
}

# Passes before and after: the request profile keeps its class, has no effect and is not signed-only.
test_a_replay_request_call_is_unchanged if {
	data.catalog.tools.replay.profiles.request == "verify"
	object.get(data.catalog.tools.replay, ["profile_never_auto", "request"], []) == []
	class_of(replay) == "verify"
	effects_of(replay) == set()
	not gate.signed_only with input as replay with data.scope as g.scope with time.now_ns as g.noon
	g.allowed(replay)
}

test_an_autonomous_scope_that_allows_data_change_by_name_still_refuses_an_unsigned_replay_send if {
	s := object.union(g.scope, {"autonomy": {"level": "autonomous", "allow_never_auto": ["data_change"]}})
	not g.allowed_with(send, s)
	g.reasons_with(send, s) == {exploit_needs_approval, send_d9_reason}
	not gate.autonomous_ok with input as send with data.scope as s with time.now_ns as g.noon
	basis(send, s) == "none"

	# With no data_change effect the same planned call runs at this level, so only the signed-only rule refuses it.
	g.allowed_with(send, s) with data.catalog.tools.replay.profile_never_auto.send as []
	basis(send, s) == "autonomous" with data.catalog.tools.replay.profile_never_auto.send as []

	# Its own signed approval, the one thing both reasons ask for, runs it.
	g.allowed_with(object.union(send, {"approval": send_signoff}), s)
}

test_a_standing_approval_never_covers_a_replay_send if {
	every l in ["standing", "autonomous"] {
		every call in [send, unplanned_send] {
			not g.allowed_with(call, send_scope(l))
			send_d9_reason in g.reasons_with(call, send_scope(l))
			not gate.standing_ok with input as call with data.scope as send_scope(l) with time.now_ns as g.noon
			basis(call, send_scope(l)) == "none"
		}

		# With no data_change effect the entry covers the same call, so only the signed-only rule keeps it from counting.
		gate.standing_ok with input as send with data.scope as send_scope(l) with time.now_ns as g.noon
			with data.catalog.tools.replay.profile_never_auto.send as []
	}
}

test_a_signed_replay_send_on_knight_net_is_allowed if {
	every call in [send, unplanned_send, send_of_active] {
		signed := object.union(call, {"approval": send_signoff})
		class_of(signed) == "exploit"
		g.allowed(signed)
		g.allowed_with(signed, object.union(g.scope, {"web_daemon": "knight-net"}))
		every l in ["ask", "standing", "autonomous"] {
			every s in [send_scope(l), bare_send_scope(l)] {
				g.allowed_with(signed, s)
				count(g.reasons_with(signed, s)) == 0
				basis(signed, s) == "signed"
			}
		}
	}

	# An approval signed for another call signs nothing here.
	other := object.union(send, {"approval": object.union(send_signoff, {"args_sha256": "bbb"})})
	not g.allowed(other)
	g.reasons(other) == {exploit_needs_approval}
}

# The send's source here is scan work, so the catalog's class for the profile alone sends it to knight-net.
test_a_signed_replay_send_on_the_lanes_daemon_is_refused_by_the_daemon_rule if {
	signed := object.union(send, {"approval": send_signoff})
	g.allowed(signed)
	every daemon in ["lanes", "knight-re"] {
		call := object.union(signed, {"daemon": daemon})
		not g.allowed(call)
		g.reasons(call) == {sprintf("replay/send is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon %s", [daemon])} | d.off_re(daemon, "web")
	}
	bare := object.remove(signed, ["daemon"])
	not g.allowed(bare)
	g.reasons(bare) == {"replay/send is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon unnamed"}
}

# Passes before and after: a scope that allows data_change by name changes nothing for the request profile.
test_a_replay_request_with_no_effect_is_unaffected if {
	every l in ["ask", "standing", "autonomous"] {
		every s in [send_scope(l), bare_send_scope(l)] {
			g.allowed_with(replay, s)
			count(g.reasons_with(replay, s)) == 0
			basis(replay, s) == "none"
		}
	}
}

test_every_unsigned_replay_send_refusal_names_replay_and_above_ask_says_it_changes_data if {
	every l in ["ask", "standing", "autonomous"] {
		every s in [send_scope(l), bare_send_scope(l)] {
			every call in [send, unplanned_send] {
				not g.allowed_with(call, s)
				g.reasons_with(call, s) == send_reasons(l)
				every text in g.reasons_with(call, s) {
					contains(text, "replay")
				}
				says_it_changes_data(l, g.reasons_with(call, s))
			}

			# A send of a finding from exploit work: the replay's own reason, and above ask the signed-only one beside it.
			not g.allowed_with(send_of_active, s)
			needs_own_signature in g.reasons_with(send_of_active, s)
			says_it_changes_data(l, g.reasons_with(send_of_active, s))
			count({text | some text in g.reasons_with(send_of_active, s); contains(text, "never-auto effects")}) == 0
		}
	}
}

# A GET finding from ZAP's API scan is replayed as an active-scan finding is, through replay.active on
# knight-net, and a replay of zap/api is exploit class work, so it needs its own signed approval. Failing-first: the
# source rule named zap/active alone, so the signed replay of a zap/api finding was refused on knight-net.
signed_api := object.union(signed_active, {"replay_of": object.union(baseline, {"profile": "api"})})

test_a_signed_replay_active_of_the_api_scan_is_allowed_on_knight_net_alone if {
	g.allowed(signed_api)
	every daemon in ["lanes", "knight-re"] {
		not g.allowed(object.union(signed_api, {"daemon": daemon}))
		active_net_reason(daemon) in g.reasons(object.union(signed_api, {"daemon": daemon}))
	}
	not g.allowed(object.remove(signed_api, ["approval"]))
	every other in ["baseline", "spider", "apis"] {
		call := object.union(signed_api, {"replay_of": object.union(baseline, {"profile": other})})
		not g.allowed(call)
		not_active_scan_reason(sprintf("zap/%s", [other])) in g.reasons(call)
	}
}
