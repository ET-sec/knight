package knight.gate_browser_test

import rego.v1

import data.knight.gate
import data.knight.gate_daemon_test as d
import data.knight.gate_test as g

# A profile the catalog lists under its tool's browser_profiles drives a browser. It runs only on knight-net, and only
# in the web lane, whatever the scope's web_daemon says and whatever the profile's class. No catalog entry carries the
# key yet, so these tests give Playwright the browse profile and the mark the browser commit gives it. Each refusal
# test holds that the same call, unmarked, passes every other check, so the browser rule is what refuses it.
pw := object.union(data.catalog.tools.playwright, {"profiles": {"browse": "scan", "trace": "scan"}, "lanes": ["web", "ai", "identity"], "single_port": [], "browser_profiles": null})

marked := object.union(pw, {"browser_profiles": ["browse"]})

# The catalog no longer gives any tool identity/scan, so the scope for Playwright's old lanes lists it.
lanes_scope := object.union(g.scope, {"techniques": array.concat(g.techniques, ["identity/scan"])})

browse := object.union(g.recon, {"lane": "web", "tool": "playwright", "profile": "browse"})

on(call, daemon) := d.on(call, daemon)

in_lane(lane) := object.union(browse, {"lane": lane})

allowed(i, s) if gate.allow with input as i with data.scope as s with data.catalog.tools.playwright as marked with time.now_ns as g.noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with data.catalog.tools.playwright as marked with time.now_ns as g.noon

run_wide(i, s) if gate.run_wide with input as i with data.scope as s with data.catalog.tools.playwright as marked with time.now_ns as g.noon

# The call is a browser call, and the daemon the gate wants for it is knight-net.
wants_net(i, s) if {
	gate.browser_call with input as i with data.scope as s with data.catalog.tools.playwright as marked with time.now_ns as g.noon
	gate.daemon_wanted == "knight-net" with input as i with data.scope as s with data.catalog.tools.playwright as marked with time.now_ns as g.noon
}

# The same call with Playwright's profiles but no mark.
unmarked_allowed(i, s) if {
	gate.allow with input as i with data.scope as s with data.catalog.tools.playwright as pw with time.now_ns as g.noon
	count(gate.deny) == 0 with input as i with data.scope as s with data.catalog.tools.playwright as pw with time.now_ns as g.noon
}

browser_reason(daemon) := sprintf("playwright/browse drives a browser, which runs only on knight-net and only in the web lane; the harness reports daemon %v", [daemon])

test_a_browser_on_lanes_under_a_lanes_scope_is_refused_with_its_reason if {
	not "web_daemon" in object.keys(g.scope)
	unmarked_allowed(on(browse, "lanes"), g.scope)
	not allowed(on(browse, "lanes"), g.scope)
	reasons(on(browse, "lanes"), g.scope) == {browser_reason("lanes")}
	allowed(on(browse, "knight-net"), g.scope)
}

# Test 2.
# Since milestone M7 knight-re runs artifact work alone, so an unmarked call there is refused too,
# by that rule, and the marked one carries both reasons.
test_a_browser_on_knight_re_is_refused_with_its_reason if {
	unmarked_allowed(on(browse, "lanes"), g.scope)
	not unmarked_allowed(on(browse, "knight-re"), g.scope)
	not allowed(on(browse, "knight-re"), g.scope)
	reasons(on(browse, "knight-re"), g.scope) == {browser_reason("knight-re")} | d.off_re("knight-re", "web")
}

# Test 3.
test_a_browser_that_names_no_daemon_is_refused_as_unnamed if {
	not "daemon" in object.keys(browse)
	unmarked_allowed(browse, g.scope)
	not allowed(browse, g.scope)
	reasons(browse, g.scope) == {browser_reason("unnamed")}
}

# Test 4.
test_a_browser_on_an_unknown_daemon_gets_both_reasons if {
	every daemon in ["docker-desktop", "Knight-net", ""] {
		not allowed(on(browse, daemon), g.scope)
		reasons(on(browse, daemon), g.scope) == {
			sprintf("daemon %s is not one of lanes, knight-net and knight-re", [daemon]),
			browser_reason(daemon),
		}
	}
}

# The rule does not ask the scope to name knight-net. The harness reports lanes for
# such a scope (test 1), so in practice the call is refused there. It passes on the daemon the browser rule wants.
test_a_browser_on_knight_net_under_a_lanes_scope_is_allowed if {
	not "web_daemon" in object.keys(g.scope)
	wants_net(on(browse, "knight-net"), g.scope)
	allowed(on(browse, "knight-net"), g.scope)
	count(reasons(on(browse, "knight-net"), g.scope)) == 0
}

# Test 6.
test_a_browser_on_knight_net_under_a_knight_net_scope_is_allowed if {
	wants_net(on(browse, "knight-net"), d.net_scope)
	allowed(on(browse, "knight-net"), d.net_scope)
	count(reasons(on(browse, "knight-net"), d.net_scope)) == 0
}

# Test 7.
test_a_browser_on_lanes_under_a_knight_net_scope_gets_both_reasons if {
	not allowed(on(browse, "lanes"), d.net_scope)
	reasons(on(browse, "lanes"), d.net_scope) == {d.scope_reason("lanes"), browser_reason("lanes")}
}

# Test 8: Playwright's other lanes. knight-net runs web work only, and the browser rule wants knight-net in every
# lane, so a browser call outside the web lane runs on no daemon at all.
test_a_browser_outside_the_web_lane_runs_on_no_daemon if {
	every lane in ["identity", "ai"] {
		lane in pw.lanes
		unmarked_allowed(on(in_lane(lane), "lanes"), lanes_scope)
		not allowed(on(in_lane(lane), "lanes"), lanes_scope)
		reasons(on(in_lane(lane), "lanes"), lanes_scope) == {browser_reason("lanes")}
		every s in [lanes_scope, object.union(d.net_scope, {"techniques": lanes_scope.techniques})] {
			not allowed(on(in_lane(lane), "knight-net"), s)
			reasons(on(in_lane(lane), "knight-net"), s) == {sprintf("lane %s never runs on knight-net, which runs web work only", [lane])}
		}
	}
}

# Test 9.
test_every_browser_refusal_is_run_wide if {
	every call in [on(browse, "lanes"), on(browse, "knight-re"), browse, on(browse, "docker-desktop"), on(in_lane("identity"), "lanes"), on(in_lane("ai"), "knight-net")] {
		run_wide(call, g.scope)
	}
	run_wide(on(browse, "lanes"), d.net_scope)
	not run_wide(on(browse, "knight-net"), g.scope)
	not run_wide(on(browse, "knight-net"), d.net_scope)
}

# Test 10: work no profile mark names keeps the daemon rule it had. ZAP's baseline and Scrapling's fetch under a scope
# with no web_daemon need no daemon and run on lanes, and so does Playwright's unmarked trace profile beside the
# marked one. gate_daemon_test.rego test_a_baseline_under_a_lanes_scope_needs_no_daemon holds the baseline too.
test_unmarked_web_work_under_a_lanes_scope_needs_no_daemon if {
	not "web_daemon" in object.keys(g.scope)
	fetch := object.union(g.scrapling, {"profile": "fetch", "egress_port": 3000})
	trace := object.union(browse, {"profile": "trace"})
	every call in [d.baseline, fetch, trace] {
		every c in [call, on(call, "lanes")] {
			allowed(c, g.scope)
			count(reasons(c, g.scope)) == 0
			not run_wide(c, g.scope)
		}
	}
}

# Test 11: the added condition in daemon_ok's second body changes no existing answer. gate_daemon_test.rego
# test_signed_web_exploit_on_knight_net_is_allowed holds it on the real catalog.
test_signed_web_exploit_on_knight_net_is_still_allowed if {
	every s in [g.scope, d.net_scope] {
		allowed(on(d.signed_active, "knight-net"), s)
		count(reasons(on(d.signed_active, "knight-net"), s)) == 0
	}
	reasons(on(d.signed_active, "lanes"), g.scope) == {d.exploit_reason("lanes")}
}

# A browser_profiles key the gate cannot read as a list of profile names refuses more, never less, as the staging_only
# key does: when it is present and not null, and is not an array of strings, every call to the tool is a browser call.
with_mark(v) := object.union(pw, {"browser_profiles": v})

allowed_under(i, t) if gate.allow with input as i with data.scope as g.scope with data.catalog.tools.playwright as t with time.now_ns as g.noon

reasons_under(i, t) := r if r := gate.deny with input as i with data.scope as g.scope with data.catalog.tools.playwright as t with time.now_ns as g.noon

browser_under(i, t) if gate.browser_call with input as i with data.scope as g.scope with data.catalog.tools.playwright as t with time.now_ns as g.noon

test_a_browser_profiles_key_the_gate_cannot_read_makes_every_call_a_browser_call if {
	trace := object.union(browse, {"profile": "trace"})
	every v in ["browse", {"browse": true}, 3, ["browse", 3]] {
		every call in [browse, trace] {
			unmarked_allowed(on(call, "lanes"), g.scope)
			browser_under(on(call, "lanes"), with_mark(v))
			not allowed_under(on(call, "lanes"), with_mark(v))
			reasons_under(on(call, "lanes"), with_mark(v)) == {sprintf("playwright/%s drives a browser, which runs only on knight-net and only in the web lane; the harness reports daemon lanes", [call.profile])}
			allowed_under(on(call, "knight-net"), with_mark(v))
		}
	}
}

test_a_null_browser_profiles_key_marks_nothing if {
	trace := object.union(browse, {"profile": "trace"})
	every call in [browse, trace] {
		not browser_under(on(call, "lanes"), with_mark(null))
		allowed_under(on(call, "lanes"), with_mark(null))
		count(reasons_under(on(call, "lanes"), with_mark(null))) == 0
	}
}
