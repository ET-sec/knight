package knight.gate_steps_test

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

# A standing approval binds exec_sha256 and no argument hash (gate.standing_ok), so a browser profile's step list is
# bound into exec_sha256 (binding.members, steps_sha256), as the egress port is. These tests hold the gate's half of
# that: a standing entry taken for one step list covers a call carrying that list's exec_sha256 and no call carrying
# another's. The browse profile is scan class, which no standing approval covers, so these tests give Playwright a
# fixture profile of a gated class, `fill`, marked as a browser profile and one-port as browse is. The two hashes stand
# for the exec_sha256 values binding.exec_sha256 gives one fill call for two step lists one character apart.
one_list := "1111111111111111111111111111111111111111111111111111111111111111"

other_list := "2222222222222222222222222222222222222222222222222222222222222222"

pw := object.union(data.catalog.tools.playwright, {"profiles": {"browse": "scan", "fill": "exploit"}, "single_port": ["browse", "fill"], "browser_profiles": ["browse", "fill"]})

fill := object.union(g.recon, {"lane": "web", "tool": "playwright", "profile": "fill", "daemon": "knight-net", "egress_port": 3000, "planned": true, "args_sha256": "aaa", "exec_sha256": one_list})

standing := object.union(g.scope, {"autonomy": {"level": "standing"}, "standing_approvals": [{"lane": "web", "tool": "playwright", "profile": "fill", "target": "juice-shop", "exec_sha256": one_list, "expires": "2026-10-20T00:00:00Z"}]})

standing_ok(i) if gate.standing_ok with input as i with data.scope as standing with data.catalog.tools.playwright as pw with time.now_ns as g.noon

allowed(i) if gate.allow with input as i with data.scope as standing with data.catalog.tools.playwright as pw with time.now_ns as g.noon

reasons(i) := r if r := gate.deny with input as i with data.scope as standing with data.catalog.tools.playwright as pw with time.now_ns as g.noon

basis(i) := b if b := gate.approval_basis with input as i with data.scope as standing with data.catalog.tools.playwright as pw with time.now_ns as g.noon

test_the_fixture_profile_is_a_gated_browser_call if {
	gate.call_class == "exploit" with input as fill with data.scope as standing with data.catalog.tools.playwright as pw with time.now_ns as g.noon
	gate.browser_call with input as fill with data.scope as standing with data.catalog.tools.playwright as pw with time.now_ns as g.noon
}

test_a_standing_entry_covers_the_step_list_it_was_taken_for if {
	standing_ok(fill)
	allowed(fill)
	basis(fill) == "standing"
}

test_a_standing_entry_does_not_cover_another_step_list if {
	call := object.union(fill, {"exec_sha256": other_list})
	not standing_ok(call)
	not allowed(call)
	basis(call) == "none"
	"\"playwright\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan" in reasons(call)
}
