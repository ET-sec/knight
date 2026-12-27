package knight.gate_proposed_profile_test

import rego.v1

import data.knight.gate
import data.knight.gate_signin_current_test as s
import data.knight.gate_test.noon

# A profile the catalog lists under its tool's proposed_profiles waits for its live test: the gate refuses every call to
# it, signed or not, while the tool's other profiles answer as before. Each test failed before the rule was written.
held_reason(tool, prof) := sprintf("tool %q holds its profile %q back as proposed: its live test has not passed yet, so the gate refuses it", [tool, prof])

held(i, row) if gate.profile_proposed with input as i with data.catalog.tools.signin.proposed_profiles as row

reasons(i, row) := x if x := gate.deny with input as i with data.scope as s.lab_scope with data.catalog.tools.signin.proposed_profiles as row with time.now_ns as noon

allowed(i, row) if gate.allow with input as i with data.scope as s.lab_scope with data.catalog.tools.signin.proposed_profiles as row with time.now_ns as noon

test_the_real_row_holds_seed_back_and_no_other_profile if {
	data.catalog.tools.signin.proposed_profiles == ["seed"]
	not gate.allow with input as s.signed(s.call("seed")) with data.scope as s.lab_scope with time.now_ns as noon
	held_reason("signin", "seed") in gate.deny with input as s.signed(s.call("seed")) with data.scope as s.lab_scope with time.now_ns as noon
	every p in ["account", "swap", "upgrade"] {
		gate.allow with input as s.signed(s.call(p)) with data.scope as s.lab_scope with time.now_ns as noon
	}
}

test_the_mark_alone_is_what_refuses_the_signed_call if {
	allowed(s.signed(s.call("seed")), null)
	not allowed(s.signed(s.call("seed")), ["seed"])
	held_reason("signin", "seed") in reasons(s.signed(s.call("seed")), ["seed"])
	count(reasons(s.signed(s.call("seed")), null)) == 0
}

test_a_mark_the_gate_cannot_read_holds_every_profile if {
	every row in ["seed", {}, true, 3, ["seed", 3]] {
		every p in ["account", "swap", "seed", "upgrade"] {
			held(s.signed(s.call(p)), row)
			not allowed(s.signed(s.call(p)), row)
			held_reason("signin", p) in reasons(s.signed(s.call(p)), row)
		}
	}
	not held(s.signed(s.call("account")), null)
}

test_a_proposed_tool_keeps_its_own_reason_alone if {
	i := {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "confirm", "profile": "bearer", "target": "juice-shop"}
	found := gate.deny with input as i with data.scope as s.lab_scope with data.catalog.tools.confirm.proposed_profiles as ["bearer"] with time.now_ns as noon
	"tool \"confirm\" has status \"proposed\", which the gate refuses" in found
	not held_reason("confirm", "bearer") in found
}
