package knight.gate_ffuf_test

# ffuf guesses pages (dir) and parameter names (params) on one approved site.
# A guessed page can be one that deletes or changes something, so both
# profiles are exploit class and carry data_change, which no standing approval
# and no autonomy level covers. The tests read ffuf's own row of the catalog, and
# one reads that row with its status alone set back to proposed.

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

catalog := data.catalog.tools

proposed := object.union(catalog, {"ffuf": object.union(catalog.ffuf, {"status": "proposed"})})

profiles := {"dir", "params"}

call(p) := {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "ffuf", "profile": p, "target": "juice-shop", "args_sha256": "aaa", "exec_sha256": "eee", "daemon": "knight-net", "egress_port": 80}

approval(p) := object.union(g.signoff, {"lane": "web", "tool": "ffuf", "profile": p})

signed(p) := object.union(call(p), {"approval": approval(p)})

# A scope whose standing approval names this very call, and which lists data_change among the effects it allows.
standing(p) := object.union(g.scope, {
	"autonomy": {"level": "standing", "allow_never_auto": ["data_change"]},
	"standing_approvals": [{"lane": "web", "tool": "ffuf", "profile": p, "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}],
})

A(i, s, t) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

D(i, s, t) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

test_ffuf_is_current_with_two_exploit_class_profiles_on_one_port_that_may_change_data if {
	entry := data.catalog.tools.ffuf
	entry.status == "current"
	entry.class == "exploit"
	entry.lanes == ["web"]
	entry.wrapper == "ffuf/"
	entry.profiles == {"dir": "exploit", "params": "exploit"}
	entry.profile_never_auto == {"dir": ["data_change"], "params": ["data_change"]}
	entry.single_port == ["dir", "params"]
}

test_the_same_row_set_back_to_proposed_is_refused_even_with_a_signed_approval if {
	every p in profiles {
		A(signed(p), g.scope, catalog)
		not A(signed(p), g.scope, proposed)
		"tool \"ffuf\" has status \"proposed\", which the gate refuses" in D(signed(p), g.scope, proposed)
	}
}

test_a_guessing_call_runs_under_its_own_signed_approval if {
	every p in profiles {
		A(signed(p), g.scope, catalog)
		count(D(signed(p), g.scope, catalog)) == 0
	}
}

test_an_unsigned_guessing_call_is_refused if {
	every p in profiles {
		A(signed(p), g.scope, catalog)
		not A(call(p), g.scope, catalog)
		D(call(p), g.scope, catalog) == {"\"ffuf\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"}
	}
}

test_an_approval_of_the_other_profile_or_one_not_verified_does_not_carry_it if {
	every p in profiles {
		some other in (profiles - {p})
		A(signed(p), g.scope, catalog)
		not A(object.union(call(p), {"approval": approval(other)}), g.scope, catalog)
		not A(object.union(call(p), {"approval": object.union(approval(p), {"signature_verified": false})}), g.scope, catalog)
	}
}

test_a_standing_approval_does_not_carry_a_guessing_call if {
	every p in profiles {
		planned := object.union(call(p), {"planned": true})
		A(object.union(planned, {"approval": approval(p)}), standing(p), catalog)
		not A(planned, standing(p), catalog)
		some msg in D(planned, standing(p), catalog)
		contains(msg, "runs only on its own signed approval")

		# The same standing approval carries the call once the profile is said to change nothing, so it is the effect
		# that keeps it out.
		harmless := object.union(object.remove(catalog, ["ffuf"]), {"ffuf": object.remove(catalog.ffuf, ["profile_never_auto"])})
		A(planned, standing(p), harmless)
	}
}

test_the_autonomous_level_does_not_carry_a_guessing_call if {
	every p in profiles {
		s := object.union(g.scope, {"autonomy": {"level": "autonomous", "allow_never_auto": ["data_change"]}})
		planned := object.union(call(p), {"planned": true})
		A(object.union(planned, {"approval": approval(p)}), s, catalog)
		not A(planned, s, catalog)
	}
}

test_a_guessing_call_is_refused_off_knight_net_and_without_its_one_port if {
	every p in profiles {
		A(signed(p), g.scope, catalog)
		not A(object.union(signed(p), {"daemon": "lanes"}), g.scope, catalog)
		not A(object.remove(signed(p), ["egress_port"]), g.scope, catalog)
	}
}

test_a_guessing_call_at_a_target_outside_the_scope_is_refused if {
	every p in profiles {
		A(signed(p), g.scope, catalog)
		other := object.union(call(p), {"target": "elsewhere.example.com"})
		not A(object.union(other, {"approval": object.union(approval(p), {"target": "elsewhere.example.com"})}), g.scope, catalog)
	}
}
