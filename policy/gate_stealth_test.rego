package knight.gate_stealth_test

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

# A profile the catalog lists under its tool's
# disguised_profiles drives a browser made to look like a person's. The rule is keyed on that mark, never on a tool's
# name. A disguised call is signed-only: no standing entry, autonomy level or allow_never_auto entry runs it. And no plan
# proposes one: a call that names a plan, and an approval the harness expanded from a signed plan batch, are refused.
#
# Each refusal test also runs the same call with the mark taken off, which passes, so the disguised rule is what refuses it.
# Each test failed before the fix: the gate had no disguised_call.
#
# The row is written out here, so the tests hold whatever the real row's notes say; test_the_stand_in_is_the_real_row_but_its_status
# checks the copy against the real row.
current := {
	"lanes": ["web"],
	"class": "exploit",
	"status": "current",
	"origin": "third_party",
	"wrapper": "stealth/",
	"license": "Apache-2.0",
	"upstream": "https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-python",
	"profiles": {"crawl": "exploit"},
	"single_port": ["crawl"],
	"browser_profiles": ["crawl"],
	"disguised_profiles": ["crawl"],
}

# `with` on a catalog path merges into the catalog's own row, so a key is taken off by setting it null, which the gate
# reads as no mark, as it reads the browser mark (test_a_mark_the_gate_cannot_read_makes_every_call_to_the_tool_disguised).
unmarked := object.union(current, {"disguised_profiles": null})

crawl := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "web",
	"tool": "stealth",
	"profile": "crawl",
	"target": "juice-shop",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
	"egress_port": 3000,
	"daemon": "knight-net",
}

signoff := object.union(g.signoff, {"lane": "web", "tool": "stealth", "profile": "crawl"})

signed := object.union(crawl, {"approval": signoff})

planned := object.union(crawl, {"planned": true})

# The approval batch.expand writes for one rank of a signed plan batch: the call's own fields and a batch block.
from_batch := object.union(planned, {"approval": object.union(signoff, {"batch": {"nonce": "n1", "plan_sha256": "p1", "plan_entry": 7}})})

entry := {"lane": "web", "tool": "stealth", "profile": "crawl", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

all_effects := ["credential_use", "data_change", "off_plan", "persistence", "privilege_escalation"]

# The gate runs a disguised call only on a target the signed scope's disguise_accepted names. Every
# scope here that lets the call through names juice-shop under it, so each case written before the key still means what
# it meant; the tests at the end take the key away.
accepted := object.union(g.scope, {"disguise_accepted": ["juice-shop"]})

# A scope at level l that lifts every never-auto effect and, past ask, lists a standing entry for the call.
lifted(l) := object.union(accepted, {"autonomy": {"level": l, "allow_never_auto": all_effects}, "standing_approvals": [entry]}) if l != "ask"

lifted("ask") := object.union(accepted, {"autonomy": {"level": "ask", "allow_never_auto": all_effects}})

allowed(i, s, row) if gate.allow with input as i with data.scope as s with data.catalog.tools.stealth as row with time.now_ns as g.noon

reasons(i, s, row) := r if r := gate.deny with input as i with data.scope as s with data.catalog.tools.stealth as row with time.now_ns as g.noon

basis(i, s, row) := b if b := gate.approval_basis with input as i with data.scope as s with data.catalog.tools.stealth as row with time.now_ns as g.noon

disguised(i, row) if gate.disguised_call with input as i with data.catalog.tools.stealth as row

exploit_reason := "\"stealth\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

signed_only_reason := "stealth/crawl disguises its traffic as a person's browser, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval"

planned_reason := "stealth/crawl disguises its traffic as a person's browser, so no plan proposes it and none runs it: knight approve --call for this one call, outside any plan"

batch_reason := "stealth/crawl disguises its traffic as a person's browser, so a signed plan batch never approves it: knight approve --call for this one call"

test_the_real_row_is_marked_disguised_and_current if {
	data.catalog.tools.stealth.disguised_profiles == ["crawl"]
	data.catalog.tools.stealth.browser_profiles == ["crawl"]
	data.catalog.tools.stealth.profiles.crawl == "exploit"
	data.catalog.tools.stealth.status == "current"

	# Its own signature runs it. Unsigned, planned or from a batch, or on a target the scope does not accept, it is refused.
	gate.allow with input as signed with data.scope as accepted with time.now_ns as g.noon
	not gate.allow with input as crawl with data.scope as accepted with time.now_ns as g.noon
	not gate.allow with input as from_batch with data.scope as accepted with time.now_ns as g.noon
	not gate.allow with input as signed with data.scope as g.scope with time.now_ns as g.noon
}

test_the_stand_in_is_the_real_row_but_its_status if {
	real := object.remove(data.catalog.tools.stealth, ["status", "last_reviewed", "notes"])
	object.remove(current, ["status"]) == real
}

test_a_signed_disguised_call_runs_on_knight_net if {
	disguised(signed, current)
	allowed(signed, accepted, current)
	count(reasons(signed, accepted, current)) == 0
	basis(signed, accepted, current) == "signed"
	every l in ["standing", "autonomous"] {
		allowed(signed, lifted(l), current)
		basis(signed, lifted(l), current) == "signed"
	}
}

test_a_disguised_call_is_signed_only_at_every_level if {
	every l in ["standing", "autonomous"] {
		gate.signed_only with input as crawl with data.scope as lifted(l) with data.catalog.tools.stealth as current
		not allowed(crawl, lifted(l), current)
		# One reason, the disguised one, never the exploit reason's plan advice.
		reasons(crawl, lifted(l), current) == {signed_only_reason}
		not gate.standing_ok with input as crawl with data.scope as lifted(l) with data.catalog.tools.stealth as current with time.now_ns as g.noon
		not gate.autonomous_ok with input as crawl with data.scope as lifted(l) with data.catalog.tools.stealth as current with time.now_ns as g.noon

		# The control: with the mark off, the level and the lifted effects run the same call unsigned.
		allowed(crawl, lifted(l), unmarked)
		count(reasons(crawl, lifted(l), unmarked)) == 0
	}

	# At ask too the disguised reason stands alone; with the mark off, the exploit reason, as before.
	not allowed(crawl, lifted("ask"), current)
	reasons(crawl, lifted("ask"), current) == {signed_only_reason}
	reasons(crawl, lifted("ask"), unmarked) == {exploit_reason}
}

# A disguised profile of a FREE class is signed-only
# too, by class and not by case. Every class, every level: with the mark on, an unsigned call is refused in the
# disguised reason and a signed one runs; with the mark off, every call answers as it did before, reasons included.
free_row(cls) := object.union(current, {"class": cls, "profiles": {"crawl": cls}})

test_a_disguised_profile_of_any_class_is_signed_only_at_every_level if {
	every cls in ["recon", "scan", "verify", "analyze"] {
		every l in ["ask", "standing", "autonomous"] {
			# Only a tightening: the mark adds the disguised reason to what the same call met with the mark off (for
			# analyze, its lane's own refusal), and never lets an unsigned call through.
			not allowed(crawl, lifted(l), free_row(cls))
			reasons(crawl, lifted(l), free_row(cls)) == reasons(crawl, lifted(l), bare(cls)) | {signed_only_reason}
		}
	}
	every cls in ["recon", "scan", "verify"] {
		every l in ["ask", "standing", "autonomous"] {
			allowed(signed, lifted(l), free_row(cls))
		}
	}
	every l in ["ask", "standing", "autonomous"] {
		not allowed(crawl, lifted(l), current)
		reasons(crawl, lifted(l), current) == {signed_only_reason}
		allowed(signed, lifted(l), current)
	}
}

bare(cls) := object.union(free_row(cls), {"disguised_profiles": null})

test_an_undisguised_profile_answers_as_before_at_every_class_and_level if {
	# A free class call with no mark runs unsigned at every level, as it did before; analyze meets only its lane's own
	# refusal, never the disguised one; exploit keeps the exploit reason at ask.
	every cls in ["recon", "scan", "verify"] {
		every l in ["ask", "standing", "autonomous"] {
			allowed(crawl, lifted(l), bare(cls))
			count(reasons(crawl, lifted(l), bare(cls))) == 0
		}
	}
	every l in ["ask", "standing", "autonomous"] {
		not signed_only_reason in reasons(crawl, lifted(l), bare("analyze"))
	}
	reasons(crawl, lifted("ask"), unmarked) == {exploit_reason}
}

test_the_rule_is_keyed_on_the_mark_never_on_the_tools_name if {
	# Without the mark the stealth row is no disguised call and not signed-only.
	not disguised(crawl, unmarked)
	not gate.signed_only with input as crawl with data.scope as lifted("autonomous") with data.catalog.tools.stealth as unmarked

	# Another tool given the mark is disguised and signed-only, by the same rule.
	pw := object.union(data.catalog.tools.playwright, {"disguised_profiles": ["browse"]})
	browse := {"engagement": "lab-001", "run_id": "r1", "lane": "web", "tool": "playwright", "profile": "browse", "target": "juice-shop"}
	gate.disguised_call with input as browse with data.catalog.tools.playwright as pw
	gate.signed_only with input as browse with data.catalog.tools.playwright as pw
	not gate.disguised_call with input as browse

	# A profile of the tool the mark does not list is not disguised.
	not disguised(object.union(crawl, {"profile": "other"}), current)
}

test_a_mark_the_gate_cannot_read_makes_every_call_to_the_tool_disguised if {
	every mark in ["crawl", {"crawl": true}, [1], [["crawl"]], true, 7, ""] {
		disguised(crawl, object.union(current, {"disguised_profiles": mark}))
		disguised(object.union(crawl, {"profile": "other"}), object.union(current, {"disguised_profiles": mark}))
	}

	# A null key marks nothing, as the browser mark reads it.
	not disguised(crawl, object.union(current, {"disguised_profiles": null}))
}

test_a_planned_disguised_call_is_refused_whatever_signs_it if {
	signed_planned := object.union(planned, {"approval": signoff})
	every l in ["ask", "standing", "autonomous"] {
		not allowed(signed_planned, lifted(l), current)
		reasons(signed_planned, lifted(l), current) == {planned_reason}
		not allowed(planned, lifted(l), current)
		planned_reason in reasons(planned, lifted(l), current)

		# A plan cannot ask for it to be signed either: knight plan reads needs_signature.
		not gate.needs_signature with input as planned with data.scope as lifted(l) with data.catalog.tools.stealth as current with time.now_ns as g.noon

		# The control: the same planned and signed call with the mark off runs.
		allowed(signed_planned, lifted(l), unmarked)
	}

	# A planned field that is set but not false refuses too, so the gate never reads a value it does not know as unplanned.
	every v in ["yes", 1, {}, null] {
		not allowed(object.union(signed, {"planned": v}), accepted, current)
	}
	allowed(object.union(signed, {"planned": false}), accepted, current)
}

test_an_approval_expanded_from_a_signed_plan_batch_is_refused if {
	every l in ["ask", "standing", "autonomous"] {
		not allowed(from_batch, lifted(l), current)
		reasons(from_batch, lifted(l), current) == {planned_reason, batch_reason}

		# Unplanned, the batch block alone refuses it.
		unplanned := object.remove(from_batch, ["planned"])
		not allowed(unplanned, lifted(l), current)
		reasons(unplanned, lifted(l), current) == {batch_reason}

		# A batch block of any value, null included, refuses it.
		every b in [null, {}, "n1", []] {
			not allowed(object.union(unplanned, {"approval": object.union(signoff, {"batch": b})}), lifted(l), current)
		}

		# The control: the batch's approval runs the same call with the mark off.
		allowed(from_batch, lifted(l), unmarked)
	}
}

test_a_disguised_call_off_knight_net_or_off_scope_is_refused_even_signed if {
	every daemon in ["lanes", "knight-re"] {
		not allowed(object.union(signed, {"daemon": daemon}), accepted, current)
	}
	not allowed(object.union(signed, {"target": "tunnel"}), accepted, current)
	not allowed(object.union(signed, {"lane": "scout"}), accepted, current)
}

# No key of the signed scope said the client accepted the disguise, so a signature for the one
# call was enough. Now a disguised call runs only on a target the scope's disguise_accepted names, and every other
# value refuses it in words of its own, at every level, signed or not. Each test below but the control failed before
# M2: the gate read no disguise_accepted, so the signed call ran under every one of these scopes.
accepted_reason := "stealth/crawl disguises its traffic as a person's browser, and the signed scope's disguise_accepted does not name \"juice-shop\": the client has not accepted a disguised crawl of that target"

# The scope s with disguise_accepted taken away, and with it set to v.
unaccepted(s) := object.remove(s, ["disguise_accepted"])

accepting(s, v) := object.union(unaccepted(s), {"disguise_accepted": v})

# Values that do not name juice-shop: an empty list, a list of other scope targets, the name as a string and not a
# list, a mapping, a null and lists whose entries are not strings.
not_naming := [[], ["keycloak", "10.20.0.0/24"], "juice-shop", {"juice-shop": true}, null, [7], [["juice-shop"]], [null]]

test_a_signed_disguised_call_runs_on_a_target_the_scope_accepts_a_disguise_for if {
	allowed(signed, accepted, current)
	count(reasons(signed, accepted, current)) == 0

	# The entry is read by the gate's spelling rules, as a capture segment is: case and one trailing dot do not count.
	allowed(signed, accepting(g.scope, ["JUICE-SHOP."]), current)
	allowed(signed, accepting(g.scope, ["keycloak", "juice-shop"]), current)
	every l in ["ask", "standing", "autonomous"] {
		allowed(signed, lifted(l), current)
		basis(signed, lifted(l), current) == "signed"
	}

	# knight plan may ask for the call to be signed only while the scope accepts the disguise.
	gate.needs_signature with input as crawl with data.scope as accepted with data.catalog.tools.stealth as current with time.now_ns as g.noon
	not gate.needs_signature with input as crawl with data.scope as g.scope with data.catalog.tools.stealth as current with time.now_ns as g.noon
}

test_a_signed_disguised_call_is_refused_when_the_scope_has_no_disguise_accepted if {
	every l in ["ask", "standing", "autonomous"] {
		not allowed(signed, unaccepted(lifted(l)), current)
		reasons(signed, unaccepted(lifted(l)), current) == {accepted_reason}
	}
	not allowed(signed, g.scope, current)
	reasons(signed, g.scope, current) == {accepted_reason}
}

test_a_signed_disguised_call_is_refused_when_disguise_accepted_does_not_name_its_target if {
	every v in not_naming {
		not allowed(signed, accepting(g.scope, v), current)
		reasons(signed, accepting(g.scope, v), current) == {accepted_reason}
		every l in ["ask", "standing", "autonomous"] {
			not allowed(signed, accepting(lifted(l), v), current)
			reasons(signed, accepting(lifted(l), v), current) == {accepted_reason}
		}
	}
}

test_an_unsigned_disguised_call_is_given_both_reasons_when_the_target_is_not_accepted if {
	every l in ["ask", "standing", "autonomous"] {
		reasons(crawl, unaccepted(lifted(l)), current) == {signed_only_reason, accepted_reason}
		reasons(crawl, accepting(lifted(l), ["keycloak"]), current) == {signed_only_reason, accepted_reason}
	}
}

test_a_disguised_profile_of_a_free_class_needs_the_acceptance_too if {
	every cls in ["recon", "scan", "verify"] {
		every l in ["ask", "standing", "autonomous"] {
			allowed(signed, lifted(l), free_row(cls))
			not allowed(signed, unaccepted(lifted(l)), free_row(cls))
			accepted_reason in reasons(signed, unaccepted(lifted(l)), free_row(cls))
		}
	}
}

# The control: a call that is not disguised answers as it did before, with the key or without it.
test_a_call_that_is_not_disguised_does_not_read_disguise_accepted if {
	every l in ["standing", "autonomous"] {
		allowed(crawl, unaccepted(lifted(l)), unmarked)
		count(reasons(crawl, unaccepted(lifted(l)), unmarked)) == 0
		allowed(crawl, accepting(lifted(l), "juice-shop"), unmarked)
	}
	reasons(crawl, unaccepted(lifted("ask")), unmarked) == {exploit_reason}
	every cls in ["recon", "scan", "verify"] {
		every l in ["ask", "standing", "autonomous"] {
			allowed(crawl, unaccepted(lifted(l)), bare(cls))
			count(reasons(crawl, unaccepted(lifted(l)), bare(cls))) == 0
		}
	}
	g.allowed(g.recon)
	g.allowed_with(g.recon, accepting(g.scope, "juice-shop"))
}
