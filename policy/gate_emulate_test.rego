package knight.gate_emulate_test

# A call of an emulate tool, of
# any class but analyze, runs attack code on its target, so the target must be
# the host or an address of an entry of the signed scope's emulation_hosts as
# well as a target, and the address a name resolves to must be one its own
# entry lists. The rule holds a call whose lane is emulate and a call of a
# tool whose lanes hold emulate. A scope with no emulation_hosts, one whose
# value is not a list, or one whose entries are no objects or name a range,
# lists no host. Calls of every other tool, and analyze calls, are not held to
# it.
#
# invoke-atomic is current with its run profile; the
# helpers still name its status, so a later demotion leaves these tests about
# the host rule and not about the status.

import rego.v1

import data.knight.gate
import data.knight.gate_test.noon
import data.knight.gate_test.recon
import data.knight.gate_test.scope

# The base64 body of an ssh-ed25519 public key; the gate reads it nowhere.
host_key := "AAAAC3NzaC1lZDI1NTE5AAAAIAbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg"

entry(h) := {"host": h, "ssh_ed25519": host_key}

named(h, addresses) := {"host": h, "addresses": addresses, "ssh_ed25519": host_key}

# One Atomic test of technique `t`, as the call's test input names it.
atomic_test(t) := sprintf("%s/cccb070c-df86-4216-a5bc-9fb60c74e27c", [t])

emulate := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "emulate",
	"tool": "invoke-atomic",
	"profile": "run",
	"egress_port": 22,
	"target": "juice-shop",
	"inputs": {"session": "ssh", "port": 22, "test": atomic_test("T1082")},
	"args_sha256": "aaa",
	"exec_sha256": "eee",
}

signoff := {
	"signature_verified": true,
	"signed_by": "operator-1",
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "emulate",
	"tool": "invoke-atomic",
	"profile": "run",
	"target": "juice-shop",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
	"expires": "2026-10-16T00:00:00Z",
}

approved := object.union(emulate, {"approval": signoff})

# The emulate call as the harness hands it once it resolved the name.
resolved(a) := object.union(approved, {"resolved_address": a})

called := resolved("10.20.0.5")

hosts(h) := object.union(scope, {"emulation_hosts": h})

listed := hosts([named("juice-shop", ["10.20.0.5"])])

unlisted_reason := "\"invoke-atomic\" runs attack code on its target, and the signed scope does not list that target under emulation_hosts"

address_reason(a) := sprintf("\"invoke-atomic\" runs attack code on %s, the address %q resolves to, and the signed scope's emulation_hosts entry for that host does not list it", [a, "juice-shop"])

unresolved_reason := "\"invoke-atomic\" runs attack code on the host \"juice-shop\" names, and the call carries no resolved address to hold to the addresses its emulation_hosts entry lists"

checks(i, s) if {
	gate.checks_but_approval with input as i with data.scope as s with time.now_ns as noon
		with data.catalog.tools["invoke-atomic"].status as "current"
}

reasons(i, s) := r if {
	r := gate.deny with input as i with data.scope as s with time.now_ns as noon
		with data.catalog.tools["invoke-atomic"].status as "current"
}

current(i, s) if {
	gate.allow with input as i with data.scope as s with time.now_ns as noon
		with data.catalog.tools["invoke-atomic"].status as "current"
}

no_emulate_reason(r) if {
	every m in r {
		not contains(m, "emulation_hosts")
	}
}

# --- the plan's two tests ---------------------------------------------------

test_emulate_refused_for_an_unlisted_host if {
	not checks(called, scope)
	unlisted_reason in reasons(called, scope)
	not current(called, scope)
}

test_emulate_allowed_for_a_listed_host_with_approval if {
	checks(called, listed)
	current(called, listed)
	no_emulate_reason(reasons(called, listed))
}

# --- what still holds a listed host back -------------------------------------

test_a_listed_host_without_a_signed_approval_is_not_allowed if {
	not current(object.remove(called, ["approval"]), listed)
}

test_a_listed_host_is_still_held_to_the_targets if {
	i := object.union(called, {"target": "dvwa"})
	not checks(i, hosts([named("juice-shop", ["10.20.0.5"]), named("dvwa", ["10.20.0.5"])]))
}

# --- what lists no host -------------------------------------------------------

test_another_host_listed_is_refused if {
	s := hosts([named("keycloak", ["10.20.0.5"])])
	not checks(called, s)
	unlisted_reason in reasons(called, s)
}

test_a_value_that_is_not_a_list_or_an_entry_that_is_not_an_object_lists_nothing if {
	every v in ["juice-shop", {"juice-shop": true}, null, 1, ["juice-shop"], [null], [{"host": 5}]] {
		not checks(called, hosts(v))
		unlisted_reason in reasons(called, hosts(v))
	}
}

test_a_range_holding_the_address_is_no_emulation_host if {
	i := object.union(approved, {"target": "10.20.0.5", "approval": object.union(signoff, {"target": "10.20.0.5"})})
	checks(i, hosts([entry("10.20.0.5")]))
	not checks(i, hosts([entry("10.20.0.0/24")]))
	unlisted_reason in reasons(i, hosts([entry("10.20.0.0/24")]))
	not checks(called, hosts([named("juice-shop", ["10.20.0.0/24"])]))
}

# --- a name is bound to its own entry's addresses --------------

test_a_listed_name_resolving_to_an_address_its_entry_does_not_list_is_refused if {
	s := hosts([named("juice-shop", ["10.20.0.6"])])
	not checks(called, s)
	address_reason("10.20.0.5") in reasons(called, s)
}

test_an_address_listed_under_another_entry_does_not_cover_a_name if {
	s := hosts([named("juice-shop", ["10.20.0.6"]), entry("10.20.0.5")])
	not checks(called, s)
	address_reason("10.20.0.5") in reasons(called, s)
}

test_a_name_whose_address_no_target_holds_is_refused_unless_its_entry_lists_it if {
	# 10.30.0.9 is in no target: the gate once let a listed name go there.
	s := hosts([named("juice-shop", ["10.20.0.5"])])
	address_reason("10.30.0.9") in reasons(resolved("10.30.0.9"), s)
}

test_a_name_call_with_no_resolved_address_is_refused if {
	not checks(approved, listed)
	unresolved_reason in reasons(approved, listed)
}

test_a_call_naming_a_listed_address_needs_no_resolved_address if {
	i := object.union(approved, {"target": "10.20.0.5", "approval": object.union(signoff, {"target": "10.20.0.5"})})
	checks(i, listed)
	no_emulate_reason(reasons(i, listed))
}

# --- what is held to it, and what is not --------------------------------------

test_a_call_of_another_tool_needs_no_emulation_host if {
	checks(recon, scope)
	no_emulate_reason(reasons(recon, scope))
}

# caldera-import is current, and its row's one profile, import, is of the analyze
# class, so the call names it as the harness does; a call that names no profile has no class and is held to the rule.
test_an_analyze_call_in_the_emulate_lane_needs_no_emulation_host if {
	i := object.union(emulate, {"tool": "caldera-import", "profile": "import", "egress_port": 8443})
	r := gate.deny with input as i with data.scope as scope with time.now_ns as noon
	not "tool \"caldera-import\" has status \"proposed\", which the gate refuses" in r
	no_emulate_reason(r)
}

test_an_emulate_call_of_a_class_other_than_analyze_is_held_to_the_rule if {
	r := gate.deny with input as object.union(called, {"profile": "prereqs"}) with data.scope as scope
		with time.now_ns as noon
		with data.catalog.tools["invoke-atomic"].status as "current"
		with data.catalog.tools["invoke-atomic"].profiles as {"prereqs": "active"}
	unlisted_reason in r
}

# A tool whose lanes hold emulate is held to the rule under any
# lane its call names.
test_an_emulate_tool_called_under_another_lane_is_held_to_the_rule if {
	i := object.union(called, {"lane": "infra", "approval": object.union(signoff, {"lane": "infra"})})
	r := gate.deny with input as i with data.scope as scope with time.now_ns as noon
		with data.catalog.tools["invoke-atomic"].status as "current"
		with data.catalog.tools["invoke-atomic"].lanes as ["emulate", "infra"]
	unlisted_reason in r
	not gate.checks_but_approval with input as i with data.scope as scope with time.now_ns as noon
		with data.catalog.tools["invoke-atomic"].status as "current"
		with data.catalog.tools["invoke-atomic"].lanes as ["emulate", "infra"]
}

emulate_class_covered(t) if not "emulate" in t.lanes

emulate_class_covered(t) if {
	t.class in {"exploit", "analyze"}
	every c in object.get(t, "profiles", {}) {
		c in {"exploit", "analyze"}
	}
}

test_every_emulate_lane_tool_has_a_class_the_rule_was_written_for if {
	every t in data.catalog.tools {
		emulate_class_covered(t)
	}
}

test_an_address_host_holds_the_resolved_address_it_is if {
	i := object.union(approved, {"target": "10.20.0.5", "resolved_address": "10.20.0.5", "approval": object.union(signoff, {"target": "10.20.0.5"})})
	checks(i, hosts([entry("10.20.0.5")]))
	no_emulate_reason(reasons(i, hosts([entry("10.20.0.5")])))
}

# --- The never-auto effects (plan, policy test of 1.3) -----------

autonomy(level, lifted) := object.union(listed, {"autonomy": {"level": level, "allow_never_auto": lifted}})

test_invoke_atomic_is_current_exploit_class_with_its_three_never_auto_effects if {
	t := data.catalog.tools["invoke-atomic"]
	t.status == "current"
	t.class == "exploit"
	t.profiles == {"run": "exploit"}
	{e | some e in t.never_auto} == {"privilege_escalation", "persistence", "data_change"}
}

# Every invoke-atomic call the harness sends names its test account (run.emulate_slots refuses one that does not), and
# a call that names an account listed for its target carries credential_use, which no scope waives (sign_in_unwaivable).
# So every emulate call runs on its own signed approval, which names the account: a standing
# approval, any autonomy level and allow_never_auto naming all four of its effects leave it refused, with the sign-in
# reason. Failed before the fix: the test held a call with no account, so it said nothing of the call the harness sends.
atomic_account := {"id": "atomic", "target": "juice-shop", "role": "tester", "credential_ref": "lab-atomic", "credential_kind": "ssh_key"}

four := ["privilege_escalation", "persistence", "data_change", "off_plan"]

# At ask a scope lists no standing approval (the gate refuses one there), so only the other two levels carry it.
with_key(level, lifted) := object.union(autonomy(level, lifted), {"accounts": [atomic_account]}) if level == "ask"

with_key(level, lifted) := object.union(autonomy(level, lifted), {
	"accounts": [atomic_account],
	"standing_approvals": [{"lane": "emulate", "tool": "invoke-atomic", "profile": "run", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}],
}) if level != "ask"

keyed := object.union(called, {"account": "atomic", "approval": object.union(signoff, {"account": "atomic"})})

atomic_reason := "a call that signs in as a test account uses a credential and needs a signed approval: knight approve --call for that call, or knight approve --plan for its plan; no standing approval, autonomy level or allow_never_auto entry covers it"

test_every_invoke_atomic_call_needs_its_own_signed_approval_whatever_the_scope_lifts if {
	unsigned := object.remove(keyed, ["approval"])
	every level in ["ask", "standing", "autonomous"] {
		effects := gate.call_effects with input as unsigned with data.scope as with_key(level, four) with time.now_ns as noon
		"credential_use" in effects
		not gate.allow with input as unsigned with data.scope as with_key(level, four) with time.now_ns as noon
		said := gate.deny with input as unsigned with data.scope as with_key(level, four) with time.now_ns as noon
		atomic_reason in said
	}

	# The signed approval for the exact call, naming the account, runs it at every level, lifted or not.
	every level in ["ask", "standing", "autonomous"] {
		gate.allow with input as keyed with data.scope as with_key(level, []) with time.now_ns as noon
		gate.allow with input as keyed with data.scope as with_key(level, four) with time.now_ns as noon
	}

	# An approval that names no account covers no call that names one.
	not gate.allow with input as object.union(object.remove(keyed, ["approval"]), {"approval": signoff}) with data.scope as with_key("ask", []) with time.now_ns as noon
}

# A call that names no account carries no
# credential_use, so with its effects lifted a standing approval or the autonomous level ran it as far as the gate
# read; only the run loop's emulate_slots, before the gate, stopped it. Now every call that runs attack code on an
# emulation host is signed only. Failed before the fix: the gate allowed the call at both levels.
own_approval_reason := "invoke-atomic/run runs attack code on its emulation host, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval"

test_an_emulate_call_that_names_no_account_runs_only_on_its_own_signed_approval if {
	bare := object.remove(called, ["approval"])
	every level in ["standing", "autonomous"] {
		gate.signed_only with input as bare with data.scope as with_key(level, four) with time.now_ns as noon
		not gate.allow with input as bare with data.scope as with_key(level, four) with time.now_ns as noon
		said := gate.deny with input as bare with data.scope as with_key(level, four) with time.now_ns as noon
		own_approval_reason in said
		gate.allow with input as called with data.scope as with_key(level, four) with time.now_ns as noon
	}

	# At ask no level or standing entry could cover the call, so the reason that says neither does is not given.
	asked := gate.deny with input as bare with data.scope as with_key("ask", []) with time.now_ns as noon
	not own_approval_reason in asked
}

test_a_call_that_runs_no_attack_code_on_an_emulation_host_is_not_signed_only_by_that_rule if {
	# caldera-import has a profile, and a call that names none has no class the gate can read.
	import_call := object.union(object.remove(emulate, ["egress_port"]), {"tool": "caldera-import", "profile": "import"})
	not gate.signed_only with input as import_call with data.scope as listed with time.now_ns as noon
	not gate.signed_only with input as recon with data.scope as listed with time.now_ns as noon
}

# --- A profile step whose lane or tool the scope disallows does not plan ---
# emulate-1 plans an actor's step only as the emulate lane's invoke-atomic call on an
# emulation host (rules/emulate_1.py); any other step is a note. The gate refuses the
# call such a step would make even under a signed approval naming it, and an approval
# from a signed plan batch reaches the gate in this same form, so a plan that held
# such a step could not run it either.
# A signed approval of exactly call `i`, its profile included (none for a tool with no profiles), so a case below is
# refused for the rule it names and never for an approval that names another call.
signed_step(i) := object.union(object.remove(i, ["approval"]), {"approval": object.union(object.remove(signoff, ["profile"]), object.union(
	{"lane": i.lane, "tool": i.tool, "target": i.target, "account": "atomic"},
	{k: v | some k in ["profile"]; v := i[k]},
))})

test_a_profile_step_whose_lane_or_tool_the_scope_disallows_does_not_plan if {
	# Another lane for invoke-atomic: the catalog gives it the emulate lane alone.
	other_lane := signed_step(object.union(keyed, {"lane": "scout"}))
	not gate.allow with input as other_lane with data.scope as with_key("ask", []) with time.now_ns as noon
	lane_said := gate.deny with input as other_lane with data.scope as with_key("ask", []) with time.now_ns as noon
	"lane \"scout\" may not use \"invoke-atomic\"" in lane_said

	# Another tool for the emulate step: nmap is no emulate lane tool.
	# nmap has no profiles and no one-port profile, so its call names neither, and the approval is of that call.
	other_tool := signed_step(object.union(object.remove(keyed, ["profile", "egress_port"]), {"tool": "nmap"}))
	not gate.allow with input as other_tool with data.scope as with_key("ask", []) with time.now_ns as noon
	tool_said := gate.deny with input as other_tool with data.scope as with_key("ask", []) with time.now_ns as noon
	"lane \"emulate\" may not use \"nmap\"" in tool_said

	# A host no emulation_hosts entry holds, though the scope lists it as a target.
	elsewhere := signed_step(object.union(keyed, {"target": "other.lab.test", "resolved_address": "10.20.0.9"}))
	wider := object.union(with_key("ask", []), {"targets": ["juice-shop", "other.lab.test"]})
	not gate.allow with input as elsewhere with data.scope as wider with time.now_ns as noon
	unlisted_reason in gate.deny with input as elsewhere with data.scope as wider with time.now_ns as noon

	# The step the rule plans, signed, runs.
	gate.allow with input as keyed with data.scope as with_key("ask", []) with time.now_ns as noon
}

# --- denied techniques -------------------
# docs/tools/emulate.md said a gate rule must refuse a denied technique even under
# a valid approval, and there was none: the allowlist, the repo checker and the
# plan's screen held the line. Each test but the last failed before the rule.
testing(test) := object.union(keyed, {"inputs": object.union(keyed.inputs, {"test": test})})

never_runs(t) := sprintf("the Atomic test's technique %s is one Knight never runs: it clears logs, impairs the defender, does damage or is command and control, so nothing that signs the call lets it run", [t])

is_social(t) := sprintf("the Atomic test's technique %s is social engineering, which Knight never runs, so nothing that signs the call lets it run", [t])

no_test_reason := "an invoke-atomic call names the one Atomic test it runs as <technique>/<guid>, and this call names none the gate can read"

# Two tests for each level, the retired ids apart: the gate runs once for each technique, and all three levels in one test
# took longer than the 5 seconds opa test gives a test.
retired := {
	"T1024", "T1026", "T1032", "T1043", "T1065", "T1079", "T1094", "T1172", "T1188", "T1483", "T1487",
	"T1488", "T1492", "T1493", "T1494", "T1054", "T1089", "T1116", "T1130", "T1144", "T1148", "T1150",
	"T1162", "T1174", "T1198", "T1536", "T1547.011", "T1099", "T1107", "T1126", "T1146", "T1192",
	"T1193", "T1194", "T1656", "T1672",
}

unretired := gate.denied_atomic_techniques - retired

denied_whatever_signs_it(level, techniques) if {
	scope := with_key(level, four)
	every t in techniques {
		i := testing(atomic_test(t))
		not gate.allow with input as i with data.scope as scope with time.now_ns as noon
	}
	said := gate.deny with input as testing(atomic_test("T1070")) with data.scope as scope with time.now_ns as noon
	said == {never_runs("T1070")}
}

test_a_denied_technique_is_refused_under_its_own_signed_approval_at_ask if denied_whatever_signs_it("ask", unretired)

test_a_retired_id_of_a_denied_technique_is_refused_the_same_way_at_ask if denied_whatever_signs_it("ask", retired)

test_a_denied_technique_is_refused_under_its_own_signed_approval_at_standing if denied_whatever_signs_it("standing", unretired)

test_a_retired_id_of_a_denied_technique_is_refused_the_same_way_at_standing if denied_whatever_signs_it("standing", retired)

test_a_denied_technique_is_refused_under_its_own_signed_approval_at_autonomous if denied_whatever_signs_it("autonomous", unretired)

test_a_retired_id_of_a_denied_technique_is_refused_the_same_way_at_autonomous if denied_whatever_signs_it("autonomous", retired)

test_a_sub_technique_of_a_denied_technique_is_refused_by_its_parent if {
	every t in ["T1070.001", "T1562.006", "T1491.001", "T1071.004"] {
		i := testing(atomic_test(t))
		not gate.checks_but_approval with input as i with data.scope as with_key("ask", []) with time.now_ns as noon
		never_runs(substring(t, 0, 5)) in gate.deny with input as i with data.scope as with_key("ask", []) with time.now_ns as noon
	}
}

# T1547.011 was retired into T1647, which is denied, and its parent T1547 is not: the rule read parents alone.
test_a_retired_sub_technique_is_refused_by_its_own_id_and_its_siblings_are_not if {
	scope := with_key("ask", [])
	retired_one := testing(atomic_test("T1547.011"))
	not gate.checks_but_approval with input as retired_one with data.scope as scope with time.now_ns as noon
	gate.deny == {never_runs("T1547.011")} with input as retired_one with data.scope as scope with time.now_ns as noon
	gate.allow with input as testing(atomic_test("T1547.001")) with data.scope as scope with time.now_ns as noon
}

# Out of scope by the ground rules, and false in the words above, since none of these
# clears a log or does damage. Each was allowed under its own signature before.
test_social_engineering_is_refused_under_its_own_signed_approval_in_words_of_its_own if {
	every level in ["ask", "standing", "autonomous"] {
		every t in ["T1566.002", "T1598", "T1534", "T1684", "T1684.001", "T1684.002", "T1193", "T1656"] {
			i := testing(atomic_test(t))
			not gate.allow with input as i with data.scope as with_key(level, four) with time.now_ns as noon
			said := gate.deny with input as i with data.scope as with_key(level, four) with time.now_ns as noon
			said == {is_social(substring(t, 0, 5))}
		}
	}
}

test_a_denied_technique_is_never_planned_as_waiting_for_a_signature if {
	unsigned := object.remove(testing(atomic_test("T1486")), ["approval"])
	not gate.needs_signature with input as unsigned with data.scope as with_key("ask", []) with time.now_ns as noon
	gate.needs_signature with input as object.remove(keyed, ["approval"]) with data.scope as with_key("ask", []) with time.now_ns as noon
}

test_a_call_that_names_no_test_the_gate_can_read_is_refused if {
	good := atomic_test("T1082")
	every test in [null, 5, ["T1082"], "", "T1082", concat("", [good, "\n"]), concat("", [" ", good]), lower(good), upper(good), concat("", [good, "/T1070"])] {
		not gate.allow with input as testing(test) with data.scope as with_key("ask", []) with time.now_ns as noon
		no_test_reason in gate.deny with input as testing(test) with data.scope as with_key("ask", []) with time.now_ns as noon
	}
	every i in [object.remove(keyed, ["inputs"]), object.union(object.remove(keyed, ["inputs"]), {"inputs": null}), object.union(object.remove(keyed, ["inputs"]), {"inputs": {"port": 22}})] {
		not gate.allow with input as i with data.scope as with_key("ask", []) with time.now_ns as noon
		no_test_reason in gate.deny with input as i with data.scope as with_key("ask", []) with time.now_ns as noon
	}
}

# A tool the catalog does not list as current has no class the gate can read. Each rule still holds its call, the strict
# side, and none of the three says what the call would do, which the gate cannot tell. Each
# reason was given before the fix.
test_a_call_of_no_readable_class_is_held_and_told_only_what_the_gate_can_read if {
	import_call := object.remove(object.union(keyed, {"tool": "caldera-import"}), ["profile", "egress_port", "approval"])
	held := gate.deny with input as import_call with data.scope as with_key("standing", four) with time.now_ns as noon
		with data.catalog.tools["caldera-import"].status as "proposed"
	"tool \"caldera-import\" has status \"proposed\", which the gate refuses" in held
	every m in held {
		not contains(m, "runs attack code on its emulation host, so no standing approval")
	}
	gate.signed_only with input as import_call with data.scope as with_key("standing", four) with time.now_ns as noon
		with data.catalog.tools["caldera-import"].status as "proposed"

	# Signed or not, at every level, neither call is allowed.
	every level in ["ask", "standing", "autonomous"] {
		every i in [import_call, object.union(import_call, {"approval": object.union(signoff, {"tool": "caldera-import"})})] {
			not gate.allow with input as i with data.scope as with_key(level, four) with time.now_ns as noon
				with data.catalog.tools["caldera-import"].status as "proposed"
		}
		every test in [atomic_test("T1070"), "T1082"] {
			not gate.allow with input as testing(test) with data.scope as with_key(level, four) with time.now_ns as noon
				with data.catalog.tools["invoke-atomic"].status as "proposed"
		}
	}

	every test in [atomic_test("T1070"), "T1082"] {
		i := testing(test)
		not gate.checks_but_approval with input as i with data.scope as with_key("ask", []) with time.now_ns as noon
			with data.catalog.tools["invoke-atomic"].status as "proposed"
		not gate.emulate_technique_ok with input as i with data.scope as with_key("ask", []) with time.now_ns as noon
			with data.catalog.tools["invoke-atomic"].status as "proposed"
		said := gate.deny with input as i with data.scope as with_key("ask", []) with time.now_ns as noon
			with data.catalog.tools["invoke-atomic"].status as "proposed"
		"tool \"invoke-atomic\" has status \"proposed\", which the gate refuses" in said
		not no_test_reason in said
		not never_runs("T1070") in said
	}
}

test_every_other_technique_and_every_other_tool_is_as_it_was if {
	every t in ["T1082", "T1087.001", "T1033"] {
		gate.allow with input as testing(atomic_test(t)) with data.scope as with_key("ask", []) with time.now_ns as noon
	}

	# A tool that runs no Atomic test names none, and an input of that name on another tool's call is not read as one.
	gate.emulate_technique_ok with input as recon
	gate.emulate_technique_ok with input as object.union(recon, {"inputs": {"test": atomic_test("T1070")}})
	not no_test_reason in reasons(recon, scope)
}
