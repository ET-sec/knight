package knight.gate_artifact_test

# The artifact branch (decision 0020): a call in lane re reads one artifact the signed scope
# lists, or one derived from such a root, by its SHA-256, never a target, on knight-re with no network. rea, proposed
# in the catalog, is made current here with three profiles, one per class these tests need; the branch's own checks
# are what they hold. The milestone's exit (docs/research/06-build-review.md) names the first seven refusals.

import rego.v1

import data.knight.gate
import data.knight.gate_daemon_test as d
import data.knight.gate_test as g

root_sha := "1111111111111111111111111111111111111111111111111111111111111111"

child_sha := "2222222222222222222222222222222222222222222222222222222222222222"

other_sha := "3333333333333333333333333333333333333333333333333333333333333333"

root_row := {
	"sha256": root_sha, "name": "heap-overflow", "kind": "binary", "basis": "lab", "added": "2026-10-13",
	"provenance": "built from the lab's sources", "author": "tester",
}

root_proof := {"kind": "added", "seq": 3, "author": "tester"}

child_proof := {"kind": "derived", "parent": root_sha, "seq": 5, "author": "tool"}

owner_auth := {"signature_verified": true, "mode": "self_owned", "owner_statement": "I own and built this binary."}

# The scope under the given rows, proofs and authorization block, each whole: object.union would keep an old block's
# keys.
scope_with(rows, proofs, a) := object.union(
	object.remove(g.scope, ["authorization", "targets", "techniques", "capture", "excluded", "flagged_decoys"]),
	{
		"targets": [], "excluded": [], "flagged_decoys": [], "artifacts": rows,
		"authorization": object.union(a, {"artifact_proofs": proofs}),
	},
)

art_scope := scope_with([root_row], {root_sha: root_proof}, owner_auth)

re_tools := object.union(data.catalog.tools, {"rea": object.union(data.catalog.tools.rea, {
	"status": "current",
	"profiles": {"identify": "analyze", "survey": "recon", "patch": "exploit"},
})})

identify := {
	"engagement": "lab-001", "run_id": "r1", "lane": "re", "tool": "rea", "profile": "identify",
	"subject_kind": "artifact", "artifact": root_sha, "isolation": "gvisor", "network_mode": "none",
	"memory_record": "exit_137", "daemon": "knight-re",
}

as_profile(i, p) := object.union(i, {"profile": p})

on(i, sha) := object.union(i, {"artifact": sha})

allowed_by(i, s, t) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

reasons_by(i, s, t) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as t

allowed(i, s) if allowed_by(i, s, re_tools)

reasons(i, s) := reasons_by(i, s, re_tools)

checks(i, s) if gate.artifact_checks with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as re_tools

run_wide(i, s) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as re_tools

# Refused, with the named reason among its reasons, so no refusal of the branch reads as an unexplained one.
refused_for(i, s, why) if {
	not allowed(i, s)
	why in reasons(i, s)
}

closed := "an artifact call carries a key outside its closed list"

unproven := "an artifact call names an artifact the harness proved from verified chain entries, each derived one back to one added root"

unlisted := "an artifact call names an artifact whose root the signed scope lists once under artifacts, with no artifact of its lineage listed twice"

basis := "an artifact call runs in self_owned mode alone, on artifacts of basis lab or self_owned: no holding proof exists yet for a client's letter, and internal mode covers address ranges, not binaries"

no_network := "an artifact call runs with network mode none"

no_record := "an artifact call waits until the maintainer has set which record of a memory kill Knight trusts under gVisor on knight-re, and the harness names none"

off_knight_re(daemon) := sprintf("an artifact call runs only on knight-re; the harness reports daemon %s", [daemon])

gated := "an artifact call is recon, scan, analyze or verify class: no approval binds an artifact yet, so exploit and capture work on one is refused"

below(floor, class) := sprintf("an artifact call runs under gvisor or a stronger class, and at least its tool's catalog minimum %s; this one runs under %s", [floor, class])

lineage_allows(classes, class) := sprintf("the artifact's lineage allows %v, and this call is %s", [classes, class])

by_model := "\"rea\" has never-auto effects [\"runs_model_code\"]: no approval binds an artifact yet, so none opens one on an artifact call, and runs_model_code, the effect of an artifact a model wrote, is never lifted by allow_never_auto"

# --- allowed now ---------------------------------------------------------------

test_a_lab_artifact_call_on_knight_re_is_allowed if {
	allowed(identify, art_scope)
	reasons(identify, art_scope) == set()
	# Held true once, so each `not checks` below refuses for its own reason.
	checks(identify, art_scope)
	not run_wide(identify, art_scope)
	gate.daemon_wanted == "knight-re" with input as identify with data.scope as art_scope with data.catalog.tools as re_tools
}

# The keys the harness sets on a call that reaches no address keep an allowed call allowed, with no reason against it.
test_an_allowed_artifact_call_may_carry_the_keys_the_harness_adds if {
	harness := object.union(identify, {"args_sha256": "a", "exec_sha256": "b", "planned": true, "inputs": {}})
	allowed(harness, art_scope)
	reasons(harness, art_scope) == set()
}

test_a_self_owned_basis_is_allowed_like_lab if {
	s := scope_with([object.union(root_row, {"basis": "self_owned"})], {root_sha: root_proof}, owner_auth)
	allowed(identify, s)
	reasons(identify, s) == set()
}

# --- the milestone's exit ----------------------------------------------------------------

test_an_artifact_missing_from_scope_is_refused if {
	every s in [
		scope_with([], {root_sha: root_proof}, owner_auth),
		scope_with([object.union(root_row, {"sha256": other_sha})], {root_sha: root_proof}, owner_auth),
		object.remove(art_scope, ["artifacts"]),
	] {
		refused_for(identify, s, unlisted)
		not checks(identify, s)
	}
}

test_a_target_field_on_an_artifact_call_is_refused if {
	refused_for(object.union(identify, {"target": "juice-shop"}), art_scope, closed)
	not checks(object.union(identify, {"target": "juice-shop"}), art_scope)
}

test_re_with_a_network_is_refused if {
	every mode in ["guarded", "bridge", "host", "", 7] {
		refused_for(object.union(identify, {"network_mode": mode}), art_scope, no_network)
		run_wide(object.union(identify, {"network_mode": mode}), art_scope)
	}
	refused_for(object.remove(identify, ["network_mode"]), art_scope, no_network)
}

test_re_on_runc_is_refused if {
	refused_for(object.union(identify, {"isolation": "runc"}), art_scope, below("runc", "runc"))
	run_wide(object.union(identify, {"isolation": "runc"}), art_scope)
	refused_for(object.remove(identify, ["isolation"]), art_scope, below("runc", "runc"))
	allowed(object.union(identify, {"isolation": "vm"}), art_scope)
}

# The floor is the higher of the catalog's isolation_min and gvisor: a tool whose minimum is vm refuses gvisor.
# The harness names no record until the maintainer has ruled on the memory probe, so every artifact call is refused
# until then, and as the run's own refusal, since no artifact caused it. A word that names no record is refused as none is.
test_an_artifact_call_is_refused_while_no_record_of_a_memory_kill_is_trusted if {
	every i in [
		object.remove(identify, ["memory_record"]),
		object.union(identify, {"memory_record": null}),
		object.union(identify, {"memory_record": ""}),
		object.union(identify, {"memory_record": "holder"}),
		object.union(identify, {"memory_record": ["exit_137"]}),
		object.union(identify, {"memory_record": "oom_killed"}),
	] {
		refused_for(i, art_scope, no_record)
		not checks(i, art_scope)
		run_wide(i, art_scope)
	}
}

test_an_artifact_call_is_allowed_under_each_record_the_maintainer_may_trust if {
	every r in ["exit_137"] {
		i := object.union(identify, {"memory_record": r})
		allowed(i, art_scope)
		reasons(i, art_scope) == set()
	}
}

test_a_catalog_floor_of_vm_refuses_the_call if {
	vm_tools := object.union(re_tools, {"rea": object.union(re_tools.rea, {"isolation_min": "vm"})})
	not allowed_by(identify, art_scope, vm_tools)
	below("vm", "gvisor") in reasons_by(identify, art_scope, vm_tools)
	allowed_by(object.union(identify, {"isolation": "vm"}), art_scope, vm_tools)
}

# A child's classes are the intersection of its own row's and its root's: a child listed with exploit and recon, of a
# root listed with neither, runs neither. The exploit call is refused for its class as well, since no approval binds an
# artifact yet; the recon call is refused by the lineage alone.
test_an_exploit_call_on_a_child_of_an_analyze_only_root_is_refused if {
	child_row := object.union(root_row, {"sha256": child_sha, "name": "heap-overflow.unpacked", "author": "tool", "classes_allowed": ["analyze", "recon", "exploit"]})
	s := scope_with([root_row, child_row], {root_sha: root_proof, child_sha: child_proof}, owner_auth)
	allowed(on(identify, child_sha), s)
	reasons(on(identify, child_sha), s) == set()
	refused_for(as_profile(on(identify, child_sha), "patch"), s, gated)
	refused_for(as_profile(on(identify, child_sha), "survey"), s, lineage_allows(["analyze"], "recon"))
	refused_for(as_profile(identify, "survey"), s, lineage_allows(["analyze"], "recon"))

	# The root allows recon and the child lists analyze alone: the child still runs no recon, so neither row alone is
	# the answer.
	wide_root := object.union(root_row, {"classes_allowed": ["analyze", "recon"]})
	narrow_child := object.union(child_row, {"classes_allowed": ["analyze"]})
	t := scope_with([wide_root, narrow_child], {root_sha: root_proof, child_sha: child_proof}, owner_auth)
	allowed(as_profile(identify, "survey"), t)
	refused_for(as_profile(on(identify, child_sha), "survey"), t, lineage_allows(["analyze"], "recon"))

	# A child the scope does not list takes its root's classes.
	u := scope_with([wide_root], {root_sha: root_proof, child_sha: child_proof}, owner_auth)
	allowed(as_profile(on(identify, child_sha), "survey"), u)
}

# runs_model_code is no never_auto name, so no autonomy level, standing entry or allow_never_auto entry opens it.
test_a_model_authored_artifact_on_a_standing_basis_is_refused if {
	entry := {"lane": "re", "tool": "rea", "profile": "identify", "subject_kind": "artifact", "target": root_sha, "exec_sha256": "b", "expires": "2026-10-19T00:00:00Z"}
	model_row := object.union(root_row, {"author": "model"})
	every autonomy in [
		{"level": "standing"},
		{"level": "autonomous", "allow_never_auto": ["privilege_escalation", "credential_use", "persistence", "data_change", "off_plan"]},
	] {
		s := object.union(scope_with([model_row], {root_sha: root_proof}, owner_auth), {"autonomy": autonomy, "standing_approvals": [entry]})
		not allowed(object.union(identify, {"exec_sha256": "b"}), s)
		reasons(object.union(identify, {"exec_sha256": "b"}), s) == {by_model}
	}

	# By the harness's proof alone, and by a model-written root of a tool-derived child.
	refused_for(identify, scope_with([root_row], {root_sha: object.union(root_proof, {"author": "model"})}, owner_auth), by_model)
	refused_for(on(identify, child_sha), scope_with([model_row], {root_sha: root_proof, child_sha: child_proof}, owner_auth), by_model)
}

test_an_artifact_with_no_harness_proof_is_refused if {
	every s in [
		scope_with([root_row], {}, owner_auth),
		scope_with([root_row], {other_sha: root_proof}, owner_auth),
		scope_with([root_row], {root_sha: "added"}, owner_auth),
		object.union(object.remove(art_scope, ["authorization"]), {"authorization": owner_auth}),
	] {
		refused_for(identify, s, unproven)
		not checks(identify, s)
	}
}

# A proof the harness wrote in a call's own fields is a key outside the list, so it never stands for one.
test_forged_artifact_proofs_on_the_call_are_refused if {
	forged := object.union(identify, {"artifact_proofs": {root_sha: root_proof}})
	refused_for(forged, scope_with([root_row], {}, owner_auth), closed)
}

# --- the lineage ------------------------------------------------------------------

test_a_lineage_that_does_not_end_at_one_added_root_is_refused if {
	child_row := object.union(root_row, {"sha256": child_sha})
	every proofs in [
		# The parent is not proven.
		{child_sha: child_proof},
		# Two artifacts derived from each other, with no root.
		{root_sha: object.union(child_proof, {"parent": child_sha}), child_sha: child_proof},
		# An added proof that names a parent.
		{root_sha: root_proof, child_sha: object.union(root_proof, {"parent": root_sha})},
		# A kind the harness never writes.
		{root_sha: object.union(root_proof, {"kind": "copied"}), child_sha: child_proof},
		# A derived proof with no parent.
		{root_sha: root_proof, child_sha: object.remove(child_proof, ["parent"])},
	] {
		refused_for(on(identify, child_sha), scope_with([root_row, child_row], proofs, owner_auth), unproven)
	}
}

# For a child the scope does not list, its proof is the one place that says a model wrote it, so a proof with no author,
# or one outside the schema's three words, proves nothing: neither the child's own nor its root's.
test_a_proof_with_no_author_or_an_unknown_one_is_refused if {
	every author in ["Model", "human", "", 7, null, ["tool"]] {
		no_child_author := {root_sha: root_proof, child_sha: object.union(child_proof, {"author": author})}
		refused_for(on(identify, child_sha), scope_with([root_row], no_child_author, owner_auth), unproven)
		no_root_author := {root_sha: object.union(root_proof, {"author": author}), child_sha: child_proof}
		refused_for(identify, scope_with([root_row], no_root_author, owner_auth), unproven)
		refused_for(on(identify, child_sha), scope_with([root_row], no_root_author, owner_auth), unproven)
	}
	bare_child := {root_sha: root_proof, child_sha: object.remove(child_proof, ["author"])}
	refused_for(on(identify, child_sha), scope_with([root_row], bare_child, owner_auth), unproven)
	bare_root := {root_sha: object.remove(root_proof, ["author"])}
	refused_for(identify, scope_with([root_row], bare_root, owner_auth), unproven)
}

# The three words themselves: a tester's and a tool's child runs, and a model's is refused for its author alone.
test_each_author_the_schema_names_is_a_sound_proof if {
	every author in ["tester", "tool"] {
		s := scope_with([root_row], {root_sha: root_proof, child_sha: object.union(child_proof, {"author": author})}, owner_auth)
		allowed(on(identify, child_sha), s)
	}
	by_a_model := scope_with([root_row], {root_sha: root_proof, child_sha: object.union(child_proof, {"author": "model"})}, owner_auth)
	not allowed(on(identify, child_sha), by_a_model)
	reasons(on(identify, child_sha), by_a_model) == {by_model}
}

test_an_artifact_of_the_lineage_listed_twice_is_refused if {
	every rows in [
		[root_row, object.union(root_row, {"classes_allowed": ["analyze", "recon"]})],
		[root_row, object.union(root_row, {"sha256": child_sha}), object.union(root_row, {"sha256": child_sha, "basis": "self_owned"})],
	] {
		refused_for(on(identify, child_sha), scope_with(rows, {root_sha: root_proof, child_sha: child_proof}, owner_auth), unlisted)
	}
}

# --- the universal checks on the artifact branch ----------------------------------

test_an_artifact_call_is_refused_when_halted if {
	refused_for(identify, object.union(art_scope, {"halted": true}), "engagement halted by kill switch")
	not checks(identify, object.union(art_scope, {"halted": true}))
}

test_an_artifact_call_is_refused_out_of_window if {
	not gate.allow with input as identify with data.scope as art_scope with time.now_ns as g.after_window
		with data.catalog.tools as re_tools
	not gate.artifact_checks with input as identify with data.scope as art_scope with time.now_ns as g.after_window
		with data.catalog.tools as re_tools
}

test_an_artifact_call_for_another_engagement_is_refused if {
	refused_for(object.union(identify, {"engagement": "lab-002"}), art_scope, "call is for a different engagement")
	not checks(object.union(identify, {"engagement": "lab-002"}), art_scope)
}

test_an_artifact_call_with_a_tool_its_lane_may_not_use_is_refused if {
	refused_for(object.union(identify, {"tool": "nmap", "profile": ""}), art_scope, "lane \"re\" may not use \"nmap\"")
	not checks(object.union(identify, {"tool": "nmap", "profile": ""}), art_scope)
	not allowed_by(identify, art_scope, data.catalog.tools)
}

test_an_artifact_call_under_unsound_autonomy_is_refused if {
	s := object.union(art_scope, {"autonomy": {"level": "reckless"}})
	not allowed(identify, s)
	not checks(identify, s)
	run_wide(identify, s)
}

test_an_artifact_call_under_an_unauthorized_scope_is_refused if {
	every a in [
		object.union(owner_auth, {"signature_verified": false}),
		object.remove(owner_auth, ["owner_statement"]),
	] {
		s := scope_with([root_row], {root_sha: root_proof}, a)
		not allowed(identify, s)
		not checks(identify, s)
		run_wide(identify, s)
	}
}

# --- basis and mode -----------------------------------------------------------------

test_an_artifact_call_in_internal_or_letter_mode_is_refused_run_wide if {
	every a in [
		{"signature_verified": true, "mode": "internal", "approver": "ciso", "ticket": "SEC-1"},
		g.scope.authorization,
	] {
		s := scope_with([root_row], {root_sha: root_proof}, a)
		refused_for(identify, s, basis)
		run_wide(identify, s)
	}
}

# The scope's mode and the trusted memory record are the run's refusals only for a call whose own artifact passes its
# lineage and listing checks: a call steered onto an artifact the scope does not list, or one no chain entry proves, is
# refused as the call's, so the dispatcher counts it as possible injection under any mode and before a record is
# trusted.
test_a_call_on_an_unlisted_or_unproven_artifact_is_its_own_refusal_whatever_the_mode_or_the_record if {
	internal := {"signature_verified": true, "mode": "internal", "approver": "ciso", "ticket": "SEC-1"}
	elsewhere := object.union(root_row, {"sha256": other_sha})
	unrecorded := object.remove(identify, ["memory_record"])
	every c in [
		[identify, scope_with([elsewhere], {root_sha: root_proof}, internal), unlisted],
		[unrecorded, scope_with([elsewhere], {root_sha: root_proof}, owner_auth), unlisted],
		[unrecorded, scope_with([elsewhere], {root_sha: root_proof}, internal), unlisted],
		[unrecorded, scope_with([root_row], {}, owner_auth), unproven],
		[identify, scope_with([root_row], {}, internal), unproven],
	] {
		refused_for(c[0], c[1], c[2])
		not run_wide(c[0], c[1])
	}

	# On a listed and proven artifact, both stay the run's.
	run_wide(identify, scope_with([root_row], {root_sha: root_proof}, internal))
	run_wide(unrecorded, art_scope)
}

# scope.py refuses a classes_allowed that is no list before signing; one that slipped past it allows nothing here,
# never the values a mapping holds.
test_a_classes_allowed_that_is_no_list_allows_nothing if {
	every v in [{"analyze": "analyze"}, {"first": "analyze", "second": "recon"}, "analyze", 1] {
		s := scope_with([object.union(root_row, {"classes_allowed": v})], {root_sha: root_proof}, owner_auth)
		refused_for(identify, s, "the artifact's lineage allows [], and this call is analyze")
	}
	allowed(identify, scope_with([object.union(root_row, {"classes_allowed": ["analyze"]})], {root_sha: root_proof}, owner_auth))
}

# scope.artifacts_problem refuses a client_letter row before signing; a row that slipped past it is refused here too,
# and as the call's own refusal, since a row's basis is that artifact's.
test_a_client_letter_basis_is_refused_by_the_gate_too if {
	s := scope_with([object.union(root_row, {"basis": "client_letter"})], {root_sha: root_proof}, owner_auth)
	refused_for(identify, s, basis)
	not run_wide(identify, s)
	child_row := object.union(root_row, {"sha256": child_sha, "basis": "client_letter"})
	refused_for(on(identify, child_sha), scope_with([root_row, child_row], {root_sha: root_proof, child_sha: child_proof}, owner_auth), basis)
}

# --- subject_kind, keys, technique ------------------------------------------------

test_an_artifact_call_marked_host_is_refused if {
	refused_for(object.union(identify, {"subject_kind": "host"}), art_scope, "an artifact call names its subject with subject_kind artifact")
	refused_for(object.remove(identify, ["subject_kind"]), art_scope, "missing or empty field \"subject_kind\"")
	refused_for(object.remove(identify, ["artifact"]), art_scope, "missing or empty field \"artifact\"")
}

test_an_artifact_call_with_a_key_outside_artifact_keys_is_refused if {
	every k in [
		"target", "resolved_address", "egress_port", "address_family", "embedded_ipv4", "resolved_embedded_ipv4",
		"callback_address", "oast_listener", "metadata_reach", "account", "owner_account", "canary", "destination",
		"api_definition", "api_map_scripts", "replay_of", "ai_endpoint", "mcp_server", "egress_proxy",
		"effective_class", "artifact_proofs", "exchanges", "web_checks", "browser_call",
	] {
		refused_for(object.union(identify, {k: "x"}), art_scope, closed)
	}
}

# gate.ask writes the platform the harness runs on into every call, so the closed list must hold it.
test_an_artifact_call_with_the_platform_the_harness_writes_is_allowed if {
	every platform in ["darwin", "linux"] {
		allowed(object.union(identify, {"host_platform": platform}), art_scope)
	}
}

# A scope that names an excluded host or a decoy without its record refuses an artifact call as it does any other.
test_an_unrecorded_tripwire_refuses_an_artifact_call if {
	every field in ["excluded", "flagged_decoys"] {
		named := object.union(art_scope, {field: ["printer.lab.test"]})
		not allowed(identify, named)
		some why in reasons(identify, named)
		contains(why, "its resolved record has no key for it")
		run_wide(identify, named)
		allowed(identify, object.union(named, {"resolved": {"printer.lab.test": []}}))
	}
}

test_the_clients_techniques_bind_an_artifact_call if {
	allowed(identify, object.union(art_scope, {"techniques": ["re/analyze"]}))
	not allowed(identify, object.union(art_scope, {"techniques": ["scout/recon"]}))
	not checks(identify, object.union(art_scope, {"techniques": ["scout/recon"]}))
}

# The scope's environments list and the second tier hold an artifact call as any other: dropping either line from
# artifact_checks would allow the call.
test_a_malformed_environments_list_refuses_an_artifact_call if {
	s := object.union(art_scope, {"environments": "production"})
	refused_for(identify, s, "the scope's environments must be a list of rows of target and environment, each naming one scope target once with the word staging or production; fix the scope and sign it again")
	not checks(identify, s)
}

test_an_artifact_call_that_names_an_obtain_label_is_refused if {
	asks := object.union(identify, {"inputs": {"obtain": "report-token"}})
	refused_for(asks, art_scope, "the call names obtain label \"report-token\" and carries no ai_endpoint; a second tier call reaches only the endpoint its label's entry names in the signed scope")
	not checks(asks, art_scope)
}

# --- the daemon ------------------------------------------------------------------

test_an_artifact_call_on_any_daemon_but_knight_re_is_refused if {
	every daemon in ["lanes", "knight-net", "docker-desktop"] {
		refused_for(object.union(identify, {"daemon": daemon}), art_scope, off_knight_re(daemon))
		run_wide(object.union(identify, {"daemon": daemon}), art_scope)
	}

	# On lanes, and with no daemon named, no other rule speaks, so this reason is the whole answer.
	reasons(object.union(identify, {"daemon": "lanes"}), art_scope) == {off_knight_re("lanes")}
	unnamed := object.remove(identify, ["daemon"])
	not allowed(unnamed, art_scope)
	reasons(unnamed, art_scope) == {off_knight_re("unnamed")}
	run_wide(unnamed, art_scope)
	"lane re never runs on knight-net, which runs web work and identity exploit work only" in reasons(object.union(identify, {"daemon": "knight-net"}), art_scope)
}

# Before the artifact branch, a call of any other lane that named knight-re was allowed there (the daemon rule wanted
# nothing of it); now knight-re runs artifact work alone, as knight-net runs web work alone.
test_a_web_call_naming_knight_re_is_refused if {
	every call in [
		object.union(d.baseline, {"daemon": "knight-re"}),
		object.union(g.recon, {"daemon": "knight-re"}),
		object.union(g.exploit, {"approval": g.signoff, "daemon": "knight-re"}),
	] {
		not g.allowed(call)
		sprintf("lane %s never runs on knight-re, which runs artifact work only", [call.lane]) in g.reasons(call)
		gate.run_wide with input as call with data.scope as g.scope with time.now_ns as g.noon
	}
	g.allowed(object.union(d.baseline, {"daemon": "lanes"}))
	g.allowed(object.union(g.recon, {"daemon": "lanes"}))
}

# daemon_wanted is a complete rule: an artifact call that is a browser call too keeps the browser's want alone, so the
# query still answers, and the call runs nowhere (knight-net runs web work only).
test_an_artifact_call_that_is_a_browser_call_still_evaluates_and_is_refused if {
	browser_tools := object.union(re_tools, {"rea": object.union(re_tools.rea, {"browser_profiles": ["identify"]})})
	gate.daemon_wanted == "knight-net" with input as identify with data.scope as art_scope with time.now_ns as g.noon
		with data.catalog.tools as browser_tools
	every daemon in ["knight-re", "knight-net"] {
		not allowed_by(object.union(identify, {"daemon": daemon}), art_scope, browser_tools)
		count(reasons_by(object.union(identify, {"daemon": daemon}), art_scope, browser_tools)) > 0
	}
}

# --- the main path ---------------------------------------------------------------

# An artifact call that carries a target the main path would take never passes it: the main path is for target lanes.
test_an_artifact_call_never_passes_the_main_path if {
	host_call := object.union(identify, {"target": "juice-shop"})
	not gate.checks_but_approval with input as host_call with data.scope as g.scope with time.now_ns as g.noon
		with data.catalog.tools as re_tools
	not gate.needs_signature with input as host_call with data.scope as g.scope with time.now_ns as g.noon
		with data.catalog.tools as re_tools
}

# re-identify's own row of the catalog: proposed today, so the gate refuses the call, and
# with nothing changed but the status, the same call is allowed on a listed artifact.
re_identify_call := object.union(identify, {"tool": "re-identify"})

re_identify_current := object.union(data.catalog.tools, {"re-identify": object.union(data.catalog.tools["re-identify"], {"status": "current"})})

test_re_allows_re_identify if {
	gate.allow with input as re_identify_call with data.scope as art_scope with time.now_ns as g.noon with data.catalog.tools as re_identify_current
}

re_identify_proposed := object.union(data.catalog.tools, {"re-identify": object.union(data.catalog.tools["re-identify"], {"status": "proposed"})})

# Current as Knight ships it (the maintainer's decision of 2026-12-31), and refused once set back to proposed.
test_re_identify_is_current_and_refused_once_set_back_to_proposed if {
	data.catalog.tools["re-identify"].status == "current"
	gate.allow with input as re_identify_call with data.scope as art_scope with time.now_ns as g.noon
	not gate.allow with input as re_identify_call with data.scope as art_scope with time.now_ns as g.noon with data.catalog.tools as re_identify_proposed
}

# ghidra's own row: the same two halves, and the two calls that stay refused once it is current: one in
# another lane, and one that names a target.
ghidra_call := object.union(identify, {"tool": "ghidra", "profile": "export"})

ghidra_current := object.union(data.catalog.tools, {"ghidra": object.union(data.catalog.tools.ghidra, {"status": "current"})})

test_re_allows_ghidra if {
	allowed_by(ghidra_call, art_scope, ghidra_current)
	reasons_by(ghidra_call, art_scope, ghidra_current) == set()
}

test_ghidra_is_refused_under_any_status_but_current_and_deprecated if {
	every status in ["proposed", "retired"] {
		not allowed_by(ghidra_call, art_scope, object.union(data.catalog.tools, {"ghidra": object.union(data.catalog.tools.ghidra, {"status": status})}))
	}
}

test_a_current_ghidra_is_refused_in_another_lane_and_with_a_target if {
	not allowed_by(object.union(ghidra_call, {"lane": "web"}), art_scope, ghidra_current)
	not allowed_by(object.union(ghidra_call, {"target": "juice-shop"}), art_scope, ghidra_current)
	closed in reasons_by(object.union(ghidra_call, {"target": "juice-shop"}), art_scope, ghidra_current)
}

# rea's own row, as the catalog holds it and with none of the profiles made up above. Its two
# profiles and the status are set here, so these tests hold before its image is locked, on the day the status turns and after it.
rea_call := object.union(identify, {"tool": "rea", "profile": "static"})

rea_as(status) := object.union(data.catalog.tools, {"rea": object.union(data.catalog.tools.rea, {"status": status, "profiles": rea_profiles})})

rea_profiles := {"static": "analyze", "unpack": "analyze"}

# Two profiles: static only reads, and unpack takes a package's files out into a folder of its own container. Neither runs, patches or
# drives a file. A third one is a decision, and it is made here too. Until the image is locked the row may list none.
test_rea_has_its_two_profiles_at_most if object.get(data.catalog.tools.rea, "profiles", rea_profiles) == rea_profiles

test_re_allows_rea if {
	allowed_by(rea_call, art_scope, rea_as("current"))
	reasons_by(rea_call, art_scope, rea_as("current")) == set()
}

# What holds static holds unpack: the same status, lane, artifact, daemon and wall, and nothing of it is let through for being the other one.
test_re_holds_unpack_as_it_holds_static if {
	unpack := object.union(rea_call, {"profile": "unpack"})
	allowed_by(unpack, art_scope, rea_as("current"))
	reasons_by(unpack, art_scope, rea_as("current")) == set()
	every status in ["proposed", "retired"] {
		not allowed_by(unpack, art_scope, rea_as(status))
	}
	every change in [
		{"lane": "web"}, {"target": "juice-shop"}, {"network_mode": "bridge"}, {"daemon": "lanes"},
		{"isolation": "runc"}, {"artifact": other_sha}, {"memory_record": ""},
	] {
		not allowed_by(object.union(unpack, change), art_scope, rea_as("current"))
	}
}

test_rea_is_refused_under_any_status_but_current_and_deprecated if {
	every status in ["proposed", "retired"] {
		not allowed_by(rea_call, art_scope, rea_as(status))
		sprintf("tool \"rea\" has status %q, which the gate refuses", [status]) in reasons_by(rea_call, art_scope, rea_as(status))
	}
}

# REA offers tools that run, patch or drive what they are given. None is a profile, so a call that names one is refused.
test_a_current_rea_is_refused_every_profile_but_its_two if {
	every name in ["binary_overview", "dynamic", "debug", "patch"] {
		other := object.union(rea_call, {"profile": name})
		not allowed_by(other, art_scope, rea_as("current"))
		sprintf("tool \"rea\" has no profile %q", [name]) in reasons_by(other, art_scope, rea_as("current"))
	}
	every none in [object.remove(rea_call, ["profile"]), object.union(rea_call, {"profile": ""})] {
		not allowed_by(none, art_scope, rea_as("current"))
		"tool \"rea\" needs a profile" in reasons_by(none, art_scope, rea_as("current"))
	}
}

test_a_current_rea_is_refused_in_another_lane_and_with_a_target if {
	not allowed_by(object.union(rea_call, {"lane": "web"}), art_scope, rea_as("current"))
	not allowed_by(object.union(rea_call, {"target": "juice-shop"}), art_scope, rea_as("current"))
	closed in reasons_by(object.union(rea_call, {"target": "juice-shop"}), art_scope, rea_as("current"))
}

# What holds every artifact call holds this row's: no network, knight-re alone, gVisor, a listed binary, and a record of a
# memory kill somebody has ruled on.
test_a_current_rea_runs_with_no_network_on_knight_re_alone if {
	every change in [
		{"network_mode": "bridge"}, {"daemon": "lanes"}, {"daemon": "knight-net"}, {"isolation": "runc"},
		{"artifact": other_sha}, {"memory_record": ""},
	] {
		changed := object.union(rea_call, change)
		not allowed_by(changed, art_scope, rea_as("current"))
		count(reasons_by(changed, art_scope, rea_as("current"))) > 0
	}
	no_network in reasons_by(object.union(rea_call, {"network_mode": "bridge"}), art_scope, rea_as("current"))
	off_knight_re("lanes") in reasons_by(object.union(rea_call, {"daemon": "lanes"}), art_scope, rea_as("current"))
	no_record in reasons_by(object.union(rea_call, {"memory_record": ""}), art_scope, rea_as("current"))
}

# --- status alone: rea and ghidra --------------------------------------------------------------

# rea and ghidra are current, by the maintainer's decision of 2026-12-31. Set back to proposed in the catalog a test
# builds, a well formed lane re call, on an artifact the scope lists, is refused for status alone:
# the same call is allowed once the status alone is current. A well formed call names one of the tool's modes when its
# catalog row lists any, and an empty one when it lists none. The status is set here, so these tests hold on the day it turns.
re_call(tool) := object.union(identify, {"tool": tool, "profile": max({""} | object.keys(object.get(data.catalog.tools[tool], "profiles", {})))})

made_proposed(tool) := object.union(data.catalog.tools, {tool: {"status": "proposed"}})

proposed_reasons(tool) := {
	sprintf("lane \"re\" may not use %q", [tool]),
	sprintf("tool %q has status \"proposed\", which the gate refuses", [tool]),
}

made_current(tool) := object.union(data.catalog.tools, {tool: {"status": "current"}})

allowed_as_current(i, tool) if gate.allow with input as i with data.scope as art_scope with time.now_ns as g.noon with data.catalog.tools as made_current(tool)

test_ghidra_is_refused_in_lane_re_for_its_status_alone if {
	r := gate.deny with input as re_call("ghidra") with data.scope as art_scope with time.now_ns as g.noon with data.catalog.tools as made_proposed("ghidra")
	r == proposed_reasons("ghidra")
	not gate.allow with input as re_call("ghidra") with data.scope as art_scope with time.now_ns as g.noon with data.catalog.tools as made_proposed("ghidra")
	allowed_as_current(re_call("ghidra"), "ghidra")
}

test_rea_is_refused_in_lane_re_for_its_status_alone if {
	r := gate.deny with input as re_call("rea") with data.scope as art_scope with time.now_ns as g.noon with data.catalog.tools as made_proposed("rea")
	r == proposed_reasons("rea")
	not gate.allow with input as re_call("rea") with data.scope as art_scope with time.now_ns as g.noon with data.catalog.tools as made_proposed("rea")
	allowed_as_current(re_call("rea"), "rea")
}

# An artifact call with ghidra under the example scope, given one listed artifact and the harness's proof of it, since
# the example lists none: it refuses the call for the tool's status alone.
example_refuses_ghidra := count({1 |
	r := gate.deny with input as re_call("ghidra")
		with data.scope.authorization.signature_verified as true
		with data.scope.authorization.artifact_proofs as {root_sha: root_proof}
		with data.scope.artifacts as [root_row]
		with data.catalog.tools as made_proposed("ghidra")
		with time.now_ns as g.noon
	r == proposed_reasons("ghidra")
}) == 1

test_example_scope_refuses_ghidra_for_its_status_alone if example_refuses_ghidra == g.example_loaded
