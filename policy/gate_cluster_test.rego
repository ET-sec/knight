package knight.gate_cluster_test

# The cluster-audit branch: a call in that lane reads one recorded cluster file the signed scope lists by its SHA-256, never a target,
# with no network. kubescape is given here one profile for each class these tests need.

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

file_sha := "4444444444444444444444444444444444444444444444444444444444444444"

other_sha := "5555555555555555555555555555555555555555555555555555555555555555"

row := {
	"sha256": file_sha, "cluster": "shop-cluster.example.test", "owner_consent_ref": "own cluster, 2026-12-29",
	"recorded": "2026-12-29", "system_uid": "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0",
}

owner_auth := {"signature_verified": true, "mode": "self_owned", "owner_statement": "I own this cluster."}

scope_with(rows, a) := object.union(
	object.remove(g.scope, ["authorization", "targets", "techniques", "capture", "excluded", "flagged_decoys"]),
	{"targets": [], "excluded": [], "flagged_decoys": [], "cluster_files": rows, "authorization": a},
)

listed := scope_with([row], owner_auth)

cluster_tools := object.union(data.catalog.tools, {"kubescape": object.union(data.catalog.tools.kubescape, {
	"status": "current",
	"profiles": {"framework": "scan", "survey": "recon", "read": "analyze", "attack": "exploit", "record": "capture", "check": "verify"},
	"profile_never_auto": {"read": ["credential_use"]},
})})

call := {
	"engagement": "lab-001", "run_id": "r1", "lane": "cluster-audit", "tool": "kubescape", "profile": "framework",
	"subject_kind": "cluster_file", "cluster_file": file_sha, "isolation": "gvisor", "network_mode": "none", "daemon": "lanes",
}

allowed(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as cluster_tools

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as cluster_tools

checks(i, s) if gate.cluster_checks with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as cluster_tools

run_wide(i, s) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as cluster_tools

unsigned(i, s) if not gate.needs_signature with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as cluster_tools

with_key(i, k, v) := object.union(object.remove(i, [k]), {k: v})

refused_for(i, s, why) if {
	not allowed(i, s)
	unsigned(i, s)
	why in reasons(i, s)
}

# A name is excluded, or a decoy, in every spelling the hosts' road takes for the same: another case and a last dot.
tripped(field, name, r) := object.union(scope_with([r], owner_auth), {field: [name], "resolved": {name: []}})

test_an_excluded_cluster_is_refused_in_every_spelling_of_its_name if {
	every field in ["excluded", "flagged_decoys"] {
		every name in ["shop-cluster.example.test", "shop-cluster.example.test.", "SHOP-cluster.example.test."] {
			not allowed(call, tripped(field, name, row))
		}
		not allowed(call, tripped(field, "shop-cluster.example.test", object.union(row, {"cluster": "Shop-Cluster.example.test."})))
	}
	allowed(call, tripped("excluded", "other.example.test", row))
}

# One cluster has one name in a scope, by the uid of its kube-system namespace, so no second name walks past an exclusion.
test_one_cluster_under_two_names_is_refused if {
	other := object.union(row, {"sha256": other_sha, "cluster": "other.example.test"})
	not allowed(call, scope_with([row, other], owner_auth))
	not allowed(call, object.union(scope_with([row, other], owner_auth), {"excluded": ["other.example.test"], "resolved": {"other.example.test": []}}))

	# Two recordings of one cluster under one name, in any spelling, and two clusters under two names, are as they should be.
	allowed(call, scope_with([row, object.union(row, {"sha256": other_sha, "cluster": "SHOP-cluster.example.test."})], owner_auth))
	allowed(call, scope_with([row, object.union(other, {"system_uid": "11111111-2222-3333-aaaa-555555555555"})], owner_auth))
}

test_a_cluster_named_in_other_letters_is_refused if {
	not allowed(call, scope_with([object.union(row, {"cluster": "\u212Aube.example.test"})], owner_auth))
	not allowed(call, scope_with([object.union(row, {"cluster": "two words"})], owner_auth))
}

mode_alone := "a cluster-audit call runs in self_owned mode alone: no proof exists yet that a client owns the cluster a file was recorded from"

kind := "a cluster-audit call names its file with subject_kind cluster_file"

unlisted := "a cluster-audit call names, by its SHA-256, a file the signed scope lists once in cluster_files, with its cluster, its owner's consent, its day and the cluster's system_uid"

set_aside := "a cluster-audit call's cluster is excluded or flagged as a decoy in the scope"

closed := "a cluster-audit call carries a key outside its closed list"

no_network := "a cluster-audit call runs with network mode none"

gated := "a cluster-audit call is recon, scan or analyze class: no approval binds a recorded file, so exploit and capture work on one is refused"

# --- allowed ---------------------------------------------------------------------

# Failed before: every sister list of checks asks for the client's second consent to a named secret, and this one did not.
test_a_call_on_a_cluster_file_that_names_an_obtain_label_is_refused if {
	asks := object.union(call, {"inputs": {"framework": "nsa", "obtain": "canary-1"}})
	not checks(asks, listed)
	not allowed(asks, listed)
	some why in reasons(asks, listed)
	contains(why, "the call names obtain label \"canary-1\"")
	checks(object.union(call, {"inputs": {"framework": "nsa"}}), listed)
}

test_a_listed_file_is_read_in_each_free_class if {
	checks(call, listed)
	not run_wide(call, listed)
	every p in ["framework", "survey"] {
		allowed(with_key(call, "profile", p), listed)
		reasons(with_key(call, "profile", p), listed) == set()
	}
	waived := object.union(listed, {"autonomy": {"level": "ask", "allow_never_auto": ["credential_use"]}})
	allowed(with_key(call, "profile", "read"), waived)
}

test_the_keys_the_harness_sets_keep_an_allowed_call_allowed if {
	harness := object.union(call, {"args_sha256": "a", "exec_sha256": "b", "planned": true, "inputs": {}, "host_platform": "linux"})
	allowed(harness, listed)
	reasons(harness, listed) == set()
}

test_two_recordings_of_one_cluster_are_two_rows if {
	s := scope_with([row, with_key(row, "sha256", other_sha)], owner_auth)
	allowed(call, s)
	allowed(with_key(call, "cluster_file", other_sha), s)
}

# --- one road alone ---------------------------------------------------------------

# A cluster-audit call that names a host of the scope is judged by its own road and never as a host's call, with a row or without.
test_a_host_of_the_scope_opens_no_second_road if {
	hosts := object.union(g.scope, {"cluster_files": []})
	host_call := object.union(object.remove(call, ["cluster_file", "subject_kind", "network_mode"]), {"target": g.scope.targets[0]})
	not allowed(host_call, hosts)
	unsigned(host_call, hosts)
	gate.cluster_call with input as host_call
	not gate.checks_but_approval with input as host_call with data.scope as hosts with time.now_ns as g.noon with data.catalog.tools as cluster_tools
	refused_for(with_key(call, "target", "192.0.2.10"), listed, closed)
}

test_the_road_is_its_own_lanes_alone if {
	not allowed(with_key(call, "lane", "cloud-audit"), listed)
	not allowed(with_key(call, "lane", "re"), listed)
	not allowed(with_key(call, "tool", "nmap"), listed)
}

test_each_key_outside_the_closed_list_refuses if {
	every k in ["target", "resolved_address", "egress_port", "account", "subject", "artifact", "cloud_account", "callback", "destination", "memory_record", "anything"] {
		refused_for(with_key(call, k, "x"), listed, closed)
	}
}

# --- the row ----------------------------------------------------------------------

test_a_file_the_scope_does_not_list_once_is_refused if {
	refused_for(with_key(call, "cluster_file", other_sha), listed, unlisted)
	refused_for(call, scope_with([], owner_auth), unlisted)
	refused_for(call, scope_with([row, with_key(row, "cluster", "another.example.test")], owner_auth), unlisted)
	refused_for(call, scope_with([row, row], owner_auth), unlisted)
	refused_for(call, scope_with({"a": row}, owner_auth), unlisted)
	refused_for(call, scope_with("all", owner_auth), unlisted)
}

test_a_file_named_by_anything_but_a_whole_sha256_is_refused if {
	upper_sha := concat("", ["A", substring(file_sha, 1, -1)])
	every v in ["", upper_sha, "4444", null, 4, [file_sha], {"sha256": file_sha}] {
		s := scope_with([with_key(row, "sha256", v)], owner_auth)
		refused_for(with_key(call, "cluster_file", v), s, unlisted)
	}
	refused_for(object.remove(call, ["cluster_file"]), listed, unlisted)
}

test_a_row_that_lacks_a_field_opens_nothing if {
	every f in ["cluster", "owner_consent_ref", "recorded", "system_uid"] {
		refused_for(call, scope_with([object.remove(row, [f])], owner_auth), unlisted)
		refused_for(call, scope_with([with_key(row, f, "")], owner_auth), unlisted)
		refused_for(call, scope_with([with_key(row, f, 7)], owner_auth), unlisted)
	}
}

test_an_excluded_or_decoy_cluster_is_never_read if {
	named := {"resolved": {"SHOP-cluster.example.test": []}}
	refused_for(call, object.union(object.union(listed, {"excluded": ["SHOP-cluster.example.test"]}), {"resolved": named.resolved}), set_aside)
	refused_for(call, object.union(object.union(listed, {"flagged_decoys": ["SHOP-cluster.example.test"]}), {"resolved": named.resolved}), set_aside)
	other := object.union(listed, {"excluded": ["other.example.test"], "resolved": {"other.example.test": []}})
	not set_aside in reasons(call, other)
}

# --- mode, network, class -----------------------------------------------------------

test_every_mode_but_self_owned_is_refused_for_the_whole_run if {
	every m in ["letter", "internal", "anything", null] {
		s := scope_with([row], object.union(owner_auth, {"mode": m}))
		refused_for(call, s, mode_alone)
		run_wide(call, s)
	}
}

test_the_network_is_none_or_the_call_is_refused if {
	refused_for(object.remove(call, ["network_mode"]), listed, no_network)
	refused_for(with_key(call, "network_mode", "guarded"), listed, no_network)
	run_wide(with_key(call, "network_mode", "guarded"), listed)
}

test_the_subject_kind_is_the_lanes_own if {
	refused_for(with_key(call, "subject_kind", "artifact"), listed, kind)
	refused_for(object.remove(call, ["subject_kind"]), listed, kind)
}

test_exploit_capture_and_verify_work_is_refused_and_no_signature_is_offered if {
	every p in ["attack", "record", "check"] {
		refused_for(with_key(call, "profile", p), listed, gated)
		count({m | some m in reasons(with_key(call, "profile", p), listed); contains(m, "knight approve")}) == 0
	}
}

test_a_never_auto_effect_needs_the_scopes_own_word if {
	i := with_key(call, "profile", "read")
	why := "\"kubescape\" has never-auto effects [\"credential_use\"]: no approval opens one on a cluster-audit call; add each effect to autonomy.allow_never_auto and re-sign the scope"
	refused_for(i, listed, why)
}

test_an_isolation_below_the_floor_is_the_runs_refusal if {
	low := object.union(cluster_tools, {"kubescape": object.union(cluster_tools.kubescape, {"isolation_min": "gvisor"})})
	i := with_key(call, "isolation", "runc")
	not gate.allow with input as i with data.scope as listed with time.now_ns as g.noon with data.catalog.tools as low
	gate.run_wide with input as i with data.scope as listed with time.now_ns as g.noon with data.catalog.tools as low
}

test_the_shipped_row_is_current_and_a_proposed_one_is_refused if {
	data.catalog.tools.kubescape.status == "current"
	shipped := object.remove(call, ["profile"])
	gate.allow with input as shipped with data.scope as listed with time.now_ns as g.noon
	waiting := object.union(data.catalog.tools.kubescape, {"status": "proposed"})
	not gate.allow with input as shipped with data.scope as listed with time.now_ns as g.noon with data.catalog.tools.kubescape as waiting
}

# --- the two walls a planted fault once passed unseen ------------------------------------

# Every other mode sound in all its own fields, its rules of engagement naming the lane, so the mode alone refuses the call.
sound_letter := object.union(scope_with([row], g.scope.authorization), {"techniques": ["cluster-audit/scan"]})

sound_internal := scope_with([row], g.internal_auth)

test_a_sound_letter_and_a_sound_internal_scope_are_refused_by_their_mode_alone if {
	every s in [sound_letter, sound_internal] {
		gate.universal_checks with input as call with data.scope as s with time.now_ns as g.noon with data.catalog.tools as cluster_tools
		not checks(call, s)
		not allowed(call, s)
		reasons(call, s) == {mode_alone}
	}
}

# A host of the scope named beside a file nobody signed: whole in every field its own road asks for, and a sound host's call but
# for its lane, so only the guard of the hosts' road keeps it off that one.
host_beside_a_file := object.union(call, {"target": "juice-shop", "cluster_file": other_sha})

hosts_scope := object.union(g.scope, {"techniques": array.concat(g.scope.techniques, ["cluster-audit/scan"])})

test_a_host_named_beside_an_unlisted_file_opens_no_second_road if {
	not gate.checks_but_approval with input as host_beside_a_file with data.scope as hosts_scope with time.now_ns as g.noon with data.catalog.tools as cluster_tools
	not allowed(host_beside_a_file, hosts_scope)
	{closed, unlisted, mode_alone} & reasons(host_beside_a_file, hosts_scope) == {closed, unlisted, mode_alone}
}

# The mode is the scope's own: a refusal of it stops the run, so a plan never counts it against one file.
test_a_scope_of_another_mode_refuses_the_whole_run if {
	# A letter scope sound in all but its mode, so nothing else stops the run.
	letter := object.union(scope_with([row], g.scope.authorization), {"techniques": ["cluster-audit/scan"]})
	reasons(call, letter) == {mode_alone}
	run_wide(call, letter)
	not run_wide(call, listed)
}

# The lane is kubescape's alone and kubescape is in no other, so no second lane of its opens a second road to it.
test_kubescape_and_its_lane_are_each_others_alone if {
	{name | some name, t in data.catalog.tools; "cluster-audit" in t.lanes} == {"kubescape"}
	data.catalog.tools.kubescape.lanes == ["cluster-audit"]
}
