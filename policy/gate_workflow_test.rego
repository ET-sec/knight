package knight.gate_workflow_test

# The signed-in workflow map (playwright's workflow
# profile, exploit class, never-auto credential_use and data_change) signs in
# as one test account and runs a person's typed steps in a browser. The gate
# gains no rule for it: the ones that hold a sign-in, exploit class web work
# and a browser hold it from the catalog row alone. These pins fail if the row
# loses a mark that puts it under one of them.

import rego.v1

import data.knight.gate
import data.knight.gate_daemon_test as d
import data.knight.gate_owner_account_test as oa
import data.knight.gate_test.noon

workflow := object.union(oa.call, {"lane": "web", "tool": "playwright", "profile": "workflow", "planned": true, "egress_port": 8080})

on_net := d.on(workflow, "knight-net")

every_effect := ["credential_use", "data_change", "off_plan", "persistence", "privilege_escalation"]

entry := {"lane": "web", "tool": "playwright", "profile": "workflow", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

entries("ask") := []

entries(l) := [entry] if l != "ask"

lifted(l) := object.union(oa.scope, {"autonomy": {"level": l, "allow_never_auto": every_effect}, "standing_approvals": entries(l)})

signed(c) := object.union(c, {"approval": object.union(oa.approval(c), {"profile": "workflow"})})

allowed(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as noon

test_the_catalog_row_carries_the_marks_the_rules_read if {
	row := data.catalog.tools.playwright
	row.lanes == ["web"]
	row.profiles.workflow == "exploit"
	"workflow" in row.browser_profiles
	"workflow" in row.single_port
	{e | some e in row.profile_never_auto.workflow} == {"credential_use", "data_change"}
}

test_a_workflow_map_runs_only_on_its_own_signed_approval_at_every_level if {
	every l in gate.autonomy_levels {
		not allowed(on_net, lifted(l))
		allowed(signed(on_net), lifted(l))
		count(reasons(signed(on_net), lifted(l))) == 0
	}
}

test_a_signed_workflow_map_runs_on_no_daemon_but_knight_net if {
	every daemon in ["lanes", "knight-re"] {
		i := signed(d.on(workflow, daemon))
		not allowed(i, oa.scope)
		sprintf("playwright/workflow drives a browser, which runs only on knight-net and only in the web lane; the harness reports daemon %v", [daemon]) in reasons(i, oa.scope)
	}
}

test_an_approval_for_another_account_covers_no_workflow_map if {
	i := object.union(on_net, {"approval": object.union(signed(on_net).approval, {"account": "owner"})})
	not allowed(i, oa.scope)
}

test_a_workflow_map_as_an_account_the_scope_does_not_list_is_refused_though_signed if {
	not allowed(signed(object.union(on_net, {"account": "nobody"})), oa.scope)
}

test_a_workflow_map_that_names_no_port_is_refused_though_signed if {
	not allowed(signed(object.remove(on_net, ["egress_port"])), oa.scope)
}

# The variant runs the map's steps twice under a call of its own. Its profile is its own word in the row, so
# each mark is held for it too: a mark kept for the map alone would let the variant through.
varied(c) := object.union(c, {"profile": "variant"})

signed_variant(c) := object.union(varied(c), {"approval": object.union(oa.approval(c), {"profile": "variant"})})

test_the_catalog_row_carries_the_marks_for_the_variant if {
	row := data.catalog.tools.playwright
	row.profiles.variant == "exploit"
	"variant" in row.browser_profiles
	"variant" in row.single_port
	{e | some e in row.profile_never_auto.variant} == {"credential_use", "data_change"}
}

test_a_variant_runs_only_on_its_own_signed_approval_at_every_level if {
	every l in gate.autonomy_levels {
		standing := object.union(lifted(l), {"standing_approvals": [object.union(e, {"profile": "variant"}) | some e in entries(l)]})
		not allowed(varied(on_net), standing)
		allowed(signed_variant(on_net), standing)
		count(reasons(signed_variant(on_net), standing)) == 0
	}
}

test_a_maps_approval_covers_no_variant_and_a_variants_no_map if {
	not allowed(object.union(varied(on_net), {"approval": signed(on_net).approval}), oa.scope)
	not allowed(object.union(on_net, {"approval": signed_variant(on_net).approval}), oa.scope)
}

test_a_signed_variant_runs_on_no_daemon_but_knight_net if {
	every daemon in ["lanes", "knight-re"] {
		i := signed_variant(d.on(workflow, daemon))
		not allowed(i, oa.scope)
		sprintf("playwright/variant drives a browser, which runs only on knight-net and only in the web lane; the harness reports daemon %v", [daemon]) in reasons(i, oa.scope)
	}
}

test_a_variant_for_another_account_or_with_no_port_is_refused_though_signed if {
	not allowed(object.union(varied(on_net), {"approval": object.union(signed_variant(on_net).approval, {"account": "owner"})}), oa.scope)
	not allowed(signed_variant(object.union(on_net, {"account": "nobody"})), oa.scope)
	not allowed(signed_variant(object.remove(on_net, ["egress_port"])), oa.scope)
}
