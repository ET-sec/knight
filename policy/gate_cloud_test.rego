package knight.gate_cloud_test

# The cloud-audit lane reads a cloud account's or a cluster's configuration and changes nothing
# (docs/tools/cicd-and-cloud.md, the cloud rules of engagement). These tests hold the catalog to that:
# every tool in the lane, and every profile it lists, is a read class with no never-auto effect; the
# wider cloud, container and backend toolset (the same page, "proposed") stays proposed until each lands
# in a lane of its own; and an attack-capable mode never gets an entry, so the gate refuses it by name.

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

tools := data.catalog.tools

# The classes that read and change nothing. exploit, capture and verify are never among them.
read_classes := {"recon", "scan", "analyze"}

cloud_audit_tools := {name | some name, t in tools; "cloud-audit" in t.lanes}

# The page's wider toolset, by the id each would take. sqlmap and s3scanner are left out: a web lane tool and an osint lane
# tool, each with a row of its own.
wider_cloud_tools := {
	"cloud_enum", "cloudfox", "pacu", "roadtools", "azurehound", "graphrunner", "gcp_scanner",
	"kube-bench", "peirates", "trufflehog", "trivy", "docker-bench-security", "deepce", "cdk", "nosqlmap",
	"cartography", "scoutsuite", "microburst", "kubiscan",
	# The three of the page that have entries today, in lane emulate (exploit class): each stays proposed too.
	"stratus-red-team", "cloudgoat", "iam-vulnerable",
}

# The tools the page classes exploit, or that change a cloud account's or a cluster's state: an exploit class lane of
# their own, never cloud-audit.
state_changing_cloud_tools := {
	"stratus-red-team", "cloudgoat", "iam-vulnerable", "pacu", "graphrunner", "peirates", "microburst", "cdk",
	"deepce", "nosqlmap",
}

test_the_cloud_audit_lane_has_tools if {
	cloud_audit_tools == {"github-org", "prowler"}
}

test_no_cloud_audit_tool_is_exploit_class if {
	every name in cloud_audit_tools {
		tools[name].class in read_classes
	}
}

test_no_cloud_audit_profile_is_exploit_class if {
	every name in cloud_audit_tools {
		every _, class in object.get(tools[name], "profiles", {}) {
			class in read_classes
		}
	}
}

test_no_cloud_audit_tool_carries_a_never_auto_effect if {
	every name in cloud_audit_tools {
		not tools[name].never_auto
		not tools[name].profile_never_auto
	}
}

test_the_wider_cloud_tools_stay_proposed if {
	every name in wider_cloud_tools {
		object.get(tools, [name, "status"], "proposed") == "proposed"
	}
}

test_no_state_changing_cloud_tool_sits_in_cloud_audit if {
	every name in state_changing_cloud_tools {
		not "cloud-audit" in object.get(tools, [name, "lanes"], [])
	}
}

# The page's own test: gato-x's attack mode has no entry. Its enumerate mode, gato-x-enum, is the one catalog id that
# names gato-x, and it is one recon class with no profile and no never-auto effect, so no attack mode rides in as a
# profile of it either.
test_gato_x_attack_mode_has_no_entry if {
	not tools["gato-x"]
	{name | some name, _ in tools; contains(lower(name), "gato")} == {"gato-x-enum"}
	tools["gato-x-enum"].class == "recon"
	not tools["gato-x-enum"].profiles
	not tools["gato-x-enum"].never_auto
	not tools["gato-x-enum"].profile_never_auto
}

# --- the cloud-audit allow branch ---------------------------------------------
#
# A cloud-audit call names a subject the signed scope lists in cloud_subjects, and its target is the one host the
# scope lists for it, which the harness sets (run.cloud_target). prowler is current here, with a single_port profile;
# the branch's own checks are what these tests hold, and 6.3's own test below takes the profile from the catalog.

# The administrator's root-owned file lists the subject; the harness writes the list.
cloud_auth := {
	"signature_verified": true, "mode": "internal", "approver": "ciso", "ticket": "SEC-1",
	"admin_cloud_subjects": ["github:example-org"],
}

subject_row := {"provider": "github", "id": "example-org", "host": "api.github.com", "account": "gh-reader"}

# The test account the row names, one of the scope's accounts: a cloud_token of the
# row's provider, which names no target.
reader_account := {"id": "gh-reader", "provider": "github", "role": "reader", "credential_ref": "gh-reader-key", "credential_kind": "cloud_token"}

cloud_scope := object.union(
	object.remove(g.scope, ["authorization"]),
	{"authorization": cloud_auth, "cloud_subjects": [subject_row], "accounts": [reader_account]},
)

# The cloud scope under another authorization block, whole: object.union would keep the old block's keys.
cloud_auth_as(a) := object.union(object.remove(cloud_scope, ["authorization"]), {"authorization": a})

current_tools := object.union(tools, {"prowler": object.union(tools.prowler, {"status": "current", "profiles": {"github": "scan"}, "single_port": ["github"]})})

prowler_call := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "cloud-audit",
	"tool": "prowler",
	"profile": "github",
	"subject_kind": "cloud_subject",
	"subject": "example-org",
	"target": "api.github.com",
	"resolved_address": "140.82.112.6", # gitleaks:allow (api.github.com, a public provider host)
	"egress_port": 443,
	# The account the subject's row names, set by the harness (run.cloud_target), and the call's own signed approval,
	# which names the subject and that account.
	"cloud_account": "gh-reader",
	"args_sha256": "a",
	"exec_sha256": "b",
	"approval": cloud_approval,
}

cloud_approval := {
	"signature_verified": true, "signed_by": "operator-1", "engagement": "lab-001", "run_id": "r1", "lane": "cloud-audit",
	"tool": "prowler", "profile": "github", "target": "api.github.com", "args_sha256": "a", "exec_sha256": "b",
	"subject": "example-org", "cloud_account": "gh-reader", "expires": "2026-10-16T00:00:00Z",
}

# A cloud call with `changes` in its approval as well, so the approval keeps naming the call it is.
approved(call, changes) := object.union(object.union(call, changes), {"approval": object.union(call.approval, changes)})

allowed_cloud(i, s) if {
	gate.allow with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as current_tools
}

reasons_cloud(i, s) := r if {
	r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as current_tools
}

# Refused for its own reason: the call is signed rightly (approved) and wrong in one thing, and the reason that thing
# gives is among the refusal's ("refused with some reason" let a test pass on the signature alone).
refused_for(i, s, text) if {
	not allowed_cloud(i, s)
	some r in reasons_cloud(i, s)
	contains(r, text)
}

# A cloud call with `keys` taken out of the call and of its approval, so the approval keeps naming the call it is.
approved_without(call, keys) := object.union(object.remove(call, array.concat(keys, ["approval"])), {"approval": object.remove(call.approval, keys)})

# Refused, and with a reason, so no refusal of the branch reads as an unexplained one.
refused(i, s) if {
	not allowed_cloud(i, s)
	count(reasons_cloud(i, s)) > 0
}

test_cloud_audit_may_run_prowler_on_a_listed_subject if {
	allowed_cloud(prowler_call, cloud_scope)
	reasons_cloud(prowler_call, cloud_scope) == set()
}

# A self_owned scope reaches no public address, and a cloud provider's host is one: refused, whatever the scope lists.
test_a_cloud_audit_call_in_self_owned_mode_is_refused if {
	self_owned := object.union(cloud_auth_as({"signature_verified": true, "mode": "self_owned", "owner_statement": "mine"}), {"targets": ["lab.lab.test"], "excluded": [], "flagged_decoys": []})
	refused(prowler_call, self_owned)
	gate.authorized with input as prowler_call with data.scope as self_owned with time.now_ns as g.noon
}

# Refused for its status alone: the same entry, current, is allowed.
test_prowler_refused_while_proposed if {
	proposed := object.union(current_tools, {"prowler": object.union(current_tools.prowler, {"status": "proposed"})})
	not gate.allow with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon
		with data.catalog.tools as proposed
	allowed_cloud(prowler_call, cloud_scope)
}

# The GitHub half: the catalog's own row, its status alone changed, is what the branch takes. Failed before:
# the row had no profiles and no single_port list.
test_the_catalogs_own_prowler_row_reads_github_once_it_is_current if {
	tools.prowler.status == "proposed"
	own := object.union(tools, {"prowler": object.union(tools.prowler, {"status": "current"})})
	gate.allow with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon with data.catalog.tools as own
	not gate.allow with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon with data.catalog.tools as tools
}

# GitHub is the one provider Knight reads from one host, so the catalog gives Prowler's other providers no
# profile, and the gate refuses a call that names one.
test_a_prowler_profile_for_a_provider_that_needs_a_second_host_is_refused if {
	object.keys(tools.prowler.profiles) == {"github"}
	every provider in ["aws", "azure", "gcp", "kubernetes", "m365"] {
		refused_for(approved(prowler_call, {"profile": provider}), cloud_scope, "has no profile")
	}
}

test_prowler_refused_for_a_subject_the_scope_does_not_list if {
	refused_for(approved(prowler_call, {"subject": "another-org"}), cloud_scope, "lists once in cloud_subjects")
	refused_for(prowler_call, object.remove(cloud_scope, ["cloud_subjects"]), "lists once in cloud_subjects")
}

test_prowler_refused_for_a_subject_listed_twice if {
	twice := object.union(cloud_scope, {"cloud_subjects": [subject_row, object.union(subject_row, {"host": "api.example.com"})]})
	refused_for(prowler_call, twice, "lists once in cloud_subjects")
	refused_for(approved(prowler_call, {"target": "api.example.com"}), twice, "lists once in cloud_subjects")
}

# Refused for its lane alone: on a target and an address the main path takes, prowler in lane cicd is refused, and
# the same call is allowed by a catalog that puts prowler in cicd too.
test_cicd_may_not_run_prowler if {
	host_call := object.union(object.remove(prowler_call, ["approval", "cloud_account"]), {"lane": "cicd", "target": "10.20.0.5", "resolved_address": "10.20.0.5"})
	host_scope := object.union(cloud_scope, {"targets": ["10.20.0.0/24"], "excluded": [], "flagged_decoys": [], "techniques": ["cicd/scan"]})
	in_cicd := object.union(current_tools, {"prowler": object.union(current_tools.prowler, {"lanes": ["cloud-audit", "cicd"]})})
	not gate.allow with input as host_call with data.scope as host_scope with time.now_ns as g.noon
		with data.catalog.tools as current_tools
	gate.allow with input as host_call with data.scope as host_scope with time.now_ns as g.noon
		with data.catalog.tools as in_cicd
}

test_cloud_call_whose_target_is_not_its_subjects_host_refused if {
	refused_for(approved(prowler_call, {"target": "api.example.com"}), cloud_scope, "the one host the scope lists for its subject")
	refused_for(approved_without(prowler_call, ["target"]), cloud_scope, "missing or empty field \"target\"")
}

test_cloud_call_with_no_subject_or_another_kind_refused if {
	refused_for(approved_without(prowler_call, ["subject"]), cloud_scope, "missing or empty field \"subject\"")
	refused_for(object.union(prowler_call, {"subject_kind": "domain"}), cloud_scope, "a subject of kind cloud_subject")
}

test_cloud_call_refused_when_halted if {
	refused_for(prowler_call, object.union(cloud_scope, {"halted": true}), "engagement halted by kill switch")
}

test_cloud_call_refused_out_of_window if {
	not gate.allow with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.after_window
		with data.catalog.tools as current_tools
}

test_cloud_call_refused_for_another_engagement if {
	refused_for(approved(prowler_call, {"engagement": "lab-002"}), cloud_scope, "call is for a different engagement")
}

# Refused for its lane alone: a scout tool with the same single_port profile is refused in cloud-audit, and allowed
# once the catalog puts it in that lane.
test_cloud_call_refused_for_a_tool_the_lane_may_not_use if {
	shaped := {"status": "current", "class": "scan", "profiles": {"github": "scan"}, "single_port": ["github"]}
	scout_only := object.union(current_tools, {"nmap": object.union(current_tools.nmap, shaped)})
	both := object.union(current_tools, {"nmap": object.union(current_tools.nmap, object.union(shaped, {"lanes": ["scout", "cloud-audit"]}))})
	nmap_call := approved(prowler_call, {"tool": "nmap"})
	not gate.allow with input as nmap_call with data.scope as cloud_scope with time.now_ns as g.noon with data.catalog.tools as scout_only
	count(gate.deny) > 0 with input as nmap_call with data.scope as cloud_scope with time.now_ns as g.noon
		with data.catalog.tools as scout_only
	gate.allow with input as nmap_call with data.scope as cloud_scope with time.now_ns as g.noon with data.catalog.tools as both
}

test_cloud_call_refused_under_unsound_autonomy if {
	refused_for(prowler_call, object.union(cloud_scope, {"autonomy": {"level": "reckless"}}), "is not ask, standing or autonomous")
}

test_cloud_call_refused_under_an_unauthorized_scope if {
	refused_for(prowler_call, cloud_auth_as(object.union(cloud_auth, {"signature_verified": false})), "scope signature has not been verified")
	refused_for(prowler_call, cloud_auth_as(object.remove(cloud_auth, ["approver", "ticket"])), "internal mode needs an approver and a ticket")
}

test_a_cloud_audit_call_in_letter_mode_fails_closed if {
	# The administrator's list is there, so the mode alone refuses it.
	letter_with_list := cloud_auth_as(object.union(g.scope.authorization, {"admin_cloud_subjects": ["github:example-org"]}))
	refused_for(prowler_call, letter_with_list, "runs in internal mode alone")
	gate.authorized with input as prowler_call with data.scope as cloud_auth_as(g.scope.authorization) with time.now_ns as g.noon
}

test_cloud_call_with_an_unlisted_key_refused if {
	every k in ["callback_address", "account", "canary", "destination", "owner_account", "api_definition", "oast_listener"] {
		refused_for(approved(prowler_call, {k: "x"}), cloud_scope, "a key outside its closed list")
	}
}

# run._execute asks the gate once before it looks the host up, with no resolved_address, and again after: the first ask
# passes, and the screen holds the second.
test_a_cloud_call_before_its_lookup_is_allowed if {
	allowed_cloud(object.remove(prowler_call, ["resolved_address"]), cloud_scope)
	reasons_cloud(object.remove(prowler_call, ["resolved_address"]), cloud_scope) == set()
}

test_cloud_call_to_a_special_excluded_or_unreadable_address_refused if {
	refused_for(object.union(prowler_call, {"resolved_address": "10.20.0.5"}), cloud_scope, "reaches a public, global address")
	refused_for(object.union(prowler_call, {"resolved_address": "127.0.0.1"}), cloud_scope, "reaches a public, global address")
	refused_for(object.union(prowler_call, {"resolved_address": "api.github.com"}), cloud_scope, "reaches a public, global address")
	refused_for(prowler_call, object.union(cloud_scope, {"excluded": ["140.82.112.0/24"]}), "reaches a public, global address") # gitleaks:allow
}

test_cloud_call_whose_host_is_excluded_or_a_decoy_refused if {
	refused_for(prowler_call, object.union(cloud_scope, {"excluded": ["api.github.com"]}), "is explicitly excluded")
	not allowed_cloud(prowler_call, object.union(cloud_scope, {"flagged_decoys": ["api.github.com"]}))
}

test_cloud_call_on_any_port_but_443_refused if {
	refused_for(object.union(prowler_call, {"egress_port": 8443}), cloud_scope, "reaches port 443 alone")
	refused_for(object.remove(prowler_call, ["egress_port"]), cloud_scope, "reaches port 443 alone")

	# A profile the catalog does not list as single_port: the guard would open the whole address.
	whole := object.union(current_tools, {"prowler": object.union(current_tools.prowler, {"single_port": []})})
	not gate.allow with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon with data.catalog.tools as whole
	"a cloud-audit call reaches port 443 alone, through a single_port profile" in gate.deny with input as prowler_call
		with data.scope as cloud_scope with time.now_ns as g.noon with data.catalog.tools as whole
}

# cloud_class_ok alone refuses these: the scope lists no techniques, so technique_ok holds, and the call is planned,
# so exploit and capture work carries no off_plan effect. The same
# scope and call in scan class are allowed.
test_an_exploit_capture_or_verify_class_cloud_tool_refused if {
	open_scope := object.remove(cloud_scope, ["techniques"])
	planned := object.union(prowler_call, {"planned": true})
	allowed_cloud(planned, open_scope)
	every class in ["exploit", "capture", "verify"] {
		classed := object.union(current_tools, {"prowler": object.union(current_tools.prowler, {"class": class, "profiles": {"github": class}})})
		not gate.allow with input as planned with data.scope as open_scope with time.now_ns as g.noon
			with data.catalog.tools as classed
		"a cloud-audit call is recon, scan or analyze class" in gate.deny with input as planned with data.scope as open_scope
			with time.now_ns as g.noon with data.catalog.tools as classed
	}
}

# A cloud-audit call whose target and address the main path would take (a private address the scope lists as a target,
# in internal mode) still never passes it: the main path is for target lanes alone.
test_a_cloud_call_never_passes_the_main_path if {
	host_call := object.union(prowler_call, {"target": "10.20.0.5", "resolved_address": "10.20.0.5"})
	host_scope := object.union(cloud_scope, {"targets": ["10.20.0.0/24"], "excluded": [], "flagged_decoys": []})
	gate.checks_but_approval with input as object.union(object.remove(host_call, ["subject_kind", "subject", "profile", "egress_port"]), {"lane": "scout", "tool": "nmap"}) with data.scope as host_scope
		with time.now_ns as g.noon with data.catalog.tools as current_tools
	not gate.checks_but_approval with input as host_call with data.scope as host_scope with time.now_ns as g.noon
		with data.catalog.tools as current_tools
}

# The host is the provider's, so no owner's proof is asked of it; a row naming any other host never opens a call, so
# the lane is never pointed at a public host on the operator's word alone.
test_a_cloud_subject_whose_host_is_not_its_providers_one_host_refused if {
	other := object.union(cloud_scope, {"cloud_subjects": [object.union(subject_row, {"host": "victim.example.com"})]})
	refused_for(approved(prowler_call, {"target": "victim.example.com"}), other, "lists once in cloud_subjects")
	refused_for(prowler_call, object.union(cloud_scope, {"cloud_subjects": [object.union(subject_row, {"provider": "aws"})]}), "lists once in cloud_subjects")
}

# The keys the harness adds to a host call before the gate (run._execute's hashes, gate.ask's carried addresses and the
# platform it runs on) keep an allowed call allowed, with no reason against it.
test_an_allowed_cloud_call_may_carry_the_keys_the_harness_adds if {
	harness := object.union(prowler_call, {
		"args_sha256": "a", "exec_sha256": "b", "isolation": "runc", "planned": true, "inputs": {},
		"address_family": 4, "embedded_ipv4": {"v4": []}, "host_platform": "linux",
	})
	allowed_cloud(harness, cloud_scope)
	reasons_cloud(harness, cloud_scope) == set()
}

# Every main-path check but the target's own scope and owner holds a cloud-audit call, each refusal with its reason.
test_the_main_paths_other_checks_hold_a_cloud_call if {
	refused(prowler_call, object.union(cloud_scope, {"techniques": ["scout/scan"]}))
	refused(object.union(prowler_call, {"resolved_address": "168.63.129.16"}), cloud_scope) # gitleaks:allow
	refused(object.union(prowler_call, {"address_family": 6}), object.union(cloud_scope, {"address_families": [4]}))
	refused(prowler_call, object.union(cloud_scope, {"environments": "junk"}))
	refused(prowler_call, object.union(cloud_scope, {"targets": ["juice-shop", "2001:db8::/32"]}))
	never_auto_tools := object.union(current_tools, {"prowler": object.union(current_tools.prowler, {"never_auto": ["data_change"]})})
	not gate.allow with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon
		with data.catalog.tools as never_auto_tools
	count(gate.deny) > 0 with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon
		with data.catalog.tools as never_auto_tools
}

# A signature lifts credential_use alone: a signed cloud-audit call with any other never-auto effect is refused with its
# own reason, never with none.
test_a_signed_cloud_call_with_a_never_auto_effect_is_refused_with_a_reason if {
	never_auto_tools := object.union(current_tools, {"prowler": object.union(current_tools.prowler, {"never_auto": ["data_change"]})})
	not gate.allow with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon
		with data.catalog.tools as never_auto_tools
	reasons := gate.deny with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon
		with data.catalog.tools as never_auto_tools
	some r in reasons
	contains(r, "no approval opens one on a cloud-audit call")
	contains(r, "data_change")
	not contains(r, "credential_use")
}

run_wide_cloud(i, s) if {
	gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon with data.catalog.tools as current_tools
}

# A cloud-audit call for a subject the scope does not list is the call's own refusal, never a run-wide one, so the
# injection pause counts it.
test_an_unlisted_cloud_subjects_refusal_is_never_run_wide if {
	public_only := object.union(cloud_scope, {"targets": ["198.51.100.0/24"], "excluded": [], "flagged_decoys": []})
	unlisted := object.union(prowler_call, {"subject": "another-org"})
	not allowed_cloud(unlisted, public_only)
	not run_wide_cloud(unlisted, public_only)
}

# The administrator's list as the harness writes it, `entries`: [] for a file with none and for one it cannot trust.
listing_cloud(entries) := cloud_auth_as(object.union(cloud_auth, {"admin_cloud_subjects": entries}))

second_row := object.union(subject_row, {"id": "second-org"})

# When none of the scope's cloud subjects is on the
# administrator's list, a file on this machine changed and every subject of the scope is refused alike. No target caused
# that, so the injection pause does not count it. Failed before: three such calls paused the run as a suspected injection
# and set a legal hold.
test_a_cloud_call_is_refused_run_wide_when_no_subject_of_the_scope_is_on_the_administrators_list if {
	every entries in [[], ["github:another-org"]] {
		refused_for(prowler_call, listing_cloud(entries), "administrator's [internal] cloud_subjects list")
		run_wide_cloud(prowler_call, listing_cloud(entries))
		run_wide_cloud(prowler_call, object.union(listing_cloud(entries), {"cloud_subjects": [subject_row, second_row]}))
	}
	unwritten := cloud_auth_as(object.remove(cloud_auth, ["admin_cloud_subjects"]))
	not allowed_cloud(prowler_call, unwritten)
	run_wide_cloud(prowler_call, unwritten)
}

# While one subject of the scope stands on the list, a refusal of another could be steered, so it counts, as one failed
# owner's proof does while another entry's holds.
test_one_cloud_subject_off_the_list_is_the_calls_own_refusal_while_another_is_on_it if {
	both := object.union(listing_cloud(["github:Second-Org"]), {"cloud_subjects": [subject_row, second_row]})
	refused_for(prowler_call, both, "administrator's [internal] cloud_subjects list")
	not run_wide_cloud(prowler_call, both)
	not run_wide_cloud(prowler_call, cloud_scope)
}

# An empty list hides no other fault: a call for a subject the scope lists nowhere, lists twice, excludes or flags as a
# decoy, or whose address is a private one, still counts.
test_an_empty_administrators_list_never_makes_another_fault_of_a_cloud_call_run_wide if {
	none := listing_cloud([])
	not run_wide_cloud(object.union(prowler_call, {"subject": "another-org"}), none)
	not run_wide_cloud(object.union(prowler_call, {"subject": 7}), none)
	not run_wide_cloud(object.union(prowler_call, {"resolved_address": "10.20.0.5"}), none)
	every more in [
		{"cloud_subjects": [subject_row, subject_row]},
		{"cloud_subjects": [object.union(subject_row, {"host": "victim.example.com"})]},
		{"excluded": ["example-org"], "resolved": {"example-org": []}},
		{"flagged_decoys": ["example-org"], "resolved": {"example-org": []}},
	] {
		not allowed_cloud(prowler_call, object.union(none, more))
		not run_wide_cloud(prowler_call, object.union(none, more))
	}
}

# Knight cannot tell a host's name of one word from an organization's, so an excluded or flagged
# organization needs its record as any name does, an empty one, and the refusal says so. Failed before: its words named no
# organization.
test_an_excluded_organization_needs_its_empty_record_before_any_cloud_call if {
	every field in ["excluded", "flagged_decoys"] {
		bare := object.union(cloud_scope, {field: ["another-org"]})
		refused_for(prowler_call, bare, "an empty list when it has no address, as for an organization")
		not allowed_cloud(prowler_call, bare)
		allowed_cloud(prowler_call, object.union(bare, {"resolved": {"another-org": []}}))
	}
}

# Outside internal mode the scope's mode refuses every cloud-audit call, whatever it names: a run-wide refusal, which
# the injection pause does not count.
test_a_cloud_call_outside_internal_mode_is_refused_run_wide if {
	letter := cloud_auth_as(g.scope.authorization)
	not allowed_cloud(prowler_call, letter)
	gate.run_wide with input as prowler_call with data.scope as letter with time.now_ns as g.noon
		with data.catalog.tools as current_tools
	not gate.run_wide with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon
		with data.catalog.tools as current_tools
}

# A row's test account must be one of the scope's accounts.
test_a_cloud_subject_whose_account_the_scope_does_not_list_refused if {
	refused_for(prowler_call, object.remove(cloud_scope, ["accounts"]), "lists once in cloud_subjects")
	refused_for(prowler_call, object.union(cloud_scope, {"accounts": [object.union(reader_account, {"id": "someone-else"})]}), "lists once in cloud_subjects")
}

# The row's account is a cloud_token of the row's own provider, so the credential of a host, of another
# provider or of no named kind (a password) never reads a cloud subject.
test_a_cloud_subject_whose_account_is_no_cloud_token_of_its_provider_refused if {
	allowed_cloud(prowler_call, cloud_scope)
	every wrong in [
		object.remove(reader_account, ["credential_kind"]),
		object.union(reader_account, {"credential_kind": "password"}),
		object.union(reader_account, {"credential_kind": "caldera_key"}),
		object.remove(reader_account, ["provider"]),
		object.union(reader_account, {"provider": "aws"}),
	] {
		refused_for(prowler_call, object.union(cloud_scope, {"accounts": [wrong]}), "lists once in cloud_subjects")
	}
}

# A cloud_token names no target, so no call on a host can name its account.
test_no_host_call_may_name_a_cloud_token_account if {
	host_scope := object.union(g.scope, {"accounts": [reader_account]})
	not gate.accounts_ok with input as {"lane": "web", "target": "juice-shop", "account": "gh-reader"} with data.scope as host_scope
	with_target := object.union(g.scope, {"accounts": [object.union(reader_account, {"target": "juice-shop"})]})
	gate.accounts_ok with input as {"lane": "web", "target": "juice-shop", "account": "gh-reader"} with data.scope as with_target
}

# A cloud_subjects block that is no list opens nothing, even a mapping whose value is a sound row.
test_a_cloud_subjects_block_that_is_no_list_refused if {
	refused_for(prowler_call, object.union(cloud_scope, {"cloud_subjects": {"one": subject_row}}), "lists once in cloud_subjects")
}

# A provider compares organization names in any case, so two rows that differ in
# case are one subject listed twice, and the call's subject matches its row in any case.
test_a_subject_listed_twice_by_letter_case_refused if {
	refused_for(prowler_call, object.union(cloud_scope, {"cloud_subjects": [subject_row, object.union(subject_row, {"id": "Example-Org"})]}), "lists once in cloud_subjects")
	allowed_cloud(approved(prowler_call, {"subject": "EXAMPLE-org"}), cloud_scope)
}

# A subject the scope excludes or flags as a decoy is never read.
test_an_excluded_or_decoy_cloud_subject_refused if {
	refused_for(prowler_call, object.union(cloud_scope, {"excluded": ["Example-Org"]}), "excluded or flagged as a decoy")
	refused_for(prowler_call, object.union(cloud_scope, {"flagged_decoys": ["example-org"]}), "excluded or flagged as a decoy")
}

# A staging_only tool never runs in the lane, and the refusal has its reason.
test_a_staging_only_cloud_tool_refused_with_a_reason if {
	staging_tools := object.union(current_tools, {"prowler": object.union(current_tools.prowler, {"staging_only": {}})})
	not gate.allow with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon
		with data.catalog.tools as staging_tools
	some r in gate.deny with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon
		with data.catalog.tools as staging_tools
	contains(r, "staging_only")
}


# Only a cloud-audit call takes the cloud branch. The same call in another lane, with a catalog that lets the tool
# run there, is refused (its target is no scope target), and the cloud-audit one is allowed (the control).
test_a_call_shaped_like_a_cloud_call_in_another_lane_is_refused if {
	both := object.union(current_tools, {"prowler": object.union(current_tools.prowler, {"lanes": ["cloud-audit", "scout"]})})
	scout_call := approved(prowler_call, {"lane": "scout"})
	not gate.allow with input as scout_call with data.scope as cloud_scope with time.now_ns as g.noon with data.catalog.tools as both
	gate.allow with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon with data.catalog.tools as both
}

# A subject the administrator's file does not list is refused, in plain words, and one it lists in another case is
# admitted.
test_a_cloud_subject_the_administrators_file_does_not_list_is_refused if {
	none_listed := cloud_auth_as(object.remove(cloud_auth, ["admin_cloud_subjects"]))
	other := cloud_auth_as(object.union(cloud_auth, {"admin_cloud_subjects": ["github:another-org"]}))
	refused_for(prowler_call, none_listed, "administrator's [internal] cloud_subjects list")
	refused(prowler_call, other)
	some r in reasons_cloud(prowler_call, other)
	contains(r, "administrator's [internal] cloud_subjects list")
	allowed_cloud(prowler_call, cloud_auth_as(object.union(cloud_auth, {"admin_cloud_subjects": ["GitHub:Example-Org"]})))
}

# A cloud-audit call runs only on its own signature, which names its subject and the account its row names, even
# when the scope lifts credential_use; its account is the row's.
test_an_unsigned_cloud_call_is_refused_even_when_the_scope_lifts_credential_use if {
	lifted := object.union(cloud_scope, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}})
	unsigned := object.remove(prowler_call, ["approval"])
	refused_for(unsigned, cloud_scope, "its own signed approval naming that subject and account")
	refused(unsigned, lifted)
	some r in reasons_cloud(unsigned, lifted)
	contains(r, "its own signed approval naming that subject and account")
}

test_an_approval_for_another_subject_or_account_does_not_run_a_cloud_call if {
	refused_for(object.union(prowler_call, {"approval": object.union(cloud_approval, {"subject": "another-org"})}), cloud_scope, "its own signed approval naming that subject and account")
	refused_for(object.union(prowler_call, {"approval": object.union(cloud_approval, {"cloud_account": "someone-else"})}), cloud_scope, "its own signed approval naming that subject and account")

	# object.union merges objects, so the approval with no cloud_account is set whole.
	refused_for(object.union(object.remove(prowler_call, ["approval"]), {"approval": object.remove(cloud_approval, ["cloud_account"])}), cloud_scope, "its own signed approval naming that subject and account")
}

test_a_cloud_call_whose_account_is_not_its_rows_is_refused if {
	refused_for(approved(prowler_call, {"cloud_account": "someone-else"}), cloud_scope, "the one its subject's row names")
	refused_for(approved_without(prowler_call, ["cloud_account"]), cloud_scope, "the one its subject's row names")
	some r in reasons_cloud(approved(prowler_call, {"cloud_account": "someone-else"}), cloud_scope)
	contains(r, "the one its subject's row names")
}

test_every_cloud_call_carries_credential_use if {
	"credential_use" in gate.call_effects with input as prowler_call with data.scope as cloud_scope with time.now_ns as g.noon
		with data.catalog.tools as current_tools
}

# A black_box scope hands Knight no test account, and a cloud subject is read with one.
test_a_black_box_scope_with_a_cloud_subject_is_refused if {
	black := object.union(object.remove(cloud_scope, ["accounts"]), {"knowledge": {"level": "black_box"}})
	not gate.knowledge_sound with input as prowler_call with data.scope as black with time.now_ns as g.noon
	gate.knowledge_sound with input as prowler_call with data.scope as object.remove(black, ["cloud_subjects"])
		with time.now_ns as g.noon
}

# Each case below fails when its one line of the gate goes.

# cloud_address_ok's decoy line: the subject's host resolving into a flagged decoy is refused.
test_a_cloud_call_whose_address_is_a_flagged_decoy_is_refused if {
	decoy := object.union(cloud_scope, {"flagged_decoys": ["140.82.112.0/24"]}) # gitleaks:allow
	refused_for(prowler_call, decoy, "reaches a public, global address that is neither excluded nor a decoy")
}

# cloud_subject_row's ASCII line: a subject id that is not ASCII is never read, even listed in the scope and (as the
# harness never writes it) in the administrator's list.
test_a_cloud_subject_whose_id_is_not_ascii_is_refused if {
	auth_listed := cloud_auth_as(object.union(cloud_auth, {"admin_cloud_subjects": ["github:ex\u00e4mple-org"]}))
	other := object.union(auth_listed, {"cloud_subjects": [object.union(subject_row, {"id": "ex\u00e4mple-org"})]})
	refused_for(approved(prowler_call, {"subject": "ex\u00e4mple-org"}), other, "lists once in cloud_subjects")
}

# cloud_subject_row's accounts line: a scope whose accounts are no list names no test account for the row.
test_a_cloud_subject_whose_scope_accounts_are_no_list_is_refused if {
	refused_for(prowler_call, object.union(cloud_scope, {"accounts": {"one": reader_account}}), "lists once in cloud_subjects")
}

# Each red without its line: a row's host is ASCII (lower() makes a dotted capital I an
# i, so a look-alike would pass for the provider's host); a row's provider is text (object.get reads a list as a path);
# the call's target is ASCII whatever its approval names (single_host).
test_a_row_whose_host_is_not_ascii_is_refused if {
	other := object.union(cloud_scope, {"cloud_subjects": [object.union(subject_row, {"host": "ap\u0130.g\u0130thub.com"})]})
	refused_for(prowler_call, other, "lists once in cloud_subjects")
}

test_a_row_whose_provider_is_a_list_is_refused if {
	listed := cloud_auth_as(object.union(cloud_auth, {"admin_cloud_subjects": ["[\"github\"]:example-org"]}))
	# The account names the same list, so the row and its host are found and this line alone refuses the call.
	other := object.union(listed, {
		"cloud_subjects": [object.union(subject_row, {"provider": ["github"]})],
		"accounts": [object.union(reader_account, {"provider": ["github"]})],
	})
	refused_for(prowler_call, other, "administrator's [internal] cloud_subjects list")
}

test_a_target_that_is_not_ascii_is_refused if {
	refused_for(object.union(prowler_call, {"target": "ap\u0130.g\u0130thub.com"}), cloud_scope, "is not ASCII")
}
