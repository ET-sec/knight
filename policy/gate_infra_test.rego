package knight.gate_infra_test

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

# nuclei's profiles have their files and its grandfathered key is off (decision 1
# of the pull request's plan). Its catalog entry is the gate's whole input about it: detect is scan class, as services is, and runs with
# no approval; default-logins, file-read and kev-verify are exploit class and run only on a signed approval of their own or a signed
# plan batch, whatever the scope's autonomy level, standing entries and allow_never_auto say (signed_only), and
# default-logins carries the never-auto effect credential_use too. Each profile reaches the one port its call names. Each
# refusal test also holds that the same call is allowed before the one change it makes.
detect := object.union(g.recon, {"lane": "infra", "tool": "nuclei", "profile": "detect", "egress_port": 3000})

# An exploit call as the harness sends one: the plan it belongs to, and the hashes an approval binds.
exploit(name) := object.union(detect, {"profile": name, "planned": true, "args_sha256": "aaa", "exec_sha256": "eee"})

signed(name) := object.union(exploit(name), {"approval": object.union(g.signoff, {"lane": "infra", "tool": "nuclei", "profile": name})})

autonomous := object.union(g.scope, {"autonomy": {"level": "autonomous"}})

credential_use_allowed := object.union(g.scope, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}})

needs_approval := "\"nuclei\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

test_the_catalog_classes_nuclei_by_profile_and_names_credential_use_for_default_logins if {
	entry := data.catalog.tools.nuclei
	entry.lanes == ["infra"]
	entry.status == "current"
	entry.profiles == {"detect": "scan", "default-logins": "exploit", "file-read": "exploit", "kev-verify": "exploit", "services": "scan"}
	entry.profile_never_auto == {"default-logins": ["credential_use"]}
	entry.single_port == ["detect", "default-logins", "file-read", "kev-verify", "services"]
	not "grandfathered" in object.keys(entry)
}

test_nuclei_detect_runs_with_no_approval if {
	g.allowed(detect)
	g.scope.standing_approvals == []
	not detect.approval
	not detect.planned
}

test_only_the_infra_lane_may_run_nuclei if {
	g.allowed(detect)
	every lane in ["ai", "capture", "cicd", "cloud-audit", "emulate", "identity", "mcp", "osint", "re", "scout", "web"] {
		elsewhere := object.union(detect, {"lane": lane})
		not g.allowed(elsewhere)
		sprintf("lane %q may not use \"nuclei\"", [lane]) in g.reasons(elsewhere)
	}
}

test_nuclei_refuses_a_profile_other_than_its_own if {
	g.allowed(detect)
	every name in ["dast", "fuzz", "headless", "code", "DETECT", "kev"] {
		other := object.union(detect, {"profile": name})
		not g.allowed(other)
		sprintf("tool \"nuclei\" has no profile %q", [name]) in g.reasons(other)
	}
}

test_each_nuclei_profile_reaches_one_port if {
	every name in ["detect", "default-logins", "file-read", "kev-verify"] {
		call := object.union(signed(name), {"profile": name})
		g.allowed(call)
		bare := object.remove(call, ["egress_port"])
		not g.allowed(bare)
		sprintf("profile %q of \"nuclei\" reaches one port, and the call carries no egress_port from 1 to 65535 for the egress guard", [name]) in g.reasons(bare)
	}
}

test_file_read_needs_a_signed_approval_at_level_ask if {
	g.allowed(signed("file-read"))
	not g.allowed(exploit("file-read"))
	needs_approval in g.reasons(exploit("file-read"))
}

# Failed before: a planned call at level autonomous, and one a standing entry named, read a file
# of the target's server or tried passwords with no signature, the second where the scope lists credential_use.
nuclei_entry(profile) := {"lane": "infra", "tool": "nuclei", "profile": profile, "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-16T00:00:00Z"}

# A scope at this level that grants all it can: every never-auto effect by name, and a standing entry over the call.
widest(level, profile) := object.union(g.scope, {"autonomy": {"level": level, "allow_never_auto": [e | some e in gate.never_auto]}, "standing_approvals": [nuclei_entry(profile)]})

signed_alone(profile) := sprintf("nuclei/%s is exploit class work of nuclei, which signs in or reads a file of the target's server, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval", [profile])

test_each_exploit_profile_of_nuclei_runs_only_on_its_own_signature_at_every_level if {
	exploits := {p | some p, "exploit" in data.catalog.tools.nuclei.profiles}
	exploits == {"default-logins", "file-read", "kev-verify"}
	every profile in exploits {
		every level in ["standing", "autonomous"] {
			s := widest(level, profile)
			every call in [exploit(profile), object.remove(exploit(profile), ["planned"])] {
				not g.allowed_with(call, s)
				g.reasons_with(call, s) == {needs_approval, signed_alone(profile)}
				not gate.approved with input as call with data.scope as s with time.now_ns as g.noon
				gate.needs_signature with input as call with data.scope as s with time.now_ns as g.noon
			}
			g.allowed_with(signed(profile), s)
			basis := gate.approval_basis with input as signed(profile) with data.scope as s with time.now_ns as g.noon
			basis == "signed"
		}
	}
}

# The other side of it: detect and services alone are not exploit class. Each holds checks that only look, by the image's screen
# (containers/nuclei/screen/), detect of a web page and services of what a service says to a greeting. A set the catalog gains as another class would run
# with no signature from its first day, so it comes in with this line or not at all.
free_sets(profiles) := {name | some name, class in profiles; class != "exploit"}

test_the_only_nuclei_sets_that_need_no_signature_are_detect_and_services if {
	free_sets(data.catalog.tools.nuclei.profiles) == {"detect", "services"}
	every class in ["recon", "scan", "analyze", "verify", "capture"] {
		free_sets(object.union(data.catalog.tools.nuclei.profiles, {"new-look": class})) != {"detect", "services"}
	}
}

# The rule names no profile: one the catalog gains tomorrow is covered, with no never-auto effect of its own.
test_an_exploit_profile_nuclei_gains_is_signed_only_on_its_first_day if {
	row := object.union(data.catalog.tools.nuclei, {
		"profiles": object.union(data.catalog.tools.nuclei.profiles, {"new-set": "exploit"}),
		"single_port": array.concat(data.catalog.tools.nuclei.single_port, ["new-set"]),
	})
	every level in ["standing", "autonomous"] {
		s := widest(level, "new-set")
		not g.allowed_with(exploit("new-set"), s) with data.catalog.tools.nuclei as row
		g.reasons_with(exploit("new-set"), s) == {needs_approval, signed_alone("new-set")} with data.catalog.tools.nuclei as row
		g.allowed_with(signed("new-set"), s) with data.catalog.tools.nuclei as row
	}
}

# services runs with no approval as detect does, at its one port alone, and a call with no port is refused as any other's.
test_nuclei_services_runs_with_no_approval_at_one_port if {
	services := object.union(detect, {"profile": "services"})
	g.allowed(services)
	not g.allowed(object.remove(services, ["egress_port"]))
	not g.allowed(object.union(services, {"lane": "web"}))
}

# detect is scan class: it runs unsigned at every level, and no reason of the rule names it.
test_the_rule_leaves_detect_free if {
	every level in ["standing", "autonomous"] {
		g.allowed_with(detect, widest(level, "detect"))
		g.reasons_with(detect, widest(level, "detect")) == set()
	}
}

test_default_logins_needs_a_signature_at_every_level_whatever_the_scope_lifts if {
	g.allowed(signed("default-logins"))
	not g.allowed(exploit("default-logins"))
	needs_approval in g.reasons(exploit("default-logins"))

	# Level autonomous does not cover it ...
	not g.allowed_with(exploit("default-logins"), autonomous)
	signed_alone("default-logins") in g.reasons_with(exploit("default-logins"), autonomous)
	g.allowed_with(signed("default-logins"), autonomous)

	# ... and neither does a signed scope that lists credential_use under allow_never_auto.
	not g.allowed_with(exploit("default-logins"), credential_use_allowed)
	g.allowed_with(signed("default-logins"), credential_use_allowed)
}

# The lab scope (examples/scope/lab.yaml) names no autonomy block, so its level is ask and it lists no never-auto
# effect: in the lab every default-logins call is signed (decision 1). Written as gate_test.rego's example tests are,
# so `opa test policy catalog` passes with the example absent, and CI, which passes examples/scope, holds it.
lab_lists_no_never_auto := count({1 |
	data.scope.engagement == "lab-001"
	not "autonomy" in object.keys(data.scope)
}) == 1

lab_signs_every_default_logins_call := count({1 |
	r := gate.deny with input as exploit("default-logins")
		with input.target as "juice-shop.lab.test"
		with data.scope.authorization.signature_verified as true
		with time.now_ns as g.noon
	needs_approval in r
}) == 1

test_the_lab_scope_lists_no_never_auto_effect if lab_lists_no_never_auto == g.example_loaded

test_the_lab_scope_signs_every_default_logins_call if lab_signs_every_default_logins_call == g.example_loaded

# --- a module check's family ---------------------------------------
# Metasploit's check names one module, and the harness names that module's family from the reviewed allowlist
# (profile.module_family). The catalog lists the families a profile may ask about, and a call off that list is refused whatever
# signs it. Failed before: no rule read the family, so a signature alone let every one of these through.
module_check := object.union(g.recon, {"lane": "infra", "tool": "metasploit", "profile": "check", "planned": true, "args_sha256": "aaa", "exec_sha256": "eee"})

signed_check := object.union(module_check, {
	"module_family": "default_credential",
	"approval": object.union(g.signoff, {"lane": "infra", "tool": "metasploit", "profile": "check"}),
})

family_said := "the harness names no module_family for this \"metasploit\" check that its catalog entry lists for profile \"check\"; the family comes from the reviewed entry of the module the call names in containers/metasploit/allowlist.yaml, never from the caller"

test_a_listed_family_with_a_valid_approval_is_allowed if {
	g.allowed(signed_check)
	data.catalog.tools.metasploit.module_families == {"check": ["default_credential"]}
}

test_a_denied_module_family_is_refused_even_with_a_valid_approval if {
	g.allowed(signed_check)
	every family in ["remote_code_execution", "denial_of_service", "Default_Credential", "", 7, null, ["default_credential"], true] {
		call := object.union(signed_check, {"module_family": family})
		not g.allowed(call)
		g.reasons(call) == {family_said}
	}
}

test_a_module_check_with_no_family_is_refused if {
	call := object.remove(signed_check, ["module_family"])
	not g.allowed(call)
	g.reasons(call) == {family_said}
}

test_no_level_and_no_standing_entry_lets_a_check_off_the_list_through if {
	call := object.union(object.remove(signed_check, ["approval"]), {"module_family": "remote_code_execution"})
	every level in ["standing", "autonomous"] {
		s := object.union(g.scope, {"autonomy": {"level": level, "allow_never_auto": ["credential_use"]}, "standing_approvals": [{
			"lane": "infra", "tool": "metasploit", "profile": "check", "target": "juice-shop",
			"exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z",
		}]})
		not g.allowed_with(call, s)
	}
	not gate.needs_signature with input as call with data.scope as g.scope with time.now_ns as g.noon
}

test_a_family_on_any_other_call_is_refused if {
	every call in [g.recon, detect, signed("file-read")] {
		g.allowed(call)
		carried := object.union(call, {"module_family": "default_credential"})
		not g.allowed(carried)
		g.reasons(carried) == {sprintf("%q checks no module, so it may not carry a module_family", [call.tool])}
	}
}
