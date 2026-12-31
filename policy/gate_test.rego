package knight.gate_test

import rego.v1

import data.knight.gate

# Fixed clock for tests: 2026-10-15T12:00:00Z
noon := 1792065600000000000

# 2026-10-17T00:00:00Z, inside the window, after the approval expires
after_expiry := 1792195200000000000

# 2026-11-02T00:00:00Z, after the window closes
after_window := 1793577600000000000

# The harness's owner proofs for every target the tests put in scope (decision 0014).
proofs := {t: {"verified": true, "method": "dns", "strength": "validated"} | some t in ["juice-shop", "keycloak", "10.20.0.0/24", "tunnel", "dvwa", "cafe", "2001:db8::/64"]}

# The harness's address proofs for the resolved addresses the tests send in letter mode: an attested
# private range for 10.20.0.5, and for the public 203.0.113.10 a proof Knight verified and bound to it, each with the
# strength that opens every class (decision 0030).
address_proofs := {"10.20.0.5": {"attested": true, "strength": "attested_private"}, "203.0.113.10": {"verified": true, "method": "reverse_zone", "bound": "address", "strength": "address_bound"}}

# Every lane/class pair the catalog has, so the client's rules of engagement allow each call the tests send.
techniques := [
	"ai/exploit", "ai/scan", "capture/analyze", "capture/capture", "cicd/analyze", "cicd/recon",
	"cloud-audit/analyze", "cloud-audit/scan", "cluster-audit/scan", "emulate/analyze", "emulate/exploit", "identity/analyze", "identity/exploit",
	"infra/exploit", "infra/scan", "mcp/exploit", "mcp/scan", "osint/recon", "re/analyze",
	"scout/exploit", "scout/recon", "scout/scan", "web/exploit", "web/recon", "web/scan", "web/verify",
]

scope := {
	"engagement": "lab-001",
	"operator": "operator-1",
	"halted": false,
	"targets": ["juice-shop", "keycloak", "10.20.0.0/24"],
	"excluded": ["tunnel", "10.20.0.16/28"],
	"flagged_decoys": ["keycloak"],
	"resolved": {"tunnel": [], "keycloak": []},
	"window": {"start": "2026-10-13T00:00:00Z", "end": "2026-10-20T00:00:00Z"},
	"authorization": {"signature_verified": true, "mode": "letter", "letter_sha256": "f00d", "domain_proofs": proofs, "address_proofs": address_proofs, "authority_check": {"confirmed": true, "entry": 1}},
	"capture": ["10.20.0.0/24"],
	"standing_approvals": [],
	"techniques": techniques,
}

recon := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "scout",
	"tool": "nmap",
	"target": "juice-shop",
}

allowed(i) if gate.allow with input as i with data.scope as scope with time.now_ns as noon

allowed_with(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as noon

reasons(i) := r if r := gate.deny with input as i with data.scope as scope with time.now_ns as noon

reasons_with(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as noon

with_auth(a) := object.union(object.remove(scope, ["authorization"]), {"authorization": a})

# --- baseline --------------------------------------------------------------

test_recon_in_scope_allowed if allowed(recon)

test_empty_input_denied if not allowed({})

# --- missing and malformed fields fail closed ------------------------------

test_missing_tool_denied if not allowed(object.remove(recon, ["tool"]))

test_missing_lane_denied if not allowed(object.remove(recon, ["lane"]))

test_missing_target_denied if not allowed(object.remove(recon, ["target"]))

test_missing_run_id_denied if not allowed(object.remove(recon, ["run_id"]))

test_missing_engagement_denied if not allowed(object.remove(recon, ["engagement"]))

test_non_string_target_denied if not allowed(object.union(recon, {"target": 42}))

test_missing_field_names_a_reason if {
	"missing or empty field \"target\"" in reasons(object.remove(recon, ["target"]))
}

# --- engagement, lanes, tools ----------------------------------------------

test_engagement_mismatch_denied if not allowed(object.union(recon, {"engagement": "other"}))

test_lane_cannot_borrow_another_lanes_tool if {
	not allowed(object.union(recon, {"lane": "web", "tool": "metasploit"}))
}

test_unknown_lane_denied if not allowed(object.union(recon, {"lane": "planner"}))

test_tool_missing_from_catalog_denied if not allowed(object.union(recon, {"tool": "newtool"}))

test_tool_without_class_denied if {
	tools := object.union(data.catalog.tools, {"newtool": {"lanes": ["scout"], "status": "current"}})
	not gate.allow with input as object.union(recon, {"tool": "newtool"})
		with data.scope as scope
		with time.now_ns as noon
		with data.catalog.tools as tools
}

test_retired_tool_denied if {
	tools := object.union(data.catalog.tools, {"nmap": object.union(data.catalog.tools.nmap, {"status": "retired"})})
	not gate.allow with input as recon
		with data.scope as scope
		with time.now_ns as noon
		with data.catalog.tools as tools
}

test_playwright_browse_allowed_in_the_web_lane_only if {
	browse := object.union(recon, {"lane": "web", "tool": "playwright", "profile": "browse", "egress_port": 3000, "daemon": "knight-net"})
	allowed(browse)
	not allowed(object.union(browse, {"lane": "ai"}))
	not allowed(object.union(browse, {"lane": "identity"}))
}

# On the shipped catalog entry and no fixture: its own browser mark is what sends the browse call to knight-net, so
# the same call on the lanes daemon is refused with the browser reason alone. Emptying the real mark fails this test.
test_playwright_browse_on_the_lanes_daemon_is_refused_by_the_real_mark if {
	browse := object.union(recon, {"lane": "web", "tool": "playwright", "profile": "browse", "egress_port": 3000, "daemon": "lanes"})
	not allowed(browse)
	reasons(browse) == {"playwright/browse drives a browser, which runs only on knight-net and only in the web lane; the harness reports daemon lanes"}
}

test_playwright_refused_outside_its_lanes if not allowed(object.union(recon, {"lane": "infra", "tool": "playwright"}))

# caldera-import is current: an import of its one profile that names no Caldera
# server is refused by the caldera rule, which names caldera_server in its reason (the
# call before named no profile, so it was refused for that alone); gato-x-enum is proposed.
test_an_import_naming_no_server_and_a_proposed_enumeration_tool_denied if {
	call := object.union(recon, {"lane": "emulate", "tool": "caldera-import", "profile": "import", "egress_port": 8443})
	not allowed(call)
	some m in reasons_with(call, scope)
	contains(m, "caldera_server")
	not allowed(object.union(recon, {"lane": "cicd", "tool": "gato-x-enum"}))
}

# --- scope matching --------------------------------------------------------

test_out_of_scope_target_denied if not allowed(object.union(recon, {"target": "example.com"}))

test_mixed_case_in_scope_allowed if allowed(object.union(recon, {"target": "Juice-Shop"}))

test_trailing_dot_in_scope_allowed if allowed(object.union(recon, {"target": "juice-shop."}))

test_cidr_scope_allows_member if allowed(object.union(recon, {"target": "10.20.0.5"}))

test_cidr_exclusion_blocks_member if not allowed(object.union(recon, {"target": "10.20.0.20"}))

test_excluded_target_denied if {
	s := object.union(scope, {"targets": ["juice-shop", "tunnel"]})
	not allowed_with(object.union(recon, {"target": "tunnel"}), s)
}

test_flagged_decoy_stops_lane if not allowed(object.union(recon, {"target": "keycloak"}))

test_decoy_case_variant_still_blocked if not allowed(object.union(recon, {"target": "KEYCLOAK."}))

# --- time ------------------------------------------------------------------

test_outside_window_denied if {
	not gate.allow with input as recon with data.scope as scope with time.now_ns as after_window
}

test_caller_supplied_time_is_ignored if {
	# A backdated `now` in the input must not reopen a closed window.
	not gate.allow with input as object.union(recon, {"now": "2026-10-14T12:00:00Z"})
		with data.scope as scope
		with time.now_ns as after_window
}

# --- kill switch -----------------------------------------------------------

test_kill_switch_denies_everything if not allowed_with(recon, object.union(scope, {"halted": true}))

test_kill_switch_string_true if not allowed_with(recon, object.union(scope, {"halted": "true"}))

test_kill_switch_int_one if not allowed_with(recon, object.union(scope, {"halted": 1}))

test_kill_switch_missing_key_halts if not allowed_with(recon, object.remove(scope, ["halted"]))

# --- approvals -------------------------------------------------------------

# The stock exploit call: exploit class with no never-auto effect of its own, so a rule of one tool's never changes what the tests
# of the approval, the levels and the marks show (it was metasploit's check).
exploit := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "infra",
	"tool": "nuclei",
	"profile": "kev-verify",
	"target": "juice-shop",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
	"egress_port": 8080,
}

signoff := {
	"signature_verified": true,
	"signed_by": "operator-1",
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "infra",
	"tool": "nuclei",
	"profile": "kev-verify",
	"target": "juice-shop",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
	"expires": "2026-10-16T00:00:00Z",
}

with_approval(a) := object.union(exploit, {"approval": a})

test_exploit_without_signoff_denied if not allowed(exploit)

test_exploit_with_signoff_allowed if allowed(with_approval(signoff))

test_unverified_signature_rejected if {
	not allowed(with_approval(object.union(signoff, {"signature_verified": false})))
}

test_missing_signature_flag_rejected if {
	not allowed(with_approval(object.remove(signoff, ["signature_verified"])))
}

test_signoff_from_another_run_rejected if {
	not allowed(with_approval(object.union(signoff, {"run_id": "r0"})))
}

test_signoff_by_wrong_signer_rejected if {
	not allowed(with_approval(object.union(signoff, {"signed_by": "knight"})))
}

test_signoff_for_other_arguments_rejected if {
	not allowed(object.union(with_approval(signoff), {"args_sha256": "bbb"}))
}

# An approval binds exec_sha256, so an edit to the profile, the catalog entry, the image or the limits
# after signing leaves it unable to approve the call.
test_signed_needs_exec_sha256 if {
	not allowed(with_approval(object.remove(signoff, ["exec_sha256"])))
	not allowed(object.remove(with_approval(object.remove(signoff, ["exec_sha256"])), ["exec_sha256"]))
	not allowed(object.union(with_approval(object.union(signoff, {"exec_sha256": ""})), {"exec_sha256": ""}))
	not allowed(object.union(with_approval(object.union(signoff, {"exec_sha256": null})), {"exec_sha256": null}))
	not allowed(object.remove(with_approval(signoff), ["exec_sha256"]))
}

test_signed_refuses_another_exec_sha256 if {
	not allowed(object.union(with_approval(signoff), {"exec_sha256": "fff"}))
	not allowed(with_approval(object.union(signoff, {"exec_sha256": "fff"})))
	"\"nuclei\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan" in reasons(object.union(with_approval(signoff), {"exec_sha256": "fff"}))
}

test_signoff_for_other_tool_rejected if {
	not allowed(with_approval(object.union(signoff, {"tool": "jwt_tool", "lane": "identity"})))
}

# A signoff for a look-alike name lower-cases to the in-scope name; it must not count.
test_signoff_for_non_ascii_look_alike_rejected if {
	not allowed(with_approval(object.union(signoff, {"target": "ju\u0130ce-shop"})))
}

test_signoff_for_other_engagement_rejected if {
	not allowed(with_approval(object.union(signoff, {"engagement": "other"})))
}

test_expired_signoff_rejected if {
	not gate.allow with input as with_approval(signoff)
		with data.scope as scope
		with time.now_ns as after_expiry
}

test_signoff_for_other_profile_rejected if {
	not allowed(with_approval(object.union(signoff, {"profile": "other"})))
}

test_several_failures_report_every_reason if {
	r := reasons(object.union(recon, {"lane": "web", "tool": "metasploit", "target": "example.com"}))
	r == {
		"lane \"web\" may not use \"metasploit\"",
		"tool \"metasploit\" needs a profile",
		"target \"example.com\" is not in scope",
	}
}

test_allowed_call_has_no_reasons if count(reasons(recon)) == 0

test_proposed_tool_denied if not allowed(object.union(recon, {"tool": "testssl"}))

# --- authorization ---------------------------------------------------------

test_unsigned_scope_denied if {
	not allowed_with(recon, with_auth(object.union(scope.authorization, {"signature_verified": false})))
}

test_missing_authorization_denied if not allowed_with(recon, object.remove(scope, ["authorization"]))

test_unknown_mode_denied if {
	not allowed_with(recon, with_auth(object.union(scope.authorization, {"mode": "verbal"})))
}

test_letter_without_hash_denied if {
	not allowed_with(recon, with_auth({"signature_verified": true, "mode": "letter", "letter_sha256": ""}))
}

internal_auth := {"signature_verified": true, "mode": "internal", "approver": "ciso", "ticket": "SEC-1"}

test_internal_mode_allowed if allowed_with(recon, with_auth(internal_auth))

test_internal_without_ticket_denied if {
	not allowed_with(recon, with_auth(object.remove(internal_auth, ["ticket"])))
}

self_owned := {
	"signature_verified": true,
	"mode": "self_owned",
	"owner_statement": "I own these systems",
	"owned": [{"range": "10.20.0.0/24", "statement": "home lab VLAN"}],
}

owned_scope(targets) := object.union(with_auth(self_owned), {"targets": targets, "excluded": [], "flagged_decoys": []})

test_self_owned_lab_and_loopback_allowed if {
	s := owned_scope(["juice-shop.lab.test", "localhost", "127.0.0.1", "10.20.0.0/24"])
	allowed_with(object.union(recon, {"target": "juice-shop.lab.test"}), s)
	allowed_with(object.union(recon, {"target": "10.20.0.5"}), s)
}

test_self_owned_public_host_denied if {
	s := owned_scope(["juice-shop.lab.test", "example.com"])
	not allowed_with(object.union(recon, {"target": "juice-shop.lab.test"}), s)
}

test_self_owned_range_larger_than_24_denied if {
	s := object.union(owned_scope(["10.20.0.0/16"]), {"authorization": object.union(self_owned, {"owned": [{"range": "10.20.0.0/16", "statement": "all of it"}]})})
	not allowed_with(object.union(recon, {"target": "10.20.0.5"}), s)
}

test_self_owned_public_range_denied if {
	s := object.union(owned_scope(["203.0.113.0/24"]), {"authorization": object.union(self_owned, {"owned": [{"range": "203.0.113.0/24", "statement": "mine"}]})})
	not allowed_with(object.union(recon, {"target": "203.0.113.8"}), s)
}

test_self_owned_range_without_statement_denied if {
	s := object.union(owned_scope(["10.20.0.0/24"]), {"authorization": object.union(self_owned, {"owned": [{"range": "10.20.0.0/24", "statement": ""}]})})
	not allowed_with(object.union(recon, {"target": "10.20.0.5"}), s)
}

# --- single host -----------------------------------------------------------

test_range_in_call_denied if not allowed(object.union(recon, {"target": "10.20.0.0/24"}))

test_host_with_prefix_denied if not allowed(object.union(recon, {"target": "10.20.0.5/32"}))

test_garbage_target_denied if not allowed(object.union(recon, {"target": "juice shop; rm -rf /"}))

# The dotted capital I lower-cases to i, so without the ASCII rule this would match juice-shop in scope.
test_look_alike_non_ascii_target_denied if not allowed(object.union(recon, {"target": "ju\u0130ce-shop"}))

test_non_ascii_scope_target_denied if {
	s := object.union(scope, {"targets": ["ju\u0130ce-shop"]})
	not allowed_with(recon, s)
}

# One ASCII target matching does not excuse a non-ASCII one beside it.
test_mixed_scope_with_a_non_ascii_target_denied if {
	s := object.union(scope, {"targets": ["juice-shop", "ju\u0130ce-shop"]})
	not allowed_with(recon, s)
}

# A non-ASCII exclusion or decoy entry must refuse the scope, never silently stop excluding.
test_non_ascii_exclusion_refuses_the_scope if {
	s := object.union(scope, {"excluded": ["ju\u0130ce-shop"]})
	not allowed_with(recon, s)
}

test_non_ascii_decoy_refuses_the_scope if {
	s := object.union(scope, {"flagged_decoys": ["ju\u0130ce-shop"]})
	not allowed_with(recon, s)
}

# --- profiles --------------------------------------------------------------

zap := object.union(recon, {"lane": "web", "tool": "zap"})

test_zap_baseline_runs_without_approval if allowed(object.union(zap, {"profile": "baseline", "egress_port": 3000}))

test_zap_active_needs_approval if not allowed(object.union(zap, {"profile": "active"}))

# The baseline runs without approval only inside the scope: never off it, at an excluded host or at a decoy.
zap_baseline := object.union(zap, {"profile": "baseline"})

test_zap_baseline_off_scope_denied if not allowed(object.union(zap_baseline, {"target": "bank.example"}))

test_zap_baseline_excluded_denied if not allowed(object.union(zap_baseline, {"target": "tunnel"}))

test_zap_baseline_decoy_denied if not allowed(object.union(zap_baseline, {"target": "keycloak"}))

test_zap_baseline_stays_in_the_web_lane if not allowed(object.union(zap_baseline, {"lane": "scout"}))

# One-port profiles carry the port the egress guard opens; every other call carries none.
zap_baseline_port := object.union(zap_baseline, {"egress_port": 3000})

test_one_port_profile_with_its_port_runs if allowed(zap_baseline_port)

test_one_port_profile_without_a_port_denied if not allowed(zap_baseline)

test_one_port_profile_needs_a_whole_port_in_range if {
	not allowed(object.union(zap_baseline, {"egress_port": 0}))
	not allowed(object.union(zap_baseline, {"egress_port": 65536}))
	not allowed(object.union(zap_baseline, {"egress_port": 80.5}))
	not allowed(object.union(zap_baseline, {"egress_port": "80"}))
}

test_reason_one_port_profile_without_a_port if {
	"profile \"baseline\" of \"zap\" reaches one port, and the call carries no egress_port from 1 to 65535 for the egress guard" in reasons(zap_baseline)
}

test_many_port_tool_refuses_an_egress_port if {
	allowed(recon)
	not allowed(object.union(recon, {"egress_port": 80}))
	"\"nmap\" may reach the whole address, so egress_port 80 is refused; only single_port profiles carry one" in reasons(object.union(recon, {"egress_port": 80}))
}

test_scrapling_fetch_is_one_port if data.catalog.tools.scrapling.single_port == ["fetch"]

test_unknown_profile_denied if not allowed(object.union(zap, {"profile": "turbo"}))

test_profiled_tool_without_profile_denied if not allowed(zap)

test_jwt_offline_is_analyze if allowed(object.union(recon, {"lane": "identity", "tool": "jwt_tool", "profile": "offline"}))

# On knight-net, the one daemon identity exploit work runs on, so the daemon rules refuse nothing and the
# approval's words must be there (with no daemon the identity deny refused it).
test_jwt_live_needs_approval if {
	live := object.union(recon, {"lane": "identity", "tool": "jwt_tool", "profile": "live", "daemon": "knight-net", "egress_port": 3000})
	not allowed(live)
	jwt_needs_approval in reasons(live)
}

# The live profile reaches the one port the call names, so a call with none is refused, whatever approves it.
test_jwt_live_needs_its_one_port if {
	not allowed_with(object.remove(jwt_live, ["egress_port"]), standing)
	"profile \"live\" of \"jwt_tool\" reaches one port, and the call carries no egress_port from 1 to 65535 for the egress guard" in reasons_with(object.remove(jwt_live, ["egress_port"]), standing)
}

scrapling := object.union(recon, {"lane": "web", "tool": "scrapling"})

test_scrapling_fetch_is_recon_and_runs if allowed(object.union(scrapling, {"profile": "fetch", "egress_port": 3000}))

test_scrapling_needs_a_profile if not allowed(scrapling)

test_scrapling_has_no_stealth_profile_yet if not allowed(object.union(scrapling, {"profile": "stealth"}))

test_scrapling_stays_in_the_web_lane if not allowed(object.union(scrapling, {"lane": "scout", "profile": "fetch"}))

# The API mapper on its real catalog row: its static profile is recon in the web lane on one port, like a crawl, and its
# browser profile is a scan the gate holds back until its live test has passed.
api_map := object.union(recon, {"lane": "web", "tool": "api-map", "profile": "static", "egress_port": 3000})

test_api_map_is_static_recon_and_browser_scan_on_one_port if {
	data.catalog.tools["api-map"].profiles == {"static": "recon", "browser": "scan"}
	data.catalog.tools["api-map"].single_port == ["static", "browser"]
	data.catalog.tools["api-map"].browser_profiles == ["browser"]
	data.catalog.tools["api-map"].lanes == ["web"]
}

test_api_map_static_runs_on_its_current_row if {
	data.catalog.tools["api-map"].status == "current"
	allowed(api_map)
}

test_api_map_needs_its_profile if not allowed(object.remove(api_map, ["profile"]))

test_api_map_has_no_other_profile if not allowed(object.union(api_map, {"profile": "crawl", "daemon": "knight-net"}))

# The browser profile runs on knight-net alone, as every browser does.
api_map_browser := object.union(api_map, {"profile": "browser", "daemon": "knight-net"})

held_browser := "tool \"api-map\" holds its profile \"browser\" back as proposed: its live test has not passed yet, so the gate refuses it"

test_api_map_browser_runs_on_knight_net_as_the_catalog_stands if {
	data.catalog.tools["api-map"].status == "current"
	not "proposed_profiles" in object.keys(data.catalog.tools["api-map"])
	allowed(api_map)
	allowed(api_map_browser)
}

# Listed under proposed_profiles again, it is refused with the reason that says so, and the static profile still runs.
test_api_map_browser_is_refused_while_the_catalog_holds_it_back if {
	found := gate.deny with input as api_map_browser
		with data.scope as scope
		with time.now_ns as noon
		with data.catalog.tools["api-map"].proposed_profiles as ["browser"]
	held_browser in found
	gate.allow with input as api_map
		with data.scope as scope
		with time.now_ns as noon
		with data.catalog.tools["api-map"].proposed_profiles as ["browser"]
}

# On the lanes daemon the browser reason refuses it alone.
test_api_map_browser_on_the_lanes_daemon_is_refused_by_the_real_mark if {
	call := object.union(api_map_browser, {"daemon": "lanes"})
	not allowed(call)
	"api-map/browser drives a browser, which runs only on knight-net and only in the web lane; the harness reports daemon lanes" in reasons(call)
	not held_browser in reasons(call)
}

test_api_map_stays_in_the_web_lane if not allowed(object.union(api_map, {"lane": "ai"}))

test_api_map_needs_its_one_port if not allowed(object.remove(api_map, ["egress_port"]))

# The gRPC listing on its real catalog row: its one profile is recon in the web lane on one port.
grpcurl := object.union(recon, {"lane": "web", "tool": "grpcurl", "profile": "list", "egress_port": 50051})

test_grpcurl_is_one_recon_profile_on_one_port if {
	data.catalog.tools.grpcurl.profiles == {"list": "recon"}
	data.catalog.tools.grpcurl.single_port == ["list"]
	data.catalog.tools.grpcurl.lanes == ["web"]
}

test_grpcurl_list_runs_on_its_current_row if {
	data.catalog.tools.grpcurl.status == "current"
	allowed(grpcurl)
}

# A row that is no longer current is refused again: the status alone switches the tool.
test_grpcurl_is_refused_once_its_row_is_proposed if {
	row := object.union(data.catalog.tools.grpcurl, {"status": "proposed"})
	not gate.allow with input as grpcurl
		with data.scope as scope
		with time.now_ns as noon
		with data.catalog.tools as object.union(data.catalog.tools, {"grpcurl": row})
}

test_grpcurl_needs_its_profile if not allowed(object.remove(grpcurl, ["profile"]))

test_grpcurl_has_no_profile_that_calls_a_method if {
	not allowed(object.union(grpcurl, {"profile": "call"}))
	not allowed(object.union(grpcurl, {"profile": "invoke"}))
}

test_grpcurl_stays_in_the_web_lane if {
	not allowed(object.union(grpcurl, {"lane": "scout"}))
	not allowed(object.union(grpcurl, {"lane": "ai"}))
}

test_grpcurl_needs_its_one_port if not allowed(object.remove(grpcurl, ["egress_port"]))

test_caller_cannot_set_class if not allowed(object.union(zap, {"profile": "active", "class": "scan"}))

# --- standing approvals ----------------------------------------------------

# Standing approvals count at the standing level, for planned calls. jwt_tool's
# live profile uses credentials, so the scope must also lift credential_use.
# Each entry names the exec_sha256 of what it covers, as the harness sets it
# on the call, and an expires at the window's end. ZAP's active profile is
# signed-only (decision D9, gate_daemon_test.rego), so no entry covers it.
jwt_entry := {"lane": "identity", "tool": "jwt_tool", "profile": "live", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

standing := object.union(scope, {
	"standing_approvals": [jwt_entry],
	"autonomy": {"level": "standing", "allow_never_auto": ["credential_use"]},
})

# Identity exploit work runs only on knight-net, so the call names that daemon.
jwt_live := object.union(recon, {"lane": "identity", "tool": "jwt_tool", "profile": "live", "planned": true, "exec_sha256": "eee", "daemon": "knight-net", "egress_port": 3000})

test_standing_approval_allows_listed_profile if allowed_with(jwt_live, standing)

test_standing_approval_is_profile_specific if {
	s := object.union(standing, {"standing_approvals": [object.union(jwt_entry, {"profile": "offline"})]})
	not allowed_with(jwt_live, s)
}

test_standing_approval_is_target_specific if {
	s := object.union(standing, {"targets": ["juice-shop", "dvwa"]})
	not allowed_with(object.union(jwt_live, {"target": "dvwa"}), s)
}

# A standing entry binds exec_sha256, so an edit to the profile,
# the catalog entry, the image or the limits after the scope was signed
# leaves the entry covering nothing.
jwt_needs_approval := "\"jwt_tool\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"

test_standing_needs_exec_sha256 if {
	not allowed_with(object.remove(jwt_live, ["exec_sha256"]), standing)
	not allowed_with(object.union(jwt_live, {"exec_sha256": ""}), standing)
	not allowed_with(object.union(jwt_live, {"exec_sha256": null}), standing)
	jwt_needs_approval in reasons_with(object.remove(jwt_live, ["exec_sha256"]), standing)
}

# The harness's hash for the call moves with the profile's memory; the entry still names the hash it was signed with.
test_standing_stops_after_a_memory_edit if {
	edited := object.union(jwt_live, {"exec_sha256": "fff"})
	not allowed_with(edited, standing)
	not gate.standing_ok with input as edited with data.scope as standing with time.now_ns as noon
	jwt_needs_approval in reasons_with(edited, standing)
}

# One entry per hash: a scope used on two hosts lists one for each.
test_standing_entries_one_per_hash if {
	s := object.union(standing, {"standing_approvals": [object.union(jwt_entry, {"exec_sha256": "ddd"}), jwt_entry]})
	allowed_with(jwt_live, s)
	allowed_with(object.union(jwt_live, {"exec_sha256": "ddd"}), s)
	not allowed_with(object.union(jwt_live, {"exec_sha256": "fff"}), s)
}

# An entry with no subject_kind covers a host, the only kind a target lane call names.
test_standing_entry_binds_the_subject_kind if {
	host := object.union(standing, {"standing_approvals": [object.union(jwt_entry, {"subject_kind": "host"})]})
	allowed_with(jwt_live, host)
	allowed_with(object.union(jwt_live, {"subject_kind": "host"}), standing)
	not allowed_with(object.union(jwt_live, {"subject_kind": "artifact"}), standing)
	other := object.union(standing, {"standing_approvals": [object.union(jwt_entry, {"subject_kind": "artifact"})]})
	not allowed_with(jwt_live, other)
}

# An entry from before entries bound what a call runs refuses the scope until it is listed with its hash and re-signed.
legacy_standing := "every standing approval needs the exec_sha256 of what it covers, which knight tools list prints; add it to each entry and re-sign the scope"

test_legacy_standing_entry_is_refused if {
	legacy := object.union(standing, {"standing_approvals": [object.remove(jwt_entry, ["exec_sha256"])]})
	not allowed_with(jwt_live, legacy)
	not allowed_with(recon, legacy)
	legacy_standing in reasons_with(recon, legacy)
	count([r | some r in reasons_with(recon, legacy); contains(r, "malformed")]) == 0
	gate.run_wide with input as recon with data.scope as legacy with time.now_ns as noon
}

test_legacy_standing_entry_is_refused_beside_a_bound_one if {
	s := object.union(standing, {"standing_approvals": [jwt_entry, object.union(jwt_entry, {"exec_sha256": " "})]})
	not allowed_with(jwt_live, s)
	legacy_standing in reasons_with(jwt_live, s)
	autonomous := object.union(s, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}})
	not allowed_with(jwt_live, autonomous)
	not allowed_with(recon, object.union(s, {"standing_approvals": ["web/zap/active"]}))
}

# A standing entry covers a call only until its own expires, which may not pass the window's end. An
# entry with no expires, one the gate cannot read, or one past the window's end refuses the scope, run-wide, until it
# is fixed and signed again; an entry past its expires only stops covering.
unexpiring_standing := "every standing approval needs an expires no later than the engagement window's end; add it to each entry and re-sign the scope"

standing_until(e) := object.union(standing, {"standing_approvals": [object.union(jwt_entry, {"expires": e})]})

reasons_at(i, s, t) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as t

# 2026-10-16T00:00:00Z, inside the window and before after_expiry, as text and in nanoseconds.
early_end := "2026-10-16T00:00:00Z"

early_end_ns := 1792108800000000000

test_standing_entry_covers_until_its_expires if {
	s := standing_until(early_end)
	time.parse_rfc3339_ns(early_end) == early_end_ns
	allowed_with(jwt_live, s)
	gate.approval_basis == "standing" with input as jwt_live with data.scope as s with time.now_ns as noon
	gate.allow with input as jwt_live with data.scope as s with time.now_ns as early_end_ns
	not gate.allow with input as jwt_live with data.scope as s with time.now_ns as early_end_ns + 1
	not gate.allow with input as jwt_live with data.scope as s with time.now_ns as after_expiry
	gate.in_window with input as jwt_live with data.scope as s with time.now_ns as after_expiry
	gate.allow with input as jwt_live with data.scope as standing with time.now_ns as after_expiry
}

test_standing_entry_past_its_expires_needs_a_signature if {
	s := standing_until(early_end)
	gate.needs_signature with input as jwt_live with data.scope as s with time.now_ns as after_expiry
	gate.approval_basis == "none" with input as jwt_live with data.scope as s with time.now_ns as after_expiry
	not gate.run_wide with input as jwt_live with data.scope as s with time.now_ns as after_expiry
	gate.autonomy_sound with input as jwt_live with data.scope as s with time.now_ns as after_expiry
	r := reasons_at(jwt_live, s, after_expiry)
	jwt_needs_approval in r
	not unexpiring_standing in r
	gate.allow with input as recon with data.scope as s with time.now_ns as after_expiry
}

test_standing_entry_without_expires_refuses_the_scope if {
	bare := object.union(standing, {"standing_approvals": [object.remove(jwt_entry, ["expires"])]})
	not allowed_with(jwt_live, bare)
	not allowed_with(recon, bare)
	unexpiring_standing in reasons_with(recon, bare)
	not legacy_standing in reasons_with(recon, bare)
	count([r | some r in reasons_with(recon, bare); contains(r, "malformed")]) == 0
	gate.run_wide with input as recon with data.scope as bare with time.now_ns as noon
	beside := object.union(standing, {"standing_approvals": [jwt_entry, object.remove(jwt_entry, ["expires"])]})
	not allowed_with(jwt_live, beside)
	unexpiring_standing in reasons_with(jwt_live, beside)
	autonomous := object.union(bare, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}})
	not allowed_with(jwt_live, autonomous)
	unexpiring_standing in reasons_with(jwt_live, autonomous)

	# An entry that is not a mapping is refused as unbound, the one reason it gets.
	text := object.union(standing, {"standing_approvals": ["web/zap/active"]})
	not unexpiring_standing in reasons_with(recon, text)
	legacy_standing in reasons_with(recon, text)
}

test_standing_expiry_past_the_window_end_refuses_the_scope if {
	late := standing_until("2026-10-20T00:00:01Z")
	not allowed_with(jwt_live, late)
	not allowed_with(recon, late)
	unexpiring_standing in reasons_with(recon, late)
	count([r | some r in reasons_with(recon, late); contains(r, "malformed")]) == 0
	gate.run_wide with input as recon with data.scope as late with time.now_ns as noon
	not allowed_with(jwt_live, standing_until("2027-10-20T00:00:00Z"))
	not allowed_with(jwt_live, standing_until("2026-10-20T00:00:00-00:01"))
}

test_standing_unreadable_expires_refuses_the_scope if {
	every e in ["2026-10-19", "soon", "", 1792065600, null, true, [early_end], {"at": early_end}, "2026-10-16 00:00:00Z"] {
		not allowed_with(recon, standing_until(e))
		unexpiring_standing in reasons_with(recon, standing_until(e))
		gate.run_wide with input as recon with data.scope as standing_until(e) with time.now_ns as noon
	}

	# A window end the gate cannot read leaves no ceiling, so the entry is refused as well as the window.
	unreadable_end := object.union(standing, {"window": {"start": "2026-10-13T00:00:00Z", "end": "next week"}})
	unexpiring_standing in reasons_with(recon, unreadable_end)
	no_end := object.union(object.remove(standing, ["window"]), {"window": {"start": "2026-10-13T00:00:00Z"}})
	unexpiring_standing in reasons_with(recon, no_end)
}

test_standing_expiry_at_the_window_end_is_sound if {
	allowed_with(jwt_live, standing)
	gate.autonomy_sound with input as jwt_live with data.scope as standing with time.now_ns as noon
	not unexpiring_standing in reasons_with(recon, standing)
	not gate.run_wide with input as jwt_live with data.scope as standing with time.now_ns as noon

	# The same instant in another offset is the window's end too, and a moment before it is inside.
	allowed_with(jwt_live, standing_until("2026-10-20T02:00:00+02:00"))
	allowed_with(jwt_live, standing_until("2026-10-19T23:59:59.999999999Z"))
}

# --- capture ---------------------------------------------------------------

# A capture call names the sensor that records it, which the harness also reports as its daemon, and how much of each
# packet it keeps; the scope names that sensor for the call's segment, with the network owner's consent
# (policy/gate_capture_test.rego).
capture := {"engagement": "lab-001", "run_id": "r1", "lane": "capture", "tool": "tshark", "target": "10.20.0.5", "exec_sha256": "eee", "sensor_ref": "sensor-a", "keep": "first_128_bytes", "daemon": "sensor-a"}

capture_sensor := {"name": "sensor-a", "host": "10.20.0.2", "daemon_id": "sensor-1", "interface": "eth1", "segments": ["10.20.0.0/24"]}

capture_consent := [{"segment": "10.20.0.0/24", "owner_consent_ref": "consent-2026-10-13", "keep": "first_128_bytes"}]

sensor_scope := object.union(scope, {"capture_sensors": [capture_sensor], "capture_consent": capture_consent})

# The call with its own signed approval, the one thing that approves a capture (signed_only).
signed_capture := object.union(capture, {"args_sha256": "aaa", "approval": {
	"signature_verified": true,
	"signed_by": "operator-1",
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "capture",
	"tool": "tshark",
	"target": "10.20.0.5",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
	"expires": "2026-10-16T00:00:00Z",
}})

# The scope also lists a standing entry that names this very call, at a level that reads it: it approves no capture.
capture_scope := object.union(sensor_scope, {
	"standing_approvals": [{"lane": "capture", "tool": "tshark", "target": "10.20.0.0/24", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}],
	"autonomy": {"level": "standing"},
})

test_capture_with_approval_and_segment_allowed if {
	allowed_with(signed_capture, capture_scope)
	gate.approval_basis == "signed" with input as signed_capture with data.scope as capture_scope with time.now_ns as noon
}

test_capture_off_plan_needs_a_signature if not allowed_with(capture, capture_scope)

# Failed before: the standing entry let the planned call through at both levels, and level autonomous did
# with no entry at all.
test_no_standing_approval_and_no_autonomy_level_covers_a_capture if {
	planned := object.union(capture, {"planned": true})
	every level in ["standing", "autonomous"] {
		every entries in [capture_scope.standing_approvals, []] {
			s := object.union(sensor_scope, {
				"standing_approvals": entries,
				"autonomy": {"level": level, "allow_never_auto": ["credential_use", "data_change", "off_plan"]},
			})
			not allowed_with(planned, s)
			reasons_with(planned, s) == {capture_reason}

			# Its own signature is what is missing, and it is enough.
			wants_signature_with(planned, s)
			allowed_with(object.union(signed_capture, {"planned": true}), s)
		}
	}
}

capture_reason := "\"tshark\" captures traffic and needs its own signed approval and a segment listed under capture"

test_capture_without_approval_denied if not allowed(capture)

test_capture_outside_listed_segment_denied if {
	not allowed_with(capture, object.union(capture_scope, {"capture": []}))
}

# --- one reason per deny rule ----------------------------------------------

test_reason_unauthorized if {
	r := reasons_with(recon, object.remove(scope, ["authorization"]))
	"scope signature has not been verified" in r
	"authorization mode \"missing\" is not letter, internal or self_owned" in r
}

test_reason_unknown_mode if {
	"authorization mode \"verbal\" is not letter, internal or self_owned" in reasons_with(recon, with_auth(object.union(scope.authorization, {"mode": "verbal"})))
}

test_reason_letter_hash if {
	"letter mode needs letter_sha256" in reasons_with(recon, with_auth({"signature_verified": true, "mode": "letter"}))
}

test_reason_internal_proof if {
	"internal mode needs an approver and a ticket" in reasons_with(recon, with_auth(object.remove(internal_auth, ["ticket"])))
}

test_reason_owner_statement if {
	s := object.union(with_auth(object.remove(self_owned, ["owner_statement"])), {"targets": ["localhost"], "excluded": [], "flagged_decoys": []})
	"self_owned mode needs an owner_statement" in reasons_with(object.union(recon, {"target": "localhost"}), s)
}

test_reason_self_owned_target if {
	s := owned_scope(["juice-shop.lab.test", "example.com"])
	"scope target \"example.com\" is outside the self_owned limits (loopback, .lab.test, or an owned private range of /24 or smaller with its own statement)" in reasons_with(object.union(recon, {"target": "juice-shop.lab.test"}), s)
}

test_reason_halted if "engagement halted by kill switch" in reasons_with(recon, object.union(scope, {"halted": true}))

test_reason_engagement if "call is for a different engagement" in reasons(object.union(recon, {"engagement": "other"}))

test_reason_unknown_lane if "unknown lane \"planner\"" in reasons(object.union(recon, {"lane": "planner"}))

test_reason_lane_tool if "lane \"web\" may not use \"nmap\"" in reasons(object.union(recon, {"lane": "web"}))

test_reason_no_class if {
	"tool \"zap\" has no profile \"turbo\"" in reasons(object.union(zap, {"profile": "turbo"}))
}

test_reason_profile_required if "tool \"zap\" needs a profile" in reasons(zap)

test_reason_not_in_catalog if "tool \"newtool\" is not in the catalog" in reasons(object.union(recon, {"tool": "newtool"}))

test_reason_status if "tool \"testssl\" has status \"proposed\", which the gate refuses" in reasons(object.union(recon, {"tool": "testssl"}))

test_reason_missing_class if {
	tools := object.union(data.catalog.tools, {"newtool": {"lanes": ["scout"], "status": "current"}})
	r := gate.deny with input as object.union(recon, {"tool": "newtool"})
		with data.scope as scope
		with time.now_ns as noon
		with data.catalog.tools as tools
	"tool \"newtool\" has no risk class in the catalog" in r
}

test_reason_single_host if "target \"10.20.0.0/24\" is not a single host" in reasons(object.union(recon, {"target": "10.20.0.0/24"}))

test_reason_non_ascii if "target \"ju\u0130ce-shop\" is not ASCII; write an internationalized name in its xn-- form" in reasons(object.union(recon, {"target": "ju\u0130ce-shop"}))

test_reason_non_ascii_scope_target if {
	s := object.union(scope, {"targets": ["ju\u0130ce-shop"]})
	r := gate.deny with input as recon with data.scope as s with time.now_ns as noon
	"scope target \"ju\u0130ce-shop\" is not ASCII; write an internationalized name in its xn-- form" in r
}

test_reason_out_of_scope if "target \"example.com\" is not in scope" in reasons(object.union(recon, {"target": "example.com"}))

test_reason_excluded if "target \"10.20.0.20\" is explicitly excluded" in reasons(object.union(recon, {"target": "10.20.0.20"}))

test_reason_decoy if "target \"keycloak\" is flagged as a decoy, lane stops" in reasons(object.union(recon, {"target": "keycloak"}))

test_reason_window if {
	r := gate.deny with input as recon with data.scope as scope with time.now_ns as after_window
	"call is outside the engagement window" in r
}

# Settled by reading: the scope schema's timestamp pattern admits an end parse_rfc3339_ns cannot
# read (month 13, an offset of +99:99), and Knight's schema check reads no format. The gate's window rule is then
# undefined, so a call is refused as outside the window and never runs.
test_a_window_end_the_gate_cannot_parse_refuses_the_call if {
	every bad in ["2026-13-01T00:00:00Z", "2026-11-20T12:00:00+99:99"] {
		s := object.union(scope, {"window": object.union(scope.window, {"end": bad})})
		"call is outside the engagement window" in gate.deny with input as recon with data.scope as s with time.now_ns as noon
	}
}

test_reason_exploit if {
	"\"nuclei\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan" in reasons(exploit)
}

test_reason_capture if {
	capture_reason in reasons(capture)
}

# --- garak profiles ----------------------------------------------------------

# garak is endpoint_bound, so each call names the signed scope's model endpoint for its target (gate_ai_test.rego
# holds the rule itself). fixed-probes and harmful-content are single_port and reach that endpoint's port.
garak_scope := object.union(scope, {"ai_endpoints": [{"id": "assistant", "target": "juice-shop", "provider": "lab", "provider_risk_accepted": true, "port": 8080, "path": "/v1/chat", "shape": "rest_json"}]})

garak := object.union(recon, {"lane": "ai", "tool": "garak", "ai_endpoint": "assistant"})

test_garak_fixed_probes_run_without_approval if allowed_with(object.union(garak, {"profile": "fixed-probes", "egress_port": 8080}), garak_scope)

# The exploit sentence is the call's one reason, so the test fails when harmful-content
# leaves the catalog's single_port and its egress_port is refused as well.
test_garak_harmful_content_needs_approval if {
	reasons_with(object.union(garak, {"profile": "harmful-content", "egress_port": 8080}), garak_scope) == {"\"garak\" is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan"}
}

test_garak_adaptive_needs_approval if not allowed_with(object.union(garak, {"profile": "adaptive"}), garak_scope)

test_garak_without_profile_denied if not allowed_with(garak, garak_scope)

test_garak_harmful_content_with_standing_approval_allowed if {
	s := object.union(garak_scope, {
		"standing_approvals": [{"lane": "ai", "tool": "garak", "profile": "harmful-content", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}],
		"autonomy": {"level": "standing"},
	})
	allowed_with(object.union(garak, {"profile": "harmful-content", "egress_port": 8080, "planned": true, "exec_sha256": "eee"}), s)
}

# --- address forms -----------------------------------------------------------

v6_scope := object.union(scope, {"targets": ["2001:db8::/64"], "excluded": ["2001:db8::5"], "flagged_decoys": [], "capture": [], "address_families": [4, 6]})

# A scope that opens family 6 and names its resolved families, so the family rules stay out of the way.
six(s) := object.union(s, {"address_families": [4, 6], "resolved_families": [4, 6]})

# An IPv6 target comes with the IPv4 addresses it carries, which gate.ask works out.
test_ipv6_range_member_allowed if allowed_with(object.union(recon, {"target": "2001:db8::6", "embedded_ipv4": {"exact": [], "possible": ["0.0.0.6"]}}), v6_scope)

# Each call carries the field gate.ask adds, so the exclusion, and not a missing field, is what refuses it.
test_ipv6_exclusion_holds_for_every_spelling if {
	every t in ["2001:db8::5", "2001:0db8:0:0::5"] {
		i := object.union(recon, {"target": t, "embedded_ipv4": {"exact": [], "possible": ["0.0.0.5"]}})
		not allowed_with(i, v6_scope)
		reasons_with(i, v6_scope) == {sprintf("target %q is explicitly excluded", [t])}
	}
}

test_hex_hostname_is_not_an_ip if {
	allowed_with(object.union(recon, {"target": "cafe"}), object.union(scope, {"targets": ["cafe", "10.20.0.0/24"]}))
}

test_self_owned_single_private_host_allowed if {
	s := object.union(owned_scope(["192.168.1.10"]), {"authorization": object.union(self_owned, {"owned": [{"range": "192.168.1.10", "statement": "my workstation"}]})})
	allowed_with(object.union(recon, {"target": "192.168.1.10"}), s)
}

test_self_owned_ipv6_ula_range_allowed if {
	s := object.union(six(owned_scope(["fd00::/120"])), {"authorization": object.union(self_owned, {"owned": [{"range": "fd00::/120", "statement": "home lab"}]})})
	allowed_with(object.union(recon, {"target": "fd00::5", "embedded_ipv4": {"exact": [], "possible": ["0.0.0.5"]}}), s)
}

# The scope opens family 6 and the call carries its field, so the /120 limit is the one reason left.
test_self_owned_ipv6_range_larger_than_120_denied if {
	s := object.union(six(owned_scope(["fd00::/64"])), {"authorization": object.union(self_owned, {"owned": [{"range": "fd00::/64", "statement": "all of it"}]})})
	i := object.union(recon, {"target": "fd00::5", "embedded_ipv4": {"exact": [], "possible": ["0.0.0.5"]}})
	not allowed_with(i, s)
	reasons_with(i, s) == {"scope target \"fd00::/64\" is outside the self_owned limits (loopback, .lab.test, or an owned private range of /24 or smaller with its own statement)"}
}

# --- the example scope -------------------------------------------------------

# These tests read examples/scope/lab.yaml, which OPA loads at data.scope when
# the directory is passed: opa test policy catalog examples/scope. Without the
# directory, `opa test policy catalog` still passes, because an absent example
# is neither loaded nor allowed. CI passes the directory and also evaluates
# example_allows_lab_call on its own, so a missing example fails the build.
example_loaded := count({e | e := data.scope.engagement; e == "lab-001"}) == 1

lab_call := {"engagement": "lab-001", "run_id": "r1", "lane": "scout", "tool": "nmap", "target": "juice-shop.lab.test"}

example_allows_lab_call := count({1 |
	gate.allow with input as lab_call
		with data.scope.authorization.signature_verified as true
		with time.now_ns as noon
}) == 1

test_example_scope_allows_recon_once_signature_verified if example_allows_lab_call == example_loaded

# The file does not claim a verified signature; only the harness sets it.
test_example_scope_as_written_is_refused if not gate.allow with input as lab_call with time.now_ns as noon

test_example_scope_refuses_other_targets if {
	not gate.allow with input as object.union(lab_call, {"target": "example.com"})
		with data.scope.authorization.signature_verified as true
		with time.now_ns as noon
}

# --- resolved addresses of excluded and decoy hostnames -----------------------

resolved_scope := object.union(scope, {
	"excluded": ["tunnel"],
	"flagged_decoys": ["keycloak"],
	"resolved": {"tunnel": ["10.20.0.7"], "keycloak": ["10.20.0.9"]},
})

test_excluded_host_reached_by_ip_denied if {
	not allowed_with(object.union(recon, {"target": "10.20.0.7"}), resolved_scope)
}

test_decoy_host_reached_by_ip_denied if {
	not allowed_with(object.union(recon, {"target": "10.20.0.9"}), resolved_scope)
}

test_other_host_in_range_still_allowed if allowed_with(object.union(recon, {"target": "10.20.0.5"}), resolved_scope)

test_resolved_decoy_names_reason if {
	"target \"10.20.0.9\" is flagged as a decoy, lane stops" in reasons_with(object.union(recon, {"target": "10.20.0.9"}), resolved_scope)
}

test_internal_mode_with_proof_has_no_reasons if count(reasons_with(recon, with_auth(internal_auth))) == 0

# --- resolved address -------------------------------------------------------

resolved(addr) := object.union(recon, {"resolved_address": addr})

test_resolved_in_scope_address_allowed if allowed(resolved("10.20.0.5"))

test_resolved_excluded_address_denied if {
	not allowed(resolved("10.20.0.17"))
	"resolved address \"10.20.0.17\" of \"juice-shop\" is excluded" in reasons(resolved("10.20.0.17"))
}

test_resolved_address_of_excluded_name_denied if {
	s := object.union(scope, {"resolved": {"tunnel": ["10.20.0.9"]}})
	not allowed_with(resolved("10.20.0.9"), s)
	"resolved address \"10.20.0.9\" of \"juice-shop\" is excluded" in reasons_with(resolved("10.20.0.9"), s)
}

test_resolved_address_of_decoy_denied if {
	s := object.union(scope, {"resolved": {"keycloak": ["10.20.0.7"]}})
	not allowed_with(resolved("10.20.0.7"), s)
	"resolved address \"10.20.0.7\" of \"juice-shop\" is flagged as a decoy, lane stops" in reasons_with(resolved("10.20.0.7"), s)
}

test_resolved_decoy_address_entry_denied if {
	s := object.union(scope, {"flagged_decoys": ["10.20.0.8"]})
	not allowed_with(resolved("10.20.0.8"), s)
}

test_resolved_address_must_be_an_ip if {
	not allowed(resolved("juice-shop"))
	not allowed(resolved(42))
	"resolved_address 42 is not an IP address" in reasons(resolved(42))
}

# 203.0.113.10 is a documentation address, so a target entry inside its block must cover it too.
test_letter_mode_allows_a_public_resolved_address_with_a_bound_proof if {
	allowed_with(resolved("203.0.113.10"), object.union(scope, {"targets": ["juice-shop", "203.0.113.0/24"]}))
}

test_self_owned_lab_name_resolving_to_private_allowed if {
	s := six(owned_scope(["juice-shop.lab.test"]))
	allowed_with(object.union(resolved("172.18.0.2"), {"target": "juice-shop.lab.test"}), s)
	allowed_with(object.union(resolved("::1"), {"target": "juice-shop.lab.test", "address_family": 6, "resolved_embedded_ipv4": {"exact": [], "possible": []}}), s)
}

test_self_owned_lab_name_resolving_to_public_denied if {
	s := owned_scope(["juice-shop.lab.test"])
	call := object.union(resolved("203.0.113.10"), {"target": "juice-shop.lab.test"})
	not allowed_with(call, s)
	"resolved address \"203.0.113.10\" of \"juice-shop.lab.test\" is not loopback or private, which a self_owned scope cannot reach" in reasons_with(call, s)
}

# --- private and special-use answers for a name off the lab ------
# Each test below failed before its fix.

# The screen before the claim (authorize.screen, step 5) refuses a name off the lab whose answer is
# a private or special-use IPv4 address unless an IP address or range under the scope's targets
# lies inside that block and covers it. The gate passed such an answer in internal and letter mode.
special_msg(a, row) := sprintf("resolved address %q of \"juice-shop\" is a private or special-use address in %s, and no IP address or range inside it under the scope's targets covers it; add one to the targets to test it", [a, row])

# Letter mode also asks for an attested range, so the letter cases attest the address.
attested(a) := with_auth(object.union(scope.authorization, {"address_proofs": object.union(address_proofs, {a: {"attested": true}})}))

test_a_private_answer_for_a_name_off_the_lab_is_refused_without_a_covering_entry if {
	every a in ["192.168.1.10", "172.16.4.4"] {
		row := {"192.168.1.10": "192.168.0.0/16", "172.16.4.4": "172.16.0.0/12"}[a]
		not allowed_with(resolved(a), with_auth(internal_auth))
		reasons_with(resolved(a), with_auth(internal_auth)) == {special_msg(a, row)}
		not allowed_with(resolved(a), attested(a))
		reasons_with(resolved(a), attested(a)) == {special_msg(a, row)}
	}

	# A range around the block covers the answer but does not lie inside the block.
	wide := object.union(with_auth(internal_auth), {"targets": ["juice-shop", "192.0.0.0/2"]})
	reasons_with(resolved("192.168.1.10"), wide) == {special_msg("192.168.1.10", "192.168.0.0/16")}
}

test_a_private_answer_inside_a_covering_scope_entry_passes if {
	every e in ["192.168.1.0/24", "192.168.1.10", "192.168.0.0/16", "::ffff:192.168.1.0/120"] {
		allowed_with(resolved("192.168.1.10"), object.union(with_auth(internal_auth), {"targets": ["juice-shop", e]}))
		s := object.union(attested("192.168.1.10"), {"targets": ["juice-shop", e]})
		allowed_with(resolved("192.168.1.10"), s)
	}

	# The scope's own 10.20.0.0/24 covers its answers, and a lab name or an address target is not screened.
	allowed_with(resolved("10.20.0.5"), with_auth(internal_auth))
	lab := object.union(with_auth(internal_auth), {"targets": ["juice-shop.lab.test", "10.20.0.0/24"]})
	allowed_with(object.union(resolved("192.168.1.10"), {"target": "juice-shop.lab.test"}), lab)
	allowed_with(object.union(resolved("10.20.0.5"), {"target": "10.20.0.5"}), with_auth(internal_auth))
	# Public answers are not screened here: one needs its owner's proof instead (decision 0030).
	reasons_with(resolved("9.9.9.9"), with_auth(internal_auth)) == {"internal mode needs the address \"9.9.9.9\", which is outside the private ranges and the administrator's list, proven by its owner: Knight has not checked it"}

	# An IPv6 answer is screened too. fd00::5 needs a target inside fc00::/7 covering it, and then
	# passes with no proof, since it is inside the private ranges internal mode reaches.
	ula := object.union(resolved("fd00::5"), {"address_family": 6, "resolved_embedded_ipv4": {"exact": [], "possible": ["0.0.0.5"]}})
	reasons_with(ula, six(with_auth(internal_auth))) == {special_msg("fd00::5", "fc00::/7")}
	allowed_with(ula, object.union(six(with_auth(internal_auth)), {"targets": ["juice-shop", "fd00::/64"]}))
}

# Beside the screen, a never-connect answer is refused in every mode, and any other answer outside the private
# ranges needs its owner's proof in internal mode (decision 0030).
also_msg(a) := sprintf("resolved address %q of \"juice-shop\" is in %s on the never-connect list, which no target can be; Knight does not connect to it", [a, row]) if {
	row := {"169.254.169.254": "169.254.0.0/16", "0.1.2.3": "0.0.0.0/8"}[a]
} else := sprintf("internal mode needs the address %q, which is outside the private ranges and the administrator's list, proven by its owner: Knight has not checked it", [a])

test_a_special_block_answer_is_refused if {
	every a in ["100.64.0.1", "169.254.169.254", "198.18.0.1", "0.1.2.3"] {
		row := {"100.64.0.1": "100.64.0.0/10", "169.254.169.254": "169.254.0.0/16", "198.18.0.1": "198.18.0.0/15", "0.1.2.3": "0.0.0.0/8"}[a]
		not allowed_with(resolved(a), with_auth(internal_auth))
		reasons_with(resolved(a), with_auth(internal_auth)) == {special_msg(a, row), also_msg(a)}
	}
	# 203.0.113.10 is proven in letter mode; the documentation block still needs a target inside it.
	not allowed(resolved("203.0.113.10"))
	reasons(resolved("203.0.113.10")) == {special_msg("203.0.113.10", "203.0.113.0/24")}
}

# Each test below pins behavior the gate must keep.

# A self_owned scope has its own address rule, so the screen above never reads its answers: loopback
# for localhost passes with no entry covering it, and a public name is refused for the self_owned
# limits, never for its private answer.
test_a_self_owned_answer_is_not_screened_for_a_covering_entry if {
	allowed_with(object.union(resolved("127.0.0.5"), {"target": "localhost"}), owned_scope(["localhost"]))
	r := reasons_with(object.union(resolved("192.168.1.10"), {"target": "example.com"}), owned_scope(["example.com"]))
	r != set()
	every m in r {
		not startswith(m, "resolved address")
	}
}

# --- knowledge level -------------------------------------------------------

with_knowledge(k) := object.union(scope, {"knowledge": k})

test_knowledge_is_optional if allowed(recon)

test_each_knowledge_level_allowed if {
	allowed_with(recon, with_knowledge({"level": "black_box"}))
	allowed_with(recon, with_knowledge({"level": "gray_box", "provided": ["accounts"]}))
	allowed_with(recon, with_knowledge({"level": "white_box", "provided": ["accounts", "source_code", "architecture_docs"]}))
}

test_unknown_knowledge_level_denied if {
	s := with_knowledge({"level": "glass_box"})
	not allowed_with(recon, s)
	"scope knowledge must name a level of black_box, gray_box or white_box, and list only known provided material" in reasons_with(recon, s)
}

test_unknown_provided_material_denied if {
	not allowed_with(recon, with_knowledge({"level": "white_box", "provided": ["root_password"]}))
	not allowed_with(recon, with_knowledge({"level": "white_box", "provided": "source_code"}))
}

test_black_box_with_provided_material_denied if {
	s := with_knowledge({"level": "black_box", "provided": ["source_code"]})
	not allowed_with(recon, s)
	"a black_box scope cannot also provide material or test accounts" in reasons_with(recon, s)
}

test_black_box_with_test_accounts_denied if {
	s := object.union(with_knowledge({"level": "black_box"}), {"accounts": [{"id": "a1", "target": "juice-shop", "role": "user", "credential_ref": "vault:a1"}]})
	not allowed_with(recon, s)
	"a black_box scope cannot also provide material or test accounts" in reasons_with(recon, s)
}

# --- stop_lane -----------------------------------------------------------------

stops_lane(i) if gate.stop_lane with input as i with data.scope as scope with time.now_ns as noon

test_a_decoy_target_stops_the_lane if stops_lane(object.union(recon, {"target": "KEYCLOAK."}))

test_a_decoy_address_stops_the_lane if {
	s := object.union(scope, {"flagged_decoys": ["10.20.0.7"]})
	gate.stop_lane with input as object.union(recon, {"target": "10.20.0.0", "resolved_address": "10.20.0.7"}) with data.scope as s with time.now_ns as noon
}

test_an_ordinary_refusal_does_not_stop_the_lane if not stops_lane(object.union(recon, {"target": "evil.example"}))

test_a_target_named_like_the_reason_does_not_stop_the_lane if {
	not stops_lane(object.union(recon, {"target": "x is flagged as a decoy, lane stops"}))
}

# --- needs_signature: refused only for want of a signed approval ---------------

wants_signature(i) if gate.needs_signature with input as i with data.scope as scope with time.now_ns as noon

wants_signature_with(i, s) if gate.needs_signature with input as i with data.scope as s with time.now_ns as noon

test_unsigned_exploit_needs_only_a_signature if wants_signature(object.union(exploit, {"planned": true}))

test_unsigned_off_plan_exploit_needs_only_a_signature if wants_signature(exploit)

test_signed_exploit_needs_nothing_more if not wants_signature(with_approval(signoff))

test_allowed_recon_needs_no_signature if not wants_signature(recon)

test_an_excluded_target_is_more_than_a_missing_signature if {
	not wants_signature(object.union(exploit, {"target": "10.20.0.20"}))
}

test_a_decoy_is_more_than_a_missing_signature if not wants_signature(object.union(exploit, {"target": "keycloak"}))

test_an_unknown_tool_is_more_than_a_missing_signature if not wants_signature(object.union(exploit, {"tool": "nosuch"}))

test_capture_in_a_listed_segment_needs_only_a_signature if wants_signature_with(capture, sensor_scope)

test_capture_outside_every_segment_is_more_than_a_missing_signature if {
	not wants_signature_with(capture, object.union(sensor_scope, {"capture": []}))
}

test_capture_on_a_scope_with_no_sensor_is_more_than_a_missing_signature if not wants_signature(capture)

test_a_free_class_call_with_a_never_auto_effect_needs_only_a_signature if {
	tools := object.union(data.catalog.tools, {"nmap": object.union(data.catalog.tools.nmap, {"never_auto": ["data_change"]})})
	gate.needs_signature with input as recon with data.scope as scope with time.now_ns as noon with data.catalog.tools as tools
}

test_a_halted_engagement_is_more_than_a_missing_signature if {
	not wants_signature_with(object.union(exploit, {"planned": true}), object.union(scope, {"halted": true}))
}

test_capture_of_one_listed_address_needs_only_a_signature if {
	wants_signature_with(capture, object.union(sensor_scope, {
		"capture": ["10.20.0.5"],
		"capture_sensors": [object.union(capture_sensor, {"segments": ["10.20.0.5"]})],
		"capture_consent": [object.union(capture_consent[0], {"segment": "10.20.0.5"})],
	}))
}

test_a_scope_with_no_operator_can_never_be_signed_for if {
	not wants_signature_with(object.union(exploit, {"planned": true}), object.remove(scope, ["operator"]))
}

# --- the confirm tool: proposed, with one bearer profile -------------------------
# Knight's own confirm tool sends one request carrying a value a second tier call sealed into its slot, to the one
# system the signed scope names for that value's label. It enters the catalog as proposed, which the gate refuses
# whatever else the call carries, with one catalog profile, bearer: exploit class web work that uses a credential, so
# once promoted it runs only on its own signed approval (d9_signed_only) and only on knight-net (web_exploit). Each
# test below failed before the catalog named confirm: the gate refused the call as a tool the catalog does not list.
confirm := object.union(recon, {"lane": "web", "tool": "confirm", "profile": "bearer", "egress_port": 3000, "planned": true, "args_sha256": "aaa", "exec_sha256": "eee", "daemon": "knight-net"})

confirm_signed := object.union(confirm, {"approval": object.union(signoff, {"lane": "web", "tool": "confirm", "profile": "bearer"})})

confirm_proposed := "tool \"confirm\" has status \"proposed\", which the gate refuses"

confirm_d9 := "confirm/bearer changes data or uses credentials, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval"

# The catalog with the entry promoted, as the procedure in docs/maintenance.md leaves it once the tool, its parser,
# its image and its live test land. The tests use it only to show what the status alone decides today.
confirm_current := object.union(data.catalog.tools, {"confirm": object.union(data.catalog.tools.confirm, {"status": "current"})})

test_the_confirm_tool_is_proposed_exploit_class_web_work_that_uses_a_credential if {
	tool := data.catalog.tools.confirm
	tool.status == "proposed"
	tool.lanes == ["web"]
	tool.class == "exploit"
	tool.origin == "in_house"
	tool.profiles == {"bearer": "exploit"}
	tool.profile_never_auto == {"bearer": ["credential_use"]}
	tool.single_port == ["bearer"]
	tool.code == "confirm/"
	not "planned_profiles" in object.keys(tool)
	not "never_auto" in object.keys(tool)
}

test_a_confirm_call_is_refused_for_its_status_while_proposed_even_signed_on_knight_net if {
	# A tool the gate does not run has no lane and no one-port profile for the gate, so the lane and the port are
	# refused beside the status, and each of the three follows from the status alone.
	every call in [confirm, confirm_signed] {
		not allowed(call)
		reasons(call) == {
			confirm_proposed,
			"lane \"web\" may not use \"confirm\"",
			"\"confirm\" may reach the whole address, so egress_port 3000 is refused; only single_port profiles carry one",
		}
	}

	# The status alone refuses the signed call: with the entry current it runs, and no reason is given.
	allowed(confirm_signed) with data.catalog.tools as confirm_current
	count(reasons(confirm_signed)) == 0 with data.catalog.tools as confirm_current
}

test_a_current_confirm_call_would_run_only_on_its_own_signed_approval_on_knight_net if {
	s := object.union(scope, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use", "off_plan"]}})
	gate.d9_signed_only with input as confirm with data.scope as s with time.now_ns as noon with data.catalog.tools as confirm_current
	not allowed_with(confirm, s) with data.catalog.tools as confirm_current
	confirm_d9 in reasons_with(confirm, s) with data.catalog.tools as confirm_current
	allowed_with(confirm_signed, s) with data.catalog.tools as confirm_current
	every daemon in ["lanes", "knight-re"] {
		elsewhere := object.union(confirm_signed, {"daemon": daemon})
		not allowed(elsewhere) with data.catalog.tools as confirm_current
		sprintf("confirm/bearer is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon %s", [daemon]) in reasons(elsewhere) with data.catalog.tools as confirm_current
	}
}

# OPA reads an offset of 24 hours or of 60 minutes, and the rest of Knight does not, so a window
# written so let a call through and capped no tool after it. The gate takes the one form every reader of a time takes.
unread_window := "the engagement window has a start or an end that only this gate could read, so nothing after it could stop at the end; write both in UTC, as 2027-12-31T23:59:59Z, and re-sign the scope"

test_a_window_only_this_gate_could_read_refuses_the_scope if {
	every w in [
		{"start": "2026-10-13T00:00:00Z", "end": "2026-10-20T00:00:00+24:00"},
		{"start": "2026-10-13T00:00:00Z", "end": "2026-10-20T00:00:00-24:00"},
		{"start": "2026-10-13T00:00:00Z", "end": "2026-10-20T00:00:00+05:60"},
		{"start": "2026-10-13T00:00:00+24:00", "end": "2026-10-20T00:00:00Z"},
	] {
		# This gate's own reader takes both ends, and the clock stands between them.
		time.parse_rfc3339_ns(w.start) < noon
		noon < time.parse_rfc3339_ns(w.end)
		s := object.union(scope, {"window": w})
		not allowed_with(recon, s)
		{"call is outside the engagement window", unread_window} & reasons_with(recon, s) == {"call is outside the engagement window", unread_window}
		gate.run_wide with input as recon with data.scope as s with time.now_ns as noon
	}
}

test_a_window_every_reader_takes_is_judged_as_before if {
	every end in ["2026-10-20T00:00:00.5Z", "2026-10-20T00:00:00+23:59", "2026-10-20T00:00:00-05:30", "2026-10-20T00:00:00+00:00"] {
		s := object.union(scope, {"window": {"start": "2026-10-13T00:00:00Z", "end": end}})
		allowed_with(recon, s)
	}
	not unread_window in reasons_at(recon, scope, after_window)
}

test_a_standing_expiry_only_this_gate_could_read_refuses_the_scope if {
	every e in ["2026-10-19T00:00:00+24:00", "2026-10-19T00:00:00-24:00", "2026-10-19T00:00:00+05:60"] {
		time.parse_rfc3339_ns(e) <= time.parse_rfc3339_ns(standing.window.end)
		not allowed_with(recon, standing_until(e))
		unexpiring_standing in reasons_with(recon, standing_until(e))
	}
}
