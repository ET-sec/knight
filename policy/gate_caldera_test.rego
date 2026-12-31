package knight.gate_caldera_test

# caldera-import, the emulate lane's analyze tool, reads one operation's results from a client's Apache Caldera server.
# The signed scope lists each server under caldera_servers by id, target, port, the scheme https alone and the test
# account whose key it takes, and the harness names the call's server in `caldera_server`, with a
# caller's value discarded. The call runs
# only when that id names exactly one entry for the call's target and egress_port, over https, and the call names that
# entry's account, which no other entry names. The rule holds every emulate call the emulation-host rule leaves out:
# the same two clauses, the call's lane and the tool's catalog lanes, with the class test turned, so every emulate call
# is held by exactly one of the two.
#
# The catalog lists the tool current, with one analyze profile, `import`, that reaches one port, and
# these tests read that shipped row, so an edit to it fails them; only the two rules'
# own test below sets the catalog's lanes and class. So `allow` itself is held to caldera_server_ok. An import here is as the harness is to send it: it names its entry's account and
# carries the signed approval for that exact call, which the account's credential_use needs whatever the scope lifts
# (the last test), so each refusal below is the caldera rule's alone. These tests failed before the rule was written,
# the gate having no caldera rule, but the account test at the end, which holds the account route's existing rules to
# an import
# and passed before it too. The four account tests failed before the account was held to the entry: an import that named no account, another entry's account or an
# account two entries name was allowed.

import rego.v1

import data.knight.gate
import data.knight.gate_test.noon
import data.knight.gate_test.recon
import data.knight.gate_test.scope

caldera_account := {"id": "red-key", "target": "juice-shop", "role": "reader", "credential_ref": "lab-caldera"}

blue_account := {"id": "blue-key", "target": "juice-shop", "role": "reader", "credential_ref": "lab-caldera-blue"}

server := {"id": "red-team", "target": "juice-shop", "port": 8443, "scheme": "https", "account": "red-key"}

calderas(entries) := object.union(scope, {"accounts": [caldera_account, blue_account], "caldera_servers": entries})

listed := calderas([server])

signoff := {
	"signature_verified": true,
	"signed_by": "operator-1",
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "emulate",
	"tool": "caldera-import",
	"profile": "import",
	"target": "juice-shop",
	"account": "red-key",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
	"expires": "2026-10-16T00:00:00Z",
}

# The import sent as another test account, and signed for it.
as_account(i, name) := object.union(i, {"account": name, "approval": object.union(signoff, {"account": name})})

import_call := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "emulate",
	"tool": "caldera-import",
	"profile": "import",
	"egress_port": 8443,
	"target": "juice-shop",
	"resolved_address": "10.20.0.5",
	"args_sha256": "aaa",
	"exec_sha256": "eee",
	"caldera_server": "red-team",
	"account": "red-key",
	"approval": signoff,
}

allowed(i, s) if {
	gate.allow with input as i with data.scope as s with time.now_ns as noon
}

checked(i, s) if {
	gate.checks_but_approval with input as i with data.scope as s with time.now_ns as noon
}

server_ok(i, s) if {
	gate.caldera_server_ok with input as i with data.scope as s with time.now_ns as noon
}

reasons(i, s) := r if {
	r := gate.deny with input as i with data.scope as s with time.now_ns as noon
}

effects(i, s) := e if {
	e := gate.call_effects with input as i with data.scope as s with time.now_ns as noon
}

# The caldera reasons a call is given; every one of the nine names caldera_server, so a refusal test holds the whole
# set to the one reason its case has and no other.
caldera_reasons(i, s) := {m | some m in reasons(i, s); contains(m, "caldera_server")}

# One refused case: caldera_server_ok, the checks and allow all refuse it, with its one caldera reason.
refused_alone(i, s, why) if {
	not server_ok(i, s)
	not checked(i, s)
	not allowed(i, s)
	caldera_reasons(i, s) == {why}
}

test_an_import_reaches_the_one_https_entry_for_its_target_and_port if {
	server_ok(import_call, listed)
	checked(import_call, listed)
	allowed(import_call, listed)
	count(reasons(import_call, listed)) == 0
}

test_an_import_with_no_caldera_server_is_refused if {
	refused_alone(object.remove(import_call, ["caldera_server"]), listed, "\"caldera-import\" reads a Caldera server and the call carries no caldera_server; Knight sets it only when exactly one caldera_servers entry of the signed scope has the call's target and egress_port")
}

test_an_import_naming_a_server_the_scope_does_not_list_is_refused if {
	unlisted := "\"caldera-import\" may read only a Caldera server the signed scope lists, and caldera_server \"red-team\" is not in its caldera_servers"
	refused_alone(object.union(import_call, {"caldera_server": "blue-team"}), listed, "\"caldera-import\" may read only a Caldera server the signed scope lists, and caldera_server \"blue-team\" is not in its caldera_servers")
	refused_alone(import_call, scope, unlisted)
	refused_alone(import_call, calderas("red-team"), unlisted)
}

test_an_import_of_a_server_for_another_target_is_refused if {
	refused_alone(import_call, calderas([object.union(server, {"target": "keycloak"})]), "caldera_server \"red-team\" of the signed scope is for another target, so \"caldera-import\" may not read it at the call's target")
}

test_an_import_of_a_server_on_another_port_is_refused if {
	refused_alone(import_call, calderas([object.union(server, {"port": 8888})]), "caldera_server \"red-team\" of the signed scope listens on another port than the call's egress_port, so \"caldera-import\" may not read it")
}

test_two_entries_for_one_target_and_port_are_refused if {
	refused_alone(import_call, calderas([server, object.union(server, {"id": "blue-team", "account": "blue-key"})]), "the signed scope lists more than one caldera_servers entry for the call's target and egress_port, so caldera_server \"red-team\" of \"caldera-import\" names no one server; list one entry per target and port")
}

test_an_entry_that_is_not_https_is_refused if {
	refused_alone(import_call, calderas([object.union(server, {"scheme": "http"})]), "caldera_server \"red-team\" of the signed scope is not read over https, so \"caldera-import\" may not read it: its KEY header would cross the network in clear")
}

# Entries for other hosts on the call's port, and for other ports of the call's host, are not the call's entry and do
# not count against it.
test_entries_for_other_hosts_and_ports_beside_the_calls_own_leave_it_one if {
	s := calderas([
		object.union(server, {"id": "blue-team", "target": "keycloak", "account": "blue-key"}),
		server,
		object.union(server, {"id": "purple", "port": 8888, "account": "purple-key"}),
	])
	server_ok(import_call, s)
	allowed(import_call, s)
	caldera_reasons(import_call, s) == set()
}

# An entry that is not an object matches no id, and a value that is not a list lists nothing; a listed entry beside
# odd ones still counts.
test_an_entry_that_is_not_an_object_or_a_value_that_is_not_a_list_lists_nothing if {
	refused_alone(import_call, calderas(["red-team", 7, null]), "\"caldera-import\" may read only a Caldera server the signed scope lists, and caldera_server \"red-team\" is not in its caldera_servers")
	allowed(import_call, calderas(["red-team", 7, null, server]))
	not server_ok(import_call, calderas({"red-team": server}))
}

# Every emulate call is held by exactly one of the two rules: the emulation-host rule when its class is not analyze,
# this one when it is. Each clause is held alone: the call's lane emulate under catalog lanes that do not hold it, and
# another lane under catalog lanes that do. A call whose lane and catalog lanes both leave emulate out is held by
# neither.
host_rule(i, lanes, class) if {
	gate.emulate_host_call with input as i with data.scope as listed with time.now_ns as noon
		with data.catalog.tools["caldera-import"].lanes as lanes
		with data.catalog.tools["caldera-import"].profiles as {"import": class}
}

caldera_rule(i, lanes, class) if {
	gate.caldera_call with input as i with data.scope as listed with time.now_ns as noon
		with data.catalog.tools["caldera-import"].lanes as lanes
		with data.catalog.tools["caldera-import"].profiles as {"import": class}
}

held(i, lanes, class) := {"emulation_host" | host_rule(i, lanes, class)} | {"caldera" | caldera_rule(i, lanes, class)}

test_every_emulate_call_is_held_by_exactly_one_of_the_two_rules if {
	every case in [["emulate", ["infra"]], ["emulate", ["emulate"]], ["infra", ["emulate", "infra"]]] {
		i := object.union(import_call, {"lane": case[0]})
		held(i, case[1], "analyze") == {"caldera"}
		held(i, case[1], "exploit") == {"emulation_host"}
	}
	held(object.union(import_call, {"lane": "infra"}), ["infra"], "analyze") == set()
	held(object.union(import_call, {"lane": "infra"}), ["infra"], "exploit") == set()
}

# A call of another lane and tool is held to neither rule, and a caldera_server it carries draws no caldera reason in
# any of the cases that draw one from an import: an id the scope does not list, an entry for another target, one on
# another port, two entries for one target and port, an entry not read over https, another entry's account and an
# account two entries name.
test_a_call_outside_the_emulate_lane_is_held_to_neither if {
	not gate.caldera_call with input as recon with data.scope as listed with time.now_ns as noon
	not gate.emulate_host_call with input as recon with data.scope as listed with time.now_ns as noon
	every case in [
		[{"caldera_server": "blue-team"}, listed],
		[{"caldera_server": "red-team"}, calderas([object.union(server, {"target": "keycloak"})])],
		[{"caldera_server": "red-team"}, listed],
		[{"caldera_server": "red-team", "egress_port": 8443}, calderas([server, object.union(server, {"id": "blue-team"})])],
		[{"caldera_server": "red-team", "egress_port": 8443}, calderas([object.union(server, {"scheme": "http"})])],
		[{"caldera_server": "red-team", "egress_port": 8443, "account": "blue-key"}, listed],
		[{"caldera_server": "red-team", "egress_port": 8443, "account": "red-key"}, calderas([server, object.union(server, {"id": "blue-team", "port": 8888})])],
	] {
		i := object.union(recon, case[0])
		server_ok(i, case[1])
		caldera_reasons(i, case[1]) == set()
	}
}

# An import names the test account whose sealed key it presents, so it
# carries credential_use, which no scope waives (sign_in_unwaivable): under a standing approval and an
# allow_never_auto that names credential_use, an unsigned import is refused with the sign-in reason, and the signed
# approval for that exact call, naming the account, runs it.
lifted(level) := object.union(listed, {
	"autonomy": {"level": level, "allow_never_auto": ["credential_use", "off_plan"]},
	"standing_approvals": [{"lane": "emulate", "tool": "caldera-import", "profile": "import", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}],
})

keyed := object.remove(import_call, ["approval"])

key_reason := "a call that signs in as a test account uses a credential and needs a signed approval: knight approve --call for that call, or knight approve --plan for its plan; no standing approval, autonomy level or allow_never_auto entry covers it"

test_an_import_naming_its_account_needs_its_own_signed_approval_whatever_the_scope_lifts if {
	every level in ["standing", "autonomous"] {
		"credential_use" in effects(keyed, lifted(level))
		not allowed(keyed, lifted(level))
		key_reason in reasons(keyed, lifted(level))
		allowed(import_call, lifted(level))
	}
}

# An entry takes the key of the one test account it names, and no other. Another account the
# scope lists for the target is refused, signed or not, and so is the reader's own case (D1): two servers on two ports
# of one host, each with its own account, and an import of the blue server sent with the red server's account. Each
# server still takes its own account's key. An entry that names no account takes no key.
wrong_key(server_id, account) := sprintf("caldera_server %q of the signed scope takes the key of the one test account its entry names, and that is not %q, so \"caldera-import\" may not send it that key", [server_id, account])

test_an_import_sending_another_entrys_account_is_refused if {
	refused_alone(as_account(import_call, "blue-key"), listed, wrong_key("red-team", "blue-key"))
	two := calderas([server, {"id": "blue-team", "target": "juice-shop", "port": 8888, "scheme": "https", "account": "blue-key"}])
	blue := object.union(import_call, {"egress_port": 8888, "caldera_server": "blue-team"})
	refused_alone(blue, two, wrong_key("blue-team", "red-key"))
	allowed(as_account(blue, "blue-key"), two)
	allowed(import_call, two)
	refused_alone(import_call, calderas([object.remove(server, ["account"])]), wrong_key("red-team", "red-key"))
}

# An import that names no test account, or names one with a value that is no id, is refused at the gate, since its
# entry takes the key of its account alone: before the fix such an import carried no credential_use, so it ran with no
# signed approval, and only the harness refused it.
no_key := "\"caldera-import\" sends a Caldera server the key of the test account its caldera_servers entry names, and the call names no test account"

test_an_import_naming_no_account_is_refused if {
	bare := object.union(object.remove(import_call, ["account", "approval"]), {"approval": object.remove(signoff, ["account"])})
	not "credential_use" in effects(bare, listed)
	refused_alone(bare, listed, no_key)
	refused_alone(object.remove(import_call, ["account"]), listed, no_key)
	refused_alone(object.union(import_call, {"account": 7, "approval": object.union(signoff, {"account": 7})}), listed, no_key)
	# A null account matches no entry, even an entry whose account is null too.
	refused_alone(object.union(import_call, {"account": null, "approval": object.union(signoff, {"account": null})}), calderas([object.union(server, {"account": null})]), no_key)
}

# An account two entries name would send its key to two servers, so the gate refuses it whichever of the two the call
# names, on two ports of one host or on two hosts, as sign and verify refuse the scope.
test_an_account_two_entries_name_is_refused if {
	shared := "the signed scope names test account \"red-key\" in more than one caldera_servers entry, so its key would open more than one Caldera server; name each account in one entry"
	ports := calderas([server, object.union(server, {"id": "blue-team", "port": 8888})])
	refused_alone(import_call, ports, shared)
	refused_alone(object.union(import_call, {"egress_port": 8888, "caldera_server": "blue-team"}), ports, shared)
	refused_alone(import_call, calderas([server, object.union(server, {"id": "blue-team", "target": "keycloak"})]), shared)
}

# Two caldera_servers entries could once let one account's key open two servers, and these cases hold the fix.
# P1 is two servers on one host at two ports, and P2 two servers on two hosts under one range account. In each, the
# import of the second server, sent with the first server's account and signed for that exact call, ran before the fix.
# Both are refused with the account reason, in the scopes below, whose second entry names no account, and in the
# same scopes with each entry naming its own account, as a scope must now. Each server's own account still runs.
two_on_one_host(staging) := calderas([server, object.union({"id": "staging", "target": "juice-shop", "port": 9443, "scheme": "https"}, staging)])

to_staging := object.union(import_call, {"egress_port": 9443, "caldera_server": "staging"})

range_scope(red, other) := object.union(scope, {
	"targets": ["juice-shop", "keycloak", "10.20.0.0/24", "10.20.0.5", "10.20.0.6"],
	"caldera_servers": [
		object.union({"id": "red-team", "target": "10.20.0.6", "port": 8443, "scheme": "https"}, red),
		object.union({"id": "other", "target": "10.20.0.5", "port": 8443, "scheme": "https"}, other),
	],
	"accounts": [
		{"id": "red-key", "target": "10.20.0.0/24", "role": "reader", "credential_ref": "lab-caldera"},
		{"id": "other-key", "target": "10.20.0.5", "role": "reader", "credential_ref": "lab-caldera-other"},
	],
})

to_other(account) := object.union(import_call, {
	"target": "10.20.0.5", "resolved_address": "10.20.0.5", "caldera_server": "other", "account": account,
	"approval": object.union(signoff, {"target": "10.20.0.5", "account": account}),
})

test_the_attackers_probe_a_servers_key_signed_over_to_another_server_is_refused if {
	every staging in [{}, {"account": "blue-key"}] {
		refused_alone(to_staging, two_on_one_host(staging), wrong_key("staging", "red-key"))
	}
	allowed(as_account(to_staging, "blue-key"), two_on_one_host({"account": "blue-key"}))
	every keys in [[{}, {}], [{"account": "red-key"}, {"account": "other-key"}]] {
		refused_alone(to_other("red-key"), range_scope(keys[0], keys[1]), wrong_key("other", "red-key"))
	}
	allowed(to_other("other-key"), range_scope({"account": "red-key"}, {"account": "other-key"}))
}
