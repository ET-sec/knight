package knight.gate_api_test

# A web API scan (tool zap, profile api) reads one API definition the signed scope lists under
# api_definitions, by its SHA-256, for one target, port and scheme. The harness sets the call's api_definition to the
# id of the one entry that lists the call's pin for its target, port and scheme, api_methods and api_values to the
# call's typed inputs, defaults applied, and api_sha256 and api_scheme to its pin and scheme, and discards a caller's
# values (profile.py api_fields). The gate allows the call only when that id names one entry for the call's target and
# egress_port whose pin and scheme are the call's, the entry allows the methods and values words, and a destructive
# scan, which sends DELETE, runs on a target the scope marks staging alone and, as a staging-only call does, only while
# every scope target not marked staging that is no address or range has a key in the scope's resolved record. Each
# refusal test first holds that the same call is allowed before the one change it makes.

import rego.v1

import data.knight.gate
import data.knight.gate_daemon_test as d
import data.knight.gate_test as g

entry := {
	"id": "apishop",
	"target": "juice-shop",
	"scheme": "http",
	"port": 8080,
	"base_path": "/api",
	"kind": "openapi",
	"format": "json",
	"sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"bytes": 2048,
	"methods": ["read", "write", "destructive"],
	"values": ["fixed", "examples"],
}

with_entries(s, entries) := object.union(s, {"api_definitions": entries})

# The tests' scope with a resolved record for its two names, as the staging tests' scope has it: a destructive scan
# fails closed while a scope target not marked staging that is no address or range has no key there.
recorded := object.union(g.scope, {"resolved": {"juice-shop": ["10.20.0.6"], "keycloak": ["10.20.0.9"]}})

api_scope := with_entries(recorded, [entry])

envs(s, rows) := object.union(s, {"environments": rows})

row(t, e) := {"target": t, "environment": e}

staged := envs(api_scope, [row("juice-shop", "staging"), row("10.20.0.0/24", "staging")])

# A signed web/zap/api call on knight-net, with the fields the harness sets.
signoff := object.union(g.signoff, {"lane": "web", "tool": "zap", "profile": "api"})

call := d.on(object.union(g.zap, {
	"profile": "api", "args_sha256": "aaa", "exec_sha256": "eee", "egress_port": 8080, "approval": signoff,
	"api_definition": "apishop", "api_methods": "read", "api_values": "fixed",
	"api_sha256": entry.sha256, "api_scheme": "http",
}), "knight-net")

with_call(changes) := object.union(call, changes)

A(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon

D(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon

W(i, s) if gate.run_wide with input as i with data.scope as s with time.now_ns as g.noon

no_id := "\"zap\" reads an API definition and the call carries no api_definition; Knight sets it only when exactly one api_definitions entry of the signed scope lists the call's definition for its target, port and scheme"

unlisted(id) := sprintf("\"zap\" may read only an API definition the signed scope lists, and api_definition %q is not in its api_definitions", [id])

elsewhere(id) := sprintf("api_definition %q of the signed scope is for another target or port than the call's, so \"zap\" may not read it here", [id])

several(id) := sprintf("the signed scope lists more than one api_definitions entry with id %q for the call's target and port, so it names no one definition; give each entry its own id", [id])

bad_words := "an API scan's api_methods is read, write or destructive and its api_values is fixed or examples, as the harness sets them from the call's typed inputs"

methods_refused(id, m) := sprintf("api_definition %q of the signed scope does not allow the methods word %q; the owner lists each word the scan may use in the entry's methods", [id, m])

examples_refused(id) := sprintf("api_definition %q of the signed scope does not allow example values; the owner lists examples in the entry's values to let the scan send them", [id])

staging_target(t, e) := sprintf("a destructive API scan sends DELETE, so it runs only on a target the scope marks staging, and target %q matches scope target %q, which is not marked staging in the scope's environments", [t, e])

staging_address(a, t, e) := sprintf("a destructive API scan sends DELETE, so it runs only on a target the scope marks staging, and resolved address %q of %q is in scope target %q, which is not marked staging in the scope's environments", [a, t, e])

staging_shared(a, t, e) := sprintf("a destructive API scan sends DELETE, so it runs only on a target the scope marks staging, and resolved address %q of %q is in the scope's resolved record for scope target %q, which is not marked staging in the scope's environments, so one front end may serve both", [a, t, e])

staging_unrecorded(e) := sprintf("a destructive API scan sends DELETE, so it runs only on a target the scope marks staging, and scope target %q, which is not marked staging in the scope's environments, has no key in the scope's resolved record, so the gate cannot tell whether it shares the call's front end; list its A and AAAA addresses under resolved and sign the scope again, until knight scope resolve writes them", [e])

test_the_catalog_classes_zap_api_exploit_with_one_port_and_data_change_never_auto if {
	data.catalog.tools.zap.profiles.api == "exploit"
	"api" in data.catalog.tools.zap.single_port
	data.catalog.tools.zap.profile_never_auto.api == ["data_change"]
	not "api" in object.get(data.catalog.tools.zap, "oast", [])
}

test_an_api_scan_with_a_listed_definition_is_allowed_for_each_word_the_entry_lists if {
	A(call, api_scope)
	count(D(call, api_scope)) == 0
	A(with_call({"api_methods": "write"}), api_scope)
	A(with_call({"api_values": "examples"}), api_scope)
	A(with_call({"api_methods": "destructive"}), staged)
	A(with_call({"api_methods": "destructive", "resolved_address": "10.20.0.5"}), staged)
}

# The harness also sets the definition's hash and the call's scheme, and the gate holds
# both to the entry the id names, so a fault in the harness that names an entry for another pin or scheme is refused
# here too. Each test failed before the change: the gate matched the entry on id, target and port alone.
other_definition(id) := sprintf("api_definition %q of the signed scope lists another definition or scheme than the call's, so \"zap\" may not read it here", [id])

test_a_call_whose_definition_hash_is_not_the_entry_s_is_denied if {
	A(call, api_scope)
	i := with_call({"api_sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})
	not A(i, api_scope)
	D(i, api_scope) == {other_definition("apishop")}
	not A(object.remove(call, ["api_sha256"]), api_scope)
}

test_a_call_whose_scheme_is_not_the_entry_s_is_denied if {
	A(call, api_scope)
	i := with_call({"api_scheme": "https"})
	not A(i, api_scope)
	D(i, api_scope) == {other_definition("apishop")}
	not A(object.remove(call, ["api_scheme"]), api_scope)
}

test_an_api_scan_needs_an_approval if {
	A(call, api_scope)
	not A(object.remove(call, ["approval"]), api_scope)
}

# A call's api_definition that is not text names no entry, even one whose id is that same value
# in a scope the schema would refuse, so the one refusal is that the call names no definition.
test_an_api_definition_that_is_not_text_names_no_entry_even_one_with_that_id if {
	odd := with_entries(g.scope, [object.union(entry, {"id": 7})])
	D(with_call({"api_definition": 7}), odd) == {no_id}
}

test_an_api_scan_without_an_id_or_with_an_unlisted_one_is_denied if {
	A(call, api_scope)
	not A(object.remove(call, ["api_definition"]), api_scope)
	no_id in D(object.remove(call, ["api_definition"]), api_scope)
	not A(with_call({"api_definition": 7}), api_scope)
	no_id in D(with_call({"api_definition": 7}), api_scope)
	not A(with_call({"api_definition": "other"}), api_scope)
	unlisted("other") in D(with_call({"api_definition": "other"}), api_scope)
	not A(call, g.scope)
	unlisted("apishop") in D(call, g.scope)
	not A(call, with_entries(g.scope, []))
	not A(call, object.union(g.scope, {"api_definitions": {"apishop": entry}}))
}

test_an_entry_for_another_target_or_port_is_denied if {
	A(call, api_scope)
	every s in [
		with_entries(g.scope, [object.union(entry, {"target": "keycloak"})]),
		with_entries(g.scope, [object.union(entry, {"target": "Juice-Shop"})]),
		with_entries(g.scope, [object.union(entry, {"port": 8081})]),
		with_entries(g.scope, [object.union(entry, {"port": "8080"})]),
		with_entries(g.scope, [object.remove(entry, ["port"])]),
	] {
		not A(call, s)
		elsewhere("apishop") in D(call, s)
	}
	not A(with_call({"egress_port": 8081}), api_scope)
}

test_two_entries_with_one_id_for_the_target_and_port_are_denied if {
	A(call, api_scope)
	two := with_entries(g.scope, [entry, object.union(entry, {"sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"})])
	not A(call, two)
	several("apishop") in D(call, two)
	# Another id for the same origin is another definition, and the call names one by its id.
	A(call, with_entries(g.scope, [entry, object.union(entry, {"id": "other"})]))
}

test_methods_and_values_words_outside_their_sets_are_denied if {
	A(call, api_scope)
	every changes in [{"api_methods": "admin"}, {"api_methods": ["read"]}, {"api_methods": "READ"}, {"api_values": "any"}, {"api_values": true}] {
		not A(with_call(changes), api_scope)
		bad_words in D(with_call(changes), api_scope)
	}
	not A(object.remove(call, ["api_methods"]), api_scope)
	bad_words in D(object.remove(call, ["api_methods"]), api_scope)
	not A(object.remove(call, ["api_values"]), api_scope)
}

test_a_methods_word_the_entry_does_not_list_is_denied if {
	A(with_call({"api_methods": "write"}), api_scope)
	read_only := with_entries(g.scope, [object.union(entry, {"methods": ["read"]})])
	A(call, read_only)
	not A(with_call({"api_methods": "write"}), read_only)
	methods_refused("apishop", "write") in D(with_call({"api_methods": "write"}), read_only)
	no_delete := envs(with_entries(g.scope, [object.union(entry, {"methods": ["read", "write"]})]), [row("juice-shop", "staging"), row("10.20.0.0/24", "staging")])
	A(with_call({"api_methods": "write"}), no_delete)
	not A(with_call({"api_methods": "destructive"}), no_delete)
	methods_refused("apishop", "destructive") in D(with_call({"api_methods": "destructive"}), no_delete)
}

test_examples_the_entry_does_not_list_are_denied if {
	A(with_call({"api_values": "examples"}), api_scope)
	fixed_only := with_entries(g.scope, [object.union(entry, {"values": ["fixed"]})])
	A(call, fixed_only)
	not A(with_call({"api_values": "examples"}), fixed_only)
	examples_refused("apishop") in D(with_call({"api_values": "examples"}), fixed_only)
}

# Destructive passes only when the entry lists it AND the target carries the staging marker. Seven
# ways the marker is missing, each refused with its own words; the same call is allowed on the staged scope first.
destructive := with_call({"api_methods": "destructive"})

test_a_destructive_scan_on_a_scope_with_no_environments_is_denied if {
	A(destructive, staged)
	not A(destructive, api_scope)
	staging_target("juice-shop", "juice-shop") in D(destructive, api_scope)
}

test_a_destructive_scan_on_a_target_marked_production_is_denied if {
	A(destructive, staged)
	prod := envs(api_scope, [row("juice-shop", "production")])
	not A(destructive, prod)
	staging_target("juice-shop", "juice-shop") in D(destructive, prod)
}

test_a_destructive_scan_whose_address_is_in_an_unstaged_target_is_denied if {
	at := object.union(destructive, {"resolved_address": "10.20.0.5"})
	A(at, staged)
	half := envs(api_scope, [row("juice-shop", "staging")])
	not A(at, half)
	staging_address("10.20.0.5", "juice-shop", "10.20.0.0/24") in D(at, half)
}

# The address rule reads the scope's resolved record, so a production name the record
# gives the call's own address refuses a destructive scan too. Failed before the fix: the scan was allowed.
test_a_destructive_scan_whose_address_the_resolved_record_gives_an_unstaged_name_is_denied if {
	at := object.union(destructive, {"resolved_address": "10.20.0.5"})

	# The production name's record lists another address, as a destructive scan needs.
	both := object.union(staged, {"targets": array.concat(api_scope.targets, ["dvwa"]), "resolved": {"dvwa": ["10.20.0.7"]}})
	A(at, both)
	shared := object.union(both, {"resolved": {"dvwa": ["10.20.0.5"]}})
	not A(at, shared)
	D(at, shared) == {staging_shared("10.20.0.5", "juice-shop", "dvwa")}

	# A production range that holds the address and a production name the record gives it are each named once, each in
	# its own words; the call's own production name, which the record gives its own address, is named once, by its
	# name.
	half := object.union(shared, {"environments": [row("juice-shop", "staging")]})
	D(at, half) == {staging_address("10.20.0.5", "juice-shop", "10.20.0.0/24"), staging_shared("10.20.0.5", "juice-shop", "dvwa")}
	own := object.union(envs(api_scope, [row("10.20.0.0/24", "staging")]), {"resolved": {"juice-shop": ["10.20.0.5"]}})
	A(at, object.union(own, {"environments": [row("10.20.0.0/24", "staging"), row("juice-shop", "staging")]}))
	D(at, own) == {staging_target("juice-shop", "juice-shop")}

	# A destructive scan outside the scope gets no shared front end reason, and a read scan on the shared address none
	# at all.
	outside := object.union(at, {"target": "bank.example"})
	not A(outside, shared)
	every r in D(outside, shared) {
		not contains(r, "resolved record")
	}
	A(with_call({"resolved_address": "10.20.0.5"}), shared)
	count(D(with_call({"resolved_address": "10.20.0.5"}), shared)) == 0
}

# A destructive scan beside a production name with no key in the resolved
# record ran, since the API rule read the two older staging sets alone, and the answer that picks the address the DELETE
# lands on can be that name's own. It now fails closed as a staging-only call does, in its own words, and the refusal
# is the scope's, so it is run-wide unless the scan's own target or address is refused for staging too. Failed before
# the fix: the scan was allowed.
test_a_destructive_scan_fails_closed_while_a_production_name_has_no_record if {
	bare := object.union(staged, {"targets": array.concat(api_scope.targets, ["dvwa"])})
	recorded_bare := object.union(bare, {"resolved": {"dvwa": ["10.20.0.7"]}})
	A(destructive, recorded_bare)
	not W(destructive, recorded_bare)
	not A(destructive, bare)
	D(destructive, bare) == {staging_unrecorded("dvwa")}
	W(destructive, bare)

	# An entry the gate reads as no address or range needs a key too.
	wild := object.union(staged, {"targets": array.concat(api_scope.targets, ["*.shop.example"])})
	D(destructive, wild) == {staging_unrecorded("*.shop.example")}
	W(destructive, wild)

	# A key with no address, or a staging mark, lets the scan run; a read or write scan, or another zap profile that
	# carries the word, needs neither and is not run-wide.
	A(destructive, object.union(bare, {"resolved": {"dvwa": []}}))
	A(destructive, object.union(bare, {"environments": [row("juice-shop", "staging"), row("10.20.0.0/24", "staging"), row("dvwa", "staging")]}))
	A(call, bare)
	not W(call, bare)
	A(with_call({"api_methods": "write"}), bare)
	active := object.union(d.on(d.signed_active, "knight-net"), {"api_methods": "destructive"})
	A(active, bare)
	count(D(active, bare)) == 0
	not W(active, bare)

	# A scan whose own target or address is refused for staging gives that reason too, which counts toward the pause, and
	# its own target with no key is named once, by its target words. A scan outside the scope gets no staging reason.
	half := object.union(bare, {"environments": [row("juice-shop", "staging")]})
	at := object.union(destructive, {"resolved_address": "10.20.0.5"})
	D(at, half) == {staging_address("10.20.0.5", "juice-shop", "10.20.0.0/24"), staging_unrecorded("dvwa")}
	not W(at, half)
	own := envs(with_entries(object.union(g.scope, {"resolved": {"keycloak": ["10.20.0.9"]}}), [entry]), [row("10.20.0.0/24", "staging")])
	D(destructive, own) == {staging_target("juice-shop", "juice-shop")}
	not W(destructive, own)
	outside := object.union(destructive, {"target": "bank.example"})
	every r in D(outside, bare) {
		not startswith(r, "a destructive API scan sends DELETE")
	}
	not W(outside, bare)
}

test_a_destructive_scan_whose_name_is_unstaged_though_its_network_is_staged_is_denied if {
	A(destructive, staged)
	net_only := envs(api_scope, [row("10.20.0.0/24", "staging")])
	not A(destructive, net_only)
	staging_target("juice-shop", "juice-shop") in D(destructive, net_only)
}

test_a_destructive_scan_when_another_target_is_staged_is_denied if {
	A(destructive, staged)
	other := envs(api_scope, [row("keycloak", "staging")])
	not A(destructive, other)
	staging_target("juice-shop", "juice-shop") in D(destructive, other)
}

test_a_destructive_scan_the_entry_does_not_list_is_denied_even_on_staging if {
	A(destructive, staged)
	listed := envs(with_entries(recorded, [object.union(entry, {"methods": ["read", "write"]})]), [row("juice-shop", "staging"), row("10.20.0.0/24", "staging")])
	not A(destructive, listed)
	every r in D(destructive, listed) {
		not startswith(r, "a destructive API scan sends DELETE")
	}
}

test_read_and_write_scans_need_no_staging_marker if {
	A(call, envs(api_scope, [row("juice-shop", "production")]))
	A(with_call({"api_methods": "write"}), envs(api_scope, [row("juice-shop", "production")]))
}

test_the_api_rules_judge_no_other_zap_profile if {
	A(d.on(d.signed_active, "knight-net"), g.scope)
	A(object.union(d.on(d.signed_active, "knight-net"), {"api_definition": "other", "api_methods": "admin"}), g.scope)
}

# A send and a race resend what this scan found, so a finding of a destructive scan is held to the
# scan's own staging rule, read from replay_of.api_methods, which the harness sets from the scan's sealed record. The ways
# the mark is missing are the scan's above, each in the replay's own words. Failed before the rule: each call was allowed.
found(word) := {"finding": "F-0123456789abcdef01234567", "tool": "zap", "profile": "api", "request_sha256": entry.sha256, "api_methods": word}

resend(prof, word) := d.on(object.union(g.recon, {
	"lane": "web", "tool": "replay", "profile": prof, "egress_port": 8080, "args_sha256": "aaa", "exec_sha256": "eee",
	"approval": object.union(g.signoff, {"lane": "web", "tool": "replay", "profile": prof}), "replay_of": found(word),
}), "knight-net")

again := "a destructive API scan found this request, so it is resent only to a target the scope marks staging"

again_target(t, e) := sprintf("%s, and target %q matches scope target %q, which is not marked staging in the scope's environments", [again, t, e])

again_address(a, t, e) := sprintf("%s, and resolved address %q of %q is in scope target %q, which is not marked staging in the scope's environments", [again, a, t, e])

again_shared(a, t, e) := sprintf("%s, and resolved address %q of %q is in the scope's resolved record for scope target %q, which is not marked staging in the scope's environments, so one front end may serve both", [again, a, t, e])

again_unrecorded(e) := sprintf("%s, and scope target %q, which is not marked staging in the scope's environments, has no key in the scope's resolved record, so the gate cannot tell whether it shares the call's front end; list its addresses under resolved and sign the scope again", [again, e])

no_word := "a send or a race of what ZAP's API scan found needs the word write or destructive in replay_of, as the harness sets it from that scan's record"

test_a_send_and_a_race_of_a_destructive_scans_finding_run_on_a_staging_target_alone if {
	every prof in ["send", "race"] {
		sent := resend(prof, "destructive")
		A(sent, staged)
		every s in [api_scope, envs(api_scope, [row("juice-shop", "production")]), envs(api_scope, [row("keycloak", "staging")]), envs(api_scope, [row("10.20.0.0/24", "staging")])] {
			not A(sent, s)
			D(sent, s) == {again_target("juice-shop", "juice-shop")}
			not W(sent, s)
		}
	}
}

test_a_resent_request_whose_address_an_unstaged_target_holds_is_denied if {
	at := object.union(resend("send", "destructive"), {"resolved_address": "10.20.0.5"})
	A(at, staged)
	half := envs(api_scope, [row("juice-shop", "staging")])
	not A(at, half)
	D(at, half) == {again_address("10.20.0.5", "juice-shop", "10.20.0.0/24")}
	shared := object.union(staged, {"targets": array.concat(api_scope.targets, ["dvwa"]), "resolved": {"dvwa": ["10.20.0.5"]}})
	not A(at, shared)
	D(at, shared) == {again_shared("10.20.0.5", "juice-shop", "dvwa")}
}

test_a_resent_request_fails_closed_while_a_production_name_has_no_record if {
	sent := resend("race", "destructive")
	bare := object.union(staged, {"targets": array.concat(api_scope.targets, ["dvwa"])})
	A(sent, object.union(bare, {"resolved": {"dvwa": ["10.20.0.7"]}}))
	not A(sent, bare)
	D(sent, bare) == {again_unrecorded("dvwa")}
	W(sent, bare)

	# A call whose own target is unmarked and has no record gets the target's reason alone, and is no run-wide refusal.
	own := envs(with_entries(object.union(g.scope, {"resolved": {"keycloak": ["10.20.0.9"]}}), [entry]), [row("10.20.0.0/24", "staging")])
	D(sent, own) == {again_target("juice-shop", "juice-shop")}
	not W(sent, own)
}

test_a_send_and_a_race_of_a_milder_scans_finding_need_no_mark if {
	every prof in ["send", "race"] {
		A(resend(prof, "write"), api_scope)
		not W(resend(prof, "write"), api_scope)
	}
}

# The harness sets the word, so a call without one, or with one no scan has, was not built by it. It is refused on staging too.
test_a_state_replay_of_an_api_finding_with_no_word_the_gate_knows_is_denied if {
	every prof in ["send", "race"] {
		every bad in [object.remove(found("write"), ["api_methods"]), found("read"), found("any"), found(null), found(["write"]), found("")] {
			sent := object.union(object.remove(resend(prof, "write"), ["replay_of"]), {"replay_of": bad})
			not A(sent, staged)
			no_word in D(sent, staged)
		}
	}
}

# A later scan of another profile can take the finding over, and the harness then names that one and keeps the word: the rule
# goes by the word, whichever scan the call names.
test_a_state_replay_that_carries_a_word_is_held_to_it_whichever_scan_it_names if {
	taken := object.union(object.remove(resend("send", "write"), ["replay_of"]), {"replay_of": object.union(found("destructive"), {"profile": "active"})})
	A(taken, staged)
	D(taken, api_scope) == {again_target("juice-shop", "juice-shop")}
}

# Unsigned, each is refused on staging as well: the mark takes the place of no signature.
test_a_resent_request_on_staging_still_needs_its_own_signature if {
	every prof in ["send", "race"] {
		sent := resend(prof, "destructive")
		A(sent, staged)
		not A(object.remove(sent, ["approval"]), staged)
	}
}

# The replays that change nothing, and a send of ZAP's active scan's finding, carry no word and are judged as before.
test_a_replay_that_is_no_send_or_race_of_an_api_finding_is_asked_for_no_word if {
	bare := object.remove(found("write"), ["api_methods"])
	A(object.union(object.remove(resend("active", "write"), ["replay_of"]), {"replay_of": bare}), api_scope)
	A(object.union(object.remove(resend("send", "write"), ["replay_of"]), {"replay_of": object.union(bare, {"profile": "active"})}), api_scope)
}
