package knight.gate_oast_test

# Out-of-band application security testing (OAST): a call whose profile the
# catalog lists under oast opens a second address, Knight's own callback
# listener, so the lab application can call back out of band. The guard opens
# the approved target and that one listener and nothing else, and the gate
# proves the second address is Knight's own recorded listener: the recorded
# address, on the recorded port, inside the recorded lab network. With no
# recorded listener no callback opens, a profile the catalog does not list
# under oast opens none, and the listener is never itself a target.

import rego.v1

import data.knight.gate
import data.knight.gate_daemon_test as d
import data.knight.gate_test as g

# Knight records the running listener in harness-only input fields at lab-up;
# the tests supply the record directly as the
# input fields the harness sets. It holds the listener address, the fixed callback
# port the guard opens, and the lab network the listener runs in. The listener
# sits on the call's network and outside every scope target: the shared scope
# lists 10.20.0.0/24, which the call's own address is in and the listener is not.
oast := {"listener": "10.20.1.9", "port": 8888, "network": "10.20.0.0/16"}

# Fold an oast record into a call as the harness-only input fields the gate reads.
# A record missing a key leaves that input field unset, so a partial or empty
# record reads as no recorded listener.
fields := {"listener": "oast_listener", "port": "oast_port", "network": "oast_network"}

with_oast(call, o) := object.union(call, {field: o[k] | some k, field in fields})

# A web/zap/active call, signed and on knight-net, that the daemon suite holds
# allowed on its own, with the address its name resolved to, as the harness
# sets it before the ask that carries a callback.
base := object.union(d.on(d.signed_active, "knight-net"), {"resolved_address": "10.20.0.5"})

# A web/zap/baseline call, scan class, allowed without an approval.
baseline := object.union(g.zap, {"profile": "baseline", "egress_port": 3000})

with_cb(call, addr, port) := object.union(call, {"callback_address": addr, "callback_port": port})

A(i, o) if gate.allow with input as with_oast(i, o) with data.scope as g.scope with time.now_ns as g.noon

Ano(i) if gate.allow with input as i with data.scope as g.scope with time.now_ns as g.noon

D(i, o) := r if r := gate.deny with input as with_oast(i, o) with data.scope as g.scope with time.now_ns as g.noon

Dno(i) := r if r := gate.deny with input as i with data.scope as g.scope with time.now_ns as g.noon

As(i, o, s) if gate.allow with input as with_oast(i, o) with data.scope as s with time.now_ns as g.noon

Ds(i, o, s) := r if r := gate.deny with input as with_oast(i, o) with data.scope as s with time.now_ns as g.noon

listener_alone := "a callback opens Knight's recorded listener alone, on its recorded port, inside its recorded network"

no_listener := "a callback opens Knight's recorded listener, and Knight has recorded no listener"

not_oast := "a callback address is opened only by a call whose profile the catalog lists under oast"

never_target := "Knight's callback listener is never a target"

scope_covers := "the scope covers Knight's own callback listener, so callback calls are refused"

# An OAST call opens its approved target and Knight's listener and nothing else.
test_an_oast_call_opens_the_listener if {
	A(base, oast)
	A(with_cb(base, "10.20.1.9", 8888), oast)
	count(D(with_cb(base, "10.20.1.9", 8888), oast)) == 0
}

# The gate proves the second address is Knight's own listener: another address is refused.
test_a_callback_that_is_not_the_listener_is_refused if {
	not A(with_cb(base, "10.20.1.8", 8888), oast)
	D(with_cb(base, "10.20.1.8", 8888), oast) == {listener_alone}
}

# The port is proven too.
test_the_callback_port_is_proven if {
	not A(with_cb(base, "10.20.1.9", 9999), oast)
	D(with_cb(base, "10.20.1.9", 9999), oast) == {listener_alone}
}

# The callback must lie inside the recorded lab network.
test_the_callback_must_lie_in_the_lab_network if {
	elsewhere := {"listener": "10.20.1.9", "port": 8888, "network": "10.20.0.0/24"}
	not A(with_cb(base, "10.20.1.9", 8888), elsewhere)
	D(with_cb(base, "10.20.1.9", 8888), elsewhere) == {listener_alone}
}

# The recorded listener itself is refused as a callback when it is an address the
# scope excludes, a flagged decoy or a never-connect address. Each case holds
# every other clause of the rule true (the callback is the recorded listener, on
# its port, inside its network), so that one clause alone decides.
# A listener a scope target covers is refused by a rule and
# in words of its own, below.
scope_excluding_listener := object.union(g.scope, {"excluded": array.concat(g.scope.excluded, ["10.20.1.0/28"])})

test_a_listener_in_an_excluded_range_is_refused_as_a_callback if {
	As(base, oast, scope_excluding_listener)
	not As(with_cb(base, "10.20.1.9", 8888), oast, scope_excluding_listener)
	Ds(with_cb(base, "10.20.1.9", 8888), oast, scope_excluding_listener) == {listener_alone}
}

scope_with_decoy_listener := object.union(g.scope, {"flagged_decoys": array.concat(g.scope.flagged_decoys, ["10.20.1.9"])})

test_a_listener_that_is_a_flagged_decoy_is_refused_as_a_callback if {
	As(base, oast, scope_with_decoy_listener)
	not As(with_cb(base, "10.20.1.9", 8888), oast, scope_with_decoy_listener)
	Ds(with_cb(base, "10.20.1.9", 8888), oast, scope_with_decoy_listener) == {listener_alone}
}

test_a_listener_at_a_never_connect_address_is_refused_as_a_callback if {
	metadata := {"listener": "169.254.169.254", "port": 8888, "network": "0.0.0.0/0"}
	A(base, metadata)
	not A(with_cb(base, "169.254.169.254", 8888), metadata)
	D(with_cb(base, "169.254.169.254", 8888), metadata) == {listener_alone}
}

# The scope lists the listener's address as a target, and the call's own target is
# another host, so the never-a-target rule does not fire and this rule decides,
# in fixed words of its own: the listener proof itself holds.
test_a_listener_the_scope_lists_as_a_target_is_refused_as_a_callback if {
	As(base, oast, scope_listing_listener)
	not As(with_cb(base, "10.20.1.9", 8888), oast, scope_listing_listener)
	Ds(with_cb(base, "10.20.1.9", 8888), oast, scope_listing_listener) == {scope_covers}
}

# A range that holds the listener covers it as its own address does:
# the lab network listed whole, or any range around the listener. So does
# a name the scope's own resolved record points at the listener. Each is refused
# in the same words of its own.
scope_ranging_over_listener := object.union(g.scope, {"targets": array.concat(g.scope.targets, ["10.20.1.0/24"])})

scope_naming_listener := object.union(g.scope, {"targets": array.concat(g.scope.targets, ["callback-host"]), "resolved": {"callback-host": ["10.20.1.9"]}})

test_a_listener_inside_a_scope_target_range_is_refused_as_a_callback if {
	As(base, oast, scope_ranging_over_listener)
	not As(with_cb(base, "10.20.1.9", 8888), oast, scope_ranging_over_listener)
	Ds(with_cb(base, "10.20.1.9", 8888), oast, scope_ranging_over_listener) == {scope_covers}
}

test_a_listener_a_scope_target_name_resolves_to_is_refused_as_a_callback if {
	As(base, oast, scope_naming_listener)
	not As(with_cb(base, "10.20.1.9", 8888), oast, scope_naming_listener)
	Ds(with_cb(base, "10.20.1.9", 8888), oast, scope_naming_listener) == {scope_covers}
}

# The words are for that one cause. A scope that covers the listener says so
# beside whatever else is wrong with the callback, a call that opens no callback
# is not refused by it, and a scope that covers nothing of the listener never
# says it.
test_the_scope_covers_refusal_is_said_for_that_cause_alone if {
	Ds(with_cb(base, "10.20.1.8", 8888), oast, scope_ranging_over_listener) == {listener_alone, scope_covers}
	count(Ds(base, oast, scope_ranging_over_listener)) == 0
	not scope_covers in D(with_cb(base, "10.20.1.8", 8888), oast)
	not scope_covers in Ds(with_cb(baseline, "10.20.1.9", 8888), oast, scope_ranging_over_listener)
	not scope_covers in gate.deny with input as with_cb(base, "10.20.1.9", 8888) with data.scope as scope_ranging_over_listener with time.now_ns as g.noon
}

# The scope's range 10.20.1.0/29 ends at .7, two below the listener at .9, so it covers nothing of it.
test_a_scope_target_range_beside_the_listener_leaves_the_callback_open if {
	beside := object.union(g.scope, {"targets": array.concat(g.scope.targets, ["10.20.1.0/29"])})
	As(with_cb(base, "10.20.1.9", 8888), oast, beside)
}

# A callback call's own target sits on the listener's network.
# Off it, the planted address would name a host of the target's own network.
test_a_callback_call_whose_target_is_off_the_listeners_network_is_refused if {
	narrow := {"listener": "10.20.1.9", "port": 8888, "network": "10.20.1.0/24"}
	A(base, narrow)
	not A(with_cb(base, "10.20.1.9", 8888), narrow)
	D(with_cb(base, "10.20.1.9", 8888), narrow) == {listener_alone}
	# With no resolved address there is no address to place, so the callback stays shut.
	unresolved := object.remove(base, ["resolved_address"])
	A(unresolved, oast)
	not A(with_cb(unresolved, "10.20.1.9", 8888), oast)
	D(with_cb(unresolved, "10.20.1.9", 8888), oast) == {listener_alone}
}

# A scope name with no resolved record does not cover the listener: the gate cannot place a bare name, so a callback
# call of that scope runs today. This pins a known gap; knight verify catches the
# plant that follows (verifier._reached_listener; tests/test_verifier.py). Its Python twin is in tests/test_gate_oast.py.
scope_naming_listener_no_record := object.union(g.scope, {"targets": array.concat(g.scope.targets, ["knight-oast.lab.test"])})

test_a_scope_name_with_no_resolved_record_does_not_cover_the_listener if {
	As(with_cb(base, "10.20.1.9", 8888), oast, scope_naming_listener_no_record)
	count(Ds(with_cb(base, "10.20.1.9", 8888), oast, scope_naming_listener_no_record)) == 0
}

# A3 fails closed for an IPv6 resolved address: the listener's network is IPv4, so an address the call resolved to in
# another family is not on it, and the callback is refused (one more test).
test_a_callback_call_with_an_ipv6_resolved_address_is_refused if {
	v6 := object.union(base, {"resolved_address": "2001:db8::5"})
	not A(with_cb(v6, "10.20.1.9", 8888), oast)
	listener_alone in D(with_cb(v6, "10.20.1.9", 8888), oast)
}

# No recorded listener means no callback: the input fields absent, empty or malformed.
test_absent_oast_refuses_a_callback if {
	not Ano(with_cb(base, "10.20.1.9", 8888))
	Dno(with_cb(base, "10.20.1.9", 8888)) == {no_listener}
}

test_empty_oast_refuses_a_callback if {
	not A(with_cb(base, "10.20.1.9", 8888), {})
	D(with_cb(base, "10.20.1.9", 8888), {}) == {no_listener}
}

test_malformed_oast_refuses_a_callback if {
	bad_addr := {"listener": "not-an-ip", "port": 8888, "network": "10.20.0.0/24"}
	bad_port := {"listener": "10.20.1.9", "port": 0, "network": "10.20.0.0/24"}
	bad_net := {"listener": "10.20.1.9", "port": 8888, "network": "nonsense"}
	not A(with_cb(base, "10.20.1.9", 8888), bad_addr)
	not A(with_cb(base, "10.20.1.9", 8888), bad_port)
	not A(with_cb(base, "10.20.1.9", 8888), bad_net)
	D(with_cb(base, "10.20.1.9", 8888), bad_addr) == {no_listener}
	D(with_cb(base, "10.20.1.9", 8888), bad_port) == {no_listener}
	D(with_cb(base, "10.20.1.9", 8888), bad_net) == {no_listener}
}

# A profile the catalog does not list under oast opens no callback, even with
# every other fact right.
test_a_non_oast_profile_cannot_open_a_callback if {
	Ano(baseline)
	not A(with_cb(baseline, "10.20.1.9", 8888), oast)
	D(with_cb(baseline, "10.20.1.9", 8888), oast) == {not_oast}
}

# The listener is never a target, by its own rule, even when the scope lists it.
scope_listing_listener := object.union(g.scope, {"targets": array.concat(g.scope.targets, ["10.20.1.9"])})

listener_target := object.union(baseline, {"target": "10.20.1.9"})

listener_resolved := object.union(baseline, {"resolved_address": "10.20.1.9"})

test_the_listener_is_never_a_target if {
	As(base, oast, g.scope)
	never_target in Ds(listener_target, oast, scope_listing_listener)
	not As(listener_target, oast, scope_listing_listener)
}

test_the_listener_as_a_resolved_address_is_never_a_target if {
	never_target in Ds(listener_resolved, oast, scope_listing_listener)
	not As(listener_resolved, oast, scope_listing_listener)
}
