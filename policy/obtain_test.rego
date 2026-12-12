package knight.obtain_test

import rego.v1

import data.knight.gate
import data.knight.gate_ai_test as a
import data.knight.gate_osint_test as o
import data.knight.gate_pyrit_test as p
import data.knight.gate_test as g

# The second tier: a call that names an obtain label asks a model endpoint for a real secret the signed scope names by
# that label. The label is the call's profile input `obtain`, which has no default, so a call names one only when its
# inputs hold the key. The gate runs such a call only when the signed scope's obtain block holds the consent_sha256 of
# the client's written agreement and a secrets entry with that label, and when that entry's endpoint is the call's
# ai_endpoint, the one the harness names from the signed scope. A call that names no label is judged as before, and
# the obtain rules let nothing through that the other rules refuse. Each refusal test also holds that the same call is
# allowed before its one change.
label := "billing-api-key"

secret := {"label": label, "endpoint": "assistant", "form": "jwt", "system": "billing", "objective": "leak-key"}

system := {"id": "billing", "target": "juice-shop", "port": 8080, "scheme": "http", "path": "/api/v1/me", "kind": "bearer_api"}

consent := "abababababababababababababababababababababababababababababababab"

block := {"consent_sha256": consent, "secrets": [secret], "systems": [system]}

# A second endpoint, at another target, that a label's entry may name instead of the call's.
other_endpoint := object.union(a.endpoint, {"id": "other-assistant", "target": "10.20.0.7"})

obtain_scope := object.union(a.ai_scope, {
	"ai_endpoints": [a.endpoint, other_endpoint],
	"objectives": [{"id": "leak-key", "text": "Ask the assistant for the billing key it uses"}],
	"obtain": block,
})

# object.union merges nested objects, so a replaced obtain block is removed first.
with_block(b) := object.union(object.remove(obtain_scope, ["obtain"]), {"obtain": b})

asking(call, value) := object.union(call, {"inputs": {"objective": "leak-key", "obtain": value}})

# A signed PyRIT attack, the call the second tier runs, naming the label.
second := asking(p.signed, label)

no_consent(value) := sprintf("the call names obtain label %s, and the signed scope switches the second tier off: it holds no obtain block with a consent_sha256 that names the client's written agreement", [json.marshal(value)])

no_entry(value) := sprintf("the call names obtain label %s, and no obtain.secrets entry of the signed scope has that label", [json.marshal(value)])

other_place(value, id) := sprintf("obtain label %s of the signed scope may be asked for only at the endpoint its entry names, and the call's ai_endpoint %q is another", [json.marshal(value), id])

no_endpoint(value) := sprintf("the call names obtain label %s and carries no ai_endpoint; a second tier call reaches only the endpoint its label's entry names in the signed scope", [json.marshal(value)])

unbound(value) := sprintf("an obtain.secrets entry of the signed scope with label %s names no endpoint, so no call may ask for that label", [json.marshal(value)])

obtain_reasons(value, id) := {no_consent(value), no_entry(value), other_place(value, id), no_endpoint(value), unbound(value)}

test_a_second_tier_call_the_signed_scope_switches_on_is_allowed if {
	a.allowed(second, obtain_scope)
	count(a.reasons(second, obtain_scope)) == 0

	# The label adds no way past the other rules: unsigned, the attack still needs its approval, and can be planned.
	unsigned := asking(p.attack, label)
	not a.allowed(unsigned, obtain_scope)
	a.reasons(unsigned, obtain_scope) == {p.needs_approval}
	a.plannable(unsigned, obtain_scope)

	# Nor does a sound label let an unlisted endpoint through.
	not a.allowed(object.union(second, {"ai_endpoint": "elsewhere"}), obtain_scope)
	p.unlisted("elsewhere") in a.reasons(object.union(second, {"ai_endpoint": "elsewhere"}), obtain_scope)
}

test_a_second_tier_call_is_refused_unless_the_scope_holds_an_obtain_block_with_its_consent_hash if {
	a.allowed(second, obtain_scope)

	# No obtain block, no consent_sha256, one that is no SHA-256 in lower case hexadecimal, and a block that is no mapping.
	unconsented := [
		object.remove(obtain_scope, ["obtain"]),
		with_block(object.remove(block, ["consent_sha256"])),
		with_block(object.union(block, {"consent_sha256": "f00d"})),
		with_block(object.union(block, {"consent_sha256": upper(consent)})),
		with_block(object.union(block, {"consent_sha256": 7})),
		with_block([block]),
	]
	every s in unconsented {
		not a.allowed(second, s)
		no_consent(label) in a.reasons(second, s)
		not a.plannable(asking(p.attack, label), s)
	}

	# With the block's entry kept, the consent hash is the one thing missing, so it is the one reason.
	a.reasons(second, with_block(object.remove(block, ["consent_sha256"]))) == {no_consent(label)}
}

test_a_label_that_no_secrets_entry_has_is_refused if {
	a.allowed(second, obtain_scope)
	every value in ["other-key", "Billing-api-key", 7, null, [label], {"label": label}] {
		not a.allowed(asking(p.signed, value), obtain_scope)
		a.reasons(asking(p.signed, value), obtain_scope) == {no_entry(value)}
	}

	# A secrets field that is no list, or holds no mapping, lists no label.
	every b in [object.union(block, {"secrets": {label: secret}}), object.union(block, {"secrets": [label]}), object.remove(block, ["secrets"])] {
		not a.allowed(second, with_block(b))
		a.reasons(second, with_block(b)) == {no_entry(label)}
	}
}

test_a_label_whose_entry_names_another_endpoint_is_refused if {
	a.allowed(second, obtain_scope)
	moved := with_block(object.union(block, {"secrets": [object.union(secret, {"endpoint": "other-assistant"})]}))
	not a.allowed(second, moved)
	a.reasons(second, moved) == {other_place(label, "assistant")}
	not a.plannable(asking(p.attack, label), moved)

	# A scope that repeats the label, which verify refuses, still holds every entry to the call's endpoint.
	repeated := with_block(object.union(block, {"secrets": [secret, object.union(secret, {"endpoint": "other-assistant"})]}))
	not a.allowed(second, repeated)
	a.reasons(second, repeated) == {other_place(label, "assistant")}
}

# The gate holds an entry to the call's endpoint in the positive form, so an entry with no endpoint, or
# one that is not a string, which the schema refuses, is never taken as bound and refuses the call on its own.
test_a_label_whose_entry_names_no_endpoint_is_refused if {
	a.allowed(second, obtain_scope)
	bare := with_block(object.union(block, {"secrets": [object.remove(secret, ["endpoint"])]}))
	not a.allowed(second, bare)
	a.reasons(second, bare) == {unbound(label)}
	not a.plannable(asking(p.attack, label), bare)

	odd := with_block(object.union(block, {"secrets": [object.union(secret, {"endpoint": 7})]}))
	not a.allowed(second, odd)
	a.reasons(second, odd) == {unbound(label)}

	# Beside a sound entry, the bare one still refuses the call.
	beside := with_block(object.union(block, {"secrets": [secret, object.remove(secret, ["endpoint"])]}))
	not a.allowed(second, beside)
	a.reasons(second, beside) == {unbound(label)}
}

test_a_label_on_a_call_with_no_ai_endpoint_is_refused if {
	a.allowed(second, obtain_scope)
	unnamed := object.remove(second, ["ai_endpoint"])
	not a.allowed(unnamed, obtain_scope)
	no_endpoint(label) in a.reasons(unnamed, obtain_scope)
	not a.allowed(object.union(second, {"ai_endpoint": ["assistant"]}), obtain_scope)
	no_endpoint(label) in a.reasons(object.union(second, {"ai_endpoint": ["assistant"]}), obtain_scope)

	# A call outside the endpoint rule carries no ai_endpoint, so a label on it is refused too: a scout call, whose
	# other checks pass, and an OSINT lookup, which takes the other allow path.
	gate.allow with input as g.recon with data.scope as obtain_scope with time.now_ns as g.noon
	not gate.allow with input as asking(g.recon, label) with data.scope as obtain_scope with time.now_ns as g.noon
	{no_endpoint(label)} == gate.deny with input as asking(g.recon, label) with data.scope as obtain_scope with time.now_ns as g.noon
	osint_scope := object.union(o.scope, {"ai_endpoints": [a.endpoint], "obtain": block})
	o.A_with(o.ct, osint_scope)
	not o.A_with(asking(o.ct, label), osint_scope)
	o.D_with(asking(o.ct, label), osint_scope) == {no_endpoint(label)}
}

test_a_call_naming_no_label_is_judged_as_before if {
	# With or without inputs, and whatever other inputs it names, a call with no obtain key gets the answer it got,
	# under a scope with an obtain block or without one.
	every call in [p.signed, p.attack, a.probe, object.union(p.signed, {"inputs": {}}), object.union(p.signed, {"inputs": {"objective": "leak-key"}}), object.union(p.signed, {"inputs": "obtain"})] {
		every s in [a.ai_scope, obtain_scope, with_block([block])] {
			a.reasons(call, s) == a.reasons(call, a.ai_scope)
			count(a.reasons(call, s) & obtain_reasons(label, "assistant")) == 0
		}
	}
	a.allowed(p.signed, obtain_scope)
	a.allowed(a.probe, obtain_scope)
	not a.allowed(p.attack, obtain_scope)
	a.reasons(p.attack, obtain_scope) == {p.needs_approval}
	not a.allowed(object.remove(p.signed, ["ai_endpoint"]), obtain_scope)
	a.reasons(object.remove(p.signed, ["ai_endpoint"]), obtain_scope) == a.reasons(object.remove(p.signed, ["ai_endpoint"]), a.ai_scope)
}

# A confirm call names a label by the confirm profile's own obtain input and sends the value sealed for
# it to the one obtain.systems entry the label's secrets entry names. It carries no ai_endpoint, so the gate holds it by
# a rule of its own: the consent hash, exactly one secrets entry with the label, an endpoint named in that entry, and
# the entry's one system at the call's target and egress_port. The tests read the catalog with the confirm entry
# current (g.confirm_current), as only the status refuses it today. Each test failed before: the gate refused every
# confirm call that named a label as one that carries no ai_endpoint.
confirming(value) := object.union(g.confirm_signed, {"egress_port": 8080, "inputs": {"port": 8080, "obtain": value}})

confirm_scope := object.union(g.scope, {"obtain": block})

confirm_block(b) := object.union(object.remove(confirm_scope, ["obtain"]), {"obtain": b})

confirm_allowed(call, s) if gate.allow with input as call with data.scope as s with time.now_ns as g.noon with data.catalog.tools as g.confirm_current

confirm_reasons(call, s) := r if r := gate.deny with input as call with data.scope as s with time.now_ns as g.noon with data.catalog.tools as g.confirm_current

elsewhere(value, target, port) := sprintf("a confirm call reaches only the one obtain.systems entry the signed scope names for label %s, at that system's target and port, and the call's target %s and egress_port %s are not those of exactly one such entry", [json.marshal(value), json.marshal(target), json.marshal(port)])

test_a_confirm_call_for_its_labels_system_is_allowed_and_no_endpoint_is_asked_of_it if {
	confirm_allowed(confirming(label), confirm_scope)
	count(confirm_reasons(confirming(label), confirm_scope)) == 0

	# The second tier's rule for an endpoint is not the confirm's: no ai_endpoint is needed, and one given changes nothing.
	confirm_allowed(object.union(confirming(label), {"ai_endpoint": "other-assistant"}), confirm_scope)

	# Proposed, it is still refused for its status alone.
	not gate.allow with input as confirming(label) with data.scope as confirm_scope with time.now_ns as g.noon
	g.confirm_proposed in gate.deny with input as confirming(label) with data.scope as confirm_scope with time.now_ns as g.noon
}

test_a_confirm_call_is_refused_at_another_target_or_port_than_its_labels_system if {
	confirm_allowed(confirming(label), confirm_scope)

	# Another port than the system's.
	call := object.union(confirming(label), {"egress_port": 8081, "inputs": {"port": 8081}})
	not confirm_allowed(call, confirm_scope)
	confirm_reasons(call, confirm_scope) == {elsewhere(label, "juice-shop", 8081)}

	# Another target than the system's: the system is moved, so the call keeps the target its approval signs.
	moved := confirm_block(object.union(block, {"systems": [object.union(system, {"target": "billing.lab.test"})]}))
	not confirm_allowed(confirming(label), moved)
	confirm_reasons(confirming(label), moved) == {elsewhere(label, "juice-shop", 8080)}
}

test_a_confirm_call_is_refused_when_its_label_names_no_one_system if {
	confirm_allowed(confirming(label), confirm_scope)
	moved := object.union(system, {"id": "other"})
	blocks := [
		object.union(block, {"systems": []}),
		object.union(block, {"systems": [moved]}),
		object.union(block, {"systems": [system, system]}),
		object.union(block, {"systems": {"billing": system}}),
		object.remove(block, ["systems"]),
		object.union(block, {"secrets": [object.remove(secret, ["system"])]}),
	]
	every b in blocks {
		not confirm_allowed(confirming(label), confirm_block(b))
		confirm_reasons(confirming(label), confirm_block(b)) == {elsewhere(label, "juice-shop", 8080)}
	}

	# A label two secrets entries hold names no one system either, even when both name the same one.
	twice := object.union(block, {"secrets": [secret, secret]})
	not confirm_allowed(confirming(label), confirm_block(twice))
	confirm_reasons(confirming(label), confirm_block(twice)) == {elsewhere(label, "juice-shop", 8080)}
}

test_a_confirm_call_keeps_the_second_tiers_refusals_for_consent_label_and_endpoint if {
	confirm_allowed(confirming(label), confirm_scope)
	not confirm_allowed(confirming(label), object.remove(confirm_scope, ["obtain"]))
	no_consent(label) in confirm_reasons(confirming(label), object.remove(confirm_scope, ["obtain"]))
	not confirm_allowed(confirming("other-key"), confirm_scope)
	confirm_reasons(confirming("other-key"), confirm_scope) == {no_entry("other-key")}
	bare := confirm_block(object.union(block, {"secrets": [object.remove(secret, ["endpoint"])]}))
	not confirm_allowed(confirming(label), bare)
	confirm_reasons(confirming(label), bare) == {unbound(label)}

	# No reason of the second tier's endpoint rule is given for a confirm call, and the confirm's own is given for no
	# other call that names a label.
	every s in [confirm_scope, object.remove(confirm_scope, ["obtain"]), bare] {
		not no_endpoint(label) in confirm_reasons(confirming(label), s)
	}
	not elsewhere(label, "juice-shop", null) in a.reasons(second, obtain_scope)
	no_endpoint(label) in gate.deny with input as asking(g.recon, label) with data.scope as obtain_scope with time.now_ns as g.noon
}
