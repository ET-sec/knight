package knight.gate_findings_test

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

A(i, s) if gate.allow with input as i with data.scope as s with time.now_ns as g.noon

D(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as g.noon

at(x) := object.union(g.recon, {"target": x})

# F1 resolved keys are hostnames and compare like hostnames
test_resolved_key_case_and_dot_still_refused if {
	not A(at("10.20.0.7"), object.union(g.scope, {"excluded": ["tunnel"], "resolved": {"Tunnel": ["10.20.0.7"]}}))
	not A(at("10.20.0.7"), object.union(g.scope, {"excluded": ["tunnel"], "resolved": {"tunnel.": ["10.20.0.7"]}}))
	not A(at("10.20.0.7"), object.union(g.scope, {"excluded": ["Tunnel"], "resolved": {"Tunnel": ["10.20.0.7"]}}))
	not A(at("10.20.0.9"), object.union(g.scope, {"resolved": {"KEYCLOAK": ["10.20.0.9"]}}))
}

# F2 negative lists fail closed
test_unparseable_exclusion_refuses_scope if {
	not A(at("10.20.0.7"), object.union(g.scope, {"excluded": ["10.20.0.07"]}))
	not A(at("10.20.0.7"), object.union(g.scope, {"excluded": ["tunnel"], "resolved": {"tunnel": ["10.020.000.007"]}}))
	not A(at("10.20.0.7"), object.union(g.scope, {"excluded": ["tunnel"], "resolved": {"tunnel": "10.20.0.7"}}))
	not A(at("10.20.0.20"), object.union(g.scope, {"excluded": "10.20.0.16/28"}))
	not A(at("10.20.0.20"), object.remove(g.scope, ["excluded"]))
	not A(at("keycloak"), object.remove(g.scope, ["flagged_decoys"]))
	"scope excluded, flagged_decoys or resolved is missing or holds an entry the gate cannot parse" in D(at("10.20.0.7"), object.union(g.scope, {"excluded": ["10.20.0.07"]}))
}

test_valid_lists_still_allow if {
	A(at("10.20.0.5"), g.resolved_scope)
	A(at("10.20.0.5"), object.union(g.scope, {"excluded": ["2001:DB8::5", "Tunnel.", "10.20.0.16/28"]}))
}

# F3 an approval must carry an argument hash
test_approval_without_args_hash_refused if {
	not A(object.union(g.exploit, {"args_sha256": null, "approval": object.union(g.signoff, {"args_sha256": null})}), g.scope)
	not A(object.union(g.exploit, {"args_sha256": "", "approval": object.union(g.signoff, {"args_sha256": ""})}), g.scope)
	not A(object.union(g.exploit, {"args_sha256": [], "approval": object.union(g.signoff, {"args_sha256": []})}), g.scope)
}

# F4 a profile on a tool without profiles is unknown, so refused
test_profile_on_profileless_tool_refused if {
	not A(object.union(g.recon, {"profile": "turbo"}), g.scope)
	"tool \"nmap\" has no profiles, so profile turbo is refused" in D(object.union(g.recon, {"profile": "turbo"}), g.scope)
	A(object.union(g.recon, {"profile": ""}), g.scope)
}

# F5 every refusal names a reason, even for a malformed authorization
test_non_object_authorization_has_reason if {
	s := object.union(object.remove(g.scope, ["authorization"]), {"authorization": "letter"})
	not A(g.recon, s)
	"scope signature has not been verified" in D(g.recon, s)
}

# A statement of only spaces is not a statement
test_blank_owner_statement_refused if {
	s := object.union(g.with_auth(object.union(g.self_owned, {"owner_statement": "   "})), {"targets": ["localhost"], "excluded": [], "flagged_decoys": []})
	not A(object.union(g.recon, {"target": "localhost"}), s)
}
