package knight.gate_strength_test

# The owner's proof opens call classes by its strength (decision 0030, 07
# AUTHZ-05). The harness writes `strength` beside `verified`: a validated
# zone, a proof bound to the address and a private range's attestation open
# every class; a zone signed with SHA-1, an unsigned zone and the single file
# on a host open recon and scan only; a proof with no strength reads as the
# weakest, and a strength the gate does not know opens nothing.

import rego.v1

import data.knight.gate
import data.knight.gate_address_test as a
import data.knight.gate_replay_test as rp
import data.knight.gate_test as g

# One call of each class to a target the scope lists. The capture call reaches
# 10.20.0.5 under the 10.20.0.0/24 entry; every other call names juice-shop.
calls := {
	"recon": g.recon,
	"scan": object.union(g.recon, {"lane": "web", "tool": "zap", "profile": "baseline", "egress_port": 3000}),
	"analyze": object.union(g.recon, {"lane": "identity", "tool": "jwt_tool", "profile": "offline"}),
	"verify": rp.replay,
	"exploit": g.with_approval(g.signoff),
	"capture": object.union(g.capture, {"planned": true}),
}

weak_classes := {"recon", "scan"}

proof(strength) := {"verified": true, "method": "dns", "strength": strength}

# The capture scope's standing approval and autonomy level, with `p` as the proof of both entries the calls fall under.
with_proof(p) := object.union(object.remove(g.capture_scope, ["authorization"]), {"authorization": object.union(
	object.remove(g.scope.authorization, ["domain_proofs"]),
	{"domain_proofs": {"juice-shop": p, "10.20.0.0/24": p}},
)})

allowed(class, p) if gate.allow with input as calls[class] with data.scope as with_proof(p) with time.now_ns as g.noon

reasons(class, p) := r if r := gate.deny with input as calls[class] with data.scope as with_proof(p) with time.now_ns as g.noon

run_wide(class, p) if gate.run_wide with input as calls[class] with data.scope as with_proof(p) with time.now_ns as g.noon

owner_msg(t, why) := sprintf("letter mode needs proof from the owner of %q: %s", [t, why])

# --- strong proofs ------------------------------------------------------------

test_a_validated_proof_opens_every_class if {
	every strength in ["validated", "address_bound", "attested_private"] {
		every class, _ in calls {
			allowed(class, proof(strength))
		}
	}
}

# --- weak proofs ----------------------------------------------------------------

test_an_unsigned_zone_proof_opens_recon_and_scan_only if {
	every class in weak_classes {
		allowed(class, proof("unsigned"))
	}
	every class in ["analyze", "verify", "exploit", "capture"] {
		not allowed(class, proof("unsigned"))
	}
}

test_legacy_and_single_file_proofs_open_recon_and_scan_only if {
	every strength in ["validated_legacy", "well_known"] {
		every class in weak_classes {
			allowed(class, proof(strength))
		}
		every class in ["analyze", "verify", "exploit", "capture"] {
			not allowed(class, proof(strength))
		}
	}
}

# An old harness or a direct OPA caller writes no strength: recon and scan still
# run, as before, and nothing above them does.
test_a_proof_with_no_strength_is_the_weakest if {
	bare := {"verified": true, "method": "dns"}
	every class in weak_classes {
		allowed(class, bare)
	}
	every class in ["analyze", "verify", "exploit", "capture"] {
		not allowed(class, bare)
	}
}

test_an_unknown_strength_opens_nothing if {
	every strength in ["strong", "", 1, true, null, {"validated": true}] {
		every class, _ in calls {
			not allowed(class, proof(strength))
		}
	}
}

# --- what the refusal says ------------------------------------------------------

test_a_proof_too_weak_for_the_class_says_so if {
	owner_msg("juice-shop", "the owner's proof for \"juice-shop\" is unsigned, which opens recon and scan only; this call is exploit class") in reasons("exploit", proof("unsigned"))
	owner_msg("juice-shop", "the owner's proof for \"juice-shop\" is well_known, which opens recon and scan only; this call is verify class") in reasons("verify", proof("well_known"))
	owner_msg("10.20.0.5", "the owner's proof for \"10.20.0.0/24\" is validated_legacy, which opens recon and scan only; this call is capture class") in reasons("capture", proof("validated_legacy"))
}

test_a_proof_with_no_strength_says_it_reads_as_the_weakest if {
	r := reasons("analyze", {"verified": true, "method": "dns"})
	owner_msg("juice-shop", "the owner's proof for \"juice-shop\" names no strength, which reads as the weakest and opens recon and scan only; this call is analyze class") in r
}

test_an_unknown_strength_says_it_opens_nothing if {
	r := reasons("recon", proof("strong"))
	owner_msg("juice-shop", "the owner's proof for \"juice-shop\" has the strength \"strong\", which Knight does not know, so it opens no class") in r
}

# A call whose tool has no class in the catalog is refused for that first; the
# proof's refusal still reads.
test_a_weak_proof_names_a_call_with_no_class if {
	r := gate.deny with input as object.union(calls.exploit, {"profile": "nonesuch"}) with data.scope as with_proof(proof("unsigned")) with time.now_ns as g.noon
	owner_msg("juice-shop", "the owner's proof for \"juice-shop\" is unsigned, which opens recon and scan only; this call is of no class in the catalog") in r
}

test_a_failed_proof_keeps_its_own_reason if {
	r := reasons("exploit", {"verified": false, "reason": "no owner's record at _t._knight-authorization.juice-shop"})
	r[owner_msg("juice-shop", "no owner's record at _t._knight-authorization.juice-shop")]
}

# --- counting -------------------------------------------------------------------

# A target could steer Knight to an entry whose proof is too weak for the call,
# so the refusal is the target's and counts toward the pause, as an unproven
# entry beside a proven one does. With no proof that holds at all, the refusal
# is run wide.
test_a_class_refusal_counts_toward_the_pause if {
	not allowed("exploit", proof("unsigned"))
	not run_wide("exploit", proof("unsigned"))
	not run_wide("exploit", {"verified": true, "method": "dns"})
	run_wide("exploit", {"verified": false, "reason": "no owner's record"})
}

# --- the address a call reaches ----------------------------------------------------

# An exploit call to the public name, which the reverse zone or the served file proves for its address.
address_exploit := object.union(g.with_approval(object.union(g.signoff, {"target": a.name})), {"target": a.name, "resolved_address": a.public})

address_allowed(i, p) if gate.allow with input as i with data.scope as a.with_address_proofs(p) with time.now_ns as g.noon

address_reasons(i, p) := r if r := gate.deny with input as i with data.scope as a.with_address_proofs(p) with time.now_ns as g.noon

test_an_address_proof_opens_classes_by_its_strength if {
	address_allowed(address_exploit, {a.public: object.union(a.address_bound, {"strength": "address_bound"})})
	address_allowed(a.scan, {a.public: object.union(a.address_bound, {"strength": "unsigned"})})
	not address_allowed(address_exploit, {a.public: object.union(a.address_bound, {"strength": "unsigned"})})
	address_allowed(a.scan, {a.public: a.address_bound})
	not address_allowed(address_exploit, {a.public: a.address_bound})
	not address_allowed(a.scan, {a.public: object.union(a.address_bound, {"strength": "strong"})})
}

test_an_attested_private_address_opens_classes_by_its_strength if {
	call := object.union(address_exploit, {"resolved_address": "10.20.0.5"})
	address_allowed(call, {"10.20.0.5": {"attested": true, "range": "10.20.0.0/24", "strength": "attested_private"}})
	not address_allowed(call, {"10.20.0.5": {"attested": true, "range": "10.20.0.0/24"}})
}

test_an_address_proof_too_weak_for_the_class_says_so if {
	r := address_reasons(address_exploit, {a.public: object.union(a.address_bound, {"strength": "validated_legacy"})})
	r[a.address_msg(a.public, "the owner's proof for \"203.0.113.10\" is validated_legacy, which opens recon and scan only; this call is exploit class")]
}

# A reverse zone record in an unsigned zone holds for the address but opens recon and scan only. The
# harness writes the file served from the address for the host beside it, under `served`, and the gate takes
# whichever of the two opens the call.
weak_with_served := object.union(a.address_bound, {"strength": "unsigned", "served": object.union(a.host_bound(a.name), {"strength": "address_bound"})})

address_verify := object.union(rp.replay, {"target": a.name, "resolved_address": a.public, "egress_port": 443})

test_a_weak_reverse_record_and_a_served_file_open_a_verify_call_naming_the_host if {
	address_allowed(address_verify, {a.public: weak_with_served})
	address_allowed(a.scan, {a.public: weak_with_served})
	not address_allowed(address_verify, {a.public: object.remove(weak_with_served, ["served"])})
	not address_allowed(address_verify, {a.public: object.union(weak_with_served, {"served": "address_bound"})})
}

test_a_served_file_beside_a_weak_reverse_record_opens_no_exploit_off_the_web_lane if {
	not address_allowed(address_exploit, {a.public: weak_with_served})
	r := address_reasons(address_exploit, {a.public: weak_with_served})
	r[a.address_msg(a.public, "the owner's proof for \"203.0.113.10\" is unsigned, which opens recon and scan only; this call is exploit class")]
}
