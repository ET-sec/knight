package knight.gate_isolation_test

# The isolation class: the harness hands the gate the class its
# profile names under `isolation`, and the gate refuses a class below the
# tool's catalog minimum, `isolation_min`. A call with no class reads as runc,
# and a tool with no minimum reads as runc. The profile and the catalog are
# Knight's own files, so the refusal is run-wide: no target caused it.

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

# A made-up catalog in which nmap needs gVisor, or names a class the gate does not know.
min_tools(m) := object.union(data.catalog.tools, {"nmap": object.union(data.catalog.tools.nmap, {"isolation_min": m})})

call(c) := object.union(g.recon, {"isolation": c})

A(i, m) if gate.allow with input as i with data.scope as g.scope with time.now_ns as g.noon with data.catalog.tools as min_tools(m)

D(i, m) := r if r := gate.deny with input as i with data.scope as g.scope with time.now_ns as g.noon with data.catalog.tools as min_tools(m)

W(i, m) if gate.run_wide with input as i with data.scope as g.scope with time.now_ns as g.noon with data.catalog.tools as min_tools(m)

isolation_reasons(r) := {x | some x in r; startswith(x, "isolation ")}

test_a_call_below_the_catalog_isolation_minimum_is_refused if {
	not A(call("runc"), "gvisor")
	D(call("runc"), "gvisor") == {"isolation runc is below nmap's catalog minimum gvisor"}
	not A(call("gvisor"), "vm")
	"isolation gvisor is below nmap's catalog minimum vm" in D(call("gvisor"), "vm")
}

test_a_call_at_or_above_the_minimum_is_allowed if {
	A(call("gvisor"), "gvisor")
	A(call("vm"), "gvisor")
	A(call("vm"), "vm")
	A(call("runc"), "runc")
	g.allowed(call("gvisor"))
	count(isolation_reasons(D(call("vm"), "gvisor"))) == 0
}

test_a_call_with_no_isolation_reads_as_runc if {
	g.allowed(g.recon)
	not A(g.recon, "gvisor")
	D(g.recon, "gvisor") == {"isolation runc is below nmap's catalog minimum gvisor"}

	# A tool the catalog does not list keeps its own reasons and stays the target's.
	unknown := object.union(g.recon, {"tool": "nosuch"})
	count(isolation_reasons(g.reasons(unknown))) == 0
	not W(unknown, "gvisor")
}

test_an_unknown_isolation_class_is_refused if {
	every c in ["kata", "", "RUNC", 1, null, ["runc"], {"class": "runc"}] {
		not g.allowed(call(c))
		count(isolation_reasons(g.reasons(call(c)))) == 1
	}
}

test_an_unknown_isolation_class_names_itself if {
	g.reasons(call("kata")) == {"isolation kata or its catalog minimum runc is not one of the classes runc, gvisor and vm"}
}

test_an_unknown_catalog_minimum_is_refused if {
	every m in ["kata", "", 2, null] {
		not A(call("vm"), m)
		not A(g.recon, m)
		count(isolation_reasons(D(g.recon, m))) == 1
	}
}

test_an_unknown_catalog_minimum_names_itself if {
	D(call("vm"), "kata") == {"isolation vm or its catalog minimum kata is not one of the classes runc, gvisor and vm"}
}

test_the_isolation_refusal_is_run_wide if {
	W(call("runc"), "gvisor")
	W(g.recon, "gvisor")
	W(call("kata"), "runc")
	W(call("vm"), "kata")
	not W(call("gvisor"), "gvisor")
	not W(g.recon, "runc")
}

# An OSINT call runs no container the class describes; it is judged on its own checks.
osint_tools(m) := object.union(data.catalog.tools, {"crtsh": object.union(data.catalog.tools.crtsh, {"isolation_min": m})})

osint_scope := object.union(g.scope, {"osint": {
	"subjects": {"domains": ["example.com"]},
	"sources": ["crtsh"],
	"third_party_lookups": "allowed",
	"personal_data": "redact",
	"keep_raw": false,
}})

ct := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "osint",
	"tool": "crtsh",
	"subject_kind": "domain",
	"subject": "example.com",
	"destination": "crt.sh",
	"egress_port": 443,
}

test_an_osint_call_needs_no_isolation if {
	gate.allow with input as ct with data.scope as osint_scope with time.now_ns as g.noon with data.catalog.tools as osint_tools("gvisor")
	below := gate.deny with input as ct with data.scope as osint_scope with time.now_ns as g.noon with data.catalog.tools as osint_tools("gvisor")
	count(isolation_reasons(below)) == 0
	r := gate.deny with input as ct with data.scope as osint_scope with time.now_ns as g.noon with data.catalog.tools as osint_tools("kata")
	count(isolation_reasons(r)) == 0
	not gate.run_wide with input as ct with data.scope as osint_scope with time.now_ns as g.noon with data.catalog.tools as osint_tools("kata")
}

# A class or minimum that is not a string is printed as Rego prints the value.
test_an_unknown_class_or_minimum_is_printed_as_it_is if {
	g.reasons(call(1)) == {"isolation 1 or its catalog minimum runc is not one of the classes runc, gvisor and vm"}
	g.reasons(call(null)) == {"isolation null or its catalog minimum runc is not one of the classes runc, gvisor and vm"}
	g.reasons(call(["runc"])) == {"isolation [\"runc\"] or its catalog minimum runc is not one of the classes runc, gvisor and vm"}
	D(call("vm"), 2) == {"isolation vm or its catalog minimum 2 is not one of the classes runc, gvisor and vm"}
	D(call("vm"), null) == {"isolation vm or its catalog minimum null is not one of the classes runc, gvisor and vm"}
}

# needs_signature shares every check but the approval with allow, the class among
# them, so a call below its tool's minimum is never offered for signing.
exploit_tools(m) := object.union(data.catalog.tools, {"metasploit": object.union(data.catalog.tools.metasploit, {"isolation_min": m})})

S(i, m) if gate.needs_signature with input as i with data.scope as g.scope with time.now_ns as g.noon with data.catalog.tools as exploit_tools(m)

test_a_call_below_the_minimum_is_never_offered_for_signing if {
	planned := object.union(g.exploit, {"planned": true})
	S(planned, "runc")
	not S(planned, "gvisor")
	not S(object.union(planned, {"isolation": "runc"}), "vm")
	not S(object.union(planned, {"isolation": "kata"}), "runc")
	S(object.union(planned, {"isolation": "gvisor"}), "gvisor")
	S(object.union(planned, {"isolation": "vm"}), "gvisor")
}
