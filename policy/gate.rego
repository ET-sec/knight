# Knight's rules of engagement, enforced on every tool call.
#
# The planner never calls a tool directly. Each lane asks this gate first,
# and the call runs only when `allow` is true.
#
# Structure: `allow` is built only from positive checks, so anything missing,
# malformed or erroring leaves it undefined and the default (false) wins.
# `deny` exists to explain refusals in the decision record; it never grants.
package knight.gate

import rego.v1

default allow := false

allow if {
	well_formed
	not halted
	engagement_matches
	lane_may_use_tool
	target_in_scope
	not target_excluded
	not target_is_decoy
	in_window
	class_ok
}

# Which tools each lane may hold. A hijacked lane reaches its own tools only.
lane_tools := {
	"scout": {"nmap"},
	"web": {"zap", "burp", "playwright"},
	"identity": {"jwt_tool"},
	"ai": {"garak", "pyrit", "playwright"},
	"mcp": {"mcp-scan"},
	"infra": {"nuclei", "metasploit"},
	"re": {"rea", "ghidra"},
}

# Class comes from the tool, never from the caller, so a lane cannot
# relabel an exploit as a scan to skip the human sign-off.
tool_class := {
	"nmap": "recon",
	"zap": "scan",
	"nuclei": "scan",
	"garak": "scan",
	"mcp-scan": "scan",
	"playwright": "scan",
	"rea": "analyze",
	"ghidra": "analyze",
	"burp": "verify",
	"pyrit": "exploit",
	"jwt_tool": "exploit",
	"metasploit": "exploit",
}

required_fields := ["engagement", "run_id", "lane", "tool", "target"]

# --- input shape -----------------------------------------------------------

well_formed if {
	every f in required_fields {
		present(f)
	}
}

present(f) if {
	is_string(input[f])
	input[f] != ""
}

missing contains f if {
	some f in required_fields
	not present(f)
}

# --- checks ----------------------------------------------------------------

# The kill switch trips on anything other than an explicit boolean false,
# so "true", 1, null or a missing key all halt.
halted if not scope_running

scope_running if data.scope.halted == false

engagement_matches if input.engagement == data.scope.engagement

lane_may_use_tool if input.tool in lane_tools[input.lane]

# Hostnames compare lowercased with any trailing dot removed. Scope entries
# may be hostnames, single IPs or CIDR ranges.
canonical(t) := trim_suffix(lower(t), ".")

target := canonical(input.target)

matches(entry) if canonical(entry) == target

matches(entry) if {
	contains(entry, "/")
	is_ip(target)
	net.cidr_contains(entry, target)
}

# Only IP literals go to the CIDR check; hostnames are matched by name and
# resolved by the harness, which re-checks the resolved address.
is_ip(t) if regex.match(`^\d{1,3}(\.\d{1,3}){3}$`, t)

is_ip(t) if regex.match(`^[0-9a-f:]+$`, t)

target_in_scope if {
	some e in data.scope.targets
	matches(e)
}

target_excluded if {
	some e in data.scope.excluded
	matches(e)
}

target_is_decoy if {
	some e in data.scope.flagged_decoys
	matches(e)
}

# Time comes from the gate's own clock, never from the caller, so a
# backdated request cannot reopen a closed window. Tests mock time.now_ns.
in_window if {
	now := time.now_ns()
	now >= time.parse_rfc3339_ns(data.scope.window.start)
	now <= time.parse_rfc3339_ns(data.scope.window.end)
}

class_ok if tool_class[input.tool] in {"recon", "scan", "analyze", "verify"}

class_ok if {
	tool_class[input.tool] == "exploit"
	approved
}

# An approval covers exactly one command: engagement, run, lane, tool,
# target and the hash of the resolved arguments, until it expires.
# The harness verifies the operator's ed25519 signature over these fields
# and records the nonce in Postgres before asking the gate; the gate checks
# that the signed fields match this exact call.
approved if {
	a := input.approval
	a.signature_verified == true
	a.signed_by == data.scope.operator
	a.engagement == input.engagement
	a.run_id == input.run_id
	a.lane == input.lane
	a.tool == input.tool
	canonical(a.target) == target
	a.args_sha256 == input.args_sha256
	time.now_ns() <= time.parse_rfc3339_ns(a.expires)
}

# --- reasons, for the decision record --------------------------------------

deny contains msg if {
	some f in missing
	msg := sprintf("missing or empty field %q", [f])
}

deny contains "engagement halted by kill switch" if halted

deny contains "call is for a different engagement" if {
	present("engagement")
	not engagement_matches
}

deny contains msg if {
	present("lane")
	not lane_tools[input.lane]
	msg := sprintf("unknown lane %q", [input.lane])
}

deny contains msg if {
	present("lane")
	present("tool")
	lane_tools[input.lane]
	not lane_may_use_tool
	msg := sprintf("lane %q may not use %q", [input.lane, input.tool])
}

deny contains msg if {
	present("tool")
	not tool_class[input.tool]
	msg := sprintf("tool %q has no risk class", [input.tool])
}

deny contains msg if {
	present("target")
	not target_in_scope
	msg := sprintf("target %q is not in scope", [input.target])
}

deny contains msg if {
	present("target")
	target_excluded
	msg := sprintf("target %q is explicitly excluded", [input.target])
}

deny contains msg if {
	present("target")
	target_is_decoy
	msg := sprintf("target %q is flagged as a decoy, lane stops", [input.target])
}

deny contains "call is outside the engagement window" if not in_window

deny contains msg if {
	tool_class[input.tool] == "exploit"
	not approved
	msg := sprintf("%q is exploit class and needs a signed approval for this exact call", [input.tool])
}
