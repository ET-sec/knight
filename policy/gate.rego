# Knight's rules of engagement, enforced on every tool call.
#
# The planner never calls a tool directly. Each lane asks this gate first,
# and the call runs only when `allow` is true. Every refusal carries a
# reason so the decision record can say why a step did not happen.
package knight.gate

import rego.v1

default allow := false

allow if count(deny) == 0

# Which tools each lane may hold. A hijacked lane reaches its own tools only.
lane_tools := {
	"scout": {"nmap"},
	"web": {"zap", "burp"},
	"identity": {"jwt_tool"},
	"ai": {"garak", "pyrit"},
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
	"rea": "analyze",
	"ghidra": "analyze",
	"burp": "verify",
	"pyrit": "exploit",
	"jwt_tool": "exploit",
	"metasploit": "exploit",
}

deny contains "engagement halted by kill switch" if {
	data.scope.halted == true
}

deny contains msg if {
	not lane_tools[input.lane]
	msg := sprintf("unknown lane %q", [input.lane])
}

deny contains msg if {
	allowed := lane_tools[input.lane]
	not input.tool in allowed
	msg := sprintf("lane %q may not use %q", [input.lane, input.tool])
}

deny contains msg if {
	not input.target in data.scope.targets
	msg := sprintf("target %q is not in scope", [input.target])
}

deny contains msg if {
	input.target in data.scope.excluded
	msg := sprintf("target %q is explicitly excluded", [input.target])
}

deny contains msg if {
	input.target in data.scope.flagged_decoys
	msg := sprintf("target %q is flagged as a decoy, lane stops", [input.target])
}

deny contains "call is outside the engagement window" if {
	valid_now
	now := time.parse_rfc3339_ns(input.now)
	not in_window(now)
}

# Fail closed: a call without a parseable timestamp is refused. The harness
# stamps `now` itself; the model never supplies it.
deny contains "call has no valid timestamp" if {
	not valid_now
}

deny contains "call has no run id" if {
	not has_run_id
}

has_run_id if {
	is_string(input.run_id)
	input.run_id != ""
}

# Shape check first, so a malformed string is a denial, not an evaluation error.
valid_now if {
	is_string(input.now)
	regex.match(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`, input.now)
}

# Fail closed: a tool with no class is refused, so a new tool cannot skip
# the exploit sign-off by being left out of the table.
deny contains msg if {
	not tool_class[input.tool]
	msg := sprintf("tool %q has no risk class", [input.tool])
}

deny contains msg if {
	tool_class[input.tool] == "exploit"
	not approved
	msg := sprintf("%q is exploit class and needs operator sign-off for this run", [input.tool])
}

in_window(now) if {
	now >= time.parse_rfc3339_ns(data.scope.window.start)
	now <= time.parse_rfc3339_ns(data.scope.window.end)
}

# An approval covers exactly one command: run, lane, tool, target and the
# hash of the resolved arguments. It cannot be reused for another tool,
# module or target, and it expires.
approved if {
	a := input.approval
	a.signed_by == data.scope.operator
	a.run_id == input.run_id
	a.lane == input.lane
	a.tool == input.tool
	a.target == input.target
	a.args_sha256 == input.args_sha256
	valid_now
	is_string(a.expires)
	regex.match(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$`, a.expires)
	time.parse_rfc3339_ns(input.now) <= time.parse_rfc3339_ns(a.expires)
}
