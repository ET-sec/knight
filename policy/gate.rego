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
	now := time.parse_rfc3339_ns(input.now)
	not in_window(now)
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

approved if {
	input.approval.signed_by == data.scope.operator
	input.approval.run_id == input.run_id
	input.approval.target == input.target
}
