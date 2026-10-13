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
	authorized
	not halted
	engagement_matches
	lane_may_use_tool
	single_host
	target_in_scope
	not target_excluded
	not target_is_decoy
	in_window
	class_ok
}

# --- catalog ---------------------------------------------------------------

# Lanes, risk class and status come from catalog/tools.yaml, the single
# source of truth for tools. A lane reaches only the tools listed for it.
tools := data.catalog.tools

known_lanes := {l | some t in tools; some l in t.lanes}

# Only current and deprecated tools can run. Proposed and retired tools are
# documented in the catalog and refused here.
runnable := {"current", "deprecated"}

tool_runnable if tools[input.tool].status in runnable

lane_may_use_tool if {
	input.lane in tools[input.tool].lanes
	tool_runnable
}

# Risk class comes from the catalog, never from the caller. A tool with
# profiles takes its class from the requested profile, so one tool can have a
# harmless mode and an exploit mode; an unknown profile has no class.
call_class := tools[input.tool].profiles[input.profile] if {
	tool_runnable
	tools[input.tool].profiles
}

call_class := tools[input.tool].class if {
	tool_runnable
	not tools[input.tool].profiles
}

free_classes := {"recon", "scan", "analyze", "verify"}

class_ok if call_class in free_classes

class_ok if {
	call_class == "exploit"
	approved
}

# Capture records traffic, so it needs approval and the target must be a
# segment the scope lists under `capture`.
class_ok if {
	call_class == "capture"
	approved
	some seg in data.scope.capture
	matches(seg)
}

# --- input shape -----------------------------------------------------------

required_fields := ["engagement", "run_id", "lane", "tool", "target"]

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

# --- authorization ---------------------------------------------------------

# The harness verifies the signature over the scope file and sets
# `signature_verified`; the gate refuses any scope it has not verified.
auth := data.scope.authorization

authorized if {
	auth.signature_verified == true
	auth.mode == "letter"
	nonempty(auth.letter_sha256)
}

authorized if {
	auth.signature_verified == true
	auth.mode == "internal"
	nonempty(auth.approver)
	nonempty(auth.ticket)
}

authorized if {
	auth.signature_verified == true
	auth.mode == "self_owned"
	nonempty(auth.owner_statement)
	every t in data.scope.targets {
		self_owned_target(t)
	}
}

nonempty(v) if {
	is_string(v)
	v != ""
}

# Self-owned scopes are limited to loopback, the bundled lab, and private
# ranges no larger than a /24 that each carry their own ownership statement.
self_owned_target(t) if canonical(t) == "localhost"

self_owned_target(t) if endswith(canonical(t), ".lab.test")

self_owned_target(t) if {
	is_ip(canonical(t))
	some loop in ["127.0.0.0/8", "::1/128"]
	net.cidr_contains(loop, canonical(t))
}

self_owned_target(t) if {
	some o in auth.owned
	canonical(o.range) == canonical(t)
	nonempty(o.statement)
	private_and_small(canonical(t))
}

private_ranges := ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]

private_and_small(r) if {
	net_of(r)
	some p in private_ranges
	net.cidr_contains(p, net_of(r))
	prefix_ok(r)
}

prefix_ok(r) if not contains(r, "/")

prefix_ok(r) if {
	is_ipv4(split(r, "/")[0])
	to_number(split(r, "/")[1]) >= 24
}

prefix_ok(r) if {
	is_ipv6(split(r, "/")[0])
	to_number(split(r, "/")[1]) >= 120
}

# --- target matching -------------------------------------------------------

# Hostnames compare lowercased with any trailing dot removed. IP addresses
# compare as networks, so the same address written two ways still matches.
canonical(t) := trim_suffix(lower(t), ".")

target := canonical(input.target)

is_ipv4(t) if regex.match(`^\d{1,3}(\.\d{1,3}){3}$`, t)

is_ipv6(t) if {
	contains(t, ":")
	regex.match(`^[0-9a-f:.]+$`, t)
}

is_ip(t) if is_ipv4(t)

is_ip(t) if is_ipv6(t)

hostname(t) if regex.match(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`, t)

# Every call names exactly one host. Ranges belong in the scope, never in a
# call, so a call cannot sweep past an exclusion or a decoy inside a range.
single_host if is_ip(target)

single_host if {
	not contains(target, "/")
	hostname(target)
}

net_of(e) := e if {
	contains(e, "/")
	is_ip(split(e, "/")[0])
}

net_of(e) := concat("", [e, "/32"]) if is_ipv4(e)

net_of(e) := concat("", [e, "/128"]) if is_ipv6(e)

matches(entry) if canonical(entry) == target

matches(entry) if {
	is_ip(target)
	net.cidr_contains(net_of(canonical(entry)), target)
}

target_in_scope if {
	some e in data.scope.targets
	matches(e)
}

target_excluded if {
	some e in data.scope.excluded
	matches_entry_or_address(e)
}

target_is_decoy if {
	some e in data.scope.flagged_decoys
	matches_entry_or_address(e)
}

# Excluded and decoy hostnames are resolved when the scope is signed, and
# their addresses are recorded under `resolved`. The gate refuses those
# addresses too, so an excluded host cannot be reached by its IP through an
# in-scope range.
matches_entry_or_address(e) if matches(e)

matches_entry_or_address(e) if {
	some addr in object.get(object.get(data.scope, "resolved", {}), canonical(e), [])
	matches(addr)
}

# --- state and time ----------------------------------------------------------

# The kill switch trips on anything other than an explicit boolean false,
# so "true", 1, null or a missing key all halt.
halted if not scope_running

scope_running if data.scope.halted == false

engagement_matches if input.engagement == data.scope.engagement

# Time comes from the gate's own clock, never from the caller, so a
# backdated request cannot reopen a closed window. Tests mock time.now_ns.
in_window if {
	now := time.now_ns()
	now >= time.parse_rfc3339_ns(data.scope.window.start)
	now <= time.parse_rfc3339_ns(data.scope.window.end)
}

# --- approvals ---------------------------------------------------------------

# A per-call approval covers exactly one command: engagement, run, lane,
# tool, profile, target and the hash of the resolved arguments, until it
# expires. The harness verifies the operator's ed25519 signature and records
# the nonce in Postgres before asking the gate.
approved if {
	a := input.approval
	a.signature_verified == true
	a.signed_by == data.scope.operator
	a.engagement == input.engagement
	a.run_id == input.run_id
	a.lane == input.lane
	a.tool == input.tool
	object.get(a, "profile", "") == object.get(input, "profile", "")
	canonical(a.target) == target
	a.args_sha256 == input.args_sha256
	time.now_ns() <= time.parse_rfc3339_ns(a.expires)
}

# A standing approval is written into the signed scope: this lane may run
# this tool profile against this target for the whole engagement.
approved if {
	some s in data.scope.standing_approvals
	s.lane == input.lane
	s.tool == input.tool
	object.get(s, "profile", "") == object.get(input, "profile", "")
	matches(s.target)
}

# --- reasons, for the decision record --------------------------------------

deny contains msg if {
	some f in missing
	msg := sprintf("missing or empty field %q", [f])
}

deny contains "scope is not authorized: unsigned, unknown mode, missing proof, or a self-owned target outside the allowed ranges" if not authorized

deny contains "engagement halted by kill switch" if halted

deny contains "call is for a different engagement" if {
	present("engagement")
	not engagement_matches
}

deny contains msg if {
	present("lane")
	not input.lane in known_lanes
	msg := sprintf("unknown lane %q", [input.lane])
}

deny contains msg if {
	present("lane")
	present("tool")
	input.lane in known_lanes
	not lane_may_use_tool
	msg := sprintf("lane %q may not use %q", [input.lane, input.tool])
}

deny contains msg if {
	present("tool")
	not call_class
	msg := sprintf("tool %q is unknown, not runnable, or has no class for profile %q", [input.tool, object.get(input, "profile", "")])
}

deny contains msg if {
	present("target")
	not single_host
	msg := sprintf("target %q is not a single host", [input.target])
}

deny contains msg if {
	present("target")
	single_host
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
	call_class == "exploit"
	not approved
	msg := sprintf("%q is exploit class and needs a signed approval for this exact call", [input.tool])
}

deny contains msg if {
	call_class == "capture"
	not class_ok
	msg := sprintf("%q captures traffic and needs an approval and a segment listed under capture", [input.tool])
}
