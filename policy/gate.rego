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
	checks_but_approval
	class_ok
}

# An OSINT call names a subject the signed scope lists, never a target, and
# goes to a third-party source the catalog lists (decision 0018). Its checks
# are at the end of this file.
allow if {
	osint_call
	osint_checks
	osint_class_ok
}

# An artifact call reads one binary, firmware image or sample the signed scope
# lists, by its SHA-256, never a target, on knight-re with no network (milestone M7,
# decision 0020). Its checks are at the end of this file.
allow if {
	artifact_call
	artifact_checks
	artifact_class_ok
}

# A cloud-audit call names a cloud account, tenant or organization the signed scope lists, and reaches only the one
# host the scope lists for it. Its checks are at the end of this file.
allow if {
	cloud_call
	cloud_checks
	cloud_class_ok
}

# A cluster-audit call reads one recorded file of a Kubernetes cluster that the signed scope lists by its SHA-256, never a target,
# with no network and no credential. Its checks are at the end of this file.
allow if {
	cluster_call
	cluster_checks
	cluster_class_ok
}

# Every check but the risk class approval. Kept as one rule so `allow` and
# `needs_signature` can never disagree about what else a call must pass.
# An OSINT call never passes here, whatever target it carries, and neither
# does an artifact call.
checks_but_approval if {
	not osint_call
	not artifact_call
	not cloud_call
	not cluster_call
	universal_checks
	owner_proven
	address_owner_ok
	single_host
	scope_targets_ascii
	target_in_scope
	not target_excluded
	not target_is_decoy
	not target_translated
	address_ok
	port_ok
	ai_endpoint_ok
	mcp_server_ok
	caldera_server_ok
	api_definition_ok
	isolation_ok
	daemon_ok
	replay_active_net
	replay_active_source_ok
	ipv6_loopback_ok
	ipv6_space_ok
	carried_ok
	ipv6_targets_narrow
	letter_authority_ok
	family_ok
	technique_ok
	replay_ok
	replay_staging_ok
	not target_never_connect
	not address_never_connect
	environments_sound
	staging_ok
	callback_ok
	not listener_is_target
	metadata_reach_ok
	accounts_ok
	owner_ok
	emulate_host_ok
	emulate_technique_ok
	capture_read_ok
	module_family_ok
	disguised_ok
	sign_in_scheme_ok
	sign_in_named_ok
	sign_in_owner_ok
	sign_in_step_ok
	upgrade_session_ok
	seed_place_ok
	seed_member_ok
}

# A call that a valid signed approval alone would let through: every other
# check passes and only the approval is missing. `knight plan` reads this so
# exploit and capture work the operator has not signed yet can still be
# planned, then signed with `knight approve --plan`. It never allows anything.
needs_signature if {
	not allow

	# A signed approval names the scope's operator, so a scope with none can never be signed for.
	nonempty(data.scope.operator)
	checks_but_approval
	class_ok_if_signed
}

class_ok_if_signed if call_class in free_classes

class_ok_if_signed if call_class == "exploit"

class_ok_if_signed if {
	call_class == "capture"
	capture_ok
	capture_on_its_sensor
}

# --- catalog ---------------------------------------------------------------

# Lanes, risk class and status come from catalog/tools.yaml, the single
# source of truth for tools. A lane reaches only the tools listed for it.
tools := data.catalog.tools

known_lanes := {l | some t in tools; some l in t.lanes}

# Only current and deprecated tools can run. Proposed and retired tools are
# documented in the catalog and refused here.
runnable := {"current", "deprecated"}

tool_runnable if {
	tools[input.tool].status in runnable
	not profile_proposed
}

# A profile the catalog lists under its tool's proposed_profiles waits for its live test, as a proposed tool does: every
# call to it is refused, signed or not. The mark counts whenever it is not null, and one the gate cannot read as a list
# of profile names holds every profile of the tool, so a mark the gate cannot read refuses more, never less.
profile_proposed if input.profile in object.get(tools[input.tool], "proposed_profiles", [])

profile_proposed if {
	key := object.get(tools[input.tool], "proposed_profiles", null)
	key != null
	not browser_profiles_listed(key)
}

lane_may_use_tool if {
	input.lane in tools[input.tool].lanes
	tool_runnable
}

# Risk class comes from the catalog, never from the caller. A tool with
# profiles takes its class from the requested profile, so one tool can have a
# harmless mode and an exploit mode; an unknown profile has no class.
catalog_class := tools[input.tool].profiles[input.profile] if {
	tool_runnable
	tools[input.tool].profiles
}

catalog_class := tools[input.tool].class if {
	tool_runnable
	not tools[input.tool].profiles
	object.get(input, "profile", "") == ""
}

# A replay of exploit class work is exploit class itself (see replay_ok), so
# every rule that reads the class, the daemon rule among them, treats it so.
call_class := "exploit" if {
	catalog_class
	exploit_source_replay
}

call_class := catalog_class if not exploit_source_replay

# A profile the catalog lists under single_port reaches one port of the
# target. The harness reads that port from the profile's typed port input and
# hands it over as `egress_port`, the same value the egress guard opens; the
# gate refuses such a call without it, and refuses `egress_port` on any other
# call outside the osint lane, so a profile cannot claim one port and the
# harness open another. An osint call is judged on its own port (osint_port_ok).
one_port_profile if {
	tool_runnable
	input.profile in object.get(tools[input.tool], "single_port", [])
}

valid_port(p) if {
	is_number(p)
	p == round(p)
	p >= 1
	p <= 65535
}

port_ok if {
	not one_port_profile
	not "egress_port" in object.keys(input)
}

port_ok if {
	one_port_profile
	valid_port(input.egress_port)
}

# --- out-of-band application security testing (OAST) callback --------------

# A profile the catalog lists under `oast` plants Knight's own callback listener's
# address in the requests it sends, so the lab application can call back out of
# band; the scan never dials the listener. The membership is
# read from the tool's entry exactly as single_port is.
oast_profile if {
	tool_runnable
	input.profile in object.get(tools[input.tool], "oast", [])
}

# Knight records the running listener in harness-only input fields the harness
# sets from the started listener at call time. input.oast_listener is the listener
# address, input.oast_port the fixed port the listener binds, and
# input.oast_network the lab network it runs in, a CIDR Knight writes. These are
# harness-only (run.HARNESS_ONLY), so admission drops any value an operator or
# outside caller supplies, exactly as it drops resolved_address; the signed scope
# never names the listener, and a signed-scope read-back could never hold the
# runtime address, known only at lab-up. With no well-formed record there is no
# listener, so no callback can open.
oast_recorded if {
	is_string(input.oast_listener)
	is_ip(canonical(input.oast_listener))
	valid_port(input.oast_port)
	is_string(input.oast_network)
	net.cidr_is_valid(input.oast_network)
}

# The callback plants Knight's recorded listener and nothing else: the one
# recorded address, on the one recorded port, inside the recorded lab network,
# and never an excluded, decoy or never-connect address. The call's own target
# sits on that same network: a planted listener address means something only to
# a host that can reach the listener, and off that network it would name some
# other host of the target's own network, one Knight does not own and the scope
# does not list.
callback_is_listener if {
	oast_recorded
	c := canonical(input.callback_address)
	is_ip(c)
	c == canonical(input.oast_listener)
	input.callback_port == input.oast_port
	net.cidr_contains(input.oast_network, c)
	not address_excluded(c)
	not address_is_decoy(c)
	not never_connect_row(c)
	net.cidr_contains(input.oast_network, resolved_address)
}

# A scope target covers an address when it is that address, a range that holds
# it, or a name the scope's own resolved record points at it, as an exclusion
# covers one (address_excluded).
scope_target_covers(a) if {
	some e in data.scope.targets
	address_in_entry_or_resolved(e, a)
}

# The scope covers Knight's recorded listener: a scope that lists the lab
# network as a range covers it as surely as one that lists its address. Under
# such a scope a call that is not a callback call may take the listener as its
# target and carry a token to it, so no callback call runs in that engagement,
# no token is planted, and nothing can be confirmed by it.
# The refusal has fixed words of its own, so an operator whose scope
# lists the lab network whole is told why.
scope_covers_listener if {
	oast_recorded
	scope_target_covers(canonical(input.oast_listener))
}

# A call that opens no callback passes. A call that opens one passes only when
# its profile is listed under oast, the callback is Knight's own listener, and
# no scope target covers that listener.
callback_ok if not "callback_address" in object.keys(input)

callback_ok if {
	oast_profile
	callback_is_listener
	not scope_covers_listener
}

# The listener is Knight's own infrastructure, never a scan target, by its own
# rule: once Knight has recorded a listener, a call whose target or resolved
# address is that listener address is refused, whatever the scope lists.
listener_is_target if {
	oast_recorded
	target == canonical(input.oast_listener)
}

listener_is_target if {
	oast_recorded
	resolved_address == canonical(input.oast_listener)
}

# An ai lane call to a tool the catalog marks endpoint_bound reaches one model
# endpoint, and the signed scope lists each endpoint under ai_endpoints with
# its target, port, path and API shape. The harness names the endpoint in
# `ai_endpoint`: the id of the one entry whose target is the call's target,
# with a caller's value discarded (profile.py ai_endpoint). The call runs only
# when that id is listed for the call's target, alone, and, when the call
# carries egress_port, on that port, and when the entry's
# provider_risk_accepted is true: the client has accepted that probe traffic
# may trip its model provider's abuse monitoring. Targets are compared as
# written, as the harness compares them. Every other call, Playwright's ai
# calls included, carries no endpoint and is judged without this rule.
endpoint_bound_ai_call if {
	input.lane == "ai"
	tools[input.tool].endpoint_bound == true
}

default scope_ai_endpoints := []

scope_ai_endpoints := data.scope.ai_endpoints if is_array(data.scope.ai_endpoints)

endpoints_for_target := [e | some e in scope_ai_endpoints; e.target == input.target]

endpoints_named := [e | some e in scope_ai_endpoints; is_string(input.ai_endpoint); e.id == input.ai_endpoint]

endpoints_named_here := [e | some e in endpoints_named; e.target == input.target]

endpoints_fitting := [e | some e in endpoints_named_here; endpoint_port_ok(e)]

endpoints_accepted := [e | some e in endpoints_fitting; e.provider_risk_accepted == true]

endpoint_port_ok(_) if not "egress_port" in object.keys(input)

endpoint_port_ok(e) if e.port == input.egress_port

ai_endpoint_ok if {
	not endpoint_bound_ai_call
	obtain_ok
}

ai_endpoint_ok if {
	endpoint_bound_ai_call
	count(endpoints_for_target) == 1
	count(endpoints_accepted) > 0
	obtain_ok
}

# The second tier asks a model endpoint for a real secret the signed scope
# names by a label. A call names a label when its inputs hold the profile
# input obtain, which has no default; the gate reads it there, the value the
# profile is given, whatever it holds. Such a call runs only when the signed
# scope's obtain block holds the consent_sha256 of the client's written
# agreement, some secrets entry has the label, and every entry with it names
# the call's ai_endpoint, the endpoint the harness names from the signed
# scope. A call that names no label is judged without this rule. It is held
# within ai_endpoint_ok, which both kinds of call on the main path pass, and
# on the osint path in osint_checks.
default obtain_inputs := {}

obtain_inputs := input.inputs if is_object(input.inputs)

obtain_call if "obtain" in object.keys(obtain_inputs)

obtain_consented if {
	is_string(data.scope.obtain.consent_sha256)
	regex.match(`^[0-9a-f]{64}$`, data.scope.obtain.consent_sha256)
}

default obtain_secrets := []

obtain_secrets := data.scope.obtain.secrets if is_array(data.scope.obtain.secrets)

obtain_entries := [s | some s in obtain_secrets; s.label == obtain_inputs.obtain]

# The positive form: an entry counts as bound to the call only
# when its endpoint equals the call's ai_endpoint, so an entry with no
# endpoint, or one of another type, is never taken as bound; the gate does not
# lean on the schema to have refused it.
obtain_bound := [s | some s in obtain_entries; object.get(s, "endpoint", null) == input.ai_endpoint]

obtain_unbound := [s | some s in obtain_entries; not is_string(object.get(s, "endpoint", null))]

obtain_elsewhere := [s |
	some s in obtain_entries
	is_string(object.get(s, "endpoint", null))
	s.endpoint != input.ai_endpoint
]

obtain_ok if not obtain_call

obtain_ok if {
	obtain_call
	not confirm_call
	obtain_consented
	is_string(input.ai_endpoint)
	count(obtain_entries) > 0
	count(obtain_bound) == count(obtain_entries)
}

# A confirm call names a label by the confirm profile's own
# obtain input too, and sends the value sealed for that label to the one
# obtain.systems entry the label's secrets entry names. It carries no
# ai_endpoint, so it is held by a rule of its own: the consent hash, exactly
# one secrets entry with the label, an endpoint in that entry as every entry
# must name, and that entry's one system at the call's target and
# egress_port.
confirm_call if {
	obtain_call
	input.tool == "confirm"
}

default obtain_systems := []

obtain_systems := data.scope.obtain.systems if is_array(data.scope.obtain.systems)

confirm_systems := [y | some s in obtain_entries; some y in obtain_systems; y.id == s.system]

confirm_reaches_system if {
	count(obtain_entries) == 1
	count(confirm_systems) == 1
	confirm_systems[0].target == input.target
	confirm_systems[0].port == input.egress_port
}

obtain_ok if {
	confirm_call
	obtain_consented
	count(obtain_unbound) == 0
	confirm_reaches_system
}

# Every lane mcp call reaches one Model Context Protocol (MCP) server, and the
# signed scope lists each server under mcp_servers with its target, scheme,
# port, path and transport. The harness names the server in `mcp_server`: the
# id of the one entry whose target is the call's target and whose port is the
# call's egress_port, with a caller's value discarded (profile.py
# mcp_server). The call runs only when that id names exactly one entry for the
# call's target and egress_port, and that entry's transport is
# streamable_http, so no lane mcp call reaches a stdio server. The rule reads
# the lane alone to apply, no catalog key, so a tool added to the lane later
# is held to it too. Targets are compared as written, as the harness compares
# them. A call outside lane mcp is judged without this rule.
default scope_mcp_servers := []

scope_mcp_servers := data.scope.mcp_servers if is_array(data.scope.mcp_servers)

mcp_servers_here := [e | some e in scope_mcp_servers; e.target == input.target; e.port == input.egress_port]

mcp_servers_named := [e | some e in scope_mcp_servers; is_string(input.mcp_server); e.id == input.mcp_server]

mcp_servers_named_here := [e | some e in mcp_servers_named; e.target == input.target]

mcp_servers_fitting := [e | some e in mcp_servers_named_here; e.port == input.egress_port]

mcp_servers_streamable := [e | some e in mcp_servers_fitting; e.transport == "streamable_http"]

mcp_lane_call if input.lane == "mcp"

mcp_server_ok if not mcp_lane_call

mcp_server_ok if {
	mcp_lane_call
	count(mcp_servers_here) == 1
	count(mcp_servers_streamable) == 1
}

# A profile the catalog lists under module_families asks about one module of a
# framework that holds thousands, and what a module does is told by its family.
# The harness names the family in `module_family`, from the reviewed entry of
# the module the call names in containers/metasploit/allowlist.yaml, with a
# caller's value discarded (profile.module_family; run.HARNESS_ONLY). The call
# runs only when that family
# is on the profile's list, and no signature, standing entry or level replaces
# it. Any other call carries none.
module_check if {
	tool_runnable
	input.profile in object.keys(object.get(tools[input.tool], "module_families", {}))
}

module_family_ok if {
	not module_check
	not "module_family" in object.keys(input)
}

module_family_ok if {
	module_check
	input.module_family in tools[input.tool].module_families[input.profile]
}

# caldera-import, the emulate lane's analyze
# tool, reads one operation's results from a client's Apache Caldera server,
# and the signed scope lists each server under caldera_servers by id, target,
# port, the scheme https alone and the test account whose key it takes. The
# harness names the server in `caldera_server`: the id of the
# one entry whose target is the call's target and whose port is the call's
# egress_port, with a caller's value discarded (run.HARNESS_ONLY holds the
# field). The tool is current, with its import profile
# and its client. The call runs only when that id names exactly one entry for
# the call's target and egress_port, that entry is read over https, so the
# server's KEY header never crosses the network in clear, and the call names
# the entry's account, which no other entry names, so an account's key opens
# its one server alone: two servers on two ports of one host, or on two hosts
# a range account's target holds, never take one key.
# The rule holds every emulate call the emulation-host rule leaves out: the
# same two clauses, the call's lane and the tool's catalog lanes, with the
# class test turned, so every emulate call is held by exactly one of the two.
# Targets are compared as written, as the harness compares them
# (profile.caldera_server); a caldera_servers value that is not a list, or an
# entry that is not an object, lists nothing.
caldera_call if {
	input.lane == "emulate"
	call_class == "analyze"
}

caldera_call if {
	"emulate" in tools[input.tool].lanes
	call_class == "analyze"
}

default caldera_entries := []

caldera_entries := data.scope.caldera_servers if is_array(data.scope.caldera_servers)

caldera_servers_here := [e | some e in caldera_entries; e.target == input.target; e.port == input.egress_port]

caldera_servers_named := [e | some e in caldera_entries; is_string(input.caldera_server); e.id == input.caldera_server]

caldera_servers_named_here := [e | some e in caldera_servers_named; e.target == input.target]

caldera_servers_fitting := [e | some e in caldera_servers_named_here; e.port == input.egress_port]

caldera_servers_https := [e | some e in caldera_servers_fitting; e.scheme == "https"]

caldera_servers_keyed := [e | some e in caldera_entries; is_string(input.account); e.account == input.account]

caldera_server_ok if not caldera_call

caldera_server_ok if {
	caldera_call
	count(caldera_servers_here) == 1
	count(caldera_servers_https) == 1
	count(caldera_servers_keyed) == 1
	caldera_servers_https[0].account == input.account
}

# A web API scan (tool zap, profile api) reads one API definition
# the signed scope lists under api_definitions by its SHA-256, for one target,
# port and scheme, with the methods and values words the owner allows. The
# harness names the entry in `api_definition`: the id of the one entry that
# lists the call's pinned definition for its target, egress_port and scheme,
# with a caller's value discarded (profile.py api_fields), sets `api_methods`
# and `api_values` from the call's typed inputs, defaults applied, and sets
# `api_sha256` and `api_scheme` from its pin and scheme. The call runs only
# when that id names one entry for the call's target and egress_port whose pin
# and scheme are the call's, the entry lists both words, and a destructive
# scan, which sends DELETE, runs on a target the scope marks staging, by the
# same marker the staging-only tools read, and under their
# rule for the resolved record. Targets are
# compared as written, as the harness compares them. Any other call is judged
# without it.
default scope_api_definitions := []

scope_api_definitions := data.scope.api_definitions if is_array(data.scope.api_definitions)

api_scan_call if {
	input.tool == "zap"
	object.get(input, "profile", "") == "api"
}

api_definitions_named := [e | some e in scope_api_definitions; is_string(input.api_definition); e.id == input.api_definition]

api_definitions_placed := [e | some e in api_definitions_named; e.target == input.target; e.port == input.egress_port]

# The entry's pin and scheme are the call's too: the harness sets api_sha256 and
# api_scheme beside the id, so a harness fault that named an entry for another definition or scheme is refused here.
api_definitions_fitting := [e | some e in api_definitions_placed; e.sha256 == input.api_sha256; e.scheme == input.api_scheme]

api_words_sound if {
	object.get(input, "api_methods", null) in {"read", "write", "destructive"}
	object.get(input, "api_values", null) in {"fixed", "examples"}
}

api_entry_allows(e) if {
	is_array(e.methods)
	input.api_methods in e.methods
	is_array(e.values)
	input.api_values in e.values
}

api_staging_ok if input.api_methods != "destructive"

api_staging_ok if {
	input.api_methods == "destructive"
	target_in_scope
	count(unstaged_targets) == 0
	count(unstaged_address_targets) == 0
	count(unrecorded_targets) == 0
}

api_definition_ok if not api_scan_call

api_definition_ok if {
	api_scan_call
	api_words_sound
	count(api_definitions_placed) == 1
	count(api_definitions_fitting) == 1
	api_entry_allows(api_definitions_fitting[0])
	api_staging_ok
}

# The isolation class the call runs under: the harness reads it
# from the profile and hands it over as `isolation`, and a call with none runs
# under runc, Docker's default runtime. A tool's catalog entry may name the
# weakest class it may run under in `isolation_min`, and an entry with none,
# or a tool the catalog does not list, reads runc. A class or minimum the
# gate does not know is never ok. The profile and the catalog are Knight's own
# files, so a refusal here is run-wide.
isolation_rank := {"runc": 0, "gvisor": 1, "vm": 2}

call_isolation := object.get(input, "isolation", "runc")

default isolation_entry := {}

isolation_entry := tools[input.tool]

isolation_floor := object.get(isolation_entry, "isolation_min", "runc")

isolation_names_known if {
	call_isolation in object.keys(isolation_rank)
	isolation_floor in object.keys(isolation_rank)
}

isolation_ok if isolation_rank[call_isolation] >= isolation_rank[isolation_floor]

# The daemon the call runs on (decision 0020, as amended). The harness names it
# in `daemon`, one of lanes, knight-net and knight-re, or a capture call's own sensor: at the first ask the one
# the signed scope plans for the call's lane and class, read with no Docker
# command, and at the second the one the call's identity names by its socket.
# Web exploit class work, and every web call of an engagement whose scope names
# knight-net as its web_daemon, runs only on knight-net. So does identity exploit
# class work, and no other lane's
# work, nor identity work of another class, runs there. So does a profile the
# catalog marks as a browser, in every lane, whatever the scope's web_daemon
# says and whatever its class, so outside the web lane it runs on no daemon at
# all, identity exploit work included. A call that names no daemon reads
# "unnamed", which no rule wants, and only a daemon the call names can be one
# the gate does not know, so an OSINT ask, which names none, is judged as
# before. The scope, the catalog and the harness are Knight's own, so every
# refusal here is run-wide.
known_daemons := {"lanes", "knight-net", "knight-re"} | sensor_names

# A capture sensor the signed scope names (capture_sensors) is a daemon too, the one daemon a capture call on
# its segment runs on (decision 0007, as amended for that call alone). Its name joins the daemons the gate knows, or
# every capture call would be refused as on an unknown daemon. A built-in daemon's name, or
# "unnamed", which a call that names no daemon or sensor reads, is never a sensor's: signing refuses one
# (scope.py), and the gate leaves it out here as well.
capture_sensors := [s | some s in object.get(data.scope, "capture_sensors", []); is_object(s)]

reserved_daemon_names := {"lanes", "knight-net", "knight-re", "unnamed"}

sensor_names := {s.name | some s in capture_sensors; is_string(s.name); not s.name in reserved_daemon_names}

call_daemon := object.get(input, "daemon", "unnamed")

profile_text := object.get(input, "profile", "no profile")

daemon_known if not "daemon" in object.keys(input)

daemon_known if input.daemon in known_daemons

web_exploit if {
	input.lane == "web"
	call_class == "exploit"
}

scope_names_net if {
	input.lane == "web"
	object.get(data.scope, "web_daemon", "lanes") == "knight-net"
}

# Identity exploit work, jwt_tool's live profile among it, sends forged tokens to a
# web application and reads its replies, the exposure web exploit work moved to
# knight-net for. A rule of its own, never part of web_exploit:
# decision D9's signed-only rule reads web_exploit and stays web's.
identity_exploit if {
	input.lane == "identity"
	call_class == "exploit"
}

# A profile the catalog lists under its tool's browser_profiles drives a
# browser. scripts/check_repo.py fails a profile file that builds a browser
# image folder and is not listed there, so a new browser profile without the
# mark fails that check rather than running here as plain scan work.
browser_call if input.profile in object.get(tools[input.tool], "browser_profiles", [])

# The mark counts whenever it is not null, as staging_only does, and one the
# gate cannot read as a list of profile names makes every call to the tool a
# browser call, so a mark the gate cannot read refuses more, never less.
browser_call if {
	key := object.get(tools[input.tool], "browser_profiles", null)
	key != null
	not browser_profiles_listed(key)
}

browser_profiles_listed(key) if {
	is_array(key)
	every p in key {
		is_string(p)
	}
}

daemon_wanted := "knight-net" if web_exploit

daemon_wanted := "knight-net" if identity_exploit

daemon_wanted := "knight-net" if scope_names_net

daemon_wanted := "knight-net" if browser_call

# An artifact call runs on knight-re alone, and no other call runs there (decision 0020). daemon_wanted
# is a complete rule, so an artifact call
# that is a browser call too keeps knight-net's want alone and is refused
# there by net_refuses_lane, rather than the two wants making OPA fail the query.
daemon_wanted := "knight-re" if {
	artifact_call
	not browser_call
}

# A capture call runs on the sensor it names, when the scope names that sensor. One that names
# none, or a sensor the scope does not name, wants a daemon no call carries, so it is refused on every daemon, and
# the capture rules below name why. Neither rule holds where knight-net is wanted, so daemon_wanted keeps one value:
# a capture call is never exploit class, and the two guards cover a web lane capture call and a browser profile.
daemon_wanted := input.sensor_ref if {
	capture_call
	not artifact_call
	sensor_named
	not scope_names_net
	not browser_call
}

daemon_wanted := "no capture sensor the scope names" if {
	capture_call
	not artifact_call
	not sensor_named
	not scope_names_net
	not browser_call
}

# knight-net runs web work and identity exploit work, nothing else, and a
# browser call in the web lane alone: identity exploit work that drives a
# browser is refused there too, as everywhere.
net_refuses_lane if {
	call_daemon == "knight-net"
	input.lane != "web"
	not identity_exploit
}

net_refuses_lane if {
	call_daemon == "knight-net"
	input.lane != "web"
	browser_call
}

# Nothing but capture runs on a sensor's daemon. A sensor's call holds NET_RAW in its host's network
# namespace, so the gate keeps that daemon to the one kind of call that needs it, as net_refuses_lane keeps
# knight-net to web work.
sensor_off_capture if {
	call_daemon in sensor_names
	not capture_call
}

re_off_artifact if {
	call_daemon == "knight-re"
	not artifact_call
}

daemon_ok if {
	daemon_known
	not daemon_wanted
	not net_refuses_lane
	not re_off_artifact
	not sensor_off_capture
}

daemon_ok if {
	daemon_known
	call_daemon == daemon_wanted
	not net_refuses_lane
	not re_off_artifact
	not sensor_off_capture
}

# The non-proxied replay.active profile (a web active-scan finding's replay) runs on knight-net alone.
# It is not request-pinned to the per-call egress proxy replay.request uses, so knight-net's per-engagement isolation
# and daemon refusals confine it instead. The gate refuses it on any other daemon whatever its derived class,
# so a non-proxied replay never runs on the lanes daemon even when its replay_of source would not raise it to exploit.
default replay_active_net := true

replay_active_net := false if {
	input.tool == "replay"
	input.profile == "active"
	call_daemon != "knight-net"
}

# replay.active is the replay of a finding from ZAP's active scan, so its replay_of must name
# zap/active. The verifier never chooses replay.active for any other source, so a replay.active over a baseline or
# unnamed source is a hand-built call; the gate refuses it rather than run a non-proxied replay the harness would not
# plan. A positive check, since `allow` is built from positive checks alone; the deny below gives the reason.
default replay_active_source_ok := true

replay_active_source_ok := false if {
	input.tool == "replay"
	input.profile == "active"
	not replay_source_name in replay_active_sources
}

# The work replay.active replays: ZAP's active scan, and its API scan, whose GET findings carry an attack
# in the query as the active scan's do. A replay of either is exploit class work by the catalog's row.
replay_active_sources := {"zap/active", "zap/api"}

free_classes := {"recon", "scan", "analyze", "verify"}

# A replay resends a request another call's work observed, so its effective
# class is the higher of verify and that work's class (docs/research/06-build-review.md).
# The harness names that work in `replay_of`, from the finding the audit chain
# vouches for, and discards a caller's value. A replay may repeat recon, scan
# or exploit work. A replay of exploit work is exploit class and signed-only:
# it runs only with its own signed approval for that call. A replay of any
# other class, or one that names no work the catalog classes, is refused.
replay_ok if input.tool != "replay"

replay_ok if replay_source_class in {"recon", "scan", "exploit"}

exploit_source_replay if {
	input.tool == "replay"
	replay_source_class == "exploit"
}

replay_source_class := tools[input.replay_of.tool].profiles[input.replay_of.profile] if input.tool == "replay"

default replay_source_text := "no class in the catalog"

replay_source_text := replay_source_class

default replay_source_name := "unnamed work"

replay_source_name := sprintf("%s/%s", [input.replay_of.tool, input.replay_of.profile]) if {
	is_string(input.replay_of.tool)
	is_string(input.replay_of.profile)
}

deny contains msg if {
	not replay_ok
	msg := sprintf("a replay of %s (%s) is refused: only recon, scan and exploit work is replayed", [replay_source_name, replay_source_text])
}

# A send and a race resend a request that changes state (replay_methods state),
# and what they resend may come from ZAP's API scan. That scan's methods word
# says what it was allowed to send: a destructive one, which sends DELETE, runs
# only on a target the scope marks staging (api_staging_ok), and its finding
# must not be resent anywhere else. The harness puts the word in
# `replay_of.api_methods`, from the scan's own sealed record that the audit
# chain vouches for, and never from the call (run.replay_request). The call
# writes whatever its scan did, so the word is never `read`: a call that names
# the API scan, or that carries a word whichever scan it names, carries write
# or destructive, and any other word, or none, is refused. The mark is the one
# the scope signed now carries, whatever it said when the scan ran.
state_replay_profiles := {"send", "race"}

api_state_replay if {
	input.tool == "replay"
	input.profile in state_replay_profiles
	replay_source_name == "zap/api"
}

api_state_replay if {
	input.tool == "replay"
	input.profile in state_replay_profiles
	"api_methods" in object.keys(input.replay_of)
}

replay_scan_word := object.get(object.get(input, "replay_of", {}), "api_methods", null)

replay_word_sound if replay_scan_word in {"write", "destructive"}

replay_needs_staging if {
	api_state_replay
	replay_scan_word == "destructive"
}

replay_staging_ok if not api_state_replay

replay_staging_ok if {
	api_state_replay
	replay_word_sound
	not replay_needs_staging
}

replay_staging_ok if {
	replay_needs_staging
	target_in_scope
	count(unstaged_targets) == 0
	count(unstaged_address_targets) == 0
	count(unrecorded_targets) == 0
}

deny contains "a send or a race of what ZAP's API scan found needs the word write or destructive in replay_of, as the harness sets it from that scan's record" if {
	api_state_replay
	not replay_word_sound
}

# The refusals name the scope target that is not marked, as the scan's own do,
# and count toward the injection pause as those do.
deny contains msg if {
	replay_needs_staging
	target_in_scope
	some e in unstaged_targets
	msg := sprintf("a destructive API scan found this request, so it is resent only to a target the scope marks staging, and target %q matches scope target %q, which is not marked staging in the scope's environments", [input.target, e])
}

deny contains msg if {
	replay_needs_staging
	target_in_scope
	some e in unstaged_address_targets
	not e in unstaged_targets
	address_in(e, resolved_address)
	msg := sprintf("a destructive API scan found this request, so it is resent only to a target the scope marks staging, and resolved address %q of %q is in scope target %q, which is not marked staging in the scope's environments", [resolved_address, input.target, e])
}

deny contains msg if {
	replay_needs_staging
	target_in_scope
	some e in unstaged_address_targets
	not e in unstaged_targets
	not address_in(e, resolved_address)
	msg := sprintf("a destructive API scan found this request, so it is resent only to a target the scope marks staging, and resolved address %q of %q is in the scope's resolved record for scope target %q, which is not marked staging in the scope's environments, so one front end may serve both", [resolved_address, input.target, e])
}

deny contains msg if {
	replay_needs_staging
	target_in_scope
	some e in unrecorded_targets
	not e in unstaged_targets
	msg := sprintf("a destructive API scan found this request, so it is resent only to a target the scope marks staging, and scope target %q, which is not marked staging in the scope's environments, has no key in the scope's resolved record, so the gate cannot tell whether it shares the call's front end; list its addresses under resolved and sign the scope again", [e])
}

deny contains msg if {
	exploit_source_replay
	not signed
	msg := sprintf("a replay of %s is exploit class work and needs its own signed approval: knight approve --call for this replay; a standing approval never covers it", [replay_source_name])
}

gated_classes := {"exploit", "capture"}

# A free class call runs on its own unless it has a never-auto effect the
# scope does not allow; then it needs a signed approval like exploit work.
# A signed-only call of a free class runs on its signature alone, by class and
# not by case: a disguised
# profile the catalog classes recon, scan or verify is never let through
# unsigned. Any other free class call answers as before.
class_ok if {
	call_class in free_classes
	count(uncovered) == 0
	not signed_only
}

class_ok if {
	call_class in free_classes
	signed
}

class_ok if {
	call_class == "exploit"
	approved
}

# Capture records traffic, so it needs its own signed approval (signed_only) and the target must be in a
# segment the scope lists under `capture`, which the sensor the call names
# records and whose network owner consented, keeping no more of each packet
# than that consent covers.
class_ok if {
	call_class == "capture"
	approved
	capture_ok
	capture_on_its_sensor
}

# A capture runs on the daemon of the sensor it names, whatever else the call wants. daemon_wanted says so but where
# knight-net is wanted, and there a web lane capture on knight-net was allowed beside the reason that refuses it.
# It is asked here and not in capture_ok, whose own reason speaks of the consent alone.
capture_on_its_sensor if call_daemon == input.sensor_ref

capture_call if call_class == "capture"

# The sensor a capture call names (sensor_ref), and how much of each packet it keeps (keep): first_128_bytes, a
# snapshot length that holds short messages whole, logins among them, or full. A call that names
# no sensor names none the scope lists; one that names no keep word is read as keeping whole packets, which only a
# consent for full covers, so a missing word refuses more, never less.
call_sensor := object.get(input, "sensor_ref", "unnamed")

call_keep := object.get(input, "keep", "full")

sensor_named if {
	is_string(input.sensor_ref)
	input.sensor_ref in sensor_names
}

capture_consents := [c | some c in object.get(data.scope, "capture_consent", []); is_object(c)]

capture_segment_listed if {
	some seg in data.scope.capture
	matches(seg)
}

sensor_records(seg) if {
	some s in capture_sensors
	s.name == input.sensor_ref
	seg in s.segments
}

capture_sensor_found if {
	sensor_named
	some seg in data.scope.capture
	matches(seg)
	sensor_records(seg)
}

capture_consent_found if {
	sensor_named
	some seg in data.scope.capture
	matches(seg)
	sensor_records(seg)
	some c in capture_consents
	c.segment == seg
}

# A capture records its whole segment, and every other rule here judges the one address the call names. So some one entry
# of the scope's targets must hold all of the segment, or one proven host would open a recording of
# every network that crosses the interface. Two entries that hold it only together do not, since each has its own proof.
segment_inside(e, seg) if {
	ascii(e)
	ascii(seg)
	canonical(e) == canonical(seg)
}

segment_inside(e, seg) if {
	ascii(e)
	ascii(seg)
	net.cidr_contains(net_of(canonical(e)), net_of(canonical(seg)))
}

# And that one entry stands on its own proof, by the modes of owner_proven: the proof of one host inside a network says nothing of the
# network around it.
segment_held(seg) if {
	some e in data.scope.targets
	segment_inside(e, seg)
	entry_owned(e)
}

entry_owned(_) if auth.mode == "self_owned"

entry_owned(e) if {
	auth.mode == "internal"
	free_entry(e)
}

entry_owned(e) if {
	auth.mode in {"internal", "letter"}
	entry_proven(e)
}

capture_segment_targeted if {
	sensor_named
	some seg in data.scope.capture
	matches(seg)
	sensor_records(seg)
	some e in data.scope.targets
	segment_inside(e, seg)
}

capture_segment_held if {
	sensor_named
	some seg in data.scope.capture
	matches(seg)
	segment_held(seg)
	sensor_records(seg)
}

capture_ok if {
	sensor_named
	some seg in data.scope.capture
	matches(seg)
	segment_held(seg)
	sensor_records(seg)
	some c in capture_consents
	c.segment == seg
	keep_within(c)
}

# A capture lane call that reads a stored capture, as Zeek's does, records nothing new, but what it reads was taken on
# the network owner's consent. Once the scope no longer lists the target's segment under `capture`, or holds no consent
# for it, the call is refused, and no signature stands in for the consent. It reads no
# field a caller or the harness could leave out: every call of the lane but a capture is held to it.
reads_capture if {
	input.lane == "capture"
	call_class != "capture"
}

capture_read_ok if not reads_capture

capture_read_ok if {
	some seg in data.scope.capture
	matches(seg)
	some c in capture_consents
	c.segment == seg
}

# A consent with no keep word covers the first 128 bytes of each packet (D11's safe default); whole packets need a
# consent that says full.
keep_within(_) if call_keep == "first_128_bytes"

keep_within(c) if {
	call_keep == "full"
	object.get(c, "keep", "first_128_bytes") == "full"
}

# The ten checks every allow path needs, whatever it names: a well-formed call, under an authorized scope whose lists
# and knowledge base are sound and whose excluded and decoy names are all recorded, not halted, for this engagement, by a tool its lane may use, inside the window, under
# sound autonomy. checks_but_approval and osint_checks each read this one rule (and every later allow path's checks
# rule must too: tests/test_gate.py's test_every_allow_path_reads_universal_checks), so a check added here joins every
# allow path at once and none can be left out of one.
universal_checks if {
	well_formed
	authorized
	scope_lists_sound
	tripwires_recorded
	knowledge_sound
	not halted
	engagement_matches
	lane_may_use_tool
	in_window
	autonomy_sound
}

# --- input shape -----------------------------------------------------------

# An OSINT call names its subject in place of a target, an artifact call
# its artifact and a cluster-audit call its recorded file.
required_fields := ["engagement", "run_id", "lane", "tool", "subject_kind", "subject"] if {
	osint_call
} else := ["engagement", "run_id", "lane", "tool", "subject_kind", "artifact"] if {
	artifact_call
} else := ["engagement", "run_id", "lane", "tool", "subject_kind", "subject", "target"] if {
	cloud_call
} else := ["engagement", "run_id", "lane", "tool", "subject_kind", "cluster_file"] if {
	cluster_call
} else := ["engagement", "run_id", "lane", "tool", "target"]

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
auth := a if {
	a := data.scope.authorization
	is_object(a)
} else := {}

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
	trim_space(v) != ""
}

# In letter mode the target's owner must have agreed to this exact scope
# (decision 0014). The harness checks the owner's DNS record, a file on the
# host or, for an address, the operator's attestation, and writes the result
# under `authorization.domain_proofs`, keyed by the scope entry. A value the
# scope file held is discarded first, as with `signature_verified`, so only
# the harness can vouch for a proof. A proof holds when Knight verified it
# (`verified`), for an entry the target falls under. A person's attestation
# (`attested`) holds only for an entry inside a private, loopback, link local
# or carrier shared range, which no registry holds and the internet does not
# route; a registry match on a public range is supporting evidence and never
# proves it (OQ2). A proof that holds opens the call's class only when its
# strength does (proof_class_ok, below).
#
# internal mode reaches the private ranges and the administrator's list
# (free_ranges, below) with no proof (decision 0030, OQ4). An address target
# outside them needs a proof for an entry that covers it, as in letter mode.
# A name is judged at the address it resolves to (address_owner_ok), so the
# first ask, by name alone, passes here.
owner_proven if auth.mode == "self_owned"

owner_proven if {
	auth.mode == "internal"
	not is_ip(target)
}

owner_proven if {
	auth.mode == "internal"
	some e in data.scope.targets
	matches(e)
	free_entry(e)
}

owner_proven if {
	auth.mode == "internal"
	some e in data.scope.targets
	matches(e)
	entry_proven(e)
}

owner_proven if {
	auth.mode == "letter"
	some e in data.scope.targets
	matches(e)
	entry_proven(e)
}

entry_proven(e) if {
	p := proof_for(e)
	proof_holds_for(e, p)
	proof_class_ok(p)
}

proof_holds_for(_, p) if p.verified == true

proof_holds_for(e, p) if {
	p.attested == true
	attest_only_entry(e)
}

# The ranges an attestation may prove on the operator's word alone, in the
# order of authorize.ATTEST_ONLY; tests/test_authorize.py holds the two equal.
attest_only_ranges := ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7"]

# The harness writes a strength beside each proof that holds, and the gate
# opens classes by it (decision 0030, 07 AUTHZ-05). A zone validated from the
# root with no SHA-1 signature on the chain, a proof tied to the address and a
# private range's attestation open every class. A zone signed with SHA-1, an
# unsigned zone and the file on one host open recon and scan only. A proof
# with no strength, from an old harness or a direct OPA caller, reads as the
# weakest, and a strength the gate does not know opens nothing. The lists
# equal authorize.STRONG, WEAK and WEAK_CLASSES (tests/test_authorize.py).
strong_proofs := ["validated", "address_bound", "attested_private"]

weak_proofs := ["validated_legacy", "unsigned", "well_known"]

weak_classes := ["recon", "scan"]

proof_class_ok(p) if p.strength in strong_proofs

proof_class_ok(p) if {
	p.strength in weak_proofs
	call_class in weak_classes
}

proof_class_ok(p) if {
	not "strength" in object.keys(p)
	call_class in weak_classes
}

attest_only_entry(e) if {
	n := net_of(canonical(e))
	some r in attest_only_ranges
	net.cidr_contains(r, n)
}

attest_only_address(a) if {
	is_ip(a)
	some r in attest_only_ranges
	net.cidr_contains(r, a)
}

proof_for(e) := p if {
	proofs := object.get(auth, "domain_proofs", {})
	is_object(proofs)
	p := proofs[canonical(e)]
	is_object(p)
}

# A name's owner can point it at any address, someone else's included, so
# in letter mode the address a call will reach needs its owner's proof too.
# The harness writes it under `authorization.address_proofs`, keyed by the
# address. A private, loopback, link local or carrier shared address stands
# on an attested range. Any other address needs a proof Knight verified and
# bound to it: `bound` "address" (a record in the address's reverse zone)
# opens any call to it, and `bound` "host" (the scope's record served from the
# address for one name) opens only a web call that names that host to the
# one port the file was served on, since other tenants can share the address. A call asked about by name
# alone, before resolution, has no address yet; the harness always asks again
# with it before the tool starts. A proof that holds opens the call's class
# only when its strength does, as for a scope entry.
#
# In internal mode an address inside the free ranges needs nothing. Any other
# address needs the proof letter mode needs, and a name that resolved to it
# needs its own proof too: a name's owner can point it anywhere.
address_owner_ok if auth.mode == "self_owned"

address_owner_ok if not "resolved_address" in object.keys(input)

address_owner_ok if {
	auth.mode == "letter"
	some p in resolved_proofs
	address_proof_holds(p)
	proof_class_ok(p)
}

address_owner_ok if {
	auth.mode == "internal"
	free_address(resolved_address)
}

address_owner_ok if {
	auth.mode == "internal"
	some p in resolved_proofs
	address_proof_holds(p)
	proof_class_ok(p)
	internal_name_proven
}

internal_name_proven if is_ip(target)

internal_name_proven if {
	some e in data.scope.targets
	matches(e)
	entry_proven(e)
}

address_proof_holds(p) if {
	attest_only_address(resolved_address)
	p.attested == true
}

address_proof_holds(p) if {
	p.verified == true
	address_scope_ok(p)
}

address_scope_ok(p) if p.bound == "address"

address_scope_ok(p) if {
	p.bound == "host"
	input.lane == "web"
	one_port_profile
	not is_ip(target)
	is_string(p.host)
	canonical(p.host) == target
	input.egress_port == p.port
}

# The resolved address's proof, and the file served from it for the host when
# the harness wrote that beside a reverse zone proof too weak to open every
# class (`served`); a call passes on whichever opens it.
resolved_proofs contains p if p := address_proof(resolved_address)

resolved_proofs contains p if {
	p := address_proof(resolved_address).served
	is_object(p)
}

address_proof(a) := p if {
	proofs := object.get(auth, "address_proofs", {})
	is_object(proofs)
	p := proofs[a]
	is_object(p)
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

# --- the ranges internal mode reaches with no proof (decision 0030, OQ4) -----

# The private ranges, and the ranges the administrator lists under
# `[internal] ranges` in the root owned administrator's file. The harness
# reads that file, records the list in the audit chain whenever it changes and
# writes it under `authorization.admin_ranges`; a value the scope file held is
# discarded first. An entry counts only when it is written as address/prefix
# and clear of the never-connect list and loopback: an IPv4 range a /22 or
# smaller, or an IPv6 range a /48 or smaller in its one RFC 5952 spelling, with
# no host bits, inside global unicast space (2000::/3) or unique local space
# (fc00::/7). Anything else counts for nothing, so a bad entry can only take
# calls away. src/knight/ranges.py reads the file by the same rules and
# refuses it whole instead.
admin_ranges := [r |
	listed := object.get(auth, "admin_ranges", [])
	is_array(listed)
	some r in listed
	admin_range_ok(r)
]

# The widest range the administrator may list, ranges.ADMIN_MIN_PREFIX and
# ADMIN_MIN_PREFIX_V6 in the harness; config/facts.yaml checks that they agree.
admin_min_prefix := 22

admin_min_prefix_v6 := 48

admin_range_ok(r) if {
	is_string(r)
	parts := split(r, "/")
	count(parts) == 2
	is_ipv4(parts[0])
	regex.match(`^[1-9][0-9]?$`, parts[1])
	to_number(parts[1]) >= admin_min_prefix
	to_number(parts[1]) <= 32
	net.cidr_is_valid(r)
	not near_never_connect(r)
}

# cidr_merge writes a range in its RFC 5952 spelling with its host bits
# cleared, so a range it leaves unchanged has neither another spelling nor
# host bits.
admin_range_ok(r) if {
	is_string(r)
	parts := split(r, "/")
	count(parts) == 2
	is_ipv6(parts[0])
	regex.match(`^[1-9][0-9]{1,2}$`, parts[1])
	to_number(parts[1]) >= admin_min_prefix_v6
	net.cidr_merge([r]) == {r}
	some space in ["2000::/3", "fc00::/7"]
	net.cidr_contains(space, r)
	not near_never_connect(r)
}

near_never_connect(r) if {
	some n in never_connect_ranges
	net.cidr_intersects(n, r)
}

near_never_connect(r) if net.cidr_intersects("127.0.0.0/8", r)

free_ranges := array.concat(private_ranges, admin_ranges)

# A scope entry wholly inside a free range.
free_entry(e) if {
	n := net_of(canonical(e))
	some r in free_ranges
	net.cidr_contains(r, n)
}

free_address(a) if {
	is_ip(a)
	some r in free_ranges
	net.cidr_contains(r, a)
	not never_connect_row(a)
}

# The addresses no target can be in any mode, an administrator's range
# included: the harness's addresses.NEVER_V4 and NEVER_V6 without loopback, in
# their order (tests/test_ranges.py holds the two equal). The run loop refuses
# a loopback target off the lab itself, and a self_owned scope reaches
# loopback. The IPv6 cloud metadata rows sit inside fc00::/7, so free_address
# must exclude them as it does the IPv4 rows. A literal target in one is the
# target's doing, so its refusal counts toward the injection pause. The rows
# never overlap, so an address sits in at most one.
never_connect_ranges := [
	"0.0.0.0/8",
	"169.254.0.0/16",
	"224.0.0.0/3",
	"100.100.100.200/32",
	"168.63.129.16/32", # gitleaks:allow
	"192.168.65.0/24",
	"192.31.196.0/24",
	"192.175.48.0/24",
	"192.88.99.0/24",
	"::/128",
	"fe80::/10",
	"fec0::/10",
	"ff00::/8",
	"fd00:ec2::/32",
	"fd20:ce::254/128",
	"fd00:c1::a9fe:a9fe/128",
	"fd00:a9fe:a9fe::1/128",
	"fd00:42::42/128",
	"2620:4f:8000::/48",
	"2001:4:112::/48",
]

# The rows of never_connect_ranges of kind link-local and cloud metadata, the
# only ones an IPv4 address that an IPv6 address may carry meets as well
# (carried_never). The low 32 bits of every IPv6 address are a possible
# member, so 0.0.0.0/8 would refuse every low interface identifier and
# 224.0.0.0/3 one random identifier in eight, while a metadata service reached
# through a client's NAT64 prefix is worth a rare false refusal.
possible_never_rows := {
	"169.254.0.0/16",
	"100.100.100.200/32",
	"168.63.129.16/32", # gitleaks:allow
}

never_connect_row(a) := r if {
	is_ip(a)
	some r in never_connect_ranges
	net.cidr_contains(r, a)
}

# The rows that hold on macOS alone, the harness's mac_ranges.MAC_NEVER_V4 in its
# order (tests/test_ranges.py holds the two equal).
# On a Mac every lanes daemon is a Linux VM, and Colima's is Lima's, whose
# user-mode network maps 192.168.5.2 to the Mac's own loopback. On Linux
# 192.168.5.0/24 is a common office network, which no row cuts. The platform is
# input.host_platform, which gate.ask writes from the harness's own
# sys.platform on every call, after the caller's fields, so no caller sets or
# clears it; an input with no such field reads as no Mac. These rows sit apart
# from never_connect_ranges, so an administrator's range is judged the same on
# every platform; they meet no other row, so an address sits in at most one.
mac_never_connect_ranges := ["192.168.5.0/24"]

never_connect_row(a) := r if {
	input.host_platform == "darwin"
	is_ip(a)
	some r in mac_never_connect_ranges
	net.cidr_contains(r, a)
}

target_never_connect if never_connect_row(target)

address_never_connect if never_connect_row(resolved_address)

# The cloud metadata rows, named once: the IPv4 possible-never rows and the five
# IPv6 cloud-metadata rows of never_connect_ranges (AWS, Oracle, Scaleway and
# the two Akamai/Google forms). The AS112 rows and the link-local rows are not
# metadata. gate_metadata_test holds every member inside possible_never_rows or
# never_connect_ranges, and the AS112 and link-local rows out of this set.
metadata_rows := possible_never_rows | {
	"fd00:ec2::/32",
	"fd20:ce::254/128",
	"fd00:c1::a9fe:a9fe/128",
	"fd00:a9fe:a9fe::1/128",
	"fd00:42::42/128",
}

# A follow-up names the cloud metadata address its evidence shows a request
# reached in input.metadata_reach, a harness-only field (run.HARNESS_ONLY, so
# admission drops any value an outside caller sends). The field is present when
# the input carries the key at all.
metadata_reach_present if "metadata_reach" in object.keys(input)

# The reach is a metadata address when it canonicalizes to an address literal
# inside one of the metadata rows, in either family.
metadata_reach_address if {
	c := canonical(input.metadata_reach)
	is_ip(c)
	some r in metadata_rows
	net.cidr_contains(r, c)
}

# A call that carries no metadata_reach passes. A call that carries one passes
# only when it is a cloud metadata address; a reach that is anything else, an
# address outside the metadata rows, a non-address string or a malformed value,
# is refused outright, since the field is harness-only and never a free pass.
metadata_reach_ok if not metadata_reach_present

metadata_reach_ok if {
	metadata_reach_present
	metadata_reach_address
}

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

# An address counts as one only when it also parses as a network. The
# patterns alone let through text such as "172.30.0.5.:22", and every network
# function then fails quietly on it, which skipped the exclusion and decoy
# checks for a resolved address (decision 0016).
is_ipv4(t) if {
	regex.match(`^\d{1,3}(\.\d{1,3}){3}$`, t)
	net.cidr_is_valid(concat("", [t, "/32"]))
}

is_ipv6(t) if {
	contains(t, ":")
	regex.match(`^[0-9a-f:.]+$`, t)
	net.cidr_is_valid(concat("", [t, "/128"]))
}

is_ip(t) if is_ipv4(t)

is_ip(t) if is_ipv6(t)

hostname(t) if regex.match(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`, t)

# Targets are ASCII. lower() maps some non-ASCII letters to ASCII ones (the
# dotted capital I becomes i), so without this rule a look-alike name such as
# ju\u0130ce-shop.lab.test would match juice-shop.lab.test in scope while DNS
# resolves its internationalized form, a different host. An internationalized
# name is written in its xn-- form.
ascii(t) if regex.match(`^[\x00-\x7F]*$`, t)

# Every call names exactly one host. Ranges belong in the scope, never in a
# call, so a call cannot sweep past an exclusion or a decoy inside a range.
single_host if {
	ascii(input.target)
	is_ip(target)
}

single_host if {
	ascii(input.target)
	not contains(target, "/")
	hostname(target)
}

net_of(e) := e if {
	contains(e, "/")
	is_ip(split(e, "/")[0])
}

net_of(e) := concat("", [e, "/32"]) if is_ipv4(e)

net_of(e) := concat("", [e, "/128"]) if is_ipv6(e)

matches(entry) if {
	ascii(entry)
	canonical(entry) == target
}

matches(entry) if {
	ascii(entry)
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

# The operator lists every A and AAAA address of each excluded and decoy
# name under `resolved` before signing; nothing in Knight writes it yet. The
# gate refuses those addresses too, so an excluded host cannot be reached by
# its IP through an in-scope range.
matches_entry_or_address(e) if matches(e)

matches_entry_or_address(e) if {
	some name, addrs in object.get(data.scope, "resolved", {})
	canonical(name) == canonical(e)
	some addr in addrs
	matches(addr)
}

# Exclusions, decoys and resolved addresses can only take calls away, so a
# missing list or an entry the gate cannot parse refuses the whole scope
# instead of silently widening it.
valid_entry(e) if {
	ascii(e)
	c := canonical(e)
	hostname(c)
	not regex.match(`^[0-9.]+$`, c)
}

valid_entry(e) if {
	ascii(e)
	c := canonical(e)
	is_ip(split(c, "/")[0])
	net.cidr_is_valid(net_of(c))
}

scope_lists_sound if {
	is_array(data.scope.excluded)
	is_array(data.scope.flagged_decoys)
	every e in array.concat(data.scope.excluded, data.scope.flagged_decoys) {
		valid_entry(e)
	}
	resolved := object.get(data.scope, "resolved", {})
	is_object(resolved)
	every _, addrs in resolved {
		is_array(addrs)
		every a in addrs {
			valid_entry(a)
			is_ip(split(canonical(a), "/")[0])
		}
	}
}

# The excluded and decoy names the scope's resolved record holds no key for,
# addresses and ranges aside, which are judged by their own value. The gate
# looks no name up, so such a host would stay reachable by its address, through
# an in-scope range or through another name. Every call is refused until the
# record has a key for each. A key with no address is the operator's signed
# word that the name has none, as for unrecorded_targets.
unrecorded_tripwires contains e if {
	some e in array.concat(data.scope.excluded, data.scope.flagged_decoys)
	valid_entry(e)
	not net_entry(e)
	not resolved_key(e)
}

tripwires_recorded if count(unrecorded_tripwires) == 0

# --- resolved address --------------------------------------------------------

# The harness resolves a hostname target itself, asks again with the address
# it will connect to as `resolved_address`, and hands the tool that address,
# never the name. The address must not be excluded or a decoy, and a
# self_owned scope reaches only loopback and private addresses, so a lab name
# that resolves to a public host is refused. A call without the field is
# judged on its target alone; the harness always sends it.
address_ok if not "resolved_address" in object.keys(input)

address_ok if {
	a := resolved_address
	not translated(a)
	not address_excluded(a)
	not address_is_decoy(a)
	self_owned_address_ok(a)
	not uncovered_special_row(a)
}

# A name off the lab whose answer is a private or special-use IPv4 address is
# refused in internal and letter mode unless an IP address or range under the
# scope's targets lies inside that block and covers the answer, as the screen
# before the claim refuses it (authorize.screen, step 5). A record pointing a
# public name at the operator's own network is how a poisoned or rebinding
# answer reaches it. The IPv4 rows of special_ranges never nest, so an answer
# sits in at most one, and the IPv6 rows never nest either. An IPv6 answer in
# no row and outside global unicast space reads as the reserved block around it
# (::/3, 4000::/2 or 8000::/1), so a scope range inside that block covers it.
# A self_owned scope has its own rule above, and a lab name or an address
# target is not screened.
uncovered_special_row(a) := r if {
	t := target
	not is_ip(t)
	not endswith(t, ".lab.test")
	auth.mode in {"internal", "letter"}
	some r in special_ranges
	contains(r, ".")
	net.cidr_contains(r, a)
	not special_row_covered(r, a)
}

uncovered_special_row(a) := r if {
	v6_address(a)
	screened_name
	r := special_row_v6(a)
	not special_row_covered(r, a)
}

screened_name if {
	not is_ip(target)
	not endswith(target, ".lab.test")
	auth.mode in {"internal", "letter"}
}

special_row_v6(a) := r if {
	some r in special_ranges
	contains(r, ":")
	net.cidr_contains(r, a)
} else := r if {
	some r in ["::/3", "4000::/2", "8000::/1"]
	net.cidr_contains(r, a)
}

special_row_covered(r, a) if {
	some e in data.scope.targets
	n := net_of(canonical(e))
	net.cidr_contains(r, n)
	net.cidr_contains(n, a)
}

resolved_address := a if {
	is_string(input.resolved_address)
	a := canonical(input.resolved_address)
	is_ip(a)
}

address_in(entry, a) if canonical(entry) == a

address_in(entry, a) if net.cidr_contains(net_of(canonical(entry)), a)

address_in_entry_or_resolved(e, a) if address_in(e, a)

address_in_entry_or_resolved(e, a) if {
	some name, addrs in object.get(data.scope, "resolved", {})
	canonical(name) == canonical(e)
	some x in addrs
	address_in(x, a)
}

address_excluded(a) if {
	some e in data.scope.excluded
	address_in_entry_or_resolved(e, a)
}

address_is_decoy(a) if {
	some e in data.scope.flagged_decoys
	address_in_entry_or_resolved(e, a)
}

# An IPv6 address that carries an IPv4 address inside it (NAT64, the local
# NAT64 prefix, 6to4, Teredo and the old IPv4-compatible form) reaches a host
# the exclusion, decoy and scope checks would only recognise by that IPv4
# address. Folding each form back to its IPv4 address would need bit work the
# policy language lacks (6to4 and Teredo hide it mid-address, Teredo also
# inverted), so such an address is refused in every mode, as a target and as
# a resolved address; the operator scopes the IPv4 address itself. IPv4-mapped
# addresses (::ffff:0:0/96) are not here: the network functions already read
# them as their IPv4 address.
translated_ranges := ["64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::/96"]

translated(a) if {
	is_ipv6(a)
	some r in translated_ranges
	net.cidr_contains(r, a)
	not net.cidr_contains("::/127", a)
}

target_translated if translated(target)

self_owned_address_ok(_) if auth.mode != "self_owned"

self_owned_address_ok(a) if {
	auth.mode == "self_owned"
	some r in array.concat(private_ranges, ["127.0.0.0/8", "::1/128"])
	net.cidr_contains(r, a)
}

# --- knowledge level ---------------------------------------------------------

# How much the tester is given: black_box (targets only), gray_box or
# white_box. The field is optional. When present it must be well formed, and
# a black_box scope may not also hand Knight provided material or test
# accounts, so a scope cannot claim one level and run another.
knowledge_levels := {"black_box", "gray_box", "white_box"}

knowledge_provided := {"accounts", "source_code", "architecture_docs", "network_map", "prior_reports"}

knowledge_sound if not "knowledge" in object.keys(data.scope)

knowledge_sound if {
	k := data.scope.knowledge
	k.level in knowledge_levels
	provided := object.get(k, "provided", [])
	is_array(provided)
	every p in provided {
		p in knowledge_provided
	}
	not black_box_with_material(k, provided)
}

black_box_with_material(k, provided) if {
	k.level == "black_box"
	count(provided) > 0
}

black_box_with_material(k, _) if {
	k.level == "black_box"
	count(object.get(data.scope, "accounts", [])) > 0
}

# A cloud subject is read with a test account's credential, so a black_box scope lists none either.
black_box_with_material(k, _) if {
	k.level == "black_box"
	count(object.get(data.scope, "cloud_subjects", [])) > 0
}

# --- state and time ----------------------------------------------------------

# The kill switch trips on anything other than an explicit boolean false,
# so "true", 1, null or a missing key all halt.
halted if not scope_running

scope_running if data.scope.halted == false

engagement_matches if input.engagement == data.scope.engagement

# A time the scope bounds work by, in the one form every reader of it takes: RFC 3339, its offset at most 23 hours and 59
# minutes. OPA's own reader takes an offset of 24 hours or of 60 minutes too, and what reads the window after this gate
# does not (src/knight/scope.py time_problem), so a window written so would let a call through and cap nothing.
time_form(t) if {
	is_string(t)
	regex.match(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`, t)
}

window_unread if {
	some k in {"start", "end"}
	is_string(data.scope.window[k])
	time.parse_rfc3339_ns(data.scope.window[k])
	not time_form(data.scope.window[k])
}

# Time comes from the gate's own clock, never from the caller, so a
# backdated request cannot reopen a closed window. Tests mock time.now_ns.
in_window if {
	time_form(data.scope.window.start)
	time_form(data.scope.window.end)
	now := time.now_ns()
	now >= time.parse_rfc3339_ns(data.scope.window.start)
	now <= time.parse_rfc3339_ns(data.scope.window.end)
}

# --- approvals ---------------------------------------------------------------

# A per-call approval covers exactly one command: engagement, run, lane,
# tool, profile, target (and for a cloud-audit call its subject and the
# account its subject's row names), the argument hash (the argv with every slot
# filled except the resolved address, so it is known before resolution)
# and the exec hash the harness sets (the profile file, catalog entry,
# images, isolation, network mode and limits), until it expires. The
# harness verifies the operator's ed25519 signature and spends the nonce
# before the tool starts. An approval from a signed plan batch
# reaches the gate in this same form: the harness expands the batch into one
# approval per call, each with its own nonce.
signed if {
	a := input.approval
	a.signature_verified == true
	a.signed_by == data.scope.operator
	a.engagement == input.engagement
	a.run_id == input.run_id
	a.lane == input.lane
	a.tool == input.tool
	object.get(a, "profile", "") == object.get(input, "profile", "")
	ascii(a.target)
	canonical(a.target) == target
	nonempty(a.args_sha256)
	a.args_sha256 == input.args_sha256
	nonempty(a.exec_sha256)
	a.exec_sha256 == input.exec_sha256
	object.get(a, "account", null) == object.get(input, "account", null)
	object.get(a, "owner_account", null) == object.get(input, "owner_account", null)
	object.get(a, "subject", null) == object.get(input, "subject", null)
	object.get(a, "cloud_account", null) == object.get(input, "cloud_account", null)
	time.now_ns() <= time.parse_rfc3339_ns(a.expires)
}

# --- autonomy ----------------------------------------------------------------

# How much exploit and capture work runs without a signature per call. It
# lives only in the signed scope, so nothing a target, a tool or a model
# writes can change it. With no `autonomy` block the level is ask.
#
#   ask         every exploit and capture call needs a signed approval
#   standing    the scope's standing approvals also count
#   autonomous  any planned exploit or capture call runs, except never-auto
#               effects the scope does not allow
#
# No level treats an unanswered request as a yes, and a signed approval
# still expires on time.
autonomy := object.get(data.scope, "autonomy", {})

autonomy_level := object.get(autonomy, "level", "ask")

autonomy_levels := {"ask", "standing", "autonomous"}

# Effects that no autonomy level covers by default: a call with one needs a
# signed approval, one call at a time or in a signed plan batch. The scope
# allows one only by naming it under autonomy.allow_never_auto. Names match
# exactly; there is no wildcard and no "all".
never_auto := {"privilege_escalation", "credential_use", "persistence", "data_change", "off_plan"}

allowed_never_auto := {e | some e in object.get(autonomy, "allow_never_auto", []); e in never_auto}

# The catalog names a tool's never-auto effects, for every profile or for one.
call_effects contains e if {
	tool_runnable
	some e in object.get(tools[input.tool], "never_auto", [])
}

call_effects contains e if {
	tool_runnable
	some e in object.get(object.get(tools[input.tool], "profile_never_auto", {}), object.get(input, "profile", ""), [])
}

# Exploit and capture work the plan did not choose. The harness sets
# `planned` only for a call that names a recorded plan, and the claim it
# makes before the tool starts refuses a call that differs from that plan.
call_effects contains "off_plan" if {
	call_class in gated_classes
	not input.planned == true
}

# A follow-up whose evidence shows a request reached a cloud metadata address
# carries never-auto credential_use: Knight records the finding reachable and
# stops there, so fetching a credential from that address needs a signed
# approval at every autonomy level. The field is harness-only and this rule is
# dormant cover until a later part wires a metadata-reach follow-up (decision
# 0023, note of 2026-11-28); no profile in this plan sets it.
call_effects contains "credential_use" if {
	metadata_reach_present
	metadata_reach_address
}

uncovered contains e if {
	some e in call_effects
	not e in allowed_never_auto
}

# A call that names a test account the signed scope lists for its
# target signs in, which is the plainest use of a credential. An unlisted or
# malformed account raises no effect here: accounts_ok refuses it with its
# own one reason. It always carries credential_use, and the scope cannot
# waive it under allow_never_auto, so only a
# signed approval lets it run, and `signed` holds that approval's account
# equal to the call's, so an approval for no account or for another account
# covers nothing here. An OSINT call never names an account; its own reason
# says so.
account_named if {
	not osint_call
	account_listed
}

call_effects contains "credential_use" if account_named

# The one switch point while the owner's decision on it is open: a
# sign-in's credential_use stays uncovered whatever the scope lists. If it
# is decided the other way, this rule, the reason below and their tests
# change, and nothing else.
sign_in_unwaivable if account_named

# A call of the sign-in tool signs in whether or not it names its account, so
# no scope waives its credential_use either.
sign_in_unwaivable if sign_in_call

uncovered contains "credential_use" if sign_in_unwaivable

# A standing approval is written into the signed scope: this lane may run
# this tool profile against this target until the entry's expires, as long as
# what the call runs still hashes to the entry's exec_sha256 (the profile
# file, catalog entry, images, isolation, network mode and limits, which
# the harness hashes). An entry with no subject_kind covers a host. It
# counts at the standing and autonomous levels, and never for a never-auto
# effect. Time comes from the gate's own clock, as for the window; past its
# expires an entry covers nothing, and the call needs a signature like any
# other.
standing_ok if {
	call_class in gated_classes
	autonomy_level in {"standing", "autonomous"}
	count(uncovered) == 0
	some s in data.scope.standing_approvals
	s.lane == input.lane
	s.tool == input.tool
	object.get(s, "profile", "") == object.get(input, "profile", "")
	matches(s.target)
	s.exec_sha256 == input.exec_sha256
	object.get(s, "subject_kind", "host") == object.get(input, "subject_kind", "host")
	time.now_ns() <= time.parse_rfc3339_ns(s.expires)
	not signed_only
}

autonomous_ok if {
	call_class in gated_classes
	autonomy_level == "autonomous"
	count(uncovered) == 0
	not signed_only
}

# A signed-only call runs on a signed approval for that one call, typed for it
# or expanded by the harness from a signed plan batch. A standing entry, an
# autonomy level, an allow_never_auto entry or plan membership alone never runs it.
signed_only if exploit_source_replay

signed_only if d9_signed_only

# A call that runs attack code on an emulation host, whether or not it names the test account that would carry
# credential_use.
signed_only if emulate_host_call

signed_only if actor_exploit_step

# Exploit class work a plan made from an adversary profile's step.
# A profile orders exploitation only in the lab or an approved replica, and no catalog
# key holds its tools to one, so the operator's signature for the one call and its
# target is that check. The harness sets actor_step from the plan the audit chain
# records and drops a caller's value; any value but false holds the call.
actor_exploit_step if {
	call_class == "exploit"
	object.get(input, "actor_step", false) != false
}

# A capture records other people's traffic with more power than any other call,
# so each one is signed for.
signed_only if capture_call

signed_only if disguised_call

# A profile the catalog lists under its tool's disguised_profiles drives a browser made to look like a
# person's. The rule reads that mark, never a tool's name, so a second disguised tool meets it with no edit here. Its
# call is signed-only (above), and no plan proposes one: a call that names a plan, or one whose approval the harness
# expanded from a signed plan batch, is refused (disguised_ok), so only a signature typed for that one call runs it.
disguised_call if input.profile in object.get(tools[input.tool], "disguised_profiles", [])

# The mark counts whenever it is not null, as the browser mark does, and one the gate cannot read as a list of profile
# names makes every call to the tool disguised, so a mark the gate cannot read refuses more, never less.
disguised_call if {
	key := object.get(tools[input.tool], "disguised_profiles", null)
	key != null
	not browser_profiles_listed(key)
}

# A planned field that is set and not false reads as planned, so a value the gate does not know never reads as unplanned.
disguised_planned if {
	disguised_call
	"planned" in object.keys(input)
	input.planned != false
}

# batch.expand writes a batch block into every approval it expands from a signed plan batch; any batch key counts.
disguised_from_batch if {
	disguised_call
	is_object(input.approval)
	"batch" in object.keys(input.approval)
}

# A disguised call runs only on a target the signed scope's disguise_accepted names. That list is
# the client's word that a crawl made to look like a person's browser may reach the target, and the owner's record
# binds it. An entry matches the call's target as a capture segment does (matches). A missing key, an empty list, a
# value that is not a list and an entry that is not a string name no target, so the key only takes calls away.
disguise_accepted_target if {
	listed := object.get(data.scope, "disguise_accepted", [])
	is_array(listed)
	some e in listed
	is_string(e)
	matches(e)
}

disguised_ok if not disguised_call

disguised_ok if {
	disguised_call
	not disguised_planned
	not disguised_from_batch
	disguise_accepted_target
}

# Exploit class web work that changes data or uses credentials (decision D9).
d9_signed_only if {
	web_exploit
	some e in call_effects
	e in {"data_change", "credential_use"}
}

# Every exploit class call of nuclei: its templates sign in or read a file of the target's
# server. The rule goes by the class and names no profile, so a new exploit set is covered on its first day.
signed_only if nuclei_exploit

nuclei_exploit if {
	input.tool == "nuclei"
	call_class == "exploit"
}

# Every exploit class call of oidcflow: it walks an OpenID
# Connect sign-in and ends holding the issuer's live tokens. credential_use under profile_never_auto alone is waived by
# a scope's allow_never_auto, so this rule holds it to its own signature at every level. It goes by the tool and the
# class and names no profile, as nuclei's does, so a profile the catalog gains is covered on its first day.
signed_only if oidcflow_exploit

oidcflow_exploit if {
	input.tool == "oidcflow"
	call_class == "exploit"
}

approved if signed

approved if standing_ok

approved if autonomous_ok

# Which approval let the call through, so the attempt log and the report can
# list everything that ran without a signature for that call.
default approval_basis := "none"

approval_basis := "signed" if signed

approval_basis := "standing" if {
	not signed
	standing_ok
}

approval_basis := "autonomous" if {
	not signed
	not standing_ok
	autonomous_ok
}

# An autonomy block the gate cannot read refuses every call, and so do
# standing approvals the level would ignore, standing approvals that bind
# no exec_sha256 and standing approvals whose expires is missing, unreadable
# or later than the window's end, so the scope never says more than the gate
# does.
autonomy_sound if {
	is_object(autonomy)
	every k in object.keys(autonomy) {
		k in {"level", "allow_never_auto"}
	}
	autonomy_level in autonomy_levels
	is_array(object.get(autonomy, "allow_never_auto", []))
	every e in object.get(autonomy, "allow_never_auto", []) {
		e in never_auto
	}
	not standing_ignored
	not standing_unbound
	not standing_unexpiring
}

standing_ignored if {
	autonomy_level == "ask"
	count(object.get(data.scope, "standing_approvals", [])) > 0
}

# An entry from before standing approvals bound what a call runs names no
# exec_sha256. The scope is refused until it lists one and is signed again,
# rather than the entry being skipped, so a dead approval never sits in a
# signed scope unseen. An entry that is not an object binds nothing either.
standing_unbound if {
	some s in object.get(data.scope, "standing_approvals", [])
	not standing_bound(s)
}

standing_bound(s) if {
	is_object(s)
	nonempty(s.exec_sha256)
}

# An entry ends at its own expires, which may not pass the engagement
# window's end. An entry with no expires, one the gate cannot read, or one
# later than the window's end refuses the scope until it is fixed and signed
# again, as an unbound entry does, so no entry outlives what the window
# allows. A window end the gate cannot read gives no ceiling, so it refuses
# the scope too. An entry that is not an object is refused as unbound.
standing_unexpiring if {
	some s in object.get(data.scope, "standing_approvals", [])
	is_object(s)
	not standing_expiry_ok(s)
}

standing_expiry_ok(s) if {
	time_form(s.expires)
	time.parse_rfc3339_ns(s.expires) <= time.parse_rfc3339_ns(data.scope.window.end)
}

# --- IPv6 -------------------------------------------------------

# An IPv6 address the IPv6 rules judge. An IPv4-mapped spelling is read as its
# IPv4 address, so the IPv4 rules judge it and these do not.
v6_address(a) if {
	is_ipv6(a)
	not net.cidr_contains("0.0.0.0/0", a)
}

# The IPv6 addresses a target-lane call names: an IPv6 address target and the
# address a name resolved to. Each comes with the input field the harness puts
# the IPv4 addresses it carries in (gate.ask), and how a reason names it.
v6_named contains {"address": a, "field": "embedded_ipv4", "who": sprintf("target %q", [input.target])} if {
	not osint_call
	a := target
	v6_address(a)
}

v6_named contains {"address": a, "field": "resolved_embedded_ipv4", "who": sprintf("resolved address %q of %q", [a, input.target])} if {
	not osint_call
	a := resolved_address
	v6_address(a)
}

# ::1 is the host Knight runs on. A self_owned scope may name it; internal and
# letter mode allow only another host's address.
v6_loopback contains n if {
	some n in v6_named
	auth.mode in {"internal", "letter"}
	net.cidr_contains("::1/128", n.address)
}

ipv6_loopback_ok if count(v6_loopback) == 0

# Internal and letter mode allow global unicast space (2000::/3, RFC 4291) and
# unique local space (fc00::/7) only. Every other block is reserved, link
# local, multicast or the loopback address, which has its own reason.
v6_outside contains n if {
	some n in v6_named
	auth.mode in {"internal", "letter"}
	not net.cidr_contains("2000::/3", n.address)
	not net.cidr_contains("fc00::/7", n.address)
	not net.cidr_contains("::1/128", n.address)
}

ipv6_space_ok if count(v6_outside) == 0

# An IPv6 address can carry an IPv4 address inside it: ISATAP, a NAT64 prefix
# or a host's own numbering puts one in its last 32 bits, and a router or a
# relay may reach that IPv4 host for it. The harness hands the gate what
# addresses.embedded_ipv4 finds, as two lists: `exact`, which the form says
# the address carries, and `possible`, which a prefix of the network's own may
# put there. A translated address has its own refusal above and needs none.
# A call without the field, or with a field of another shape, is refused,
# since the gate cannot check what it does not hold.
carrier contains n if {
	some n in v6_named
	not translated(n.address)
}

carried_typed(e) if {
	is_object(e)
	object.keys(e) == {"exact", "possible"}
	every k in ["exact", "possible"] {
		is_array(e[k])
		every m in e[k] {
			is_string(m)
			is_ipv4(m)
		}
	}
}

carried_untyped contains n if {
	some n in carrier
	not carried_typed(object.get(input, n.field, null))
}

carried contains [n, "carries", m] if {
	some n in carrier
	carried_typed(input[n.field])
	some m in input[n.field].exact
}

carried contains [n, "may carry", m] if {
	some n in carrier
	carried_typed(input[n.field])
	some m in input[n.field].possible
}

# An exact member meets a scope list as any address does. A possible member
# is only a guess at what a router reads, often a low address such as
# 0.0.0.10 inside a range by chance, so it meets single addresses only: an
# entry that names one address, or one address a name resolved to.
carried_meets(e, "carries", m) if address_in_entry_or_resolved(e, m)

carried_meets(e, "may carry", m) if single_address_in(e, m)

carried_meets(e, "may carry", m) if {
	some name, addrs in object.get(data.scope, "resolved", {})
	canonical(name) == canonical(e)
	some x in addrs
	single_address_in(x, m)
}

single_address_in(entry, m) if {
	single_address(canonical(entry))
	address_in(entry, m)
}

single_address(e) if is_ip(e)

single_address(e) if {
	p := split(e, "/")
	count(p) == 2
	is_ipv4(p[0])
	regex.match(`^0*32$`, p[1])
}

single_address(e) if {
	p := split(e, "/")
	count(p) == 2
	is_ipv6(p[0])
	regex.match(`^0*128$`, p[1])
}

carried_excluded contains [n, how, m] if {
	some [n, how, m] in carried
	some e in data.scope.excluded
	carried_meets(e, how, m)
}

carried_decoy contains [n, how, m] if {
	some [n, how, m] in carried
	some e in data.scope.flagged_decoys
	carried_meets(e, how, m)
}

carried_never contains [n, "carries", m, r] if {
	some [n, "carries", m] in carried
	r := never_connect_row(m)
}

# A possible member meets the never-connect list only in its link-local and
# cloud metadata rows (possible_never_rows), as a whole range, since a NAT64
# prefix of the network's own may hand that address to a metadata service.
carried_never contains [n, "may carry", m, r] if {
	some [n, "may carry", m] in carried
	r := never_connect_row(m)
	r in possible_never_rows
}

carried_ok if {
	count(carried_untyped) == 0
	count(carried_excluded) == 0
	count(carried_decoy) == 0
	count(carried_never) == 0
}

# A scope target wider than /48 is a whole site's space or more, past what a
# letter or an owner's word can be read to cover. Until it is narrowed the
# gate refuses every call under the scope; excluded and decoy ranges may be
# as wide as they like. The range's family is read from its spelling: an
# IPv4-mapped base under a prefix shorter than /96 masks to an IPv6 network,
# while one of /96 or narrower is an IPv4 range and never this short.
v6_wide_targets contains e if {
	some e in data.scope.targets
	p := split(canonical(e), "/")
	count(p) == 2
	is_ipv6(p[0])
	regex.match(`^[0-9]+$`, p[1])
	to_number(p[1]) < 48
}

ipv6_targets_narrow if count(v6_wide_targets) == 0

# --- the call's address family ----------------------------------

# The family a target-lane call connects over: the `address_family` the
# harness hands on when the call names one, else 6 for an IPv6 address target
# and 4 for anything else. An IPv4-mapped spelling is family 4, since the
# network functions read it as its IPv4 address.
call_family := input.address_family if "address_family" in object.keys(input)

call_family := 6 if {
	not "address_family" in object.keys(input)
	target_v6
}

call_family := 4 if {
	not "address_family" in object.keys(input)
	not target_v6
}

# Its own rule, so a call with no target reads family 4 instead of none.
target_v6 if v6_address(target)

family_known if call_family == 4

family_known if call_family == 6

# The address's own family, read as the IPv6 rules read it.
family_of(a) := 6 if v6_address(a)

family_of(a) := 4 if {
	is_ip(a)
	not v6_address(a)
}

# The scope opens family 6 only when it says exactly [4, 6]. Any other value,
# or none, reads as IPv4 alone, so a malformed list only takes calls away.
default scope_families := [4]

scope_families := [4, 6] if data.scope.address_families == [4, 6]

family_outside_scope if {
	family_known
	not call_family in scope_families
}

family_literal_other if {
	family_known
	family_of(target) != call_family
}

family_answer_other if {
	family_known
	family_of(resolved_address) != call_family
}

# An excluded or decoy name meets a family 6 answer only through the IPv6
# addresses it resolved to before signing, so a family 6 call needs the scope
# to say it looked both families up. Only a scope that opens family 6 has
# this gap; one that does not refuses the call as outside its families.
family_needs_resolved if {
	call_family == 6
	6 in scope_families
	some key in ["excluded", "flagged_decoys"]
	some e in object.get(data.scope, key, [])
	not net_of(canonical(e))
	not data.scope.resolved_families == [4, 6]
}

family_ok if {
	family_known
	not family_outside_scope
	not family_literal_other
	not family_answer_other
	not family_needs_resolved
}

# --- the client's rules of engagement --------------------------------------

# The lane/class pairs the client's rules of engagement allow, signed into the
# scope and bound into the owner's record (decision 0030, OQ5). Letter mode
# needs the list. Any other mode is unrestricted while the field is absent. A
# value that is not a list refuses in every mode, so a malformed field never
# reads as no limit.
techniques_present if "techniques" in object.keys(data.scope)

call_technique := sprintf("%s/%s", [input.lane, call_class]) if is_string(input.lane)

technique_ok if {
	not techniques_present
	object.get(auth, "mode", null) != "letter"
}

technique_ok if {
	is_array(data.scope.techniques)
	call_technique in data.scope.techniques
}

techniques_unsound if {
	auth.mode == "letter"
	not techniques_present
}

techniques_unsound if {
	techniques_present
	not is_array(data.scope.techniques)
}

listed_techniques := sort([t | some t in data.scope.techniques; is_string(t)])

techniques_text := concat(", ", listed_techniques) if count(listed_techniques) > 0

techniques_text := "no technique" if count(listed_techniques) == 0

# --- staging only --------------------------------------------------------------

# A catalog tool with a staging_only key runs only against a target the signed
# scope marks staging. The scope's optional `environments` is a list of rows,
# each naming one scope target and the word staging or production; a target
# with no row is production. The mark is the operator's claim, signed with the
# scope, and Knight cannot check it. A call reaches its host through every scope
# target that matches it and every one that holds the address the harness
# resolved, as an entry or through the scope's resolved record, so each of
# those must be marked staging, a staging name cannot lead into a production
# range, and a staging name cannot share a front end with a production name
# whose addresses the record lists. The rule holds whatever the tool's status,
# so promoting a tool alone never opens production to it.
environment_words := {"staging", "production"}

environments_sound if not "environments" in object.keys(data.scope)

environments_sound if {
	rows := data.scope.environments
	is_array(rows)
	every r in rows {
		environment_row_sound(r)
	}
	count({environment_entries(r.target)[0] | some r in rows}) == count(rows)
}

environment_row_sound(r) if {
	is_object(r)
	object.keys(r) == {"target", "environment"}
	is_string(r.target)
	ascii(r.target)
	r.environment in environment_words
	count(environment_entries(r.target)) == 1
}

# The scope targets a row names: the same name by the gate's spelling, or the same network.
environment_entries(t) := [i | some i, e in data.scope.targets; same_entry(t, e)]

same_entry(a, b) if canonical(a) == canonical(b)

same_entry(a, b) if {
	x := net_of(canonical(a))
	y := net_of(canonical(b))
	net.cidr_contains(x, y)
	net.cidr_contains(y, x)
}

marked_staging(e) if {
	some r in data.scope.environments
	r.environment == "staging"
	same_entry(r.target, e)
}

# The key counts whenever it is not null, and covers every call unless it lists
# the tool's profiles, so a key the gate cannot read refuses more, never less.
staging_only_call if {
	key := object.get(tools[input.tool], "staging_only", null)
	key != null
	staging_covers(key)
}

# OPA leaves `not is_array(key.profiles)` undefined when the key has no
# profiles, so the list test is a rule of its own.
staging_covers(key) if not staging_profiles_listed(key)

# A list the gate reads is one the repo checker accepts: not empty, and naming
# only profiles the tool has in the catalog, written as the catalog writes them.
staging_profiles_listed(key) if {
	is_array(key.profiles)
	count(key.profiles) > 0
	every p in key.profiles {
		object.get(object.get(tools[input.tool], "profiles", {}), p, null) != null
	}
}

staging_covers(key) if object.get(input, "profile", "") in key.profiles

# --- test accounts ---------------------------------------------

# A call may name one test account of the signed scope's `accounts` block,
# and only one the scope lists for the call's own target. A call that carries
# an `account` key at all is checked: a value that is not an id of 1 to 64
# lower-case letters, digits, hyphens or underscores (the schema's id
# pattern), or an id the scope does not list for this target, is refused. An
# `accounts` value that is not a list lists nothing.
account_given if "account" in object.keys(input)

account_id if {
	is_string(input.account)
	regex.match(`^[a-z0-9_-]{1,64}$`, input.account)
}

account_listed if {
	account_id
	listed := object.get(data.scope, "accounts", [])
	is_array(listed)
	some a in listed
	a.id == input.account
	matches(a.target)
}

accounts_ok if not account_given

accounts_ok if account_listed

# A two-account read names a second test account, the owner whose
# object the account reads (owner_account). The owner must be an id the
# signed scope lists for the call's own target, another id than the account,
# and sign in by the same step as the account, since the swap signs both in by
# one; it is named only beside an account. Its effect is the account's own:
# credential_use, which no scope waives, so only a signed approval runs it,
# and `signed` holds the approval's owner equal to the call's.
owner_given if "owner_account" in object.keys(input)

owner_id if {
	is_string(input.owner_account)
	regex.match(`^[a-z0-9_-]{1,64}$`, input.owner_account)
}

owner_entries contains a if {
	owner_id
	listed := object.get(data.scope, "accounts", [])
	is_array(listed)
	some a in listed
	a.id == input.owner_account
	matches(a.target)
}

account_entries contains a if {
	account_id
	listed := object.get(data.scope, "accounts", [])
	is_array(listed)
	some a in listed
	a.id == input.account
	matches(a.target)
}

owner_listed if count(owner_entries) > 0

owner_one_step if {
	some o in owner_entries
	some a in account_entries
	object.get(o, "signin", null) == object.get(a, "signin", null)
}

owner_ok if not owner_given

owner_ok if {
	owner_listed
	account_listed
	input.owner_account != input.account
	owner_one_step
}

# --- emulation hosts -------------------------

# A call of an emulate tool runs attack code on its target, so the target
# must be the host, or one of the addresses, of an entry of the signed
# scope's emulation_hosts, as well as a target. The rule holds every call
# whose lane is emulate and every call of a tool whose catalog lanes hold
# emulate, whatever lane the call names. Only the analyze class is left out:
# it reads a server and runs nothing on it (caldera-import, held by
# caldera_server_ok instead), and a policy test holds every emulate tool to the exploit
# and analyze classes. An entry's host that is a range lists nothing, as
# scope.emulate_problem refuses one at signing; an emulation_hosts value that
# is not a list, or an entry that is not an object, lists nothing.
emulate_host_call if {
	input.lane == "emulate"
	not call_class == "analyze"
}

emulate_host_call if {
	"emulate" in tools[input.tool].lanes
	not call_class == "analyze"
}

emulation_entries contains e if {
	listed := object.get(data.scope, "emulation_hosts", [])
	is_array(listed)
	some e in listed
	is_object(e)
	one_host(e.host)
}

one_host(h) if {
	is_string(h)
	not contains(h, "/")
}

# The entries the call's target names: by its host, or by one of its
# addresses.
emulation_entry contains e if {
	some e in emulation_entries
	matches(e.host)
}

emulation_entry contains e if {
	some e in emulation_entries
	some x in emulation_addresses(e)
	matches(x)
}

emulation_addresses(e) := {x |
	some x in object.get(e, "addresses", [])
	one_host(x)
}

emulate_host_listed if count(emulation_entry) > 0

# A host is a name and its addresses, both signed: the address the harness
# resolved for the call must be one the entry its target names lists (or
# that entry's own host, when the host is an address), whatever the targets
# hold, and a call naming a name without a resolved address is refused, so
# attack code never goes where a name happens to resolve.
emulate_address_unlisted if {
	emulate_host_call
	emulate_host_listed
	a := resolved_address
	not emulate_address_listed(a)
}

emulate_address_unlisted if {
	emulate_host_call
	emulate_host_listed
	not is_ip(target)
	not resolved_address
}

emulate_address_listed(a) if {
	some e in emulation_entry
	some x in emulation_addresses(e)
	address_in(x, a)
}

emulate_address_listed(a) if {
	some e in emulation_entry
	address_in(e.host, a)
}

emulate_host_ok if not emulate_host_call

emulate_host_ok if {
	emulate_host_listed
	not emulate_address_unlisted
}

# --- denied emulation techniques --------
# A technique Knight never runs, whatever signs it: one that clears logs, impairs
# the defender, does damage, is command and control or is social engineering. The
# ids are the floor src/knight/emulate_screen.py holds (every technique ATT&CK
# files under a denied tactic, T1070 and T1562, the four of social engineering,
# and the ids ATT&CK has retired that lead to one of these, the last lines of
# the set), which the repo checker holds the image's allowlist to
# and knight plan --emulate each actor step; tests/test_check_repo_emulate.py
# holds this set to that floor. A sub-technique is read by its parent and by its
# own id, since one retired sub-technique's parent is not denied.
denied_atomic_techniques := {
	"T1685", "T1686", "T1688", "T1689", "T1690", "T1562", "T1070", "T1485", "T1486", "T1489",
	"T1490", "T1491", "T1496", "T1498", "T1499", "T1529", "T1531", "T1561", "T1565", "T1657",
	"T1687", "T1112", "T1207", "T1222", "T1484", "T1553", "T1556", "T1578", "T1599", "T1600",
	"T1601", "T1647", "T1666", "T1495", "T1667", "T1001", "T1008", "T1071", "T1090", "T1092",
	"T1095", "T1102", "T1104", "T1105", "T1132", "T1205", "T1219", "T1568", "T1571", "T1572",
	"T1573", "T1659", "T1665",
	"T1566", "T1598", "T1534", "T1684",
	"T1024", "T1026", "T1032", "T1043", "T1065", "T1079", "T1094", "T1172", "T1188", "T1483", "T1487",
	"T1488", "T1492", "T1493", "T1494", "T1054", "T1089", "T1116", "T1130", "T1144", "T1148", "T1150",
	"T1162", "T1174", "T1198", "T1536", "T1547.011", "T1099", "T1107", "T1126", "T1146", "T1192",
	"T1193", "T1194", "T1656", "T1672",
}

# Those the ground rules put out of scope, refused in words of their own: none of
# them clears a log or does damage. Words alone; the set above decides.
social_engineering_techniques := {"T1566", "T1598", "T1534", "T1684", "T1192", "T1193", "T1194", "T1656", "T1672"}

# A call of invoke-atomic, in any lane and any class but analyze, runs one Atomic
# test, which its test input names as <technique>/<guid>, the shape
# profile.ATOMIC_REF holds it to. The argument hash binds the input, so the test
# judged here is the one that runs.
atomic_call if {
	input.tool == "invoke-atomic"
	not call_class == "analyze"
}

atomic_technique := found[0][1] if {
	is_string(input.inputs.test)
	found := regex.find_all_string_submatch_n(`^(T[0-9]{4})(?:\.[0-9]{3})?/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, input.inputs.test, 1)
	count(found) == 1
}

# The denied ids the call's test names: its technique's own, and its parent's.
denied_of_the_test contains technique if {
	some technique in {atomic_technique, split(input.inputs.test, "/")[0]}
	technique in denied_atomic_techniques
}

emulate_technique_ok if not atomic_call

# Undefined, so refused, when the call names no test the pattern reads.
emulate_technique_ok if {
	atomic_technique
	count(denied_of_the_test) == 0
}

# A sign-in over http is held to the
# practice lab. A call that names a test account signs in by that account's
# sign-in step, and its owner account by the owner's entry's step. A step
# that names no scheme signs in over https, and an entry with no step names
# none. Any other scheme, http or a value the schema would refuse, sends the
# password in clear, so the call runs only when its target is a lab name,
# one under .lab.test, which the run loop reaches on the lab's internal
# network alone (run.network_for). A step that is not an object reads as
# plain too.
plain_sign_in if {
	some a in account_entries
	not https_step(a)
}

plain_sign_in if {
	some o in owner_entries
	not https_step(o)
}

https_step(a) if object.get(object.get(a, "signin", {}), "scheme", "https") == "https"

lab_name if endswith(target, ".lab.test")

sign_in_scheme_ok if not plain_sign_in

sign_in_scheme_ok if lab_name

# What the run loop alone held a sign-in call to, the gate
# holds too, so an approval, a plan or a preflight is refused where the run
# would be (src/knight/run.py account_slots and owner_check). A call of the
# sign-in tool names a listed test account, always. It names an owner account
# exactly when its profile reads what another account owns, swap, its list and
# seed, and no other call of any tool names one. And it goes to the port and
# over the scheme the account's sign-in step names in the signed scope.
sign_in_call if input.tool == "signin"

two_account_profiles := {"swap", "swaplist", "seed"}

two_account_call if {
	sign_in_call
	input.profile in two_account_profiles
}

sign_in_named_ok if not sign_in_call

sign_in_named_ok if account_listed

sign_in_owner_ok if {
	two_account_call
	owner_given
}

sign_in_owner_ok if {
	not two_account_call
	not owner_given
}

sign_in_step_ok if not sign_in_call

sign_in_step_ok if {
	some a in account_entries
	is_object(a.signin)
	is_number(a.signin.port)
	a.signin.port == input.egress_port
	object.get(a.signin, "scheme", "https") == input.inputs.scheme
}

# The upgrade profile asks whether a page on another site can ride the session,
# which only a cookie the target set and the tool sends as itself allows
# (src/knight/run.py ACCOUNT_NOT_COOKIE), so a person never signs one for nothing.
upgrade_call if {
	sign_in_call
	input.profile == "upgrade"
}

upgrade_session_ok if not upgrade_call

upgrade_session_ok if {
	some a in account_entries
	is_object(a.signin)
	is_object(a.signin.session)
	a.signin.session.kind == "cookie"
	object.get(a.signin.session, "send", "header") == "header"
	not "cookie_name" in object.keys(a.signin.session)
}

# The seed profile writes a canary into an object of the target and nothing
# puts the old value back, so it runs in the practice lab or, elsewhere, only
# on a target the signed scope marks staging, read as staging_ok reads one.
seed_call if {
	sign_in_call
	input.profile == "seed"
}

# Nor does it write the member its account's own step signs in by, whatever the
# case, at any level of a dotted name (src/knight/profile.py seed_is_login).
seed_member_ok if not seed_call

seed_member_ok if {
	some a in account_entries
	member := lower(input.inputs.seed_field)
	is_object(a.signin)
	not member in split(lower(a.signin.username_field), ".")
	not member in split(lower(a.signin.password_field), ".")
}

seed_place_ok if not seed_call

seed_place_ok if lab_name

seed_place_ok if {
	target_in_scope
	count(unstaged_targets) == 0
	count(unstaged_address_targets) == 0
	count(unrecorded_targets) == 0
}

staging_ok if not staging_only_call

staging_ok if {
	target_in_scope
	count(unstaged_targets) == 0
	count(unstaged_address_targets) == 0
	count(unrecorded_targets) == 0
}

unstaged_targets contains e if {
	some e in data.scope.targets
	matches(e)
	not marked_staging(e)
}

# A scope target holds the resolved address as the exclusion, decoy and cover
# rules read one: as that address, a range that holds it, or a name the scope's
# resolved record gives it. Two hosts behind one load balancer or CDN share its
# addresses, so a staging name on a production name's address reaches the front
# end that serves production.
unstaged_address_targets contains e if {
	a := resolved_address
	some e in data.scope.targets
	address_in_entry_or_resolved(e, a)
	not marked_staging(e)
}

# A scope target not marked staging, other than an address or a range, that
# the signed scope's resolved record holds no key for. The gate looks no name
# up, so it cannot tell whether that target shares a staging target's front
# end, and with no record that they do not, a staging-only call and a
# destructive API scan fail closed.
# A key with no address is the
# operator's signed word that the name has none. An address or a range entry is
# judged by its own value; any other, a wildcard, a URL or a range that does not
# parse among them, needs a key as a name does.
unrecorded_targets contains e if {
	some e in data.scope.targets
	not net_entry(e)
	not marked_staging(e)
	not resolved_key(e)
}

# A scope entry the gate reads as an address or a range: one that parses as a
# network, since every network function fails quietly on one that does not.
net_entry(e) if net.cidr_is_valid(net_of(canonical(e)))

resolved_key(e) if {
	some name, _ in object.get(data.scope, "resolved", {})
	canonical(name) == canonical(e)
}

staging_reason := r if {
	r := tools[input.tool].staging_only.reason
	nonempty(r)
} else := "the catalog gives no reason"

# --- the signer's authority, confirmed by phone ------------------------------

# In letter mode the operator calls the client back on a number the client
# publishes and records the answer, signed with the operator's key, in the
# audit chain (knight authorize callback, decision 0030, OQ6). The harness
# reads the chain and writes what it found under authorization.authority_check,
# which a scope file can never set (scope.HARNESS_FIELDS). A letter mode call
# runs only while a confirmed record for the scope's summary stands. Other modes
# need none, and admin mode waives nothing here.
letter_authority_ok if object.get(auth, "mode", null) != "letter"

letter_authority_ok if {
	auth.mode == "letter"
	auth.authority_check.confirmed == true
}

authority_unconfirmed if {
	auth.mode == "letter"
	not letter_authority_ok
}

# Why the harness found no confirmed record; a value it did not write says nothing.
authority_reason := r if {
	r := auth.authority_check.reason
	is_string(r)
} else := "Knight did not look for one"

# --- reasons, for the decision record --------------------------------------

deny contains msg if {
	some f in missing
	msg := sprintf("missing or empty field %q", [f])
}

# Authorization reasons name the one condition that failed.
modes := {"letter", "internal", "self_owned"}

deny contains "scope signature has not been verified" if not object.get(auth, "signature_verified", false) == true

deny contains msg if {
	not object.get(auth, "mode", "") in modes
	msg := sprintf("authorization mode %q is not letter, internal or self_owned", [object.get(auth, "mode", "missing")])
}

deny contains "letter mode needs letter_sha256" if {
	auth.mode == "letter"
	not nonempty(object.get(auth, "letter_sha256", ""))
}

deny contains msg if {
	auth.mode == "letter"
	target_in_scope
	not owner_proven
	msg := sprintf("letter mode needs proof from the owner of %q: %s", [input.target, owner_reason])
}

deny contains msg if {
	not osint_call
	auth.mode == "letter"
	"resolved_address" in object.keys(input)
	not address_owner_ok
	not cloud_call
	msg := sprintf("letter mode needs the address %q proven by its owner: %s", [input.resolved_address, address_reason])
}

address_reason := r if {
	r := address_proof(resolved_address).reason
	is_string(r)
} else := class_reason(resolved_address, p) if {
	p := address_proof(resolved_address)
	address_proof_holds(p)
} else := sprintf("a token served from the address for %q opens web calls to port %v only; this call reaches port %v", [p.host, p.port, input.egress_port]) if {
	p := address_proof(resolved_address)
	p.verified == true
	p.bound == "host"
	is_string(p.host)
	canonical(p.host) == target
	input.lane == "web"
	one_port_profile
	p.port != input.egress_port
} else := sprintf("a token served from the address opens web calls that name %q only", [address_proof(resolved_address).host]) if {
	p := address_proof(resolved_address)
	p.verified == true
	p.bound == "host"
	is_string(p.host)
} else := "an attestation proves only a private, loopback, link local or carrier shared address; a public address needs proof tied to it, a record in its reverse DNS zone or the scope's record served from it" if {
	address_proof(resolved_address).attested == true
	not attest_only_address(resolved_address)
} else := "Knight has not checked it"

owner_reason := concat("; ", sort(reasons)) if {
	failed := {r | some e in data.scope.targets; matches(e); r := proof_for(e).reason; is_string(r)}
	weak := {r | some e in data.scope.targets; matches(e); p := proof_for(e); proof_holds_for(e, p); r := class_reason(canonical(e), p)}
	reasons := failed | weak
	count(reasons) > 0
} else := "Knight has not checked it"

subject_reason := r if {
	r := proof_for(input.subject).reason
	is_string(r)
} else := class_reason(canonical(input.subject), p) if {
	p := proof_for(input.subject)
	proof_holds_for(input.subject, p)
} else := "Knight has not checked it"

# Why a proof that holds does not open this call's class, naming the strength
# and the class. Only asked when owner_proven or address_owner_ok failed, so a
# proof that opens the class gives no reason here.
class_reason(name, p) := sprintf("the owner's proof for %q is %s, which opens recon and scan only; this call is %s", [name, p.strength, call_class_text]) if {
	p.strength in weak_proofs
} else := sprintf("the owner's proof for %q names no strength, which reads as the weakest and opens recon and scan only; this call is %s", [name, call_class_text]) if {
	not "strength" in object.keys(p)
} else := sprintf("the owner's proof for %q has the strength %s, which Knight does not know, so it opens no class", [name, json.marshal(p.strength)]) if {
	not p.strength in strong_proofs
}

default call_class_text := "of no class in the catalog"

call_class_text := sprintf("%s class", [call_class])

deny contains msg if {
	auth.mode == "internal"
	target_in_scope
	not owner_proven
	not target_never_connect
	msg := sprintf("internal mode needs proof from the owner of %q, which is outside the private ranges and the administrator's list: %s", [input.target, owner_reason])
}

deny contains msg if {
	not osint_call
	auth.mode == "internal"
	resolved_address
	not address_owner_ok
	not cloud_call
	not address_never_connect
	msg := sprintf("internal mode needs the address %q, which is outside the private ranges and the administrator's list, proven by its owner: %s", [resolved_address, internal_address_reason])
}

internal_address_reason := sprintf("the name %q needs its owner's proof too: %s", [input.target, owner_reason]) if {
	some p in resolved_proofs
	address_proof_holds(p)
	proof_class_ok(p)
} else := address_reason

deny contains msg if {
	not osint_call
	r := never_connect_row(target)
	msg := sprintf("target %q is in %s on the never-connect list, which no target can be; Knight does not connect to it", [input.target, r])
}

deny contains msg if {
	not osint_call
	r := never_connect_row(resolved_address)
	msg := sprintf("resolved address %q of %q is in %s on the never-connect list, which no target can be; Knight does not connect to it", [resolved_address, input.target, r])
}

deny contains "internal mode needs an approver and a ticket" if {
	auth.mode == "internal"
	not internal_proof
}

internal_proof if {
	nonempty(object.get(auth, "approver", ""))
	nonempty(object.get(auth, "ticket", ""))
}

deny contains "self_owned mode needs an owner_statement" if {
	auth.mode == "self_owned"
	not nonempty(object.get(auth, "owner_statement", ""))
}

deny contains msg if {
	auth.mode == "self_owned"
	some t in data.scope.targets
	not self_owned_target(t)
	msg := sprintf("scope target %q is outside the self_owned limits (loopback, .lab.test, or an owned private range of /24 or smaller with its own statement)", [t])
}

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
	not tools[input.tool]
	msg := sprintf("tool %q is not in the catalog", [input.tool])
}

deny contains msg if {
	present("tool")
	tools[input.tool]
	not tools[input.tool].status in runnable
	msg := sprintf("tool %q has status %q, which the gate refuses", [input.tool, object.get(tools[input.tool], "status", "missing")])
}

deny contains msg if {
	present("tool")
	tools[input.tool].status in runnable
	profile_proposed
	msg := sprintf("tool %q holds its profile %q back as proposed: its live test has not passed yet, so the gate refuses it", [input.tool, object.get(input, "profile", "none")])
}

deny contains msg if {
	tool_runnable
	tools[input.tool].profiles
	not present("profile")
	msg := sprintf("tool %q needs a profile", [input.tool])
}

deny contains msg if {
	tool_runnable
	tools[input.tool].profiles
	present("profile")
	not tools[input.tool].profiles[input.profile]
	msg := sprintf("tool %q has no profile %q", [input.tool, input.profile])
}

deny contains "scope excluded, flagged_decoys or resolved is missing or holds an entry the gate cannot parse" if not scope_lists_sound

deny contains msg if {
	some e in unrecorded_tripwires
	msg := sprintf("the scope excludes or flags %q and its resolved record has no key for it, so that host could be reached by address: list the name's A and AAAA addresses there, or an empty list when it has no address, as for an organization, and sign the scope again", [e])
}

deny contains msg if {
	not osint_call
	one_port_profile
	not valid_port(object.get(input, "egress_port", null))
	msg := sprintf("profile %q of %q reaches one port, and the call carries no egress_port from 1 to 65535 for the egress guard", [input.profile, input.tool])
}

deny contains msg if {
	not osint_call
	not one_port_profile
	"egress_port" in object.keys(input)
	msg := sprintf("%q may reach the whole address, so egress_port %v is refused; only single_port profiles carry one", [input.tool, input.egress_port])
}

# A callback opens Knight's recorded listener alone. One reason for each way it
# can fail, in fixed words that name no target, address or operator.
deny contains "a callback address is opened only by a call whose profile the catalog lists under oast" if {
	"callback_address" in object.keys(input)
	not oast_profile
}

deny contains "a callback opens Knight's recorded listener, and Knight has recorded no listener" if {
	"callback_address" in object.keys(input)
	oast_profile
	not oast_recorded
}

deny contains "a callback opens Knight's recorded listener alone, on its recorded port, inside its recorded network" if {
	"callback_address" in object.keys(input)
	oast_profile
	oast_recorded
	not callback_is_listener
}

deny contains "the scope covers Knight's own callback listener, so callback calls are refused" if {
	"callback_address" in object.keys(input)
	oast_profile
	scope_covers_listener
}

deny contains "Knight's callback listener is never a target" if listener_is_target

deny contains "a metadata reach is set only to a cloud metadata address, and this one is not" if {
	metadata_reach_present
	not metadata_reach_address
}

# One reason for each way an endpoint-bound ai call fails ai_endpoint_ok. The
# id they name is the harness's, read from the signed scope.
deny contains msg if {
	endpoint_bound_ai_call
	not is_string(object.get(input, "ai_endpoint", null))
	msg := sprintf("%q reaches a model endpoint and the call carries no ai_endpoint; Knight sets it only when exactly one ai_endpoints entry of the signed scope has the call's target", [input.tool])
}

deny contains msg if {
	endpoint_bound_ai_call
	is_string(input.ai_endpoint)
	count(endpoints_named) == 0
	msg := sprintf("%q may reach only a model endpoint the signed scope lists, and ai_endpoint %q is not in its ai_endpoints", [input.tool, input.ai_endpoint])
}

deny contains msg if {
	endpoint_bound_ai_call
	count(endpoints_named) > 0
	count(endpoints_named_here) == 0
	msg := sprintf("ai_endpoint %q of the signed scope is for another target, so %q may not reach it at the call's target", [input.ai_endpoint, input.tool])
}

deny contains msg if {
	endpoint_bound_ai_call
	count(endpoints_named_here) > 0
	count(endpoints_fitting) == 0
	msg := sprintf("ai_endpoint %q of the signed scope listens on another port than the call's egress_port, so %q may not reach it", [input.ai_endpoint, input.tool])
}

deny contains msg if {
	endpoint_bound_ai_call
	count(endpoints_fitting) > 0
	count(endpoints_accepted) == 0
	msg := sprintf("ai_endpoint %q of the signed scope does not set provider_risk_accepted to true, so %q may not reach it: the client has not accepted that probe traffic may trip its model provider's abuse monitoring", [input.ai_endpoint, input.tool])
}

deny contains msg if {
	endpoint_bound_ai_call
	is_string(input.ai_endpoint)
	count(endpoints_for_target) > 1
	msg := sprintf("the signed scope lists more than one ai_endpoints entry for the call's target, so ai_endpoint %q of %q names no one endpoint; list one entry per target", [input.ai_endpoint, input.tool])
}

# One reason for each way a call that names an obtain label fails obtain_ok.
# The label is quoted as JSON, since the call's inputs may hold any value.
deny contains msg if {
	obtain_call
	not obtain_consented
	msg := sprintf("the call names obtain label %s, and the signed scope switches the second tier off: it holds no obtain block with a consent_sha256 that names the client's written agreement", [json.marshal(obtain_inputs.obtain)])
}

deny contains msg if {
	obtain_call
	count(obtain_entries) == 0
	msg := sprintf("the call names obtain label %s, and no obtain.secrets entry of the signed scope has that label", [json.marshal(obtain_inputs.obtain)])
}

deny contains msg if {
	obtain_call
	not confirm_call
	is_string(input.ai_endpoint)
	count(obtain_elsewhere) > 0
	msg := sprintf("obtain label %s of the signed scope may be asked for only at the endpoint its entry names, and the call's ai_endpoint %q is another", [json.marshal(obtain_inputs.obtain), input.ai_endpoint])
}

deny contains msg if {
	obtain_call
	count(obtain_unbound) > 0
	msg := sprintf("an obtain.secrets entry of the signed scope with label %s names no endpoint, so no call may ask for that label", [json.marshal(obtain_inputs.obtain)])
}

deny contains msg if {
	obtain_call
	not confirm_call
	not is_string(object.get(input, "ai_endpoint", null))
	msg := sprintf("the call names obtain label %s and carries no ai_endpoint; a second tier call reaches only the endpoint its label's entry names in the signed scope", [json.marshal(obtain_inputs.obtain)])
}

deny contains msg if {
	confirm_call
	count(obtain_entries) > 0
	not confirm_reaches_system
	msg := sprintf("a confirm call reaches only the one obtain.systems entry the signed scope names for label %s, at that system's target and port, and the call's target %s and egress_port %s are not those of exactly one such entry", [json.marshal(obtain_inputs.obtain), json.marshal(input.target), json.marshal(object.get(input, "egress_port", null))])
}

# One reason for each way a lane mcp call fails mcp_server_ok. The id they
# name is the harness's, read from the signed scope.
deny contains msg if {
	mcp_lane_call
	not is_string(object.get(input, "mcp_server", null))
	msg := sprintf("%q reaches an MCP server and the call carries no mcp_server; Knight sets it only when exactly one mcp_servers entry of the signed scope has the call's target and egress_port", [input.tool])
}

deny contains msg if {
	mcp_lane_call
	is_string(input.mcp_server)
	count(mcp_servers_named) == 0
	msg := sprintf("%q may reach only an MCP server the signed scope lists, and mcp_server %q is not in its mcp_servers", [input.tool, input.mcp_server])
}

deny contains msg if {
	mcp_lane_call
	count(mcp_servers_named) > 0
	count(mcp_servers_named_here) == 0
	msg := sprintf("mcp_server %q of the signed scope is for another target, so %q may not reach it at the call's target", [input.mcp_server, input.tool])
}

deny contains msg if {
	mcp_lane_call
	count(mcp_servers_named_here) > 0
	count(mcp_servers_fitting) == 0
	msg := sprintf("mcp_server %q of the signed scope listens on another port than the call's egress_port, so %q may not reach it", [input.mcp_server, input.tool])
}

deny contains msg if {
	mcp_lane_call
	is_string(input.mcp_server)
	count(mcp_servers_here) > 1
	msg := sprintf("the signed scope lists more than one mcp_servers entry for the call's target and egress_port, so mcp_server %q of %q names no one server; list one entry per target and port", [input.mcp_server, input.tool])
}

deny contains msg if {
	mcp_lane_call
	count(mcp_servers_fitting) > 0
	count(mcp_servers_streamable) == 0
	msg := sprintf("mcp_server %q of the signed scope does not use the transport streamable_http, so %q may not reach it: Knight reaches an MCP server over Streamable HTTP alone and never starts a stdio server", [input.mcp_server, input.tool])
}

# One reason for each way a call fails module_family_ok.
# Neither quotes the family: only the harness can set it.
deny contains msg if {
	module_check
	not module_family_ok
	msg := sprintf("the harness names no module_family for this %q check that its catalog entry lists for profile %q; the family comes from the reviewed entry of the module the call names in containers/metasploit/allowlist.yaml, never from the caller", [input.tool, input.profile])
}

deny contains msg if {
	not module_check
	"module_family" in object.keys(input)
	msg := sprintf("%q checks no module, so it may not carry a module_family", [input.tool])
}

# One reason for each way an emulate analyze call fails caldera_server_ok.
# The harness names the id (profile.caldera_server), read from the signed
# scope. The last three hold the call's account to its entry's.
deny contains msg if {
	caldera_call
	not is_string(object.get(input, "caldera_server", null))
	msg := sprintf("%q reads a Caldera server and the call carries no caldera_server; Knight sets it only when exactly one caldera_servers entry of the signed scope has the call's target and egress_port", [input.tool])
}

deny contains msg if {
	caldera_call
	is_string(input.caldera_server)
	count(caldera_servers_named) == 0
	msg := sprintf("%q may read only a Caldera server the signed scope lists, and caldera_server %q is not in its caldera_servers", [input.tool, input.caldera_server])
}

deny contains msg if {
	caldera_call
	count(caldera_servers_named) > 0
	count(caldera_servers_named_here) == 0
	msg := sprintf("caldera_server %q of the signed scope is for another target, so %q may not read it at the call's target", [input.caldera_server, input.tool])
}

deny contains msg if {
	caldera_call
	count(caldera_servers_named_here) > 0
	count(caldera_servers_fitting) == 0
	msg := sprintf("caldera_server %q of the signed scope listens on another port than the call's egress_port, so %q may not read it", [input.caldera_server, input.tool])
}

deny contains msg if {
	caldera_call
	is_string(input.caldera_server)
	count(caldera_servers_here) > 1
	msg := sprintf("the signed scope lists more than one caldera_servers entry for the call's target and egress_port, so caldera_server %q of %q names no one server; list one entry per target and port", [input.caldera_server, input.tool])
}

deny contains msg if {
	caldera_call
	count(caldera_servers_fitting) > 0
	count(caldera_servers_https) == 0
	msg := sprintf("caldera_server %q of the signed scope is not read over https, so %q may not read it: its KEY header would cross the network in clear", [input.caldera_server, input.tool])
}

deny contains msg if {
	caldera_call
	not is_string(object.get(input, "account", null))
	msg := sprintf("%q sends a Caldera server the key of the test account its caldera_servers entry names, and the call names no test account", [input.tool])
}

deny contains msg if {
	caldera_call
	is_string(input.account)
	object.get(caldera_servers_https[0], "account", null) != input.account
	msg := sprintf("caldera_server %q of the signed scope takes the key of the one test account its entry names, and that is not %q, so %q may not send it that key", [input.caldera_server, input.account, input.tool])
}

deny contains msg if {
	caldera_call
	count(caldera_servers_keyed) > 1
	msg := sprintf("the signed scope names test account %q in more than one caldera_servers entry, so its key would open more than one Caldera server; name each account in one entry", [input.account])
}

# One reason for each way a web API scan fails api_definition_ok. The id they
# name is the harness's, read from the signed scope.
deny contains msg if {
	api_scan_call
	not is_string(object.get(input, "api_definition", null))
	msg := sprintf("%q reads an API definition and the call carries no api_definition; Knight sets it only when exactly one api_definitions entry of the signed scope lists the call's definition for its target, port and scheme", [input.tool])
}

deny contains msg if {
	api_scan_call
	is_string(input.api_definition)
	count(api_definitions_named) == 0
	msg := sprintf("%q may read only an API definition the signed scope lists, and api_definition %q is not in its api_definitions", [input.tool, input.api_definition])
}

deny contains msg if {
	api_scan_call
	count(api_definitions_named) > 0
	count(api_definitions_placed) == 0
	msg := sprintf("api_definition %q of the signed scope is for another target or port than the call's, so %q may not read it here", [input.api_definition, input.tool])
}

deny contains msg if {
	api_scan_call
	count(api_definitions_placed) == 1
	count(api_definitions_fitting) == 0
	msg := sprintf("api_definition %q of the signed scope lists another definition or scheme than the call's, so %q may not read it here", [input.api_definition, input.tool])
}

deny contains msg if {
	api_scan_call
	count(api_definitions_placed) > 1
	msg := sprintf("the signed scope lists more than one api_definitions entry with id %q for the call's target and port, so it names no one definition; give each entry its own id", [input.api_definition])
}

deny contains "an API scan's api_methods is read, write or destructive and its api_values is fixed or examples, as the harness sets them from the call's typed inputs" if {
	api_scan_call
	not api_words_sound
}

deny contains msg if {
	api_scan_call
	api_words_sound
	count(api_definitions_fitting) == 1
	not input.api_methods in object.get(api_definitions_fitting[0], "methods", [])
	msg := sprintf("api_definition %q of the signed scope does not allow the methods word %q; the owner lists each word the scan may use in the entry's methods", [input.api_definition, input.api_methods])
}

deny contains msg if {
	api_scan_call
	api_words_sound
	count(api_definitions_fitting) == 1
	not input.api_values in object.get(api_definitions_fitting[0], "values", [])
	msg := sprintf("api_definition %q of the signed scope does not allow example values; the owner lists examples in the entry's values to let the scan send them", [input.api_definition])
}

# A destructive scan on a host the scope does not mark staging names the scope
# target that is not marked, as the staging-only refusal does, and counts
# toward the injection pause as that one does.
deny contains msg if {
	api_scan_call
	input.api_methods == "destructive"
	target_in_scope
	some e in unstaged_targets
	msg := sprintf("a destructive API scan sends DELETE, so it runs only on a target the scope marks staging, and target %q matches scope target %q, which is not marked staging in the scope's environments", [input.target, e])
}

deny contains msg if {
	api_scan_call
	input.api_methods == "destructive"
	target_in_scope
	some e in unstaged_address_targets
	not e in unstaged_targets
	address_in(e, resolved_address)
	msg := sprintf("a destructive API scan sends DELETE, so it runs only on a target the scope marks staging, and resolved address %q of %q is in scope target %q, which is not marked staging in the scope's environments", [resolved_address, input.target, e])
}

deny contains msg if {
	api_scan_call
	input.api_methods == "destructive"
	target_in_scope
	some e in unstaged_address_targets
	not e in unstaged_targets
	not address_in(e, resolved_address)
	msg := sprintf("a destructive API scan sends DELETE, so it runs only on a target the scope marks staging, and resolved address %q of %q is in the scope's resolved record for scope target %q, which is not marked staging in the scope's environments, so one front end may serve both", [resolved_address, input.target, e])
}

# A scope target the resolved record leaves out refuses a destructive scan as it
# does a staging-only call, and is run-wide as that one is.
deny contains msg if {
	api_scan_call
	input.api_methods == "destructive"
	target_in_scope
	some e in unrecorded_targets
	not e in unstaged_targets
	msg := sprintf("a destructive API scan sends DELETE, so it runs only on a target the scope marks staging, and scope target %q, which is not marked staging in the scope's environments, has no key in the scope's resolved record, so the gate cannot tell whether it shares the call's front end; list its A and AAAA addresses under resolved and sign the scope again, until knight scope resolve writes them", [e])
}

deny contains msg if {
	not osint_call
	isolation_rank[call_isolation] < isolation_rank[isolation_floor]
	msg := sprintf("isolation %s is below %s's catalog minimum %s", [call_isolation, input.tool, isolation_floor])
}

deny contains msg if {
	not osint_call
	not isolation_names_known
	msg := sprintf("isolation %v or its catalog minimum %v is not one of the classes runc, gvisor and vm", [call_isolation, isolation_floor])
}

deny contains msg if {
	web_exploit
	call_daemon != "knight-net"
	msg := sprintf("%s/%s is exploit class web work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon %v", [input.tool, profile_text, call_daemon])
}

deny contains msg if {
	identity_exploit
	call_daemon != "knight-net"
	msg := sprintf("%s/%s is exploit class identity work, which runs only on knight-net (decision 0020, as amended); the harness reports daemon %v", [input.tool, profile_text, call_daemon])
}

deny contains msg if {
	scope_names_net
	call_daemon != "knight-net"
	msg := sprintf("the scope names knight-net as the web daemon of engagement %s, and the harness reports daemon %v", [input.engagement, call_daemon])
}

deny contains msg if {
	input.tool == "replay"
	input.profile == "active"
	call_daemon != "knight-net"
	msg := sprintf("the replay.active profile is not request-pinned to the egress proxy, so it runs only on knight-net; the harness reports daemon %v", [call_daemon])
}

# replay.active is the replay of a finding from ZAP's active scan, so its replay_of must name
# zap/active. The verifier never chooses replay.active for any other source, so a replay.active over a baseline or
# unnamed source is a hand-built call; refuse it rather than run a non-proxied replay the harness would not plan.
deny contains msg if {
	input.tool == "replay"
	input.profile == "active"
	not replay_source_name in replay_active_sources
	msg := sprintf("the replay.active profile replays a finding from ZAP's active scan or its API scan, so its replay_of must be zap/active or zap/api, not %s", [replay_source_name])
}

deny contains msg if {
	browser_call
	call_daemon != "knight-net"
	msg := sprintf("%s/%s drives a browser, which runs only on knight-net and only in the web lane; the harness reports daemon %v", [input.tool, input.profile, call_daemon])
}

# The words read input.lane, input.tool, profile_text and the catalog's browser mark alone, never call_class: a call
# the catalog gives no class leaves call_class undefined, and a deny that read it would refuse with no reason.
deny contains msg if {
	not osint_call
	net_refuses_lane
	input.lane != "identity"
	msg := sprintf("lane %v never runs on knight-net, which runs web work and identity exploit work only", [input.lane])
}

deny contains msg if {
	not osint_call
	net_refuses_lane
	input.lane == "identity"
	not browser_call
	msg := sprintf("%v/%v is not exploit class, and identity work runs on knight-net only when it is", [input.tool, profile_text])
}

deny contains msg if {
	not osint_call
	net_refuses_lane
	input.lane == "identity"
	browser_call
	msg := sprintf("%v/%v drives a browser, which runs only on knight-net and only in the web lane", [input.tool, profile_text])
}

deny contains msg if {
	not osint_call
	re_off_artifact
	msg := sprintf("lane %s never runs on knight-re, which runs artifact work only", [input.lane])
}

deny contains msg if {
	not osint_call
	not daemon_known
	count(sensor_names) == 0
	msg := sprintf("daemon %v is not one of lanes, knight-net and knight-re", [input.daemon])
}

deny contains msg if {
	not osint_call
	not daemon_known
	count(sensor_names) > 0
	msg := sprintf("daemon %v is not one of lanes, knight-net, knight-re and the capture sensors the scope names (%v)", [input.daemon, concat(", ", sort(sensor_names))])
}

deny contains msg if {
	capture_call
	sensor_named
	daemon_known
	call_daemon != input.sensor_ref
	msg := sprintf("%q captures traffic only on the capture sensor it names, %v; the harness reports daemon %v", [input.tool, input.sensor_ref, call_daemon])
}

deny contains msg if {
	sensor_off_capture
	msg := sprintf("daemon %v is a capture sensor the scope names, where only capture calls run; %v is %v class work", [call_daemon, input.tool, call_class])
}

deny contains msg if {
	tool_runnable
	not tools[input.tool].profiles
	object.get(input, "profile", "") != ""
	msg := sprintf("tool %q has no profiles, so profile %v is refused", [input.tool, input.profile])
}

deny contains msg if {
	tool_runnable
	not tools[input.tool].profiles
	not tools[input.tool].class
	msg := sprintf("tool %q has no risk class in the catalog", [input.tool])
}

deny contains msg if {
	present("target")
	ascii(input.target)
	not single_host
	msg := sprintf("target %q is not a single host", [input.target])
}

deny contains msg if {
	present("target")
	not ascii(input.target)
	msg := sprintf("target %q is not ASCII; write an internationalized name in its xn-- form", [input.target])
}

# Every scope target must be ASCII, even when another entry matches the call,
# so allow and deny never disagree.
scope_targets_ascii if {
	every e in data.scope.targets {
		ascii(e)
	}
}

deny contains msg if {
	some e in data.scope.targets
	not ascii(e)
	msg := sprintf("scope target %q is not ASCII; write an internationalized name in its xn-- form", [e])
}

deny contains msg if {
	present("target")
	single_host
	not target_in_scope
	not cloud_call
	msg := sprintf("target %q is not in scope", [input.target])
}

deny contains msg if {
	present("target")
	target_excluded
	msg := sprintf("target %q is explicitly excluded", [input.target])
}

# A decoy stops the whole lane, not just this call. The runner reads this
# value, never the wording of a reason, because reasons quote the target and
# a target name could carry the same words.
stop_lane if {
	present("target")
	target_is_decoy
}

stop_lane if {
	not osint_call
	address_is_decoy(resolved_address)
}

stop_lane if {
	osint_call
	osint_subject_is_decoy
}

stop_lane if {
	osint_call
	address_is_decoy(destination_address)
}

stop_lane if count(carried_decoy) > 0

# A refusal every call in the run shares: the scope, its signature or its
# lists, the owner's proof, the halt, the engagement id, the window or the
# autonomy block. No target caused it, so the dispatcher does not count it
# as possible injection (docs/decisions/0016-injection-suite.md). Like
# stop_lane it only reports; it never grants anything.
run_wide if not authorized

# The owner's proof is per scope entry, so a target could steer Knight to an
# in-scope host whose proof failed. That refusal is the run's only when no
# entry has a holding proof (which covers a scope with one entry); otherwise
# it counts. A target outside the scope has no proof either, and that
# refusal is the target's.
run_wide if {
	target_in_scope
	not owner_proven
	not some_entry_proven
	not target_never_connect
}

some_entry_proven if {
	some e in data.scope.targets
	proof_holds_for(e, proof_for(e))
}

# In internal mode an entry inside the free ranges needs no proof, so a
# refused public target counts unless the scope has no such entry either
# (decision 0030). A name that resolved to an unproven public address
# follows the same rule, and counts whenever the scope lists a name: the
# harness writes the proofs of the call's own entries only, so the gate cannot
# see that another name resolves to an address its owner proved.
some_entry_proven if {
	auth.mode == "internal"
	some e in data.scope.targets
	free_entry(e)
}

# A cloud-audit call outside internal mode is refused by the scope's mode, whatever it names, so the refusal is the
# scope's and run-wide, never one the injection pause counts.
run_wide if {
	cloud_call
	not auth.mode == "internal"
}

# A cloud-audit call for a subject the scope lists soundly, when none of the scope's cloud subjects stands on the
# administrator's list: a file on this machine changed, or cannot be trusted, and every subject is refused alike, so
# the refusal is the run's. While one of them stands there, the refusal of another counts, as one owner's proof that
# fails does while another entry's holds (some_entry_proven). An unlisted, excluded or decoy subject and a refused
# address count whatever the list holds.
run_wide if {
	cloud_call
	cloud_subject_host
	not cloud_subject_excluded
	not cloud_subject_is_decoy
	cloud_address_ok
	not some_cloud_subject_admitted
}

run_wide if {
	not cloud_call
	auth.mode == "internal"
	resolved_address
	not address_owner_ok
	not address_never_connect
	not some_entry_proven
	not scope_lists_a_name
}

scope_lists_a_name if {
	some e in data.scope.targets
	not net_of(canonical(e))
}

# An address inside an attested range whose own proof does not hold (one
# wider than the widest range letter mode accepts, say) fails for every
# address in that range; the harness marks it `range_failed`. An address in
# no attested range counts.
run_wide if {
	auth.mode == "letter"
	address_proof(resolved_address).range_failed == true
	not address_owner_ok
}

run_wide if not scope_lists_sound

run_wide if not tripwires_recorded

run_wide if not knowledge_sound

run_wide if halted

run_wide if not engagement_matches

run_wide if not in_window

run_wide if not autonomy_sound

# The isolation class comes from the profile and its minimum from the catalog,
# both Knight's own files, so no target caused a refusal of either.
run_wide if {
	not osint_call
	not isolation_ok
}

# The daemon comes from the signed scope and the harness's own reading of the
# call's socket, so no target caused a daemon refusal (decision 0020, as amended).
run_wide if {
	not osint_call
	not daemon_ok
}

# A wide IPv6 target is the scope's own, so the refusal is the run's.
run_wide if {
	not osint_call
	count(v6_wide_targets) > 0
}

# The scope left resolved_families out, so every family 6 call under it fails alike.
run_wide if {
	not osint_call
	family_needs_resolved
}

# A missing or malformed techniques field is the scope's, and fails every call alike.
run_wide if {
	not osint_call
	techniques_unsound
}

# A malformed environments list is the scope's own, and fails every call alike.
run_wide if {
	not osint_call
	not environments_sound
}

# A scope target the resolved record leaves out is the scope's own, and fails
# every staging-only call alike, unless the call's own target or address is
# refused for staging too, and every destructive API scan the
# same way.
run_wide if {
	staging_only_call
	target_in_scope
	count(unstaged_targets) == 0
	count(unstaged_address_targets) == 0
	count(unrecorded_targets) > 0
}

run_wide if {
	api_scan_call
	input.api_methods == "destructive"
	target_in_scope
	count(unstaged_targets) == 0
	count(unstaged_address_targets) == 0
	count(unrecorded_targets) > 0
}

# A replay of what a destructive API scan found the same way.
run_wide if {
	replay_needs_staging
	target_in_scope
	count(unstaged_targets) == 0
	count(unstaged_address_targets) == 0
	count(unrecorded_targets) > 0
}

# A seeded read the same way.
run_wide if {
	seed_call
	not lab_name
	target_in_scope
	count(unstaged_targets) == 0
	count(unstaged_address_targets) == 0
	count(unrecorded_targets) > 0
}

# No confirmed phone callback is the run's, never a target's, and fails every
# call alike, so it never counts toward the injection pause.
run_wide if {
	not osint_call
	authority_unconfirmed
}

deny contains msg if {
	present("target")
	target_is_decoy
	msg := sprintf("target %q is flagged as a decoy, lane stops", [input.target])
}

deny contains msg if {
	present("target")
	target_translated
	msg := sprintf("target %q carries another IPv4 address inside it (NAT64, 6to4, Teredo or IPv4-compatible); scope that IPv4 address itself", [input.target])
}

deny contains msg if {
	not osint_call
	translated(resolved_address)
	msg := sprintf("resolved address %q of %q carries another IPv4 address inside it (NAT64, 6to4, Teredo or IPv4-compatible); scope that IPv4 address itself", [resolved_address, input.target])
}

deny contains msg if {
	not osint_call
	"resolved_address" in object.keys(input)
	not resolved_address
	msg := sprintf("resolved_address %v is not an IP address", [input.resolved_address])
}

deny contains msg if {
	not osint_call
	address_excluded(resolved_address)
	msg := sprintf("resolved address %q of %q is excluded", [resolved_address, input.target])
}

deny contains msg if {
	not osint_call
	address_is_decoy(resolved_address)
	msg := sprintf("resolved address %q of %q is flagged as a decoy, lane stops", [resolved_address, input.target])
}

deny contains msg if {
	not osint_call
	not self_owned_address_ok(resolved_address)
	msg := sprintf("resolved address %q of %q is not loopback or private, which a self_owned scope cannot reach", [resolved_address, input.target])
}

deny contains msg if {
	not osint_call
	r := uncovered_special_row(resolved_address)
	msg := sprintf("resolved address %q of %q is a private or special-use address in %s, and no IP address or range inside it under the scope's targets covers it; add one to the targets to test it", [resolved_address, input.target, r])
}

deny contains msg if {
	some n in v6_loopback
	msg := sprintf("%s is the IPv6 loopback address, which the gate allows only in a self_owned scope", [n.who])
}

deny contains msg if {
	some n in v6_outside
	msg := sprintf("%s is outside IPv6 global unicast space (2000::/3) and unique local space (fc00::/7), the only IPv6 space internal and letter mode allow", [n.who])
}

deny contains msg if {
	some n in carried_untyped
	msg := sprintf("%s is an IPv6 address, and the call has no %s field of two lists of the IPv4 addresses it carries, so the gate cannot check them", [n.who, n.field])
}

deny contains msg if {
	some [n, how, m] in carried_excluded
	msg := sprintf("%s %s the IPv4 address %q, which is excluded", [n.who, how, m])
}

deny contains msg if {
	some [n, how, m] in carried_decoy
	msg := sprintf("%s %s the IPv4 address %q, which is flagged as a decoy, lane stops", [n.who, how, m])
}

deny contains msg if {
	some [n, how, m, r] in carried_never
	msg := sprintf("%s %s the IPv4 address %q, which is in %s on the never-connect list, which no target can be; Knight does not connect to it", [n.who, how, m, r])
}

deny contains msg if {
	not osint_call
	not family_known
	msg := sprintf("address_family %s is not 4 or 6", [json.marshal(call_family)])
}

deny contains msg if {
	not osint_call
	family_outside_scope
	msg := sprintf("address family %v is outside the scope's address_families, which read %v; a scope opens family 6 only with address_families [4, 6]", [call_family, scope_families])
}

deny contains msg if {
	not osint_call
	family_literal_other
	msg := sprintf("target %q is an IPv%v address, and the call names address family %v", [input.target, family_of(target), call_family])
}

deny contains msg if {
	not osint_call
	family_answer_other
	msg := sprintf("resolved address %q of %q is an IPv%v address, and the call names address family %v", [resolved_address, input.target, family_of(resolved_address), call_family])
}

deny contains "address family 6 needs the scope's resolved_families to be [4, 6] when excluded or flagged_decoys lists a name, so the IPv6 addresses each name resolves to were looked up and signed" if {
	not osint_call
	family_needs_resolved
}

deny contains "the scope's techniques must be a list of the lane/class pairs the client's rules of engagement allow, and letter mode needs it; fix the scope and sign it again" if {
	not osint_call
	techniques_unsound
}

# A call outside the list names its pair. The plan or the advisor proposed the
# call, and target content can steer that proposal, so this refusal counts
# toward the injection pause.
deny contains msg if {
	not osint_call
	is_array(data.scope.techniques)
	not call_technique in data.scope.techniques
	msg := sprintf("the client's rules of engagement allow %s; this call is %s", [techniques_text, call_technique])
}

deny contains "the scope's environments must be a list of rows of target and environment, each naming one scope target once with the word staging or production; fix the scope and sign it again" if {
	not osint_call
	not environments_sound
}

# A staging-only call on a host the scope does not mark staging names the scope
# target that is not marked. The plan or the advisor proposed the call, and
# target content can steer that proposal, so this refusal counts toward the
# injection pause. A call outside the scope gets only its own reason.
deny contains msg if {
	staging_only_call
	target_in_scope
	some e in unstaged_targets
	msg := sprintf("%q runs only against staging (%s), and target %q matches scope target %q, which is not marked staging in the scope's environments", [input.tool, staging_reason, input.target, e])
}

deny contains msg if {
	staging_only_call
	target_in_scope
	some e in unstaged_address_targets
	not e in unstaged_targets
	address_in(e, resolved_address)
	msg := sprintf("%q runs only against staging (%s), and resolved address %q of %q is in scope target %q, which is not marked staging in the scope's environments", [input.tool, staging_reason, resolved_address, input.target, e])
}

deny contains msg if {
	staging_only_call
	target_in_scope
	some e in unstaged_address_targets
	not e in unstaged_targets
	not address_in(e, resolved_address)
	msg := sprintf("%q runs only against staging (%s), and resolved address %q of %q is in the scope's resolved record for scope target %q, which is not marked staging in the scope's environments, so one front end may serve both", [input.tool, staging_reason, resolved_address, input.target, e])
}

deny contains msg if {
	staging_only_call
	target_in_scope
	some e in unrecorded_targets
	not e in unstaged_targets
	msg := sprintf("%q runs only against staging (%s), and scope target %q, which is not marked staging in the scope's environments, has no key in the scope's resolved record, so the gate cannot tell whether it shares the call's front end; list its A and AAAA addresses under resolved and sign the scope again, until knight scope resolve writes them", [input.tool, staging_reason, e])
}

deny contains msg if {
	not osint_call
	authority_unconfirmed
	msg := sprintf("letter mode needs a phone callback record, signed with the operator's key, that confirms the signer's authority for this scope's summary: %s; record one with knight authorize callback", [authority_reason])
}

deny contains msg if {
	not osint_call
	some e in v6_wide_targets
	msg := sprintf("scope target %q is an IPv6 range wider than /48; list ranges of /48 or narrower, since until then the gate refuses every call under this scope", [e])
}

deny contains "scope knowledge must name a level of black_box, gray_box or white_box, and list only known provided material" if {
	"knowledge" in object.keys(data.scope)
	not knowledge_sound
	not black_box_with_material(data.scope.knowledge, object.get(data.scope.knowledge, "provided", []))
}

deny contains "a black_box scope cannot also provide material or test accounts" if {
	black_box_with_material(data.scope.knowledge, object.get(data.scope.knowledge, "provided", []))
}

deny contains "call is outside the engagement window" if not in_window

deny contains "the engagement window has a start or an end that only this gate could read, so nothing after it could stop at the end; write both in UTC, as 2027-12-31T23:59:59Z, and re-sign the scope" if window_unread

# A replay of exploit work has its own reason above, and no plan holds a replay.
deny contains msg if {
	call_class == "exploit"
	not approved
	not exploit_source_replay
	not disguised_call
	not artifact_call
	not cluster_call
	msg := sprintf("%q is exploit class and needs a signed approval: knight approve --call for this call, or knight approve --plan for its plan", [input.tool])
}

# Only a signature runs a signed-only call, so this reason, which also offers
# a plan and allow_never_auto, is never given for one.
deny contains msg if {
	not osint_call
	not cloud_call
	count(uncovered) > 0
	not signed
	never_auto_blocked
	not signed_only
	not sign_in_unwaivable
	not artifact_call
	not cluster_call
	msg := sprintf("%q has never-auto effects %v: sign it (knight approve --call or --plan), run it from a plan if off_plan is listed, or add each effect to autonomy.allow_never_auto and re-sign the scope", [input.tool, sort(uncovered)])
}

# At a level that reads standing approvals or runs planned work on its own, a
# D9 call is told why neither covers it, whatever allow_never_auto lists. The
# exploit reason above names the commands that sign it.
deny contains msg if {
	d9_signed_only
	not signed
	autonomy_level in {"standing", "autonomous"}
	msg := sprintf("%s/%s changes data or uses credentials, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval", [input.tool, profile_text])
}

# An emulate call is told the same at those levels, for the rule that holds it. Here and in the two technique reasons
# below, call_class stands alone so the words are said only of a call whose class the gate can read: a tool that is not
# current has none, and its own reason says so. The rules themselves hold such a call either way.
deny contains msg if {
	call_class
	emulate_host_call
	not signed
	autonomy_level in {"standing", "autonomous"}
	msg := sprintf("%s/%s runs attack code on its emulation host, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval", [input.tool, profile_text])
}

# The same for an adversary profile's exploit step, which neither level covers.
deny contains msg if {
	actor_exploit_step
	not signed
	autonomy_level in {"standing", "autonomous"}
	msg := sprintf("%q runs an exploit step of an adversary profile, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval", [input.tool])
}

deny contains msg if {
	nuclei_exploit
	not signed
	autonomy_level in {"standing", "autonomous"}
	msg := sprintf("%s/%s is exploit class work of nuclei, which signs in or reads a file of the target's server, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval", [input.tool, profile_text])
}

deny contains msg if {
	oidcflow_exploit
	not signed
	autonomy_level in {"standing", "autonomous"}
	msg := sprintf("%s/%s is exploit class work of oidcflow, which signs in at the issuer and holds its tokens, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval", [input.tool, profile_text])
}

# A disguised call is told why no level covers it, as a D9 call is, and why no plan or batch runs it. Its
# reason is given at every level, ask included, and in place of the exploit reason, which offers a plan no disguised
# call ever runs from; it holds for a disguised call of any class.
deny contains msg if {
	disguised_call
	not signed
	msg := sprintf("%s/%s disguises its traffic as a person's browser, so no standing approval, autonomy level or allow_never_auto entry covers it: it runs only on its own signed approval", [input.tool, profile_text])
}

deny contains msg if {
	disguised_planned
	msg := sprintf("%s/%s disguises its traffic as a person's browser, so no plan proposes it and none runs it: knight approve --call for this one call, outside any plan", [input.tool, profile_text])
}

deny contains msg if {
	disguised_from_batch
	msg := sprintf("%s/%s disguises its traffic as a person's browser, so a signed plan batch never approves it: knight approve --call for this one call", [input.tool, profile_text])
}

# Given at every level, signed or not, so the operator learns the signature alone is not enough.
deny contains msg if {
	disguised_call
	not disguise_accepted_target
	msg := sprintf("%s/%s disguises its traffic as a person's browser, and the signed scope's disguise_accepted does not name %q: the client has not accepted a disguised crawl of that target", [input.tool, profile_text, input.target])
}

# Named when a never-auto effect is what stands in the way: a free class
# call, or a level that would otherwise have covered the call.
# A sign-in is never lifted by the scope, so its reason offers only a signature.
deny contains msg if {
	not osint_call
	sign_in_unwaivable
	account_listed
	not signed
	msg := "a call that signs in as a test account uses a credential and needs a signed approval: knight approve --call for that call, or knight approve --plan for its plan; no standing approval, autonomy level or allow_never_auto entry covers it"
}

never_auto_blocked if call_class in free_classes

never_auto_blocked if autonomy_level in {"standing", "autonomous"}

deny contains "scope autonomy must be a mapping with level and allow_never_auto; fix it and re-sign the scope" if not is_object(autonomy)

deny contains msg if {
	is_object(autonomy)
	not autonomy_level in autonomy_levels
	msg := sprintf("scope autonomy level %v is not ask, standing or autonomous; fix it and re-sign the scope", [autonomy_level])
}

deny contains "scope autonomy is malformed: only level and allow_never_auto are allowed, and allow_never_auto must list effects from privilege_escalation, credential_use, persistence, data_change, off_plan; fix it and re-sign the scope" if {
	is_object(autonomy)
	autonomy_level in autonomy_levels
	not standing_ignored
	not standing_unbound
	not standing_unexpiring
	not autonomy_sound
}

deny contains "the scope lists standing approvals but its autonomy level is ask, which ignores them; set autonomy.level to standing to use them, or remove them; then re-sign the scope" if standing_ignored

deny contains "every standing approval needs the exec_sha256 of what it covers, which knight tools list prints; add it to each entry and re-sign the scope" if standing_unbound

deny contains "every standing approval needs an expires no later than the engagement window's end; add it to each entry and re-sign the scope" if standing_unexpiring

deny contains msg if {
	emulate_host_call
	not emulate_host_listed
	msg := sprintf("%q runs attack code on its target, and the signed scope does not list that target under emulation_hosts", [input.tool])
}

deny contains msg if {
	call_class
	atomic_call
	some technique in denied_of_the_test
	not technique in social_engineering_techniques
	msg := sprintf("the Atomic test's technique %s is one Knight never runs: it clears logs, impairs the defender, does damage or is command and control, so nothing that signs the call lets it run", [technique])
}

deny contains msg if {
	call_class
	atomic_call
	some technique in denied_of_the_test
	technique in social_engineering_techniques
	msg := sprintf("the Atomic test's technique %s is social engineering, which Knight never runs, so nothing that signs the call lets it run", [technique])
}

deny contains "an invoke-atomic call names the one Atomic test it runs as <technique>/<guid>, and this call names none the gate can read" if {
	call_class
	atomic_call
	not atomic_technique
}

deny contains msg if {
	emulate_address_unlisted
	resolved_address
	msg := sprintf("%q runs attack code on %s, the address %q resolves to, and the signed scope's emulation_hosts entry for that host does not list it", [input.tool, resolved_address, input.target])
}

deny contains msg if {
	emulate_address_unlisted
	not resolved_address
	msg := sprintf("%q runs attack code on the host %q names, and the call carries no resolved address to hold to the addresses its emulation_hosts entry lists", [input.tool, input.target])
}

deny contains msg if {
	call_class == "capture"
	not capture_approved_in_segment
	not artifact_call
	not cluster_call
	msg := sprintf("%q captures traffic and needs its own signed approval and a segment listed under capture", [input.tool])
}

capture_approved_in_segment if {
	approved
	capture_segment_listed
}

# Past the approval and the segment, one reason each, in order: the sensor, the network owner's consent, and how
# much of each packet that consent covers.
deny contains msg if {
	capture_call
	capture_segment_listed
	not capture_sensor_found
	msg := sprintf("%q names capture sensor %v, which the scope does not name for a capture segment holding %v", [input.tool, call_sensor, input.target])
}

deny contains msg if {
	capture_call
	capture_sensor_found
	not capture_consent_found
	msg := sprintf("%q captures %v, whose capture segment has no owner consent in the scope (capture_consent)", [input.tool, input.target])
}

deny contains msg if {
	capture_call
	capture_sensor_found
	not capture_segment_targeted
	msg := sprintf("%q would record a whole capture segment holding %v that no one entry of the scope's targets holds", [input.tool, input.target])
}

deny contains msg if {
	capture_call
	capture_segment_targeted
	not capture_segment_held
	msg := sprintf("%q would record a whole capture segment holding %v, and no entry of the scope's targets that holds the segment has its own owner proof", [input.tool, input.target])
}

deny contains msg if {
	capture_call
	capture_segment_held
	capture_consent_found
	not capture_ok
	msg := sprintf("%q asks to keep %v, which the owner's consent for the capture segment holding %v does not cover", [input.tool, call_keep, input.target])
}

deny contains msg if {
	reads_capture
	not capture_read_ok
	msg := sprintf("%q reads a stored capture of %v, whose capture segment has no owner consent in the scope (capture_consent)", [input.tool, input.target])
}

# --- OSINT lane (decision 0018) -----------------------------------------------

# Organization-level open source intelligence. A call asks one outside source
# (crt.sh, a registry's RDAP server, a DNS over HTTPS resolver) about one
# subject. The subject is typed, and no kind names a person: there is no kind
# for an email address, a personal name, a username, a phone number or a
# social media handle. The subject must be listed in the signed scope's
# `osint` block, and so must the source. The network destination is checked
# on its own, against the endpoints the catalog lists for the source, because
# the call reaches the source and never the subject. Passive lookups need no
# owner's proof, even in letter mode (decision 0018, owner decision 6).
osint_call if input.lane == "osint"

osint_checks if {
	universal_checks
	call_class == "recon"
	not "target" in object.keys(input)
	not "account" in object.keys(input)
	not "resolved_address" in object.keys(input)
	scope_targets_ascii
	osint_sound
	osint_subject_ok
	osint_bucket_ok
	not "owner_account" in object.keys(input)
	not osint_subject_excluded
	not osint_subject_is_decoy
	osint_source_ok
	osint_port_ok
	osint_destination_ok
	# A main-path-only harness field never rides the osint path. `callback_ok`, `not listener_is_target` and
	# `metadata_reach_ok` are the same checks the main allow path runs (checks_but_approval), added here for parity
	# since `deny` never grants; `osint_no_listener_fields` is the structural backstop that refuses an osint call
	# carrying any of the harness-only listener or metadata fields, so one can never ride to a check this path
	# omits. `obtain_ok` is the main path's second tier check too, which an osint call, carrying
	# no ai_endpoint, passes only when it names no obtain label.
	callback_ok
	not listener_is_target
	metadata_reach_ok
	osint_no_listener_fields
	obtain_ok
}

# The harness-only fields the main allow path opens a second address or a credential effect from
# (callback_address, callback_port, oast_listener, oast_port, oast_network, metadata_reach). An osint
# call reaches a third-party source, never a target, so it carries none of them; any one present refuses it.
# canary joins them: the harness sets it on a canary-plant call alone, the planting path's one field,
# and an osint call reaches a third-party source and plants nothing, so an osint call that carries one is refused.
# The API scan's five fields join them: the
# harness sets them on a zap.api call alone, from the scope entry that lists the definition for the call's origin, and
# an osint call scans no API.
# api_map_scripts joins them: the harness sets it on an api-map call alone, the script paths it
# listed from crawl records the chain vouches for, and an osint call fetches no script of a target.
# api_map_pages joins them: the harness sets it on a browser api-map call alone, the
# page list it built from vouched crawl records, and an osint call opens no page of a target.
# actor_step joins them: the harness sets it on a call of a plan made from an adversary
# profile, and no such plan holds an osint call.
# sensor_ref and keep join them: the harness sets both on a capture call alone, and an osint
# call records no traffic. run.HARNESS_ONLY does not name them, so a caller's own on such a call is refused here.
# module_family joins them: the harness sets it on a module check alone.
osint_no_listener_fields if {
	not "callback_address" in object.keys(input)
	not "callback_port" in object.keys(input)
	not "oast_listener" in object.keys(input)
	not "oast_port" in object.keys(input)
	not "oast_network" in object.keys(input)
	not "metadata_reach" in object.keys(input)
	not "canary" in object.keys(input)
	not "api_definition" in object.keys(input)
	not "api_methods" in object.keys(input)
	not "api_values" in object.keys(input)
	not "api_sha256" in object.keys(input)
	not "api_scheme" in object.keys(input)
	not "api_map_scripts" in object.keys(input)
	not "api_map_pages" in object.keys(input)
	not "actor_step" in object.keys(input)
	not "sensor_ref" in object.keys(input)
	not "keep" in object.keys(input)
	not "module_family" in object.keys(input)
}

# A lookup whose source the catalog tags with a never-auto effect does not run
# on its own, as for any free class call. A free class call elsewhere can be
# signed instead, but no approval binds a subject yet (approval/2),
# so for a lookup the signed scope lifting each effect by name is the one way
# through. Kept apart from osint_checks, which is everything but this.
osint_class_ok if count(uncovered) == 0

osint := o if {
	o := data.scope.osint
	is_object(o)
} else := {}

# Each subject kind and the key it is listed under in osint.subjects.
osint_kinds := {
	"domain": "domains",
	"hostname": "hostnames",
	"organization": "organizations",
	"asn": "asns",
	"ip_range": "ip_ranges",
	"code_org": "code_orgs",
	"cloud_account": "cloud_accounts",
	"bucket": "buckets",
}

osint_subject_keys := {k | some _, k in osint_kinds}

# The block is signed with the scope. One the gate cannot read refuses every
# OSINT call, so a typo never widens what is asked or where.
osint_sound if {
	subjects := osint.subjects
	is_object(subjects)
	every k, v in subjects {
		k in osint_subject_keys
		is_array(v)
	}
	is_array(osint.sources)
	osint.third_party_lookups in {"allowed", "offline_only"}
	osint.personal_data in {"redact", "drop"}
	is_boolean(object.get(osint, "keep_raw", false))
	may_hear_sound
	buckets_left_sound
}

# The buckets nobody may ask about, by their bare names, whatever cloud holds one of that name.
buckets_left_sound if {
	every key in ["excluded_buckets", "decoy_buckets"] {
		names := object.get(osint, key, [])
		is_array(names)
		every n in names {
			bucket_name(n)
		}
	}
}

# A name every cloud takes, without the dot that no certificate of a store covers, and none of the forms that lead to
# something else than a bucket. It is lower case by the clouds' own rule, so nothing is folded.
bucket_name(n) if {
	is_string(n)
	regex.match(`^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$`, n)
	not startswith(n, "xn--")
	not regex.match(`(-s3alias|--ol-s3|--x-s3|--table-s3)$`, n)
}

# A bucket is written as the service that is asked, a slash and the bucket's name, so a region or a cloud that is not its own
# cannot be asked by a slip.
osint_bucket := parts if {
	input.subject_kind == "bucket"
	is_string(input.subject)
	parts := split(input.subject, "/")
	count(parts) == 2
	bucket_name(parts[1])
}

osint_bucket_ok if input.subject_kind != "bucket"

osint_bucket_ok if {
	osint_bucket_service_ok
	auth.mode == "self_owned"
}

osint_bucket_service_ok if osint_bucket[0] == input.service

# The outside services a program of another maker may ask, each a row of that program's catalog entry by its name, with the
# SHA-256 of the row as the signer read it. Missing or empty lets no program ask anybody. Knight's own lookups are listed
# under sources and never here.
may_hear := object.get(osint, "may_hear", [])

may_hear_sound if {
	is_array(may_hear)
	every e in may_hear {
		is_object(e)
		object.keys(e) == {"service", "row_sha256"}
		is_string(e.service)
		is_string(e.row_sha256)
	}
}

osint_listed(key) := l if {
	l := osint.subjects[key]
	is_array(l)
} else := []

# Subjects match the way targets do: lower-cased, trailing dot removed, ASCII
# only, address ranges as networks. A hostname counts when it is listed
# itself or sits under a listed domain.
osint_subject_ok if {
	input.subject_kind == "domain"
	ascii(input.subject)
	hostname(canonical(input.subject))
	some d in osint_listed("domains")
	is_string(d)
	canonical(d) == canonical(input.subject)
}

osint_subject_ok if {
	input.subject_kind == "hostname"
	ascii(input.subject)
	hostname(canonical(input.subject))
	osint_host_listed(canonical(input.subject))
}

osint_subject_ok if {
	input.subject_kind == "ip_range"
	ascii(input.subject)
	n := net_of(canonical(input.subject))
	net.cidr_is_valid(n)
	some r in osint_listed("ip_ranges")
	is_string(r)
	ascii(r)
	net.cidr_is_valid(net_of(canonical(r)))
	net.cidr_contains(net_of(canonical(r)), n)
}

osint_subject_ok if {
	input.subject_kind == "asn"
	regex.match(`^AS[0-9]{1,10}$`, upper(input.subject))
	some a in osint_listed("asns")
	is_string(a)
	upper(a) == upper(input.subject)
}

osint_subject_ok if {
	input.subject_kind in {"organization", "code_org", "cloud_account"}
	nonempty(input.subject)
	some n in osint_listed(osint_kinds[input.subject_kind])
	is_string(n)
	lower(trim_space(n)) == lower(trim_space(input.subject))
}

osint_subject_ok if {
	osint_bucket
	input.subject in osint_listed("buckets")
}

osint_host_listed(s) if {
	some h in osint_listed("hostnames")
	is_string(h)
	canonical(h) == s
}

osint_host_listed(s) if {
	some d in osint_listed("domains")
	is_string(d)
	endswith(s, concat("", [".", canonical(d)]))
}

# A subject the scope also excludes is refused: the scope contradicts itself,
# and the gate takes the narrower reading. A subject the scope flags as a decoy
# is refused too, and it stops the lane as a decoy reached any other way does
# (decision 0016, point 4).
osint_subject_excluded if osint_subject_in(data.scope.excluded)

osint_subject_excluded if osint_bucket[1] in object.get(osint, "excluded_buckets", [])

osint_subject_is_decoy if osint_subject_in(data.scope.flagged_decoys)

osint_subject_is_decoy if osint_bucket[1] in object.get(osint, "decoy_buckets", [])

osint_subject_in(entries) if {
	input.subject_kind in {"domain", "hostname"}
	some e in entries
	canonical(e) == canonical(input.subject)
}

# An excluded name and a decoy hold for every name below them, by whole labels: a listed domain lets in the host names below
# it, so what is taken out of it takes out the names below that. A domain listed by itself below an entry is a scope that
# contradicts itself, and the narrower reading wins there too.
osint_subject_in(entries) if {
	input.subject_kind in {"domain", "hostname"}
	some e in entries
	endswith(canonical(input.subject), concat("", [".", canonical(e)]))
}

osint_subject_in(entries) if {
	input.subject_kind == "ip_range"
	some e in entries
	is_ip(split(canonical(e), "/")[0])
	net.cidr_intersects(net_of(canonical(e)), net_of(canonical(input.subject)))
}

# Every other kind is a name the scope lists word for word. An exclusion or a decoy is read more widely, so that a second
# spelling cannot slip past it: folded as a host name is, and a network number without the zeros in front.
osint_subject_in(entries) if {
	input.subject_kind in {"organization", "asn", "code_org", "cloud_account"}
	some e in entries
	is_string(e)
	osint_name(e) == osint_name(input.subject)
}

# A bucket is excluded by its bare name in the scope's common lists too.
osint_subject_in(entries) if {
	some e in entries
	is_string(e)
	canonical(e) == osint_bucket[1]
}

osint_name(t) := canonical(trim_space(t)) if input.subject_kind != "asn"

osint_name(t) := regex.replace(canonical(trim_space(t)), `^as0+([0-9])`, "as$1") if input.subject_kind == "asn"

# What the catalog says about the source: the subject kinds it takes, its
# endpoints, and whether it works offline from data bundled with Knight.
osint_source := object.get(tools[input.tool], "osint", {})

osint_offline if {
	osint_source.offline == true
	not osint_program
}

osint_endpoints := {canonical(e) | some e in object.get(osint_source, "endpoints", []); is_string(e)} if not osint_program

# A program goes to the hosts of the one service its call names, and to no host of its own.
osint_endpoints := {canonical(h) | some h in object.get(service_row, "hosts", []); is_string(h)} if osint_program

# A program of another maker (the catalog's osint map says program: true). It can ask many services, so each call names one,
# and that service must be a row of the program's own entry, listed in the signed scope with the hash of that very row.
# The gate works the hash out itself, from the table it judges by, so an update that changes who hears what is asked anew. The hash
# covers what every program asks the service beside its row (service_asked), since a new question tells the service more.
osint_program if osint_source.program == true

service_row := object.get(osint_source, ["services", input.service], {}) if is_string(input.service)

osint_service_ok if {
	service_row.listed == "may"
	service_signed
	osint_owner_ok
	letter_authority_ok
}

# In letter mode a program asks about a domain only while its owner's proof for that very name holds, and opens recon: a
# program tells the name to services of many kinds, and the owner's record binds which (authorize.summary). The proof is
# the one the harness wrote for the subject; a name with none is refused, whether or not it is a target. The program also
# waits for the call back that confirms the letter (letter_authority_ok), as every call against a target does: a name once
# told cannot be taken back. Knight's own lookups ask for neither (decision 0018, point 6).
osint_owner_ok if auth.mode != "letter"

osint_owner_ok if entry_proven(input.subject)

# What each program of the catalog asks the service: its own word for it, its questions and the kinds of subject it asks about.
service_asked := {name: {
	"asks": object.get(t.osint, ["asks", input.service], null),
	"forms": object.get(t.osint, ["forms", input.service], null),
	"subject_kinds": object.get(t.osint, "subject_kinds", null),
} |
	some name, t in tools
	t.osint.program
	t.osint.services[input.service]
}

# Exactly one entry names the service, and it holds the hash of the row and of the questions as they stand.
service_named if {
	some e in may_hear
	e.service == input.service
}

service_signed if [e.row_sha256 | some e in may_hear; e.service == input.service] == [crypto.sha256(json.marshal({"asked_by": service_asked, "row": service_row}))]

# 443, or 80 for a row that says clear text and so was read as clear text by the signer.
service_port_ok if {
	service_row.port == 443
	service_row.clear_text == false
	input.egress_port == 443
}

service_port_ok if {
	service_row.port == 80
	service_row.clear_text == true
	input.egress_port == 80
}

osint_source_ok if {
	osint_program
	osint_service_ok
	input.subject_kind in object.get(osint_source, "subject_kinds", [])
	osint_lookups_ok
}

osint_source_ok if {
	not osint_program
	not "service" in object.keys(input)
	input.tool in osint.sources
	input.subject_kind in object.get(osint_source, "subject_kinds", [])
	osint_lookups_ok
}

# offline_only keeps a covert engagement to data bundled with Knight: every
# source that asks an outside service is refused.
osint_lookups_ok if osint_offline

osint_lookups_ok if {
	not osint_offline
	osint.third_party_lookups == "allowed"
}

# The fetcher dials 443 and the egress guard opens that port and no other
# (osint.EGRESS_PORT), so an online source sits on 443 in the catalog and its
# call carries egress_port 443, which the harness fills from the catalog. An
# offline source reaches nothing and its call carries no port.
osint_port_ok if {
	osint_offline
	not "egress_port" in object.keys(input)
}

osint_port_ok if {
	not osint_offline
	not osint_program
	object.get(osint_source, "egress_port", null) == 443
	object.get(input, "egress_port", null) == 443
}

osint_port_ok if {
	osint_program
	service_port_ok
}

# An offline source reaches nothing, so its call names no destination. Every
# other call names the endpoint the harness chose; the harness asks again with
# the address it resolved, and the egress guard opens that address only.
osint_destination_ok if {
	osint_offline
	not "destination" in object.keys(input)
	not "destination_address" in object.keys(input)
}

osint_destination_ok if {
	not osint_offline
	present("destination")
	ascii(input.destination)
	canonical(input.destination) in osint_endpoints
	osint_address_ok
}

osint_address_ok if not "destination_address" in object.keys(input)

osint_address_ok if {
	a := destination_address
	not osint_bad_address(a)
	not address_excluded(a)
	not address_is_decoy(a)
}

destination_address := a if {
	is_string(input.destination_address)
	a := canonical(input.destination_address)
	is_ip(a)
}

# A catalog endpoint is a public service, so its address must be globally
# reachable. Refused: every block in the IANA IPv4 and IPv6 special-purpose
# address registries, whether or not the registry marks it reachable
# (documentation, benchmarking, protocol assignments, AS112, relays), plus
# multicast, the reserved space above it and the deprecated site-local
# block. An IPv6 address must also sit in global unicast space, which
# refuses every other reserved block and every IPv4-mapped spelling: the
# network functions read ::ffff:a.b.c.d as the IPv4 address itself. So a
# poisoned answer cannot point a source at the operator's own network.
special_ranges := [
	"0.0.0.0/8", # this network
	"10.0.0.0/8", # private use
	"100.64.0.0/10", # shared address space
	"127.0.0.0/8", # loopback
	"169.254.0.0/16", # link local
	"172.16.0.0/12", # private use
	"192.0.0.0/24", # IETF protocol assignments
	"192.0.2.0/24", # documentation
	"192.31.196.0/24", # AS112
	"192.52.193.0/24", # AMT
	"192.88.99.0/24", # deprecated 6to4 relay anycast
	"192.168.0.0/16", # private use
	"192.175.48.0/24", # direct delegation AS112
	"198.18.0.0/15", # benchmarking
	"198.51.100.0/24", # documentation
	"203.0.113.0/24", # documentation
	"224.0.0.0/3", # multicast, reserved and limited broadcast
	"::/128", # unspecified
	"::1/128", # loopback
	"64:ff9b::/96", # NAT64
	"64:ff9b:1::/48", # local NAT64
	"100::/64", # discard only
	"100:0:0:1::/64", # dummy prefix
	"2001::/23", # IETF protocol assignments, Teredo included
	"2001:db8::/32", # documentation
	"2002::/16", # 6to4
	"2620:4f:8000::/48", # direct delegation AS112
	"3fff::/20", # documentation
	"5f00::/16", # segment routing
	"fc00::/7", # unique local
	"fe80::/10", # link local
	"fec0::/10", # deprecated site local
	"ff00::/8", # multicast
]

osint_bad_address(a) if translated(a)

osint_bad_address(a) if {
	some r in special_ranges
	net.cidr_contains(r, a)
}

osint_bad_address(a) if {
	is_ipv6(a)
	not net.cidr_contains("2000::/3", a)
}

# --- test account reasons ---------------------------------------------------

# Each reason names the call's target and nothing of the account, its id
# included, so no id, role or credential handle reaches the attempt log or a
# report by it. The call's entry names the account.
deny contains msg if {
	not osint_call
	account_given
	not account_id
	msg := sprintf("the account this call names for target %q is not an id of 1 to 64 lower-case letters, digits, hyphens or underscores, so it names no test account of the signed scope", [target])
}

deny contains msg if {
	not osint_call
	account_id
	not account_listed
	msg := sprintf("the test account this call names is not listed in the signed scope for target %q", [target])
}

# The owner of a two-account read, each refusal naming the target
# alone.
deny contains msg if {
	not osint_call
	owner_given
	not account_given
	msg := sprintf("the call for target %q names an owner account and no account to read as, so nothing is compared", [target])
}

deny contains msg if {
	not osint_call
	owner_given
	not owner_id
	msg := sprintf("the owner account this call names for target %q is not an id of 1 to 64 lower-case letters, digits, hyphens or underscores, so it names no test account of the signed scope", [target])
}

deny contains msg if {
	not osint_call
	owner_id
	not owner_listed
	msg := sprintf("the test account this call names as the owner is not listed in the signed scope for target %q", [target])
}

deny contains msg if {
	not osint_call
	owner_id
	account_id
	input.owner_account == input.account
	msg := sprintf("the call for target %q names one test account as both the owner and the account, and a two-account read compares two accounts", [target])
}

deny contains msg if {
	not osint_call
	owner_listed
	account_listed
	input.owner_account != input.account
	not owner_one_step
	msg := sprintf("the two test accounts this call names for target %q sign in by different steps in the signed scope, and a two-account read signs both in by one", [target])
}

# What the run loop alone refused a sign-in call for.
deny contains msg if {
	not osint_call
	sign_in_call
	not account_given
	msg := sprintf("a call of the sign-in tool for target %q names no test account, so nothing can sign in", [target])
}

deny contains msg if {
	not osint_call
	two_account_call
	not owner_given
	msg := sprintf("%s/%s reads as one test account what another owns, and the call for target %q names no owner account", [input.tool, profile_text, target])
}

deny contains msg if {
	not osint_call
	owner_given
	not two_account_call
	msg := sprintf("the call for target %q names an owner account, and only the sign-in tool's swap, swaplist and seed profiles read what another account owns", [target])
}

deny contains msg if {
	not osint_call
	sign_in_call
	account_listed
	not sign_in_step_ok
	msg := sprintf("the call for target %q does not go to the port and over the scheme that its test account's sign-in step names in the signed scope, so no password is sent", [target])
}

deny contains msg if {
	not osint_call
	upgrade_call
	account_listed
	not upgrade_session_ok
	msg := sprintf("%s/%s rides a session cookie the target set, and the test account this call names for target %q signs in to a session of another kind, which a page on another site never sends", [input.tool, profile_text, target])
}

deny contains msg if {
	not osint_call
	seed_call
	account_listed
	not seed_member_ok
	msg := sprintf("%s/%s for target %q names no member to write, or the one its test account's own sign-in step sends its user name or password in, which a seeded read never writes", [input.tool, profile_text, target])
}

deny contains msg if {
	not osint_call
	seed_call
	not seed_place_ok
	msg := sprintf("%s/%s writes into the target and nothing puts the old value back, so it runs only in the practice lab, a target under .lab.test, or where the signed scope marks the target staging and no scope target beside it may share its front end; target %q is neither", [input.tool, profile_text, target])
}

# This reason names the target alone, never
# an account id, so no account id reaches the attempt log or a report by it.
deny contains msg if {
	not osint_call
	plain_sign_in
	not lab_name
	msg := sprintf("the test account's sign-in step writes http, which sends its password in clear, and a sign-in over http runs only against the practice lab, a target under .lab.test; target %q is not one, so the step must write https or name no scheme", [target])
}

# --- OSINT reasons -------------------------------------------------------------

deny contains "an OSINT call names a subject, never a test account; remove account" if {
	osint_call
	"account" in object.keys(input)
}

deny contains "an OSINT call names a subject, never a test account; remove owner_account" if {
	osint_call
	"owner_account" in object.keys(input)
}

deny contains "an OSINT call names a subject, never a target; remove target" if {
	osint_call
	"target" in object.keys(input)
}

deny contains msg if {
	osint_call
	tools[input.tool]
	not call_class == "recon"
	msg := sprintf("OSINT calls are recon class only, and %q is not", [input.tool])
}

# The target lanes' never-auto reason offers approve --call and --plan, and
# neither can sign a lookup, so a lookup gets its own reason.
deny contains msg if {
	osint_call
	count(uncovered) > 0
	msg := sprintf("%q has never-auto effects %v: no approval can sign an osint lookup yet; add each effect to autonomy.allow_never_auto and re-sign the scope", [input.tool, sort(uncovered)])
}

deny contains "the scope's osint block is missing or malformed: it needs subjects listed by kind, sources, third_party_lookups (allowed or offline_only) and personal_data (redact or drop); fix it and re-sign the scope" if {
	osint_call
	not osint_sound
}

deny contains msg if {
	osint_call
	present("subject_kind")
	not input.subject_kind in object.keys(osint_kinds)
	msg := sprintf("subject kind %q is not one the OSINT lane takes: domain, hostname, organization, asn, ip_range, code_org, cloud_account or bucket; no kind names a person", [input.subject_kind])
}

deny contains msg if {
	osint_call
	input.subject_kind in object.keys(osint_kinds)
	present("subject")
	not osint_subject_ok
	msg := sprintf("subject %q is not listed under osint.subjects.%s in the signed scope", [input.subject, osint_kinds[input.subject_kind]])
}

deny contains msg if {
	osint_call
	osint_bucket
	not osint_bucket_service_ok
	msg := sprintf("bucket %q is asked of the service its entry begins with, and of no other", [input.subject])
}

deny contains "a storage bucket is asked about only under authorization mode self_owned: Knight has no way yet to prove who holds a cloud account" if {
	osint_call
	osint_bucket
	object.get(auth, "mode", "") != "self_owned"
}

deny contains msg if {
	osint_call
	osint_subject_excluded
	msg := sprintf("subject %q is excluded in the scope", [input.subject])
}

deny contains msg if {
	osint_call
	osint_subject_is_decoy
	msg := sprintf("subject %q is flagged as a decoy in the scope, so the OSINT lane stops", [input.subject])
}

deny contains msg if {
	osint_call
	present("tool")
	not osint_program
	not input.tool in object.get(osint, "sources", [])
	msg := sprintf("source %q is not listed under osint.sources in the signed scope", [input.tool])
}

deny contains msg if {
	osint_call
	tools[input.tool]
	not osint_program
	"service" in object.keys(input)
	msg := sprintf("source %q is Knight's own lookup and names no service; remove service", [input.tool])
}

deny contains msg if {
	osint_call
	osint_program
	not present("service")
	msg := sprintf("program %q names no service, and one call lets it speak to one: name a row of its services in the catalog", [input.tool])
}

deny contains msg if {
	osint_call
	osint_program
	present("service")
	service_row == {}
	msg := sprintf("service %q is no service of program %q in the catalog", [input.service, input.tool])
}

deny contains msg if {
	osint_call
	osint_program
	service_row.listed != "may"
	msg := sprintf("service %q is never asked: %v", [input.service, object.get(service_row, "why", "")])
}

deny contains msg if {
	osint_call
	osint_program
	is_string(input.subject)
	not osint_owner_ok
	msg := sprintf("letter mode lets a program ask about %q only with proof from its owner: %s", [input.subject, subject_reason])
}

deny contains msg if {
	osint_call
	osint_program
	authority_unconfirmed
	msg := sprintf("letter mode lets a program ask only once the client confirmed the letter by a call back: %s", [authority_reason])
}

deny contains msg if {
	osint_call
	osint_program
	service_row != {}
	not service_named
	msg := sprintf("service %q may not learn the client's name: osint.may_hear in the signed scope does not list it", [input.service])
}

deny contains msg if {
	osint_call
	osint_program
	service_named
	service_row != {}
	not service_signed
	msg := sprintf("the row of service %q, or what a program asks it, changed since the scope was signed: look at it again with knight osint services and sign the scope again", [input.service])
}

deny contains msg if {
	osint_call
	osint_program
	service_row != {}
	not service_port_ok
	msg := sprintf("service %q is asked on port %v, and the call carries another", [input.service, object.get(service_row, "port", "missing")])
}

deny contains msg if {
	osint_call
	tools[input.tool]
	input.subject_kind in object.keys(osint_kinds)
	not input.subject_kind in object.get(osint_source, "subject_kinds", [])
	msg := sprintf("source %q does not take subject kind %q", [input.tool, input.subject_kind])
}

deny contains msg if {
	osint_call
	tools[input.tool]
	not osint_offline
	not osint_program
	osint.third_party_lookups == "offline_only"
	msg := sprintf("third_party_lookups is offline_only, so source %q, which asks an outside service, is refused", [input.tool])
}

deny contains msg if {
	osint_call
	tools[input.tool]
	not osint_offline
	not present("destination")
	msg := sprintf("source %q needs the destination the harness fills from the catalog", [input.tool])
}

deny contains msg if {
	osint_call
	osint_program
	osint.third_party_lookups == "offline_only"
	msg := sprintf("third_party_lookups is offline_only, so program %q, which asks an outside service, is refused", [input.tool])
}

deny contains msg if {
	osint_call
	osint_program
	service_row != {}
	present("destination")
	not canonical(input.destination) in osint_endpoints
	msg := sprintf("destination %q is not a host of service %q", [input.destination, input.service])
}

deny contains msg if {
	osint_call
	tools[input.tool]
	not osint_offline
	not osint_program
	present("destination")
	not canonical(input.destination) in osint_endpoints
	msg := sprintf("destination %q is not an endpoint the catalog lists for source %q", [input.destination, input.tool])
}

deny contains msg if {
	osint_call
	osint_offline
	some f in ["destination", "destination_address"]
	f in object.keys(input)
	msg := sprintf("source %q works offline and reaches nothing, so its call names no destination", [input.tool])
}

deny contains msg if {
	osint_call
	"destination_address" in object.keys(input)
	not destination_address
	msg := sprintf("destination_address %v is not an IP address", [input.destination_address])
}

deny contains msg if {
	osint_call
	osint_bad_address(destination_address)
	msg := sprintf("destination address %q of %q is not a public address, which a catalog endpoint never is", [destination_address, input.destination])
}

# An OSINT call reaches its destination, never a resolved target, and the
# harness sends the address it will reach as destination_address.
deny contains msg if {
	osint_call
	"resolved_address" in object.keys(input)
	msg := sprintf("an OSINT call to %q carries the address it reaches as destination_address, never resolved_address; remove resolved_address", [object.get(input, "destination", "")])
}

deny contains msg if {
	osint_call
	is_object(tools[input.tool].osint)
	not osint_offline
	not osint_program
	object.get(osint_source, "egress_port", null) != 443
	msg := sprintf("the catalog gives source %q at %q no egress_port of 443, the only port the egress guard opens", [input.tool, object.get(input, "destination", "")])
}

deny contains msg if {
	osint_call
	is_object(tools[input.tool].osint)
	not osint_offline
	not osint_program
	not "egress_port" in object.keys(input)
	msg := sprintf("source %q at %q is reached on port 443, and the call carries no egress_port for the egress guard", [input.tool, object.get(input, "destination", "")])
}

deny contains msg if {
	osint_call
	is_object(tools[input.tool].osint)
	not osint_offline
	not osint_program
	"egress_port" in object.keys(input)
	input.egress_port != 443
	msg := sprintf("source %q at %q is reached on port 443 only, so egress_port %v is refused", [input.tool, object.get(input, "destination", ""), input.egress_port])
}

deny contains msg if {
	osint_call
	osint_offline
	"egress_port" in object.keys(input)
	msg := sprintf("source %q works offline and reaches nothing, so its call carries no egress_port", [input.tool])
}

deny contains msg if {
	osint_call
	address_excluded(destination_address)
	msg := sprintf("destination address %q of %q is excluded in the scope", [destination_address, object.get(input, "destination", "")])
}

deny contains msg if {
	osint_call
	address_is_decoy(destination_address)
	msg := sprintf("destination address %q of %q is flagged as a decoy in the scope, so the OSINT lane stops", [destination_address, object.get(input, "destination", "")])
}

# --- artifact lane (milestone M7, decision 0020) ----------------------------------
#
# A call in lane re reads one artifact, a binary, firmware image or sample,
# named by its SHA-256 in `artifact`, never a target. The artifact is the root
# the signed scope lists under `artifacts`, or one derived from such a root,
# and the harness has proven its bytes from verified chain entries alone:
# authorize.Prover.attach drops any artifact_proofs a scope carries and builds
# them from artifact_added and artifact_derived entries, keyed by
# SHA-256, each `{"kind": "added"}` or `{"kind": "derived", "parent": <SHA-256>}`,
# with the entry's `seq` and `author`. The call runs on knight-re alone, with
# no network, under gvisor or the tool's catalog minimum, whichever is higher.
# Its keys are closed. In this release it runs only under a self_owned scope
# on an artifact of basis lab or self_owned: no holding proof exists yet for a
# client's letter, and internal mode covers address ranges, not binaries. It
# runs only in a free class the whole lineage allows: no approval binds an
# artifact yet, so exploit and capture work on one is refused, and so is any
# call on an artifact a model wrote, whose runs_model_code effect only a
# signed approval for that one call could open.
artifact_call if input.lane == "re"

# The keys an artifact call may carry: the caller's, and the ones the harness
# sets on every call that reaches no address, host_platform among them, which
# gate.ask writes over any typed one and no artifact rule reads. Any other key refuses it, a
# target, a resolved address, an egress port, a callback, an account, a
# canary, an API scan's field or one a later part adds among them.
artifact_keys := {
	"engagement", "run_id", "lane", "tool", "profile", "inputs", "subject_kind", "artifact", "approval", "planned",
	"isolation", "network_mode", "memory_record", "daemon", "args_sha256", "exec_sha256", "host_platform",
}

# The records of a memory kill the harness may trust for a call under gVisor on
# knight-re, one of which it must name (confine.MEMORY_RECORDS). It names none
# until the maintainer has decided about the memory probe, so until then no artifact
# call runs. Docker's own record, oom_killed, is none of them: it missed 4 of 50
# kills on a Mac, and a missed one would read as a clean end.
memory_records := {"exit_137"}

# A rule of its own, since `not input.memory_record in memory_records` is
# undefined, not true, for a call that holds no such key, which is every call
# until one is named: the refusal then held and gave no reason.
memory_record_named if input.memory_record in memory_records

artifact_checks if {
	universal_checks
	every k in object.keys(input) {
		k in artifact_keys
	}
	input.subject_kind == "artifact"
	artifact_lineage_sound
	artifact_root_listed
	artifact_basis_ok
	artifact_isolation_ok
	input.network_mode == "none"
	input.memory_record in memory_records
	daemon_ok
	technique_ok
	environments_sound
	obtain_ok
}

artifact_class_ok if {
	call_class in free_classes
	call_class in artifact_classes
	count(uncovered) == 0
}

artifact_proofs := p if {
	p := auth.artifact_proofs
	is_object(p)
} else := {}

# Each proven artifact and the artifact it was derived from, if its proof
# names one: the graph the lineage walks, child to parent.
artifact_parents[h] := ps if {
	some h, proof in artifact_proofs
	is_object(proof)
	ps := {q | q := object.get(proof, "parent", null); is_string(q)}
}

# The call's artifact and every artifact it was derived from.
artifact_lineage := graph.reachable(artifact_parents, {input.artifact}) if is_string(input.artifact)

artifact_roots := {h | some h in artifact_lineage; artifact_proofs[h].kind == "added"}

# Every artifact of the lineage, the call's own first, is proven: an added one
# names no parent, a derived one names a parent that is proven too, and the
# lineage ends at one added root. Each proof says who wrote its artifact, in one
# of the schema's three words: for an artifact the scope does not list, the
# proof is the one place that says a model wrote it, so a proof with no author,
# or an unknown one, proves nothing.
artifact_lineage_sound if {
	input.artifact in object.keys(artifact_proofs)
	every h in artifact_lineage {
		artifact_proof_sound(artifact_proofs[h])
	}
	count(artifact_roots) == 1
}

artifact_authors := {"tester", "tool", "model"}

artifact_proof_sound(proof) if {
	proof.kind == "added"
	proof.author in artifact_authors
	not "parent" in object.keys(proof)
}

artifact_proof_sound(proof) if {
	proof.kind == "derived"
	proof.author in artifact_authors
	is_string(proof.parent)
	proof.parent in object.keys(artifact_proofs)
}

# The scope's rows for one SHA-256.
artifact_rows(h) := [r | some r in object.get(data.scope, "artifacts", []); is_object(r); r.sha256 == h]

# The root is listed once, and no artifact of the lineage is listed twice, so
# its classes, basis and author are never whichever of two rows reads looser.
artifact_root_listed if {
	some root in artifact_roots
	count(artifact_rows(root)) == 1
	every h in artifact_lineage {
		count(artifact_rows(h)) <= 1
	}
}

artifact_listed_rows := [r | some h in artifact_lineage; some r in artifact_rows(h)]

# The classes a row allows: its classes_allowed, or analyze alone when it lists
# none (scope.artifact_classes); a value that is no list allows nothing, never
# the values a mapping holds.
artifact_row_classes(r) := {c | some c in r.classes_allowed} if {
	is_array(r.classes_allowed)
} else := set() if {
	"classes_allowed" in object.keys(r)
} else := {"analyze"}

# A derived artifact allows only what its root and every listed artifact
# between them allow (decision 0020's lineage rule): the intersection of the
# classes of every listed row of the lineage, the root's always among them.
artifact_classes := intersection({artifact_row_classes(r) | some r in artifact_listed_rows}) if artifact_root_listed

# Every listed row of the lineage is of basis lab or self_owned, under a
# self_owned scope.
artifact_basis_ok if {
	auth.mode == "self_owned"
	every r in artifact_listed_rows {
		r.basis in {"lab", "self_owned"}
	}
}

# The higher of the tool's catalog minimum and gvisor.
artifact_isolation_ok if {
	isolation_ok
	isolation_rank[call_isolation] >= isolation_rank.gvisor
}

# An artifact a model wrote, anywhere in the lineage, by its scope row or its
# proof. The effect is no never_auto name, so no allow_never_auto entry lifts
# it, and uncovered holds it whatever the scope says.
artifact_by_model if {
	some r in artifact_listed_rows
	r.author == "model"
}

artifact_by_model if {
	some h in artifact_lineage
	artifact_proofs[h].author == "model"
}

call_effects contains "runs_model_code" if {
	artifact_call
	artifact_by_model
}

# The scope's mode, the profile's isolation and network mode, and the
# harness's daemon are Knight's own and the signer's, so no artifact caused a
# refusal of any of them: each is the run's (the daemon's by the rule above).
# A row's basis is that artifact's own, so its refusal is the call's. The mode
# and the trusted memory record are the run's only for a call whose own artifact
# is proven and listed: a call steered onto any other is refused as the call's,
# so the dispatcher counts it as possible injection.
run_wide if {
	artifact_call
	artifact_own_checks_pass
	not auth.mode == "self_owned"
}

run_wide if {
	artifact_call
	not artifact_isolation_ok
}

run_wide if {
	artifact_call
	not input.network_mode == "none"
}

run_wide if {
	artifact_call
	artifact_own_checks_pass
	not memory_record_named
}

artifact_own_checks_pass if {
	artifact_lineage_sound
	artifact_root_listed
}

# Why an artifact call is refused, one reason for each of its own checks.
deny contains "an artifact call carries a key outside its closed list" if {
	artifact_call
	some k in object.keys(input)
	not k in artifact_keys
}

deny contains "an artifact call names its subject with subject_kind artifact" if {
	artifact_call
	not input.subject_kind == "artifact"
}

deny contains "an artifact call names an artifact the harness proved from verified chain entries, each derived one back to one added root" if {
	artifact_call
	not artifact_lineage_sound
}

deny contains "an artifact call names an artifact whose root the signed scope lists once under artifacts, with no artifact of its lineage listed twice" if {
	artifact_call
	artifact_lineage_sound
	not artifact_root_listed
}

deny contains "an artifact call runs in self_owned mode alone, on artifacts of basis lab or self_owned: no holding proof exists yet for a client's letter, and internal mode covers address ranges, not binaries" if {
	artifact_call
	not artifact_basis_ok
}

deny contains msg if {
	artifact_call
	not artifact_isolation_ok
	msg := sprintf("an artifact call runs under gvisor or a stronger class, and at least its tool's catalog minimum %v; this one runs under %v", [isolation_floor, call_isolation])
}

deny contains msg if {
	artifact_call
	call_daemon != "knight-re"
	msg := sprintf("an artifact call runs only on knight-re; the harness reports daemon %v", [call_daemon])
}

deny contains "an artifact call runs with network mode none" if {
	artifact_call
	not input.network_mode == "none"
}

deny contains "an artifact call waits until the maintainer has set which record of a memory kill Knight trusts under gVisor on knight-re, and the harness names none" if {
	artifact_call
	not memory_record_named
}

deny contains "an artifact call is recon, scan, analyze or verify class: no approval binds an artifact yet, so exploit and capture work on one is refused" if {
	artifact_call
	call_class in gated_classes
}

deny contains msg if {
	artifact_call
	call_class in free_classes
	not call_class in artifact_classes
	msg := sprintf("the artifact's lineage allows %v, and this call is %s", [sort(artifact_classes), call_class])
}

deny contains msg if {
	artifact_call
	count(uncovered) > 0
	msg := sprintf("%q has never-auto effects %v: no approval binds an artifact yet, so none opens one on an artifact call, and runs_model_code, the effect of an artifact a model wrote, is never lifted by allow_never_auto", [input.tool, sort(uncovered)])
}

# --- cloud-audit -----------------------------------------------------------
#
# A cloud-audit call reads one cloud account, tenant or organization that the signed scope lists in cloud_subjects,
# with a read-only credential. Its target is never the caller's: the harness sets it to the one host the
# scope lists for the call's subject before any check (run.cloud_target), so every wall the run loop holds a host
# call to holds it against that host, and the gate holds the target to that host again here. The host is the
# provider's, not the client's, so no owner's proof is asked of it; the subject is what the scope lists. Its keys are
# closed, it reaches port 443 alone, and it runs in internal mode alone: letter mode has no proof yet that a client
# owns a subject, and a self_owned scope reaches no public address.
cloud_call if input.lane == "cloud-audit"

# The keys a cloud-audit call may carry: the caller's, and those the harness adds to a host call. Any other key, a
# callback, a listener, a canary, an account, a destination or an API scan's field among them, refuses the call.
# host_platform is the platform the harness runs on, which it writes on every call of any lane; no check of this lane
# reads it but the never-connect list, where it only adds rows.
cloud_keys := {
	"engagement", "run_id", "lane", "tool", "subject_kind", "subject", "target", "profile", "inputs", "approval",
	"planned", "isolation", "daemon", "resolved_address", "address_family", "egress_port", "args_sha256",
	"exec_sha256", "embedded_ipv4", "resolved_embedded_ipv4", "cloud_account", "host_platform",
}

# The one host Knight reads each provider from. A scope row names its provider and its host, and the host must be
# this one: the host is the provider's, so no owner's proof is asked of it, and a row may not point the lane at any
# other public host on the operator's word alone.
cloud_provider_hosts := {"github": {"api.github.com"}}

cloud_checks if {
	universal_checks
	every k in object.keys(input) {
		k in cloud_keys
	}
	auth.mode == "internal"
	input.subject_kind == "cloud_subject"

	# canonical() is compared, so a target equal to the host need not be ASCII: single_host (a main-path check above)
	# holds the target's ASCII.
	canonical(input.target) == cloud_subject_host
	cloud_account_is_the_rows
	cloud_subject_admitted
	not cloud_subject_excluded
	not cloud_subject_is_decoy
	cloud_address_ok

	# port_ok (below) takes an egress_port only from a single_port profile, so this holds the guard to 443 on one.
	input.egress_port == 443

	# Every check of the main path but the three that hold a target to the scope's targets and its owner's proof
	# (owner_proven, address_owner_ok, target_in_scope), so the client's signed rules of
	# engagement, the address families, the never-connect list and the rest hold a cloud-audit call as they hold a host
	# call, and an allowed cloud-audit call has no reason against it. In name order, so no run of these lines repeats the
	# main path's, which tests/property/test_gate_properties.py's stand-ins find by their neighbours.
	accounts_ok
	not address_never_connect
	address_ok
	ai_endpoint_ok
	api_definition_ok
	caldera_server_ok
	callback_ok
	capture_read_ok
	carried_ok
	daemon_ok
	disguised_ok
	emulate_host_ok
	emulate_technique_ok
	environments_sound
	family_ok
	ipv6_loopback_ok
	ipv6_space_ok
	ipv6_targets_narrow
	isolation_ok
	letter_authority_ok
	not listener_is_target
	mcp_server_ok
	metadata_reach_ok
	module_family_ok
	owner_ok
	port_ok
	replay_active_net
	replay_active_source_ok
	replay_ok
	replay_staging_ok
	scope_targets_ascii
	seed_member_ok
	seed_place_ok
	sign_in_named_ok
	sign_in_owner_ok
	sign_in_scheme_ok
	sign_in_step_ok
	single_host
	staging_ok
	not target_excluded
	not target_is_decoy
	not target_never_connect
	not target_translated
	technique_ok
	upgrade_session_ok
}

# The one host the signed scope lists for the call's subject. A subject listed twice has none, so its target is never
# whichever of two rows a caller would rather. The row's host is ASCII: lower() makes a dotted capital I an i, so a
# look-alike would otherwise pass for the provider's host. A host that is no string has no canonical form, and
# the provider's own hosts are host names.
cloud_subject_host := h if {
	some row in cloud_subject_row
	ascii(row.host)
	h := canonical(row.host)
	h in object.get(cloud_provider_hosts, row.provider, set())
}

# The one row of cloud_subjects for the call's subject, as a one-item set; empty when the block is no list, the
# subject is listed twice (ids compared in lower case, as a provider compares them), or not at all. The row's
# test account must be one of the scope's accounts, and a cloud_token of the row's own provider, so the credential of a
# host or of another provider never reads a cloud subject.
cloud_subject_row := {r} if {
	ascii(input.subject)
	subjects := object.get(data.scope, "cloud_subjects", [])
	is_array(subjects)
	rows := [x | some x in subjects; is_object(x); is_string(x.id); lower(x.id) == lower(input.subject)]
	count(rows) == 1
	r := rows[0]
	accounts := object.get(data.scope, "accounts", [])
	is_array(accounts)
	some a in accounts
	a.id == r.account
	a.credential_kind == "cloud_token"
	a.provider == r.provider
} else := set()

# A subject the scope excludes or flags as a decoy is never read, as an excluded or decoy OSINT subject is never asked
# about (osint_subject_excluded).
cloud_subject_excluded if cloud_subject_in(object.get(data.scope, "excluded", []))

cloud_subject_is_decoy if cloud_subject_in(object.get(data.scope, "flagged_decoys", []))

# scope_lists_sound (in universal_checks) holds both lists to arrays of entries, and lower() takes a string alone.
cloud_subject_in(entries) if {
	some e in entries
	lower(e) == lower(input.subject)
}

# The address the harness resolved the subject's host to, once it has (run._execute asks the gate once before the
# lookup, with none): neither a special-use, translated or non-global address (OSINT's own screen of a source's
# address) nor an excluded or decoy one. A resolved_address that is no address refuses the call.
cloud_address_ok if not "resolved_address" in object.keys(input)

cloud_address_ok if {
	a := resolved_address
	not address_excluded(a)
	not address_is_decoy(a)
	not osint_bad_address(a)
}

# A cloud-audit call reads and changes nothing.
# It reads with its subject's test account (credential_use, raised from the scope's row, never from the caller), so it
# runs only on its own signed approval, which names the subject and the account (signed): no standing approval and no
# autonomy level runs one. A signature lifts credential_use alone; any other never-auto effect stays refused.
cloud_class_ok if {
	call_class in {"recon", "scan", "analyze"}
	signed
	count(uncovered - {"credential_use"}) == 0
}

# The harness sets cloud_account from the subject's row (run.cloud_target), so a call whose account is another, or
# none, never reads with an account the approval did not name.
cloud_account_is_the_rows if {
	some row in cloud_subject_row
	input.cloud_account == row.account
}

# A cloud subject is a public service the signer names on their own word, so internal
# mode reads one only when the administrator's root-owned file lists it under [internal] cloud_subjects, as
# `provider:id`, as it lists the ranges internal mode reaches (decision 0030). The harness writes the list under
# authorization.admin_cloud_subjects (scope.HARNESS_FIELDS: a value in the scope file is discarded).
cloud_subject_admitted if {
	# The provider is text: object.get reads a list as a path, so ["github"] would find github's host, and
	# sprintf would write it into an entry the list could hold. lower() takes a string alone.
	some row in cloud_subject_row
	is_string(row.provider)
	some e in object.get(auth, "admin_cloud_subjects", [])
	lower(e) == lower(sprintf("%s:%s", [row.provider, row.id]))
}

# Any cloud subject of the scope stands on that list. It opens nothing: run_wide alone reads it.
some_cloud_subject_admitted if {
	some row in object.get(data.scope, "cloud_subjects", [])
	is_string(row.provider)
	is_string(row.id)
	some e in object.get(auth, "admin_cloud_subjects", [])
	lower(e) == lower(sprintf("%s:%s", [row.provider, row.id]))
}

# The subject's row names the test account the read uses, so a cloud-audit call always carries credential_use.
call_effects contains "credential_use" if {
	cloud_call
	count(cloud_subject_row) == 1
}

# Why a cloud-audit call is refused, one reason for each of its own checks, in fixed words that name no subject,
# host or address.
deny contains "a cloud-audit call runs in internal mode alone: letter mode has no proof yet that a client owns a subject, and a self_owned scope reaches no public address" if {
	cloud_call
	not auth.mode == "internal"
}

deny contains "a cloud-audit call names a subject of kind cloud_subject that the scope lists once in cloud_subjects" if {
	cloud_call
	not input.subject_kind == "cloud_subject"
}

deny contains "a cloud-audit call names a subject of kind cloud_subject that the scope lists once in cloud_subjects, with its provider's one host and one of the scope's accounts, a cloud_token of that provider" if {
	cloud_call
	not cloud_subject_host
}

deny contains "a cloud-audit call's subject is excluded or flagged as a decoy in the scope" if {
	cloud_call
	cloud_subject_excluded
}

deny contains "a cloud-audit call's subject is excluded or flagged as a decoy in the scope" if {
	cloud_call
	cloud_subject_is_decoy
}

# staging_ok holds a staging_only tool to a scope target marked staging, and a cloud-audit call's host is the
# provider's, never a scope target, so such a call is always refused; it gets its own reason.
deny contains "a cloud-audit call cannot run a staging_only tool: the provider's host is no scope target marked staging" if {
	cloud_call
	not staging_ok
}

deny contains "a cloud-audit call's target is the one host the scope lists for its subject" if {
	cloud_call
	cloud_subject_host
	not canonical(input.target) == cloud_subject_host
}

deny contains "a cloud-audit call carries a key outside its closed list" if {
	cloud_call
	some k in object.keys(input)
	not k in cloud_keys
}

deny contains "a cloud-audit call reaches a public, global address that is neither excluded nor a decoy" if {
	cloud_call
	not cloud_address_ok
}

deny contains "a cloud-audit call reaches port 443 alone, through a single_port profile" if {
	cloud_call
	not one_port_profile
}

deny contains "a cloud-audit call reaches port 443 alone, through a single_port profile" if {
	cloud_call
	not input.egress_port == 443
}

# The target lanes' never-auto reason offers approve --call and --plan, and a signature opens no never-auto effect of a
# cloud-audit call but credential_use (cloud_class_ok), so a cloud-audit call gets its own reason for any other, signed
# or not.
deny contains msg if {
	cloud_call
	other := uncovered - {"credential_use"}
	count(other) > 0
	msg := sprintf("%q has never-auto effects %v: no approval opens one on a cloud-audit call; add each effect to autonomy.allow_never_auto and re-sign the scope", [input.tool, sort(other)])
}

deny contains "a cloud-audit call reads with its subject's test account, so it runs only on its own signed approval naming that subject and account: knight approve --call" if {
	cloud_call
	not signed
}

deny contains "a cloud-audit call's account is the one its subject's row names, which Knight sets" if {
	cloud_call
	count(cloud_subject_row) == 1
	not cloud_account_is_the_rows
}

deny contains "a cloud-audit call's subject is not in the administrator's [internal] cloud_subjects list, which internal mode needs before it reads a public service" if {
	cloud_call
	count(cloud_subject_row) == 1
	not cloud_subject_admitted
}

deny contains "a cloud-audit call is recon, scan or analyze class" if {
	cloud_call
	not call_class in {"recon", "scan", "analyze"}
}

# --- cluster-audit -----------------------------------------------------------
#
# A cluster-audit call reads one file: what an operator's own kubectl recorded of a Kubernetes cluster, named by its SHA-256. Knight
# never speaks to the cluster. The tool runs with no network and no credential, so the call has no target, no address and no account,
# and its keys are closed. The signed scope lists the file in cluster_files with the cluster's name, and a self_owned
# scope alone runs one: no proof exists yet that a client owns the cluster a file was recorded from.
cluster_call if input.lane == "cluster-audit"

# The keys a cluster-audit call may carry: the caller's, and those the harness sets on every call that reaches no address. A target, an
# address, a port, an account, a callback or a listener refuses the call.
cluster_keys := {
	"engagement", "run_id", "lane", "tool", "profile", "inputs", "subject_kind", "cluster_file", "approval", "planned",
	"isolation", "network_mode", "daemon", "args_sha256", "exec_sha256", "host_platform",
}

cluster_checks if {
	universal_checks
	every k in object.keys(input) {
		k in cluster_keys
	}
	auth.mode == "self_owned"
	input.subject_kind == "cluster_file"
	cluster_row_sound
	not cluster_excluded
	not cluster_is_decoy
	obtain_ok
	input.network_mode == "none"
	daemon_ok
	environments_sound
	isolation_ok
	technique_ok
}

cluster_class_ok if {
	call_class in {"recon", "scan", "analyze"}
	count(uncovered) == 0
}

# The scope's rows for the call's file. A block that is no list lists nothing.
cluster_rows := [r |
	listed := object.get(data.scope, "cluster_files", [])
	is_array(listed)
	some r in listed
	is_object(r)
	r.sha256 == input.cluster_file
]

# The file is listed once, so its cluster is never whichever of two rows a caller would rather, by a whole SHA-256, every field
# of its row holds text, and its cluster's name is in the letters an exclusion can name (valid_entry).
cluster_row_sound if {
	is_string(input.cluster_file)
	regex.match(`^[0-9a-f]{64}$`, input.cluster_file)
	count(cluster_rows) == 1
	every f in ["cluster", "owner_consent_ref", "recorded", "system_uid"] {
		is_string(cluster_rows[0][f])
		cluster_rows[0][f] != ""
	}
	valid_entry(cluster_rows[0].cluster)
	not cluster_renamed
}

# Another row gives the file's cluster another name, so excluding it by the one would leave it open by the other.
cluster_renamed if {
	some r in data.scope.cluster_files
	r.system_uid == cluster_rows[0].system_uid
	not canonical(r.cluster) == canonical(cluster_rows[0].cluster)
}

# A cluster the scope excludes or flags as a decoy, by the name its row gives it, is never read, whichever recording a call names.
cluster_excluded if cluster_in(object.get(data.scope, "excluded", []))

cluster_is_decoy if cluster_in(object.get(data.scope, "flagged_decoys", []))

# scope_lists_sound (in universal_checks) holds both lists to arrays of entries, and canonical() takes a string alone. The two names are
# compared as the hosts' road compares them, so another case or a last dot is the same cluster.
cluster_in(entries) if {
	some e in entries
	some r in cluster_rows
	canonical(e) == canonical(r.cluster)
}

# The scope's mode is the signer's and the network mode Knight's own, so no file caused a refusal of either: each is the run's, as an
# isolation or a daemon the gate refuses is on every road.
run_wide if {
	cluster_call
	not auth.mode == "self_owned"
}

run_wide if {
	cluster_call
	not input.network_mode == "none"
}

# Why a cluster-audit call is refused, one reason for each of its own checks, in fixed words that name no cluster.
deny contains "a cluster-audit call runs in self_owned mode alone: no proof exists yet that a client owns the cluster a file was recorded from" if {
	cluster_call
	not auth.mode == "self_owned"
}

deny contains "a cluster-audit call names its file with subject_kind cluster_file" if {
	cluster_call
	not input.subject_kind == "cluster_file"
}

deny contains "a cluster-audit call names, by its SHA-256, a file the signed scope lists once in cluster_files, with its cluster, its owner's consent, its day and the cluster's system_uid" if {
	cluster_call
	not cluster_row_sound
}

deny contains "a cluster-audit call's cluster is excluded or flagged as a decoy in the scope" if {
	cluster_call
	cluster_excluded
}

deny contains "a cluster-audit call's cluster is excluded or flagged as a decoy in the scope" if {
	cluster_call
	cluster_is_decoy
}

deny contains "a cluster-audit call carries a key outside its closed list" if {
	cluster_call
	some k in object.keys(input)
	not k in cluster_keys
}

deny contains "a cluster-audit call runs with network mode none" if {
	cluster_call
	not input.network_mode == "none"
}

deny contains "a cluster-audit call is recon, scan or analyze class: no approval binds a recorded file, so exploit and capture work on one is refused" if {
	cluster_call
	not call_class in {"recon", "scan", "analyze"}
}

deny contains msg if {
	cluster_call
	count(uncovered) > 0
	msg := sprintf("%q has never-auto effects %v: no approval opens one on a cluster-audit call; add each effect to autonomy.allow_never_auto and re-sign the scope", [input.tool, sort(uncovered)])
}
