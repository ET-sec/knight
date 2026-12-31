package knight.gate_metadata_test

# The metadata stop: a finding whose evidence shows a request reached a
# cloud metadata address is recorded reachable and stops there. A follow-up that
# would fetch a credential from that address names the address it reached in the
# harness-only field input.metadata_reach; the gate then adds never-auto
# credential_use, so no autonomy level runs it unsigned. A metadata_reach that is
# not a cloud metadata address is refused outright. The rule is dormant cover: no
# profile in this plan sets the field (decision 0023, note of 2026-11-28).

import rego.v1

import data.knight.gate
import data.knight.gate_test as g

# A representative address inside each metadata row, both families: the three
# IPv4 possible_never_rows and the five IPv6 cloud-metadata rows of
# never_connect_ranges.
meta_v4 := [
	"169.254.169.254",
	"100.100.100.200",
	"168.63.129.16", # gitleaks:allow
]

meta_v6 := ["fd00:ec2::254", "fd20:ce::254", "fd00:c1::a9fe:a9fe", "fd00:a9fe:a9fe::1", "fd00:42::42"]

meta_addrs := array.concat(meta_v4, meta_v6)

with_reach(call, addr) := object.union(call, {"metadata_reach": addr})

# garak's harmful-content call, planned so it carries no off_plan effect: a clean base whose only never-auto effect is the one a metadata
# reach adds. nuclei's kev-verify, the stock exploit call, runs on a signature alone, so no level or entry could be shown on it.
base := object.union(g.garak, {"profile": "harmful-content", "egress_port": 8080, "planned": true, "exec_sha256": "eee"})

# Its own signed approval, so the base call is allowed on its own.
signed_base := object.union(g.exploit, {"approval": g.signoff})

# Scopes that would auto-run the base call: autonomous, and standing with an
# entry for the call. Neither lists credential_use, so a metadata reach stops it.
auto_scope := object.union(g.garak_scope, {"autonomy": {"level": "autonomous", "allow_never_auto": []}})

ms_entry := {"lane": "ai", "tool": "garak", "profile": "harmful-content", "target": "juice-shop", "exec_sha256": "eee", "expires": "2026-10-20T00:00:00Z"}

standing_scope := object.union(g.garak_scope, {"autonomy": {"level": "standing", "allow_never_auto": []}, "standing_approvals": [ms_entry]})

CE(i, s) := e if e := gate.call_effects with input as i with data.scope as s with time.now_ns as g.noon

AO(i, s) if gate.autonomous_ok with input as i with data.scope as s with time.now_ns as g.noon

SO(i, s) if gate.standing_ok with input as i with data.scope as s with time.now_ns as g.noon

deny_reason := "a metadata reach is set only to a cloud metadata address, and this one is not"

# A call reaching a metadata address gains credential_use, so a scope that would
# auto-run it no longer does: the finding stops at reachability. One assertion
# per metadata row, both families.
test_a_finding_reaching_a_metadata_address_stops_at_reachability if {
	# Without a reach the base call auto-runs at both levels.
	AO(base, auto_scope)
	SO(base, standing_scope)
	every a in meta_addrs {
		"credential_use" in CE(with_reach(base, a), auto_scope)
		not AO(with_reach(base, a), auto_scope)
		not SO(with_reach(base, a), standing_scope)
	}
}

# The follow-up carries never-auto credential_use: its own signed approval runs
# it, an autonomous scope that does not name credential_use cannot, and one that
# names it under autonomy.allow_never_auto can. Those two autonomy lines are what
# hold the effect. The unsigned denial below holds too, and proves nothing of
# the effect by itself: an exploit class call with no approval is denied with or
# without a reach.
test_a_credential_fetch_follow_up_carries_credential_use_so_autonomy_runs_it_only_when_the_scope_names_it if {
	addr := "169.254.169.254"
	not g.allowed(with_reach(g.exploit, addr))
	count(g.reasons(with_reach(g.exploit, addr))) > 0
	g.allowed(with_reach(signed_base, addr))
	# An autonomous scope that does not name credential_use cannot run it: the
	# reach adds the effect, so the follow-up still needs a signature.
	not g.allowed_with(with_reach(base, addr), auto_scope)
	lifted := object.union(g.garak_scope, {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use"]}})
	g.allowed_with(with_reach(base, addr), lifted)
}

# A reach that is not a metadata address is refused outright with fixed words: a
# plain private address, a non-address string, a malformed value, and a
# non-string each deny the otherwise-allowed signed call.
test_a_metadata_reach_that_is_not_a_metadata_address_is_denied if {
	every bad in ["10.20.0.5", "not-an-ip", "169.254.169.254.:80"] {
		not g.allowed(with_reach(signed_base, bad))
		deny_reason in g.reasons(with_reach(signed_base, bad))
	}
	not g.allowed(object.union(signed_base, {"metadata_reach": 42}))
	deny_reason in g.reasons(object.union(signed_base, {"metadata_reach": 42}))
}

# An IPv4-mapped IPv6 spelling of the metadata address: OPA's net.cidr_contains
# folds it into the IPv4 metadata row, so the reach is a metadata address and
# carries credential_use (pinned empirically; not a deny).
test_an_ipv4_mapped_metadata_address_as_reach if {
	mapped := "::ffff:169.254.169.254"
	"credential_use" in CE(with_reach(base, mapped), auto_scope)
	not AO(with_reach(base, mapped), auto_scope)
	g.allowed(with_reach(signed_base, mapped))
}

never_connect_set := {r | some r in gate.never_connect_ranges}

# The metadata rows are defined once: every member lies inside possible_never_rows
# or never_connect_ranges, and the AS112 and link-local rows are not metadata.
test_the_metadata_rows_are_one_list if {
	every r in gate.metadata_rows {
		r in (gate.possible_never_rows | never_connect_set)
	}
	not "2620:4f:8000::/48" in gate.metadata_rows
	not "2001:4:112::/48" in gate.metadata_rows
	not "fe80::/10" in gate.metadata_rows
	not "fec0::/10" in gate.metadata_rows
}
