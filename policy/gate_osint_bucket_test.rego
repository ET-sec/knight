package knight.gate_osint_bucket_test

# A storage bucket in the osint lane. The scope lists it as the service that is asked and the bucket's name, so its call can
# go to that one service, in the bucket's own cloud and region. Only for systems of the operator's own: nobody can prove a
# cloud account yet.

import rego.v1

import data.knight.gate
import data.knight.gate_osint_program_test as p
import data.knight.gate_osint_test as o
import data.knight.gate_test as g

store(host) := object.union(p.row, {"hosts": [host], "stops": [429]})

stores := {"aws-s3-eu-west-1": store("s3.eu-west-1.example.com"), "aws-s3-us-east-1": store("s3.us-east-1.example.com")}

# The catalog without its own program that asks these stores, whose questions would join the hash.
tools := object.union(object.remove(data.catalog.tools, ["s3scanner"]), {"looker": object.union(p.finder, {"osint": {"subject_kinds": ["bucket"], "program": true, "services": stores}})})

own := {"signature_verified": true, "mode": "self_owned", "owner_statement": "mine"}

# A scope of the operator's own that lists `names` under subjects.buckets, with `more` in its osint block.
lists(names, more) := object.union(
	object.remove(o.scope, ["osint", "authorization"]),
	{"authorization": own, "targets": ["juice-shop.lab.test"], "excluded": [], "flagged_decoys": [], "capture": [], "osint": object.union(
		object.union(o.block, {"subjects": object.union(o.block.subjects, {"buckets": names}), "may_hear": [p.entry_of(n, r, {"looker": p.silent("bucket")}) | some n, r in stores]}),
		more,
	)},
)

subject := "aws-s3-eu-west-1/example-files"

mine := lists([subject], {})

call := {
	"engagement": "lab-001",
	"run_id": "r1",
	"lane": "osint",
	"tool": "looker",
	"service": "aws-s3-eu-west-1",
	"subject_kind": "bucket",
	"subject": subject,
	"destination": "s3.eu-west-1.example.com",
	"egress_port": 443,
}

allowed(i, s) if gate.allow with input as i with data.scope as s with data.catalog.tools as tools with time.now_ns as g.noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with data.catalog.tools as tools with time.now_ns as g.noon

stopped(i, s) if gate.stop_lane with input as i with data.scope as s with data.catalog.tools as tools with time.now_ns as g.noon

test_a_listed_bucket_is_asked_of_its_own_service if {
	allowed(call, mine)
	allowed(object.union(call, {"destination_address": o.public}), mine)
	count(reasons(call, mine)) == 0
}

test_a_bucket_the_scope_does_not_list_is_refused if {
	other := object.union(call, {"subject": "aws-s3-eu-west-1/other-files"})
	not allowed(other, mine)
	`subject "aws-s3-eu-west-1/other-files" is not listed under osint.subjects.buckets in the signed scope` in reasons(other, mine)
	not allowed(call, lists([], {}))
	not allowed(call, o.scope)
}

test_a_bucket_is_asked_of_no_other_service if {
	i := object.union(call, {"service": "aws-s3-us-east-1", "destination": "s3.us-east-1.example.com"})
	not allowed(i, mine)
	`bucket "aws-s3-eu-west-1/example-files" is asked of the service its entry begins with, and of no other` in reasons(i, mine)
	not allowed(object.union(call, {"destination": "s3.us-east-1.example.com"}), mine)
	not allowed(object.remove(call, ["service"]), mine)
}

# Every spelling here is listed letter for letter, so its form alone refuses it.
test_a_bucket_name_out_of_form_is_refused_though_listed if {
	every name in [
		"Example-files", "example.files", "example_files", "example files", "ex", "-example", "example-", "example-files.", "", "example/files",
		"xn--example", "example-s3alias", "example--ol-s3", "example--x-s3", "example--table-s3", "example?acl", "example#a", "..",
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	] {
		listed := concat("/", ["aws-s3-eu-west-1", name])
		not allowed(object.union(call, {"subject": listed}), lists([listed], {}))
	}
	not allowed(object.union(call, {"subject": "example-files"}), lists(["example-files"], {}))
	not allowed(object.union(call, {"subject": 3}), lists([3], {}))
}

test_a_bucket_is_asked_about_in_a_scope_of_the_operators_own_alone if {
	why := "a storage bucket is asked about only under authorization mode self_owned: Knight has no way yet to prove who holds a cloud account"
	every auth in [
		{"signature_verified": true, "mode": "letter", "letter_sha256": "f00d", "domain_proofs": {}, "approver": "white cell", "ticket": "T-1", "authority_check": {"confirmed": true}},
		{"signature_verified": true, "mode": "letter", "letter_sha256": "f00d", "domain_proofs": {subject: {"verified": true, "strength": "validated"}}, "approver": "white cell", "ticket": "T-1", "authority_check": {"confirmed": true}},
		{"signature_verified": true, "mode": "internal", "approver": "white cell", "ticket": "T-1"},
	] {
		s := object.union(object.remove(mine, ["authorization"]), {"authorization": auth})
		not allowed(call, s)
		why in reasons(call, s)
	}
}

test_an_excluded_bucket_is_refused_in_every_cloud if {
	every s in [lists([subject], {"excluded_buckets": ["other", "example-files"]}), object.union(mine, {"excluded": ["example-files"], "resolved": {"example-files": []}})] {
		not allowed(call, s)
		`subject "aws-s3-eu-west-1/example-files" is excluded in the scope` in reasons(call, s)
		not stopped(call, s)
	}
	allowed(call, lists([subject], {"excluded_buckets": ["other", "example-file"], "decoy_buckets": ["example-files-2"]}))
}

test_a_decoy_bucket_stops_the_lane if {
	every s in [lists([subject], {"decoy_buckets": ["example-files"]}), object.union(mine, {"flagged_decoys": ["example-files"], "resolved": {"example-files": []}})] {
		not allowed(call, s)
		stopped(call, s)
	}
	not stopped(call, mine)
}

# A list the gate cannot read refuses every lookup, so a slip never widens what is asked.
test_a_list_of_buckets_to_leave_alone_that_cannot_be_read_refuses_every_lookup if {
	every key in ["excluded_buckets", "decoy_buckets"] {
		every odd in ["example-files", {"a": 1}, null, [3], ["Example-Files"], [subject], [""]] {
			not allowed(call, lists([subject], {key: odd}))
			not gate.allow with input as o.ct with data.scope as lists([subject], {key: odd}) with time.now_ns as g.noon
		}
	}
	gate.allow with input as o.ct with data.scope as mine with time.now_ns as g.noon
}
