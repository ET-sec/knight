package knight.gate_signin_scheme_test

# The owner's A: a sign-in over http is held to the
# practice lab. A call that names a test account signs in by that account's
# sign-in step, and an owner account by the same step. A step that writes
# http sends the password in clear, so the gate refuses the call unless its
# target is a lab name, one under .lab.test, which the run loop reaches on
# the lab's internal network alone. A step that names no scheme signs in over
# https. Each test here that refuses failed on main 99da4d804, whose gate had
# no such rule; each test that passes is its control.

import rego.v1

import data.knight.gate
import data.knight.gate_test.noon
import data.knight.gate_test.owned_scope
import data.knight.gate_test.recon
import data.knight.gate_test.scope as letter_scope

https_step := {"kind": "json", "path": "/api/login", "username_field": "name", "password_field": "password", "session": {"kind": "bearer", "name": "token"}, "check_path": "/api/session", "port": 8080}

http_step := object.union(https_step, {"scheme": "http"})

named_https := object.union(https_step, {"scheme": "https"})

account(id, t, step) := {"id": id, "target": t, "role": "customer", "credential_ref": sprintf("lab-%s", [id]), "signin": step}

# A self_owned scope with the practice lab's name and an owned private range
# that is not the lab (gate_test's home lab VLAN), so an owned target off the
# lab is tried as well as a public one.
lab := "juice-shop.lab.test"

owned := owned_scope([lab, "10.20.0.0/24"])

with_accounts(s, accounts) := object.union(s, {"accounts": accounts})

naming(t, id) := object.union(recon, {"target": t, "account": id, "args_sha256": "aaa", "exec_sha256": "eee"})

# A two-account read, the only call that names an owner.
reading(t, id, o) := object.union(naming(t, id), {"lane": "web", "tool": "signin", "profile": "swap", "owner_account": o, "egress_port": 8080, "inputs": {"scheme": "https", "port": 8080}})

checks(i, s) if gate.checks_but_approval with input as i with data.scope as s with time.now_ns as noon

reasons(i, s) := r if r := gate.deny with input as i with data.scope as s with time.now_ns as noon

plain(t) := sprintf("the test account's sign-in step writes http, which sends its password in clear, and a sign-in over http runs only against the practice lab, a target under .lab.test; target %q is not one, so the step must write https or name no scheme", [t])

# --- refused: an http sign-in off the lab -------------------------------------

test_an_http_sign_in_to_a_public_target_is_refused_with_its_reason if {
	s := with_accounts(letter_scope, [account("deploy", "juice-shop", http_step)])
	not checks(naming("juice-shop", "deploy"), s)
	plain("juice-shop") in reasons(naming("juice-shop", "deploy"), s)
}

# An owned private range is the owner's own network, not the practice lab, so
# a password sent there in clear crosses a real network.
test_an_http_sign_in_to_an_owned_private_address_is_refused_with_its_reason if {
	s := with_accounts(owned, [account("deploy", "10.20.0.0/24", http_step)])
	not checks(naming("10.20.0.5", "deploy"), s)
	plain("10.20.0.5") in reasons(naming("10.20.0.5", "deploy"), s)
}

# The owner of a two-account read signs in by its own entry's step, so an
# http step there is refused off the lab even when the account's step names
# https.
test_an_owner_account_whose_step_writes_http_is_refused_off_the_lab_with_its_reason if {
	s := with_accounts(letter_scope, [account("actor", "juice-shop", https_step), account("owner", "juice-shop", http_step)])
	i := reading("juice-shop", "actor", "owner")
	not checks(i, s)
	plain("juice-shop") in reasons(i, s)
}

# A scheme that is not exactly https is read as plain: the schema allows http
# and https alone, and the gate does not trust that a verified scope holds
# nothing else.
test_a_step_with_any_scheme_but_https_is_refused_off_the_lab if {
	every v in ["HTTP", "Https", "ws", "", null, 443] {
		s := with_accounts(letter_scope, [account("deploy", "juice-shop", object.union(https_step, {"scheme": v}))])
		not checks(naming("juice-shop", "deploy"), s)
		plain("juice-shop") in reasons(naming("juice-shop", "deploy"), s)
	}
}

test_a_step_that_is_not_an_object_is_refused_off_the_lab if {
	every v in [null, "http", [http_step]] {
		s := with_accounts(letter_scope, [account("deploy", "juice-shop", v)])
		not checks(naming("juice-shop", "deploy"), s)
		plain("juice-shop") in reasons(naming("juice-shop", "deploy"), s)
	}
}

# A name that only looks like the lab's is not a lab name.
test_a_name_that_ends_in_lab_test_without_its_dot_is_not_the_lab if {
	every t in ["evil-lab.test", "lab.test"] {
		s := with_accounts(owned_scope([t]), [account("deploy", t, http_step)])
		plain(t) in reasons(naming(t, "deploy"), s)
	}
}

# --- allowed: the lab, or https ------------------------------------------------

test_an_http_sign_in_to_the_lab_passes if {
	s := with_accounts(owned, [account("deploy", lab, http_step)])
	checks(naming(lab, "deploy"), s)
	every m in reasons(naming(lab, "deploy"), s) {
		not contains(m, "sign-in step")
	}
}

# The gate folds the target before it reads it, as scope matching does, so the
# lab's name in capitals or with a trailing dot is still the lab.
test_the_lab_name_in_capitals_or_with_a_trailing_dot_is_still_the_lab if {
	s := with_accounts(owned, [account("deploy", lab, http_step)])
	every t in ["JUICE-SHOP.LAB.TEST", "juice-shop.lab.test."] {
		checks(naming(t, "deploy"), s)
		every m in reasons(naming(t, "deploy"), s) {
			not contains(m, "sign-in step")
		}
	}
}

test_an_https_sign_in_off_the_lab_passes if {
	every step in [https_step, named_https] {
		s := with_accounts(letter_scope, [account("deploy", "juice-shop", step)])
		checks(naming("juice-shop", "deploy"), s)
		every m in reasons(naming("juice-shop", "deploy"), s) {
			not contains(m, "sign-in step")
		}
	}
}

# An account with no sign-in step names no scheme, so it reads as https.
test_an_account_with_no_step_passes_off_the_lab if {
	s := with_accounts(letter_scope, [object.remove(account("deploy", "juice-shop", https_step), ["signin"])])
	checks(naming("juice-shop", "deploy"), s)
}

test_a_two_account_read_over_https_passes_off_the_lab if {
	s := with_accounts(letter_scope, [account("actor", "juice-shop", https_step), account("owner", "juice-shop", https_step)])
	checks(reading("juice-shop", "actor", "owner"), s)
}

# A call that names no account signs in as nobody, whatever the scope's steps.
test_a_call_with_no_account_is_untouched_by_an_http_step if {
	s := with_accounts(letter_scope, [account("deploy", "juice-shop", http_step)])
	checks(recon, s)
	every m in reasons(recon, s) {
		not contains(m, "sign-in step")
	}
}

# An OSINT call never names an account, and its own reason says so; the http
# reason is not added to it.
test_an_osint_call_gets_no_sign_in_reason if {
	s := with_accounts(letter_scope, [account("deploy", "juice-shop", http_step)])
	i := {"engagement": "lab-001", "run_id": "r1", "lane": "osint", "tool": "crtsh", "target": "juice-shop", "account": "deploy"}
	every m in reasons(i, s) {
		not contains(m, "sign-in step")
	}
}
