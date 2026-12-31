"""The ranges internal mode reaches with no owner's proof (src/knight/ranges.py, decision 0030, OQ4).

The private ranges need no proof, and so do the IPv4 ranges the administrator
lists under `[internal] ranges` in the root owned administrator's file, each a
/22 or smaller and clear of the never-connect list. The list in force is
written to the audit chain whenever it changes, and a value in the scope file
is discarded. The administrator's file here is a test folder standing in for
/etc/knight, owned by the test's user as root would own the real one.
"""

from __future__ import annotations

import ipaddress
import os
import re
from pathlib import Path

import pytest
import sealed
from test_authorize import LABEL, World, gate_list, letter, write_scope

from knight import addresses, audit, cli, decision, doctor, loot, passkey, ranges, scope


@pytest.fixture
def admin(tmp_path, monkeypatch):
    """An administrator's file this test may write, standing in for a root-owned one."""
    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    path = folder / "knight.toml"
    monkeypatch.setattr(passkey, "admin_path", lambda: path)
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())
    return path


def listing(*entries: str) -> str:
    return "[internal]\nranges = [" + ", ".join(f'"{e}"' for e in entries) + "]\n"


def internal(targets=("app.example.test", "198.51.100.0/24"), **auth) -> dict:
    sc = letter(targets=targets)
    sc["authorization"] = {"mode": "internal", "approver": "a", "ticket": "t", **auth}
    return sc


def recorded(engagement: str = "eng-1") -> list[dict]:
    return [e["data"] for e in audit.read(engagement) if e["kind"] == ranges.KIND] if audit.read_text(engagement) else []


def keyed(*listed: str) -> str:
    """The hash an entry of `eng-1` holds for a list: its SHA-256 under the engagement's own key."""
    return loot.handle("eng-1", ranges.KIND, ranges.sha256(list(listed)), 64)[2:]


# --- the administrator's file ---------------------------------------------------


def test_no_administrators_file_lists_nothing(admin):
    assert ranges.admin_ranges() == []
    admin.write_text('mode = "solo"\n')
    assert ranges.admin_ranges() == []


def test_the_administrators_list_is_read_in_its_one_spelling(admin):
    admin.write_text('mode = "solo"\n' + listing("198.51.100.0/24", "203.0.113.128/25", "192.0.2.7/32"))
    assert ranges.admin_ranges() == ["198.51.100.0/24", "203.0.113.128/25", "192.0.2.7/32"]
    # The passkey settings still load beside it.
    assert passkey.settings().mode == "solo"


def test_only_a_root_owned_file_counts(admin, monkeypatch):
    admin.write_text(listing("198.51.100.0/24"))
    monkeypatch.setattr(passkey, "ROOT_UID", 0 if os.getuid() else 1)
    with pytest.raises(ranges.RangesError, match="is not owned by root"):
        ranges.admin_ranges()
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())
    admin.chmod(0o664)
    with pytest.raises(ranges.RangesError, match="writable by its group or by everyone"):
        ranges.admin_ranges()
    admin.chmod(0o644)
    admin.write_text("[internal\n")
    with pytest.raises(ranges.RangesError, match="cannot read"):
        ranges.admin_ranges()


@pytest.mark.parametrize(("entry", "why"), [
    ("10.20.0.0/21", "a /22 or smaller"),
    ("0.0.0.0/0", "a /22 or smaller"),
    ("198.51.100.0", "an IPv4 or IPv6 range written as address/prefix"),
    ("198.51.100.1/24", "has host bits set"),
    ("not-a-range", "an IPv4 or IPv6 range written as address/prefix"),
    ("169.254.169.0/24", "overlaps 169.254.0.0/16 on the never-connect list"),
    ("168.63.128.0/22", "overlaps 168.63.129.16/32 on the never-connect list"),  # gitleaks:allow
    ("127.0.0.0/24", "overlaps 127.0.0.0/8 on the never-connect list"),
])
def test_a_wide_ipv6_malformed_or_never_connect_entry_refuses_the_file(admin, entry, why):
    admin.write_text(listing("192.0.2.0/24", entry))
    with pytest.raises(ranges.RangesError, match=why):
        ranges.admin_ranges()


def test_an_ipv6_internal_range_of_48_or_smaller_is_accepted(admin):
    listed = ["2001:db8:a00::/48", "2001:db8:a00:1::/64", "2001:db8:a00:2::5/128", "fd00:20::/48", "192.0.2.0/24"]
    admin.write_text(listing(*listed))
    assert ranges.admin_ranges() == listed
    assert ranges.free_entry("2001:db8:a00:7::/64", listed)
    assert ranges.free_address("2001:db8:a00:7::5", listed)
    assert not ranges.free_address("2001:db8:a01::5", listed)
    # An IPv6 range is read in its one RFC 5952 spelling only, as an IPv4 range is in its one dotted spelling.
    for spelling in ("2001:DB8:a00::/48", "2001:db8:a00:0::/48", "2001:0db8:a00::/48", "2001:db8:a00::/048", "2001:db8:a00::0/48"):
        admin.write_text(listing(spelling))
        with pytest.raises(ranges.RangesError, match=r"is not an IPv6 range written as address/prefix in its one spelling"):
            ranges.admin_ranges()


@pytest.mark.parametrize("entry", ["2001:db8:a00::/47", "2001:db8::/32", "2000::/3", "::/0", "fd00::/8"])
def test_an_ipv6_range_wider_than_48_is_refused(admin, entry):
    admin.write_text(listing("2001:db8:a00::/48", entry))
    with pytest.raises(ranges.RangesError, match=rf"{re.escape(entry)} is wider than a /48; list a /48 or smaller"):
        ranges.admin_ranges()


def test_an_ipv6_range_with_host_bits_is_refused(admin):
    admin.write_text(listing("2001:db8:a00::1/48"))
    with pytest.raises(ranges.RangesError, match=r"2001:db8:a00::1/48 has host bits set; write 2001:db8:a00::/48$"):
        ranges.admin_ranges()
    admin.write_text(listing("2001:db8:a00:1::/63"))
    with pytest.raises(ranges.RangesError, match=r"has host bits set; write 2001:db8:a00::/63$"):
        ranges.admin_ranges()


@pytest.mark.parametrize(("entry", "why"), [
    ("fe80::/64", r"is outside IPv6 global unicast space \(2000::/3\) and unique local space \(fc00::/7\)$"),
    ("4000::/48", r"is outside IPv6 global unicast space \(2000::/3\) and unique local space \(fc00::/7\)$"),
    ("::1/128", "is outside IPv6 global unicast space"),
    ("::ffff:192.0.2.0/120", "is outside IPv6 global unicast space"),
    ("64:ff9b::/96", "is outside IPv6 global unicast space"),
    ("fd00:ec2::/48", r"overlaps fd00:ec2::/32 on the never-connect list \(a cloud metadata address\)"),
    ("fd00:42::/64", r"overlaps fd00:42::42/128 on the never-connect list \(a cloud metadata address\)"),
    ("fd20:ce::254/128", "overlaps fd20:ce::254/128 on the never-connect list"),
    ("2620:4f:8000::/48", r"overlaps 2620:4f:8000::/48 on the never-connect list \(AS112 anycast\)"),
    ("2001:4:112::/64", "overlaps 2001:4:112::/48 on the never-connect list"),
])
def test_an_ipv6_range_on_the_never_connect_list_or_outside_unicast_is_refused(admin, entry, why):
    admin.write_text(listing("2001:db8:a00::/48", entry))
    with pytest.raises(ranges.RangesError, match=why):
        ranges.admin_ranges()


def test_an_ipv4_admin_range_reads_as_before(admin):
    # Pin: the IPv4 rules, the /22 limit and their words do not move with the IPv6 ones.
    assert ranges.ADMIN_MIN_PREFIX == 22
    listed = ["198.51.100.0/22", "203.0.113.128/25", "192.0.2.7/32"]
    admin.write_text(listing(*listed))
    assert ranges.admin_ranges() == listed
    for entry, why in [
        ("198.51.100.0/21", r"198.51.100.0/21 is wider than a /22; list a /22 or smaller$"),
        ("198.51.100.1/24", r"198.51.100.1/24 has host bits set; write 198.51.100.0/24$"),
        ("198.51.100.0/024", r"'198.51.100.0/024' is not an IPv4 range written as address/prefix$"),
        ("192.88.99.0/24", r"192.88.99.0/24 overlaps 192.88.99.0/24 on the never-connect list"),
    ]:
        admin.write_text(listing(entry))
        with pytest.raises(ranges.RangesError, match=why):
            ranges.admin_ranges()


@pytest.mark.parametrize("text", ['[internal]\nranges = "198.51.100.0/24"\n', "[internal]\nranges = [24]\n", 'internal = "198.51.100.0/24"\n', '[internal]\nranges = []\nwiden = true\n'])
def test_the_list_is_a_list_of_strings_in_its_own_table(admin, text):
    admin.write_text(text)
    with pytest.raises(ranges.RangesError):
        ranges.admin_ranges()


# --- what is free -------------------------------------------------------------------


def test_free_entries_and_addresses_mirror_the_gate():
    admin = ["198.51.100.0/24"]
    for entry in ("10.20.0.0/24", "192.168.0.0/16", "fd00::/64", "198.51.100.0/25", "198.51.100.7", "10.0.0.5"):
        assert ranges.free_entry(entry, admin), entry
    for entry in ("203.0.113.0/24", "0.0.0.0/0", "198.51.100.0/23", "app.example.test", "100.64.0.0/10", "not an entry"):
        assert not ranges.free_entry(entry, admin), entry
    for address in ("10.0.0.5", "192.168.64.5", "fd00::5", "198.51.100.7", "::ffff:10.0.0.5"):
        assert ranges.free_address(address, admin), address
    # Docker Desktop's host network sits inside 192.168.0.0/16 and is on the never-connect list.
    for address in ("192.168.65.5", "203.0.113.9", "100.64.0.1", "127.0.0.1", "app.example.test"):
        assert not ranges.free_address(address, admin), address


def test_the_gates_two_lists_equal_the_harness_lists():
    assert gate_list("private_ranges") == [str(n) for n in ranges.FREE]
    assert gate_list("never_connect_ranges") == [str(n) for n in ranges.NEVER]
    # The gate's never-connect list is the harness's rows of both families without loopback, which the run loop refuses itself.
    rows = [str(n) for n, _ in (*addresses.NEVER_V4, *addresses.NEVER_V6) if str(n) not in ("127.0.0.0/8", "::1/128")]
    assert [str(n) for n in ranges.NEVER] == rows


def test_the_gates_mac_rows_equal_the_harness_mac_rows():
    # One row list in each layer, held equal as the never-connect list is.
    from knight import mac_ranges

    assert gate_list("mac_never_connect_ranges") == [str(n) for n, _ in mac_ranges.MAC_NEVER_V4]
    # They meet no row of the list every platform holds, so an address sits in at most one.
    assert not any(m.overlaps(n) for m, _ in mac_ranges.MAC_NEVER_V4 for n in ranges.NEVER if n.version == 4)


@pytest.mark.parametrize("platform", ["darwin", "linux"])
@pytest.mark.parametrize("address", ["192.168.5.2", "192.168.5.0", "192.168.5.255", "192.168.4.255", "192.168.6.0", "192.168.65.5", "10.0.0.5"])
def test_the_gates_never_answer_equals_the_harness_on_each_platform(address, platform):
    from knight import mac_ranges

    ip = ipaddress.ip_address(address)
    rows = gate_list("never_connect_ranges") + (gate_list("mac_never_connect_ranges") if platform == "darwin" else [])
    never = any(ip in ipaddress.ip_network(r) for r in rows)
    assert never == (mac_ranges.never_kind(ip, platform=platform) is not None), (address, platform)


def test_the_gate_and_the_reference_hold_the_administrators_limit_of_ranges():
    # The gate kept the /22 in a regex and the property reference in a third copy, so a change to
    # ADMIN_MIN_PREFIX would leave the gate ignoring every range between the old and the new limit.
    root = Path(__file__).resolve().parents[1]
    gate_text = (root / "policy" / "gate.rego").read_text(encoding="utf-8")
    found = re.findall(r"^admin_min_prefix := (\d+)$", gate_text, re.M)
    assert found == [str(ranges.ADMIN_MIN_PREFIX)]
    reference = (root / "tests" / "property" / "gate_reference.py").read_text(encoding="utf-8")
    assert re.findall(r"^ADMIN_MIN_PREFIX = (\d+)$", reference, re.M) == [str(ranges.ADMIN_MIN_PREFIX)]


@pytest.mark.parametrize("address", [
    "10.0.0.5", "192.168.65.5", "169.254.169.254", "198.51.100.7", "203.0.113.9", "0.0.0.1",
    "fd00::5", "fd00:ec2::254", "fd00:ec2::23", "fd20:ce::254", "fd00:c1::a9fe:a9fe", "fd00:a9fe:a9fe::1", "fd00:42::42",
    "fd00:42::43", "fe80::1", "fec0::1", "ff02::1", "::", "2620:4f:8000::1", "2001:4:112::1", "2001:db8::1",
])
def test_the_gates_free_and_never_answers_equal_the_harness_in_both_families(address):
    # The gate's list held the IPv4 rows only, so fd00:ec2::254, inside fc00::/7, was free to the gate
    # and never-connect to the harness. The gate's answer here is its free_address rule over its own two lists.
    admin = ["198.51.100.0/24"]
    ip = ipaddress.ip_address(address)
    never = any(ip in ipaddress.ip_network(r) for r in gate_list("never_connect_ranges"))
    free = any(ip in ipaddress.ip_network(r) for r in [*gate_list("private_ranges"), *admin]) and not never
    assert free == ranges.free_address(address, admin), address
    assert never == (addresses.never_kind(ip) is not None), address


# --- the scope file and the chain ------------------------------------------------------


def test_knight_authorize_record_gives_internal_mode_its_own_advice(admin, tmp_path, capsys):
    # Record told an internal scope to attest a private range it reaches with no proof, and left out
    # the resolved address and served file paragraphs that internal mode checks outside the free ranges.
    admin.write_text(listing("198.51.100.0/24"))
    sc = internal(targets=("10.20.0.0/24", "198.51.100.0/25", "app.example.test"), token=LABEL, well_known=["app.example.test"])
    path, _ = write_scope(tmp_path, sc)
    assert cli.main(["authorize", "record", str(path)]) == 0
    out = capsys.readouterr().out
    assert "10.20.0.0/24: inside the private ranges, which internal mode reaches with no proof" in out
    assert "198.51.100.0/25: on the administrator's list, which internal mode reaches with no proof" in out
    assert "attest it under authorization.attested" not in out
    assert "When it is served from the address Knight connects to for it" in out
    assert "In internal mode, when a name resolves outside the private ranges and the administrator's list" in out
    assert "reverse DNS zone, at _<token>._knight-authorization.<reverse name>" in out


def test_a_value_in_the_scope_file_is_discarded(admin, tmp_path):
    sc = internal(admin_ranges=["0.0.0.0/0"])
    assert "admin_ranges" not in scope.unverified(sc)["authorization"]
    path, pub = write_scope(tmp_path, sc)
    assert "admin_ranges" not in scope.verify(path, pub)["authorization"]
    # The harness writes the administrator's list in its place, here none.
    assert World().prover().attach(sc, "198.51.100.7")["authorization"]["admin_ranges"] == []


def test_the_list_in_force_is_recorded_once_per_change(admin):
    sealed.key("eng-1")
    prover = World().prover()
    sc = internal()
    # No list and no record yet: nothing to record.
    prover.attach(sc, "198.51.100.7")
    assert recorded() == []
    admin.write_text(listing("198.51.100.0/24"))
    for _ in range(3):
        assert prover.attach(sc, "198.51.100.7")["authorization"]["admin_ranges"] == ["198.51.100.0/24"]
    first = keyed("198.51.100.0/24")
    assert recorded() == [{"count": 1, "list_hmac": first, "ranges": ["198.51.100.0/24"]}]
    admin.write_text(listing())
    assert prover.attach(sc, "198.51.100.7")["authorization"]["admin_ranges"] == []
    # A fresh prover reads the chain, so the same list is not written again.
    World().prover().attach(sc, "198.51.100.7")
    assert recorded()[1:] == [{"count": 0, "list_hmac": keyed(), "ranges": []}] and keyed() != first


def test_an_engagements_chain_holds_no_range_but_the_ones_its_own_targets_meet(admin):
    # The list is one for the machine and the chain goes to one client, so another party's range must not be in it, nor
    # a plain hash that confirms a guess of it.
    sealed.key("eng-1")
    admin.write_text(listing("203.0.113.0/24", "198.51.100.0/24", "2001:db8:a00::/48"))
    prover, sc = World().prover(), internal(targets=("app.example.test", "198.51.100.0/25"))
    assert prover.attach(sc, "198.51.100.7")["authorization"]["admin_ranges"] == ["203.0.113.0/24", "198.51.100.0/24", "2001:db8:a00::/48"]
    listed = ("203.0.113.0/24", "198.51.100.0/24", "2001:db8:a00::/48")
    assert recorded() == [{"count": 3, "list_hmac": keyed(*listed), "ranges": ["198.51.100.0/24"]}]
    text = audit.read_text("eng-1")
    assert [w for w in ("203.0.113", "2001:db8:a00", ranges.sha256(list(listed)), str(admin)) if w in text] == []
    # The scope's own part is written again when the scope changes, though the list did not.
    prover.attach(internal(targets=("2001:db8:a00:1::/64",)), "2001:db8:a00:1::7")
    assert [r["ranges"] for r in recorded()] == [["198.51.100.0/24"], ["2001:db8:a00::/48"]]


@pytest.mark.parametrize("targets, met", [
    (["198.51.100.7"], ["198.51.100.0/25"]), (["198.51.100.0/24"], ["198.51.100.0/25"]), (["198.51.100.128/25"], []),
    (["app.example.test"], []), (["2001:DB8:A00::7"], ["2001:db8:a00::/48"]), ([None, 7, "198.51.100.0/33"], []), (None, []),
], ids=["an address in it", "a range around it", "the range beside it", "a name", "another spelling", "no target at all", "no list"])
def test_a_scopes_own_ranges_are_the_listed_ones_its_targets_meet(targets, met):
    assert ranges.own(targets, ["198.51.100.0/25", "2001:db8:a00::/48"]) == met


def test_an_engagement_with_no_key_yet_records_no_hash_of_the_list(admin):
    admin.write_text(listing("198.51.100.0/24"))
    assert World().prover().attach(internal(), "198.51.100.7")["authorization"]["admin_ranges"] == ["198.51.100.0/24"]
    assert recorded() == [{"count": 1, "list_hmac": None, "ranges": ["198.51.100.0/24"]}]


def test_a_list_refused_whole_is_recorded_as_the_empty_list_in_force_with_its_reason(admin):
    # A list refused whole returned [] before ranges.record, so the chain's last internal_ranges entry
    # still showed the earlier list and an auditor read the wrong reach for every later call.
    sealed.key("eng-1")
    prover = World().prover()
    sc = internal()
    admin.write_text(listing("198.51.100.0/24"))
    prover.attach(sc, "198.51.100.7")
    admin.write_text(listing("198.51.100.0/24", "198.51.100.0/21"))
    assert prover.attach(sc, "198.51.100.7")["authorization"]["admin_ranges"] == []
    # Why it was refused quotes the file, so the chain says only that it was, and knight doctor says why.
    assert recorded()[-1] == {"count": 0, "list_hmac": keyed(), "ranges": [], "refused": ranges.REFUSED}
    assert "/21" not in audit.read_text("eng-1") and "wider than a /22" in doctor.internal_ranges().detail
    # The same refusal is not written again, by this prover or a fresh one.
    prover.attach(sc, "198.51.100.7")
    World().prover().attach(sc, "198.51.100.7")
    assert len(recorded()) == 2


def test_a_list_that_cannot_be_read_or_recorded_opens_nothing(admin, monkeypatch):
    admin.write_text(listing("198.51.100.0/24"))
    admin.chmod(0o666)
    assert World().prover().attach(internal(), "198.51.100.7")["authorization"]["admin_ranges"] == []
    admin.chmod(0o644)

    def broken(*args, **kwargs):
        raise audit.AuditError("the chain is torn")

    monkeypatch.setattr(audit, "append", broken)
    # A name, so the first ask checks no proof that would write to the chain itself.
    assert World().prover().attach(internal(), "app.example.test")["authorization"]["admin_ranges"] == []


def test_the_list_is_never_written_outside_internal_mode(admin):
    admin.write_text(listing("198.51.100.0/24"))
    assert "admin_ranges" not in World().prover().attach(letter(), "app.example.test")["authorization"]
    assert recorded() == []


def test_a_changed_list_makes_a_plan_stale():
    # A changed list changes what is authorized, so the kind is a fact a plan stands on.
    assert ranges.KIND not in decision.NO_FACT


# --- The cloud subjects internal mode reads ----------------------------
# Each test below failed before: the administrator's file took a ranges list alone, and nothing listed a cloud subject.
def subjects_listing(*entries: str, ranges_too: tuple[str, ...] = ()) -> str:
    text = "[internal]\ncloud_subjects = [" + ", ".join(f'"{e}"' for e in entries) + "]\n"
    return text + ("ranges = [" + ", ".join(f'"{e}"' for e in ranges_too) + "]\n" if ranges_too else "")


def test_the_administrators_file_lists_cloud_subjects_beside_its_ranges(admin):
    admin.write_text(subjects_listing("github:Example-Org", "github:other.org", ranges_too=("198.51.100.0/24",)))
    assert ranges.admin_cloud_subjects() == ["github:example-org", "github:other.org"]
    assert ranges.admin_ranges() == ["198.51.100.0/24"]
    admin.write_text(listing("198.51.100.0/24"))
    assert ranges.admin_cloud_subjects() == []


@pytest.mark.parametrize("entry", ["aws:123456789012", "github", "github:", "github:a b", ":org", "GitHub org"])
def test_a_cloud_subject_entry_of_another_form_refuses_the_whole_list(admin, entry):
    admin.write_text(subjects_listing("github:example-org", entry))
    with pytest.raises(ranges.RangesError, match="cloud_subjects is a list of provider:id"):
        ranges.admin_cloud_subjects()


def test_a_cloud_subjects_list_in_a_file_others_can_write_is_refused(admin):
    admin.write_text(subjects_listing("github:example-org"))
    admin.parent.chmod(0o777)
    try:
        with pytest.raises(ranges.RangesError, match="refusing the administrator's cloud subjects"):
            ranges.admin_cloud_subjects()
    finally:
        admin.parent.chmod(0o755)


def test_attach_cloud_writes_the_listed_subjects_in_internal_mode_alone_and_no_proof(admin):
    admin.write_text(subjects_listing("github:example-org"))
    prover = World().prover()
    planted = {"domain_proofs": {"x": 1}, "address_proofs": {"y": 2}, "admin_ranges": ["0.0.0.0/0"], "admin_cloud_subjects": ["github:*"]}
    got = prover.attach_cloud(internal(**planted))
    assert got["authorization"]["admin_cloud_subjects"] == ["github:example-org"]
    assert not set(planted) - {"admin_cloud_subjects"} & set(got["authorization"])
    letter_mode = letter()
    letter_mode["authorization"] = {**letter_mode["authorization"], **planted}
    assert "admin_cloud_subjects" not in prover.attach_cloud(letter_mode)["authorization"]
    # A file that cannot be trusted gives no list, so the gate refuses every subject.
    admin.parent.chmod(0o777)
    try:
        assert prover.attach_cloud(internal())["authorization"]["admin_cloud_subjects"] == []
    finally:
        admin.parent.chmod(0o755)


# Verify no longer reads the administrator's list, so the gate is what holds a signed
# subject to it, and it reads the list as it is when each call is asked. The same call, under the same signed scope,
# carries no list reason while the file lists its subject and carries it once the subject leaves the list.
def test_the_gate_refuses_a_cloud_call_once_its_subject_leaves_the_administrators_list(admin):
    from knight import gate

    reason = ("a cloud-audit call's subject is not in the administrator's [internal] cloud_subjects list, which internal mode "
              "needs before it reads a public service")
    sc = internal()
    sc["accounts"] = [{"id": "gh-reader", "provider": "github", "role": "reader", "credential_ref": "gh-reader-key", "credential_kind": "cloud_token"}]
    sc["cloud_subjects"] = [{"provider": "github", "id": "example-org", "host": "api.github.com", "account": "gh-reader"}]
    call = {"engagement": "eng-1", "run_id": "r1", "lane": "cloud-audit", "tool": "prowler", "subject_kind": "cloud_subject",
            "subject": "example-org", "target": "api.github.com", "cloud_account": "gh-reader"}
    prover = World().prover()
    admin.write_text(subjects_listing("github:example-org"))
    assert reason not in gate.ask(call, prover.attach_cloud(sc)).reasons
    admin.write_text(subjects_listing("github:another-org"))
    refused = gate.ask(call, prover.attach_cloud(sc))
    assert not refused.allow and reason in refused.reasons
