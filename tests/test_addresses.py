"""Address facts the harness shares (src/knight/addresses.py, decisions 0016 and 0023).

Which IPv6 forms carry an IPv4 address, exactly or possibly, the one spelling
of an address, and which addresses are private or special use. The lists
themselves are held equal to the gate's in tests/test_authorize.py.
"""

from __future__ import annotations

import ipaddress

import pytest

from knight import addresses, run

# --- One home for address facts ---------------------------------------------------
# Each test below failed before its fix.


@pytest.mark.parametrize(("value", "expected"), [
    ("2001:DB8:0:0::7", "2001:db8::7"),
    ("::ffff:203.0.113.9", "203.0.113.9"),
    ("::FFFF:CB00:7109", "203.0.113.9"),
    ("203.0.113.9", "203.0.113.9"),
    ("app.example.test", "app.example.test"),
])
def test_an_address_has_one_spelling_and_a_name_is_left_alone(value, expected):
    # The gate reads ::ffff:a.b.c.d as its IPv4 address, so the harness must spell it that way everywhere it records
    # or opens one; RFC 5952's lower case, shortest form is the one spelling for every other IPv6 address.
    assert addresses.canonical(value) == expected


def test_an_address_with_a_zone_is_refused():
    # A zone is free text after the address, so it never reaches a record or a guard.
    with pytest.raises(addresses.AddressError, match="carries an IPv6 zone"):
        addresses.canonical("fe80::1%en0")


# A Teredo address (RFC 4380 section 4): server 198.51.100.1, cone flag, an obfuscated port, client 192.0.2.66 inverted.
TEREDO = str(ipaddress.IPv6Address((0x20010000 << 96) | (int(ipaddress.IPv4Address("198.51.100.1")) << 64) | (0x8000 << 48) | (0x63BF << 32) | (int(ipaddress.IPv4Address("192.0.2.66")) ^ 0xFFFFFFFF)))


@pytest.mark.parametrize(("value", "exact"), [
    ("::ffff:192.0.2.66", ["192.0.2.66"]),
    ("::192.0.2.66", ["192.0.2.66"]),
    ("64:ff9b::c000:242", ["192.0.2.66"]),
    ("2002:c000:242::1", ["192.0.2.66"]),
    # Teredo carries its server's address and its client's, the client's inverted.
    (TEREDO, ["192.0.2.66", "198.51.100.1"]),
    ("2001:db8::5efe:c000:242", ["192.0.2.66"]),
    ("2001:db8::200:5efe:c000:242", ["192.0.2.66"]),
])
def test_every_form_that_carries_an_ipv4_address_says_which_exactly(value, exact):
    # An AAAA answer in one of these forms reaches the IPv4 host it names, so the screen matches that host against the
    # scope's exclusions and decoys; reading only the IPv4-mapped form let a NAT64, 6to4, Teredo or ISATAP answer by.
    assert addresses.embedded_ipv4(value).exact == exact


@pytest.mark.parametrize(("value", "possible"), [
    ("2001:db8:c000:242::1", "192.0.2.66"),       # a /32 prefix: the address follows it
    ("2001:db8:c0:2:42::", "192.0.2.66"),         # a /40 prefix: three octets, the zero octet, then the last
    ("2001:db8:1:c000:2:4200::", "192.0.2.66"),   # a /48 prefix: two octets, the zero octet, then two
    ("2001:db8:1:2c0:0:242::", "192.0.2.66"),     # a /56 prefix: one octet, the zero octet, then three
    ("2001:db8:1:2:c0:2:4200:0", "192.0.2.66"),   # a /64 prefix: after the zero octet
    ("2a00:1098:2b::c000:242", "192.0.2.66"),     # a /96 prefix: the last 32 bits, under any prefix
    ("2001:db8::192:0:2:66", "192.0.2.66"),       # written as four decimal-looking groups
])
def test_a_nat64_prefix_of_any_length_may_carry_an_ipv4_address(value, possible):
    # RFC 6052 section 2.2 puts the IPv4 address at a different place behind each prefix length, and a network's own
    # NAT64 prefix can be any of them; the screen cannot know which, so each place is a possible address.
    got = addresses.embedded_ipv4(value)
    assert possible in got.possible and got.exact == []


def test_a_possible_address_needs_the_zero_octet_and_is_never_zero():
    # Bits 64 to 71 are zero in every RFC 6052 form but the /96 one, so with them set only the last 32 bits are read;
    # a position that reads 0.0.0.0 carries nothing, and an exact address is never listed again as possible.
    assert addresses.embedded_ipv4("2001:db8:c000:242:1ff::1").possible == ["0.0.0.1"]
    assert addresses.embedded_ipv4("2001:db8::7").possible == ["0.0.0.7"]
    assert addresses.embedded_ipv4("64:ff9b::c000:242").possible.count("192.0.2.66") == 0


@pytest.mark.parametrize("value", ["::", "::1", "203.0.113.9", "not an address"])
def test_the_unspecified_and_loopback_addresses_and_ipv4_carry_nothing(value):
    # The gate's carve-out (::/127 inside ::/96): neither carries an IPv4 address, and an IPv4 address is itself.
    assert addresses.embedded_ipv4(value) == addresses.Embedded()


@pytest.mark.parametrize(("value", "row"), [
    ("10.0.0.1", "10.0.0.0/8"),
    ("203.0.113.7", "203.0.113.0/24"),
    ("2001:db8::7", "2001:db8::/32"),
    ("fd00::1", "fc00::/7"),
    # Outside 2000::/3 and in no row of the gate's list, an IPv6 address is reserved space, read as its block.
    ("4000::1", "4000::/2"),
    ("1.1.1.1", None),
    ("2606:4700::1111", None),
])
def test_a_private_or_special_use_address_names_its_row(value, row):
    # The screen asks for a scope entry inside the row an answer sits in, so a wide entry such as 0.0.0.0/0 never
    # opens a private range by accident.
    found = addresses.special_row(value)
    assert (str(found) if found else None) == row


@pytest.mark.parametrize(("value", "kind"), [
    ("0.1.2.3", "this network"),
    ("192.31.196.1", "AS112 anycast"),
    ("192.88.99.1", "the 6to4 relay anycast"),
    ("::", "unspecified"),
    ("fd00:ec2::254", "a cloud metadata address"),
    ("2001:4:112::1", "AS112 anycast"),
    ("203.0.113.7", None),
])
def test_each_address_no_target_off_the_lab_can_be_names_its_kind(value, kind):
    # The refusal says what the address is, so an operator reading it knows why no scope entry can open it.
    assert addresses.never_kind(value) == kind


@pytest.mark.parametrize(("value", "platform", "kind"), [
    ("192.168.5.2", "darwin", "Lima's user-mode network, which on a Colima daemon reaches this Mac's own loopback"),
    ("192.168.5.0", "darwin", "Lima's user-mode network, which on a Colima daemon reaches this Mac's own loopback"),
    ("192.168.5.255", "darwin", "Lima's user-mode network, which on a Colima daemon reaches this Mac's own loopback"),
    ("192.168.5.2", "linux", None),
    ("192.168.4.255", "darwin", None),
    ("192.168.6.0", "darwin", None),
    ("192.168.65.5", "linux", "Docker Desktop's host network"),
])
def test_limas_user_mode_network_is_never_a_target_on_a_mac_alone(value, platform, kind):
    # The row holds on macOS alone, whatever platform the test runs on.
    from knight import mac_ranges

    assert mac_ranges.never_kind(value, platform=platform) == kind


def test_the_platform_the_mac_rows_turn_on_is_this_ones_by_default(monkeypatch):
    from knight import mac_ranges

    monkeypatch.setattr(mac_ranges, "host_platform", lambda: "darwin")
    assert mac_ranges.never_kind("192.168.5.2") is not None
    monkeypatch.setattr(mac_ranges, "host_platform", lambda: "linux")
    assert mac_ranges.never_kind("192.168.5.2") is None
    assert mac_ranges.MAC_PLATFORM == "darwin"


@pytest.mark.parametrize("value", ["127.0.0.1", "169.254.169.254", "::1", "203.0.113.5", "192.168.5.2", "::ffff:192.168.5.2", "app.example.test", None])
def test_off_a_mac_the_two_never_kinds_answer_alike(value):
    # The rule sets freeze addresses.py by its hash, so the Mac rows stand in a module of their own.
    from knight import mac_ranges

    assert mac_ranges.never_kind(value, platform="linux") == addresses.never_kind(value)


def test_the_mac_rows_stand_in_no_module_a_rule_set_freezes():
    # They stood in addresses.py first, and every plan was refused: its hash is in the frozen table of each rule set.
    from knight import mac_ranges, rules
    from knight.rules import hashing

    assert not hasattr(addresses, "MAC_NEVER_V4")
    for rule_set in rules.RULE_SETS.values():
        assert mac_ranges.__name__ not in rule_set.modules and hashing.frozen_problems(rule_set) == []


def test_the_run_loop_reads_carried_addresses_from_the_one_home():
    # run.carried_ipv4 moved here, so the run loop, the authorization checks and the screen read one list; the run
    # loop and the injection suite still reach it under its old name.
    assert run.carried_ipv4 is addresses.carried_ipv4 and run.CARRYING is addresses.CARRYING


# Each test below pins behavior 10b must keep.


@pytest.mark.parametrize(("value", "carried"), [
    ("::ffff:192.0.2.66", "192.0.2.66"),
    ("64:ff9b::c000:242", "192.0.2.66"),
    # The local NAT64 prefix is read as a /96, its common use.
    ("64:ff9b:1::c000:242", "192.0.2.66"),
    ("2002:c000:242::1", "192.0.2.66"),
    (TEREDO, "192.0.2.66"),
    ("::192.0.2.66", "192.0.2.66"),
    ("::1", None),
    ("::", None),
    ("203.0.113.9", None),
    ("2001:db8::1", None),
])
def test_the_run_loop_still_reads_the_one_ipv4_address_a_carrying_form_names(value, carried):
    # The run loop compares a parsed record's address with the approved one through this reading (same_address), so
    # moving it must not change one answer.
    got = run.carried_ipv4(value)
    assert (str(got) if got else None) == carried
