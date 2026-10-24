"""Knight's DNS over HTTPS client and DNSSEC validation against the real internet, through the bundled resolvers and root trust anchors.

Opt in with KNIGHT_LIVE_DNS=1. It sends DNS over HTTPS queries to the resolvers in config/knight.toml, and through
them to the zones' own name servers; every query withholds the client's subnet. A maintainer runs it after changing
resolvers, anchors or dnspython (docs/maintenance.md). The conftest guard on knight.doh.https stands aside only for
these tests, and only in that session.

Acronyms: DNS over HTTPS (DoH), DNS Security Extensions (DNSSEC), address record (A), IP version 6 address record
(AAAA), canonical name record (CNAME), content delivery network (CDN).
"""

import os
from datetime import UTC, datetime

import dns.name
import dns.rcode
import dns.rdatatype
import pytest

from knight import authorize, doh

live = pytest.mark.skipif(os.environ.get("KNIGHT_LIVE_DNS") != "1", reason="set KNIGHT_LIVE_DNS=1 to query public resolvers")

# Names for the target lookups (decision 0023), chosen 2026-10-24 and not yet probed: the owner's first live run
# confirms each one still has the shape named here and dates this comment.
LIVE_NAMES = {
    "signed": "ietf.org.",       # a signed zone with A and AAAA records
    "unsigned": "google.com.",   # a zone the walk proves unsigned
    "cdn": "www.ietf.org.",      # a CNAME into a CDN, so the walk meets an alias at the asked name
}


def validators(follow: bool = False) -> list[doh.Validator]:
    now = datetime.now(UTC)
    anchors = doh.load_anchors(authorize.data_dir() / "root-anchors.xml", now)
    return [doh.Validator(lambda n, t, url=url: doh.ask(doh.https, url, n, t), anchors, now.timestamp(), follow_aliases=follow) for url in authorize.resolvers()]


@live
@pytest.mark.parametrize(("name", "dnssec"), [("ietf.org.", "validated"), ("google.com.", "unsigned")])
def test_a_real_domain_validates_or_is_proven_unsigned_through_every_resolver(name, dnssec):
    for v in validators():
        answer = v.txt(dns.name.from_text(name))
        assert answer.found and answer.dnssec == dnssec


@live
def test_a_real_missing_record_is_not_found():
    for v in validators():
        assert not v.txt(dns.name.from_text(f"_{authorize.new_token()}._knight-authorization.ietf.org.")).found


@live
def test_a_real_signed_name_resolves_to_an_address_every_resolver_returned():
    # Both families validate through every resolver, and the IPv4 answers share an address, which the agreement rule needs.
    name = dns.name.from_text(LIVE_NAMES["signed"])
    answers = []
    for v in validators(follow=True):
        a, aaaa = v.addresses(name, dns.rdatatype.A), v.addresses(name, dns.rdatatype.AAAA)
        assert a.found and a.dnssec == "validated" and aaaa.found and aaaa.dnssec == "validated"
        answers.append(set(a.addresses))
    assert set.intersection(*answers)


@live
def test_a_real_unsigned_name_reads_unsigned_through_every_resolver():
    # Answers vary by where the resolver sits, so only each validator's verdict is asserted, not agreement.
    name = dns.name.from_text(LIVE_NAMES["unsigned"])
    for v in validators(follow=True):
        got = v.addresses(name, dns.rdatatype.A)
        assert got.found and got.dnssec == "unsigned"


@live
def test_a_real_cname_into_a_cdn_is_followed_hop_by_hop():
    # This also proves the DS step at an alias on real servers, whichever way they answer it.
    name = dns.name.from_text(LIVE_NAMES["cdn"])
    for v in validators(follow=True):
        got = v.addresses(name, dns.rdatatype.A)
        assert got.found and len(got.chain) >= 2 and got.chain[0]["name"] == LIVE_NAMES["cdn"]


@live
def test_every_resolver_answers_a_query_that_withholds_the_client_subnet():
    # doh.ask refuses anything but NOERROR or NXDOMAIN, so a resolver that rejects the ECS option fails here.
    for url in authorize.resolvers():
        assert doh.ask(doh.https, url, dns.name.from_text(LIVE_NAMES["signed"]), dns.rdatatype.A).rcode() == dns.rcode.NOERROR
