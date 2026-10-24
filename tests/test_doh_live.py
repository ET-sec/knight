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

# Names for the target lookups (decision 0023), probed through all three bundled resolvers on 2026-10-24.
# www.ietf.org was the first CDN pick, but it now answers A records at the name itself, so it no longer meets an
# alias; www.python.org still answers a CNAME into Fastly through every resolver. Probe again when a test here fails.
LIVE_NAMES = {
    "signed": "ietf.org.",           # a signed zone with A and AAAA records
    "unsigned": "google.com.",       # a zone the walk proves unsigned
    "cdn": "www.python.org.",        # a CNAME into a CDN, so the walk meets an alias at the asked name
    "varies": "www.microsoft.com.",  # a CDN that steers each resolver to edges of its own, so answers may differ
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
def test_the_agreement_rule_holds_on_a_name_whose_answers_vary_by_resolver():
    # Through the Prover's own entry point, which the tests above never reach: the configured resolvers, the shipped
    # anchors, one validator per resolver across A and AAAA, the budget, the agreement and the pick. Either the address
    # is in every resolver's answer, or the refusal names each resolver's answer.
    name = LIVE_NAMES["varies"].rstrip(".")
    found = authorize.Prover().target_address(name)
    urls = authorize.resolvers()
    assert found.record is not None and found.record["resolvers"] == urls
    # Every resolver answered within the budget, so a refusal is the agreement's.
    assert set(found.record["answers"]) == set(urls) and not [a for a in found.record["answers"].values() if "error" in a], found.reason
    answers = {u: found.record["answers"][u]["A"] for u in urls}
    if found.address is not None:
        assert all(found.address in a["addresses"] for a in answers.values())
        return
    assert found.reason.startswith(f"resolvers share no IPv4 address for {name!r}: "), found.reason
    for u, a in answers.items():
        assert (f"{u} says {a['dnssec']} {a['addresses']}" if a["found"] else f"{u} says no address") in found.reason


@live
def test_the_prover_looks_a_signed_name_up_in_both_families_within_its_budget():
    # The three default resolvers and two families fit the RESOLVE_SECONDS budget, and both families agree and
    # validate, so a name off the lab is reachable by the path a run takes.
    found = authorize.Prover().target_address(LIVE_NAMES["signed"].rstrip("."))
    assert found.reason is None and found.address is not None and found.family == 4
    assert found.families[4].status == "picked" and found.families[4].dnssec == "validated" and found.families[4].connected
    assert found.families[6].status == "picked" and found.families[6].dnssec == "validated" and not found.families[6].connected


@live
def test_every_resolver_answers_a_query_that_withholds_the_client_subnet():
    # doh.ask refuses anything but NOERROR or NXDOMAIN, so a resolver that rejects the ECS option fails here.
    for url in authorize.resolvers():
        assert doh.ask(doh.https, url, dns.name.from_text(LIVE_NAMES["signed"]), dns.rdatatype.A).rcode() == dns.rcode.NOERROR
