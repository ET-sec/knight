"""DNS over HTTPS and Knight's own DNSSEC validation (src/knight/doh.py).

Every test runs against a fake hierarchy with real signatures (fakedns.py),
so each refusal is a real answer the validator saw, not a mocked one.
"""

from __future__ import annotations

import http.server
import re
import ssl
import threading
from datetime import UTC, datetime, timedelta
from pathlib import Path

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest

import fakedns as f
from knight import doh
from knight.gate import repo_root

URL = "https://r1.test/dns-query"
REC = f.N("_tok._knight-authorization.example.test.")
UREC = f.N("_tok._knight-authorization.unsigned.test.")


def build(**kw) -> f.Hierarchy:
    h = f.standard(**kw)
    h.zones[f.N("example.test.")].add(REC.to_text(), "TXT", '"v=knight1 example"')
    h.zones[f.N("unsigned.test.")].add(UREC.to_text(), "TXT", '"v=knight1 unsigned"')
    return h.finish()


def validator(h: f.Hierarchy, tamper=None, anchors=None, now: datetime = f.NOW) -> tuple[doh.Validator, f.Resolver]:
    resolver = f.Resolver(URL, h, tamper)
    web = f.Web([resolver])
    v = doh.Validator(lambda n, t: doh.ask(web, URL, n, t), h.anchors() if anchors is None else anchors, now.timestamp())
    return v, resolver


def when(name: str, rdtype: str, change):
    """A tamper that applies `change(response)` only to one question."""

    def tamper(query: dns.message.Message, resp: dns.message.Message) -> dns.message.Message:
        q = query.question[0]
        if q.name == f.N(name) and q.rdtype == dns.rdatatype.from_text(rdtype):
            return change(resp) or resp
        return resp

    return tamper


def no_sigs(resp: dns.message.Message) -> None:
    resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG]
    resp.authority = [r for r in resp.authority if r.rdtype != dns.rdatatype.RRSIG]


# --- the three good answers ------------------------------------------------------


@pytest.mark.parametrize("kw", [{}, {"tld_nsec3": True}, {"tld_nsec3": True, "tld_opt_out": True}, {"owner_nsec3": True}])
def test_a_signed_record_validates_and_an_unsigned_zone_is_proven_unsigned(kw):
    v, _ = validator(build(**kw))
    assert v.txt(REC) == doh.Answer(True, ["v=knight1 example"], "validated")
    assert v.txt(UREC) == doh.Answer(True, ["v=knight1 unsigned"], "unsigned")


def test_a_missing_record_and_a_missing_name_are_not_found():
    v, _ = validator(build())
    assert v.txt(f.N("_other._knight-authorization.example.test.")) == doh.Answer(False)
    # The name exists (the zone apex) but holds no TXT record.
    assert v.txt(f.N("example.test.")) == doh.Answer(False)


def test_long_txt_strings_are_joined():
    h = f.standard()
    h.zones[f.N("example.test.")].add(REC.to_text(), "TXT", '"v=knight1; " "rest"')
    v, _ = validator(h.finish())
    assert v.txt(REC).strings == ["v=knight1; rest"]


def test_an_rsa_signed_zone_validates():
    h = f.Hierarchy()
    root = h.add(f.Zone("."))
    tld = h.add(f.Zone("test."))
    owner = h.add(f.Zone("example.test.", algorithm=dns.dnssec.Algorithm.RSASHA256))
    root.delegate(tld)
    tld.delegate(owner)
    owner.add(REC.to_text(), "TXT", '"x"')
    v, _ = validator(h.finish())
    assert v.txt(REC).dnssec == "validated"


def test_keys_are_fetched_once_per_zone():
    v, resolver = validator(build())
    v.txt(REC)
    v.txt(f.N("_x._knight-authorization.example.test."))
    v.txt(REC)
    assert resolver.queries.count(("example.test.", "DNSKEY")) == 1
    assert resolver.queries.count((".", "DNSKEY")) == 1




def test_a_zone_under_an_unsigned_zone_is_unsigned():
    h = f.standard()
    sub = h.add(f.Zone("sub.unsigned.test.", signed=False))
    h.zones[f.N("unsigned.test.")].delegate(sub)
    sub.add("_tok._knight-authorization.sub.unsigned.test.", "TXT", '"x"')
    v, _ = validator(h.finish())
    assert v.txt(f.N("_tok._knight-authorization.sub.unsigned.test.")).dnssec == "unsigned"


def test_signatures_in_a_zone_under_an_unsigned_parent_count_as_unsigned():
    h = f.standard()
    signed_child = h.add(f.Zone("sub.unsigned.test."))
    h.zones[f.N("unsigned.test.")].delegate(signed_child)
    signed_child.add("_tok._knight-authorization.sub.unsigned.test.", "TXT", '"x"')
    v, _ = validator(h.finish())
    assert v.txt(f.N("_tok._knight-authorization.sub.unsigned.test.")).dnssec == "unsigned"
    # The walk stops at the first unsigned delegation; nothing below it is asked for keys.
    assert v.locate(f.N("_tok._knight-authorization.sub.unsigned.test.")) == (f.N("unsigned.test."), None)


def test_a_missing_record_in_an_unsigned_zone_needs_no_proof():
    v, _ = validator(build())
    assert v.txt(f.N("_other._knight-authorization.unsigned.test.")) == doh.Answer(False)


@pytest.mark.parametrize("kw", [{}, {"owner_nsec3": True}])
def test_missing_names_and_empty_non_terminals_are_proven_missing(kw):
    v, _ = validator(build(**kw))
    for name in ("_x._knight-authorization.example.test.", "_x._knight-authorization.app.example.test.", "_knight-authorization.example.test.", "example.test."):
        assert v.txt(f.N(name)) == doh.Answer(False)


def test_a_missing_record_in_a_signed_zone_needs_its_signed_denial():
    # The forged answer that hid a refusing record at the target's own name and let a parent record speak.
    def forge(resp):
        resp.answer, resp.authority = [], []
        resp.set_rcode(dns.rcode.NXDOMAIN)

    v, _ = validator(build(), when(REC.to_text(), "TXT", forge))
    with pytest.raises(doh.DnsError, match="nothing proves the answer for _tok._knight-authorization.example.test.: its zone example.test. is signed and sent no denial"):
        v.txt(REC)


# --- signatures ------------------------------------------------------------------


def test_a_stripped_signature_in_a_signed_zone_is_refused():
    v, _ = validator(build(), when(REC.to_text(), "TXT", no_sigs))
    with pytest.raises(doh.DnsError, match="carries no signature, but its zone example.test. is signed"):
        v.txt(REC)


def test_stripping_every_signature_does_not_downgrade_to_unsigned():
    def strip_all(query, resp):
        no_sigs(resp)
        resp.authority = [r for r in resp.authority if r.rdtype not in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3)]
        return resp

    v, _ = validator(build(), strip_all)
    with pytest.raises(doh.DnsError):
        v.txt(REC)


def test_a_changed_record_fails_its_signature():
    def change(resp):
        txt = resp.answer[0]
        resp.answer[0] = dns.rrset.from_text(txt.name, txt.ttl, "IN", "TXT", '"v=knight1 forged"')

    v, _ = validator(build(), when(REC.to_text(), "TXT", change))
    with pytest.raises(doh.DnsError, match="does not validate"):
        v.txt(REC)


def test_a_wrong_trust_anchor_is_refused():
    other = f.Zone("other.")
    v, _ = validator(build(), anchors=[dns.dnssec.make_ds(dns.name.root, other.ksk_rd, "SHA256")])
    with pytest.raises(doh.DnsError, match="no root DNSKEY matches the bundled trust anchor"):
        v.txt(REC)


def test_an_anchor_with_an_unusable_digest_matches_nothing():
    h = build()
    anchor = h.anchors()[0]
    unusable = dns.rdata.from_text("IN", "DS", f"{anchor.key_tag} {anchor.algorithm} 3 {anchor.digest.hex()}")
    v, _ = validator(h, anchors=[unusable])
    with pytest.raises(doh.DnsError, match="no root DNSKEY matches"):
        v.txt(REC)


def test_a_root_with_no_keys_is_refused():
    v, _ = validator(build(), when(".", "DNSKEY", lambda r: setattr(r, "answer", [])))
    with pytest.raises(doh.DnsError, match="root zone answered with no DNSKEY"):
        v.txt(REC)


def test_expired_signatures_are_refused():
    v, _ = validator(build(), now=f.NOW + timedelta(days=60))
    with pytest.raises(doh.DnsError, match="does not validate"):
        v.txt(REC)


INTRUDER = f.Zone("intruder.")


def inject(name: str):
    """Add the intruder's key to a DNSKEY set, keeping the zone's real signature over the old set."""

    def change(resp):
        keys = resp.answer[0]
        resp.answer[0] = dns.rrset.from_rdata(keys.name, keys.ttl, *keys, dns.dnssec.make_dnskey(INTRUDER.zsk.public_key(), INTRUDER.algorithm, flags=256))

    return when(name, "DNSKEY", change)


def strip_and_inject(name: str):
    """Add the intruder's key and drop the signature, which would let the intruder sign anything if it were accepted."""

    def change(resp):
        keys = resp.answer[0]
        resp.answer = [dns.rrset.from_rdata(keys.name, keys.ttl, *keys, dns.dnssec.make_dnskey(INTRUDER.zsk.public_key(), INTRUDER.algorithm, flags=256))]

    return when(name, "DNSKEY", change)


def forged_by_intruder(zone: str):
    """A forged record signed with the intruder's key under the zone's name."""

    def forge(query, resp):
        q = query.question[0]
        if q.name == REC and q.rdtype == dns.rdatatype.TXT:
            txt = dns.rrset.from_text(REC, 300, "IN", "TXT", '"v=knight1 forged"')
            intruder_dnskey = dns.dnssec.make_dnskey(INTRUDER.zsk.public_key(), INTRUDER.algorithm, flags=256)
            start, end = f.NOW - timedelta(days=1), f.NOW + timedelta(days=30)
            sig = dns.dnssec.sign(txt, INTRUDER.zsk, f.N(zone), intruder_dnskey, inception=start, expiration=end)
            resp.answer = [txt, dns.rrset.from_rdata(REC, 300, sig)]
        return resp

    return forge


def chain(*tampers):
    def run(query, resp):
        for t in tampers:
            resp = t(query, resp)
        return resp

    return run


@pytest.mark.parametrize("zone", [".", "example.test."])
def test_a_dnskey_set_without_its_signature_is_refused(zone):
    # A stripped signature on a key set is refused, at the root and at a zone.
    v, _ = validator(build(), when(zone, "DNSKEY", lambda r: setattr(r, "answer", [r.answer[0]])))
    with pytest.raises(doh.DnsError, match=f"{re.escape(zone)} DNSKEY carries no signature"):
        v.txt(REC)


@pytest.mark.parametrize("zone", [".", "example.test."])
def test_an_injected_key_cannot_sign_a_forged_record(zone):
    with_sig, _ = validator(build(), chain(inject(zone), forged_by_intruder("example.test.")))
    with pytest.raises(doh.DnsError, match="DNSKEY does not validate"):
        with_sig.txt(REC)
    without_sig, _ = validator(build(), chain(strip_and_inject(zone), forged_by_intruder("example.test.")))
    with pytest.raises(doh.DnsError, match="DNSKEY carries no signature"):
        without_sig.txt(REC)


def test_a_record_signed_by_the_wrong_zone_is_refused():
    h = build()
    tld = h.zones[f.N("test.")]
    stray = tld._sign(h.zones[f.N("example.test.")].records[(REC, dns.rdatatype.TXT)], tld.zsk)

    def two(resp):
        resp.answer[1] = dns.rrset.from_rdata(REC, 300, resp.answer[1][0], stray[0])

    v, _ = validator(h, when(REC.to_text(), "TXT", two))
    with pytest.raises(doh.DnsError, match="is signed by test., but the zone holding it is example.test."):
        v.txt(REC)


# --- aliases and wildcards ---------------------------------------------------------


def test_a_cname_is_refused():
    h = f.standard()
    h.zones[f.N("example.test.")].add(REC.to_text(), "CNAME", "elsewhere.example.test.")
    v, _ = validator(h.finish())
    with pytest.raises(doh.DnsError, match=r"is an alias \(CNAME\)"):
        v.txt(REC)


def test_a_dname_above_the_name_is_refused():
    def add(resp):
        resp.answer.append(dns.rrset.from_text("_knight-authorization.example.test.", 300, "IN", "DNAME", "elsewhere.test."))

    v, _ = validator(build(), when(REC.to_text(), "DS", add))
    with pytest.raises(doh.DnsError, match=r"is an alias \(DNAME\)"):
        v.txt(REC)


def test_a_wildcard_answer_is_refused():
    h = build()
    zone = h.zones[f.N("example.test.")]
    wild = dns.rrset.from_text("*._knight-authorization.example.test.", 300, "IN", "TXT", '"v=knight1 any"')
    sig = zone._sign(wild, zone.zsk)

    def synthesize(resp):
        resp.set_rcode(dns.rcode.NOERROR)
        resp.authority = []
        resp.answer = [dns.rrset.from_text(REC, 300, "IN", "TXT", '"v=knight1 any"'), dns.rrset.from_rdata(REC, 300, sig[0])]

    v, _ = validator(h, when(REC.to_text(), "TXT", synthesize))
    with pytest.raises(doh.DnsError, match="wildcard"):
        v.txt(REC)


# --- the walk: DS records and denials ------------------------------------------------


def test_an_unsigned_ds_under_a_signed_parent_is_refused():
    def strip(resp):
        resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG]

    v, _ = validator(build(), when("example.test.", "DS", strip))
    with pytest.raises(doh.DnsError, match="example.test. DS carries no signature, but its zone test. is signed"):
        v.txt(REC)


def test_a_ds_signed_by_the_zone_itself_is_refused():
    h = build()
    owner = h.zones[f.N("example.test.")]
    ds = h.zones[f.N("test.")].records[(owner.origin, dns.rdatatype.DS)]

    def swap(resp):
        resp.answer[1] = owner._sign(ds, owner.zsk)

    v, _ = validator(h, when("example.test.", "DS", swap))
    with pytest.raises(doh.DnsError, match="is signed by example.test., but the zone holding it is test."):
        v.txt(REC)


def test_a_ds_with_only_unsupported_digests_makes_the_zone_unsigned():
    h = f.standard()
    tld = h.zones[f.N("test.")]
    owner = h.zones[f.N("example.test.")]
    owner.add(REC.to_text(), "TXT", '"x"')
    good = tld.records[(owner.origin, dns.rdatatype.DS)][0]
    tld.records[(owner.origin, dns.rdatatype.DS)] = dns.rrset.from_text(owner.origin, 300, "IN", "DS", f"{good.key_tag} {good.algorithm} 3 {good.digest.hex()}")
    v, _ = validator(h.finish())
    assert v.txt(REC).dnssec == "unsigned"


def test_a_zone_with_a_ds_but_no_dnskey_is_refused():
    v, _ = validator(build(), when("example.test.", "DNSKEY", lambda r: setattr(r, "answer", [])))
    with pytest.raises(doh.DnsError, match="answered with no DNSKEY"):
        v.txt(REC)


def test_a_zone_whose_keys_do_not_match_its_ds_is_refused():
    stranger = f.Zone("stranger.")

    def swap(resp):
        resp.answer = [dns.rrset.from_rdata(f.N("example.test."), 300, stranger.ksk_rd)]

    v, _ = validator(build(), when("example.test.", "DNSKEY", swap))
    with pytest.raises(doh.DnsError, match="no DNSKEY of example.test. matches its DS"):
        v.txt(REC)


def soa_only(resp) -> None:
    resp.authority = [r for r in resp.authority if r.rdtype == dns.rdatatype.SOA or (r.rdtype == dns.rdatatype.RRSIG and r.covers == dns.rdatatype.SOA)]


def deny_with(*rrsets):
    """Replace a negative answer's denial with these records (each followed by its signature)."""

    def change(resp):
        soa_only(resp)
        resp.authority += list(rrsets)

    return change


def test_a_signed_parent_with_no_denial_is_refused():
    v, _ = validator(build(), when("unsigned.test.", "DS", soa_only))
    with pytest.raises(doh.DnsError, match="nothing proves the answer for unsigned.test.: its zone test. is signed and sent no denial"):
        v.txt(UREC)


def test_a_denial_without_its_signature_is_refused():
    def strip(resp):
        resp.authority = [r for r in resp.authority if not (r.rdtype == dns.rdatatype.RRSIG and r.covers == dns.rdatatype.NSEC)]

    v, _ = validator(build(), when("unsigned.test.", "DS", strip))
    with pytest.raises(doh.DnsError, match="denial record unsigned.test. carries no signature"):
        v.txt(UREC)


def test_a_denial_signed_by_another_zone_is_refused():
    h = build()
    root = h.zones[dns.name.root]
    fake = dns.rrset.from_text("unsigned.test.", 300, "IN", "NSEC", "zzz.test. NS RRSIG NSEC")
    v, _ = validator(h, when("unsigned.test.", "DS", deny_with(fake, root._sign(fake, root.zsk))))
    with pytest.raises(doh.DnsError, match="unsigned.test. NSEC is signed by ., but the zone holding it is test."):
        v.txt(UREC)


def test_a_denial_whose_signature_is_bad_is_refused():
    def change(resp):
        for i, r in enumerate(resp.authority):
            if r.rdtype == dns.rdatatype.NSEC:
                resp.authority[i] = dns.rrset.from_text(r.name, 300, "IN", "NSEC", "zzz.test. NS RRSIG NSEC")

    v, _ = validator(build(), when("unsigned.test.", "DS", change))
    with pytest.raises(doh.DnsError, match="does not validate"):
        v.txt(UREC)


@pytest.mark.parametrize(
    ("types", "message"),
    [
        ("NS DS RRSIG NSEC", "lists a DS record that the answer left out"),
        ("NS SOA RRSIG NSEC", "came from the zone itself, not its parent"),
        ("CNAME RRSIG NSEC", "is an alias"),
    ],
)
def test_an_nsec_at_the_name_that_contradicts_itself_is_refused(types, message):
    h = build()
    tld = h.zones[f.N("test.")]
    lying = dns.rrset.from_text("unsigned.test.", 300, "IN", "NSEC", f"zzz.test. {types}")
    v, _ = validator(h, when("unsigned.test.", "DS", deny_with(lying, tld._sign(lying, tld.zsk))))
    with pytest.raises(doh.DnsError, match=message):
        v.txt(UREC)


def test_an_nsec_without_ns_makes_the_name_part_of_the_zone():
    # A name inside test. with no NS: test. still holds the record, and test. signs it.
    h = build()
    tld = h.zones[f.N("test.")]
    inside = dns.rrset.from_text("unsigned.test.", 300, "IN", "NSEC", "zzz.test. TXT RRSIG NSEC")
    v, _ = validator(h, when("unsigned.test.", "DS", deny_with(inside, tld._sign(inside, tld.zsk))))
    with pytest.raises(doh.DnsError, match="its zone test. is signed"):
        v.txt(UREC)


def test_a_denial_for_another_name_proves_nothing():
    h = build()
    tld = h.zones[f.N("test.")]
    other = tld.denials[f.N("example.test.")]
    v, _ = validator(h, when("unsigned.test.", "DS", deny_with(*other)))
    with pytest.raises(doh.DnsError, match="does not say whether unsigned.test. has a DS record"):
        v.txt(UREC)


def test_an_nsec3_that_neither_matches_nor_covers_proves_nothing():
    h = build(tld_nsec3=True)
    tld = h.zones[f.N("test.")]
    apex = dns.dnssec.nsec3_hash(f.N("test."), "aabb", 1, 1).lower()
    digits = "0123456789abcdefghijklmnopqrstuv"
    nxt = apex[:-1] + digits[digits.index(apex[-1]) + 1]
    sliver = dns.rrset.from_text(dns.name.Name((apex.encode(),)) + f.N("test."), 300, "IN", "NSEC3", f"1 0 1 aabb {nxt.upper()} NS SOA")
    v, _ = validator(h, when("unsigned.test.", "DS", deny_with(sliver, tld._sign(sliver, tld.zsk))))
    with pytest.raises(doh.DnsError, match="does not say whether unsigned.test. has a DS record"):
        v.txt(UREC)


def test_an_nsec3_match_that_lists_ds_is_refused():
    h = build(tld_nsec3=True)
    tld = h.zones[f.N("test.")]
    real = tld.denials[f.N("unsigned.test.")][0]
    lying = dns.rrset.from_text(real.name, 300, "IN", "NSEC3", f"1 0 1 aabb {doh._b32hex(real[0].next).upper()} NS DS")
    v, _ = validator(h, when("unsigned.test.", "DS", deny_with(lying, tld._sign(lying, tld.zsk))))
    with pytest.raises(doh.DnsError, match="lists a DS record"):
        v.txt(UREC)


def test_an_opt_out_cover_without_the_flag_does_not_make_the_zone_unsigned():
    # Without opt-out, a covered name is part of test., so test. must answer for what lies below it.
    h = build(tld_nsec3=True, tld_opt_out=True)
    tld = h.zones[f.N("test.")]

    def unflag(resp):
        out = []
        for r in resp.authority:
            if r.rdtype == dns.rdatatype.NSEC3:
                rd = r[0]
                text = f"1 0 1 aabb {doh._b32hex(rd.next).upper()} " + " ".join(dns.rdatatype.to_text(t) for t in sorted(doh._types(rd)))
                fixed = dns.rrset.from_text(r.name, 300, "IN", "NSEC3", text.strip())
                out += [fixed, tld._sign(fixed, tld.zsk)]
            elif not (r.rdtype == dns.rdatatype.RRSIG and r.covers == dns.rdatatype.NSEC3):
                out.append(r)
        resp.authority = out

    v, _ = validator(h, when("unsigned.test.", "DS", unflag))
    with pytest.raises(doh.DnsError, match="its zone test. is signed"):
        v.txt(UREC)


# --- a delegation's own record is not a closest encloser -----------------------


@pytest.mark.parametrize("opt_out", [True, False])
def test_a_signed_domain_under_an_opt_out_parent_cannot_be_downgraded(opt_out):
    """The attack: strip the record's signature, then answer the walk with the parent's
    NSEC3 for the signed delegation plus a covering opt-out record, as if the record
    name were an unsigned zone. The parent's records cannot speak for names inside the
    signed child, because every step below the child must be signed by the child."""
    h = build(tld_nsec3=True, tld_opt_out=opt_out)
    tld = h.zones[f.N("test.")]

    def attack(query, resp):
        q = query.question[0]
        if q.name == REC and q.rdtype == dns.rdatatype.TXT:
            resp.answer = [dns.rrset.from_text(REC, 300, "IN", "TXT", '"v=knight1 forged"')]
        elif q.name.is_subdomain(f.N("example.test.")) and q.name != f.N("example.test.") and q.rdtype == dns.rdatatype.DS:
            resp.answer = []
            resp.set_rcode(dns.rcode.NOERROR)
            resp.authority = list(tld.denials[f.N("example.test.")]) + tld.covering_nsec3(q.name)
        elif q.rdtype == dns.rdatatype.SOA:
            resp.answer = [dns.rrset.from_text(q.name, 300, "IN", "SOA", "ns. host. 1 2 3 4 5")]
            resp.authority = []
        return resp

    v, _ = validator(h, attack)
    with pytest.raises(doh.DnsError, match="is signed by test., but the zone holding it is example.test."):
        v.txt(REC)


def test_unit_a_denial_resting_on_a_delegation_or_dname_is_refused():
    ns, dname, apex = {dns.rdatatype.NS}, {dns.rdatatype.DNAME}, {dns.rdatatype.NS, dns.rdatatype.SOA}
    name, zone = f.N("a.b.example.test."), f.N("example.test.")
    for types in (ns, dname):
        with pytest.raises(doh.DnsError, match="rests on b.example.test., a delegation or alias"):
            doh._not_below_a_cut(f.N("b.example.test."), types, name, zone)
    # The zone's own apex, the name itself and an unrelated owner are fine.
    doh._not_below_a_cut(zone, apex, name, zone)
    doh._not_below_a_cut(name, ns, name, zone)
    doh._not_below_a_cut(f.N("c.example.test."), ns, name, zone)
    doh._not_below_a_cut(f.N("b.example.test."), {dns.rdatatype.TXT}, name, zone)


def test_unit_what_a_record_at_the_name_says():
    assert doh._cut(f.N("a.test."), {dns.rdatatype.NS}) == doh.INSECURE
    assert doh._cut(f.N("a.test."), {dns.rdatatype.TXT}) == doh.INSIDE
    with pytest.raises(doh.DnsError, match="is an alias"):
        doh._cut(f.N("a.test."), {dns.rdatatype.DNAME})


# --- missing records need their proof ------------------------------------------


def forge_missing(rcode, *records):
    def change(resp):
        resp.answer = []
        resp.set_rcode(rcode)
        soa_only(resp)
        resp.authority += list(records)

    return change


def test_a_nodata_whose_nsec_lists_txt_is_refused():
    h = build()
    zone = h.zones[f.N("example.test.")]
    v, _ = validator(h, when(REC.to_text(), "TXT", forge_missing(dns.rcode.NOERROR, *zone.denials[REC])))
    with pytest.raises(doh.DnsError, match="does not prove _tok._knight-authorization.example.test. has no TXT record"):
        v.txt(REC)


def test_a_nodata_for_a_name_the_nsec_only_covers_is_refused():
    h = build()
    zone = h.zones[f.N("example.test.")]
    name = f.N("_x._knight-authorization.example.test.")
    v, _ = validator(h, when(name.to_text(), "TXT", forge_missing(dns.rcode.NOERROR, *zone.nsec_covering(name))))
    with pytest.raises(doh.DnsError, match="has no TXT record"):
        v.txt(name)


def test_an_nxdomain_whose_nsec_does_not_cover_the_name_is_refused():
    h = build()
    zone = h.zones[f.N("example.test.")]
    name = f.N("_x._knight-authorization.example.test.")
    v, _ = validator(h, when(name.to_text(), "TXT", forge_missing(dns.rcode.NXDOMAIN, *zone.denials[zone.origin])))
    with pytest.raises(doh.DnsError, match="does not prove _x._knight-authorization.example.test. does not exist"):
        v.txt(name)


def test_an_nxdomain_without_the_wildcard_denial_is_refused():
    h = build()
    zone = h.zones[f.N("example.test.")]
    name = f.N("_x._knight-authorization.app.example.test.")
    cover = zone.nsec_covering(name)
    assert cover[0].name != zone.nsec_covering(f.N("*.example.test."))[0].name
    v, _ = validator(h, when(name.to_text(), "TXT", forge_missing(dns.rcode.NXDOMAIN, *cover)))
    with pytest.raises(doh.DnsError, match=r"nothing proves there is no wildcard at \*.example.test."):
        v.txt(name)


def test_an_nsec3_nodata_that_does_not_match_or_lists_txt_is_refused():
    h = build(owner_nsec3=True)
    zone = h.zones[f.N("example.test.")]
    apex = zone.denials[zone.origin]
    v, _ = validator(h, when(REC.to_text(), "TXT", forge_missing(dns.rcode.NOERROR, *apex)))
    with pytest.raises(doh.DnsError, match="has no TXT record"):
        v.txt(REC)
    v, _ = validator(h, when(REC.to_text(), "TXT", forge_missing(dns.rcode.NOERROR, *zone.denials[REC])))
    with pytest.raises(doh.DnsError, match="has no TXT record"):
        v.txt(REC)


def nsec3_parts(zone: f.Zone, name: dns.name.Name):
    encloser = name.parent()
    while encloser not in zone.denials:
        encloser = encloser.parent()
    closer = name
    while closer.parent() != encloser:
        closer = closer.parent()
    return zone.denials[encloser], zone.covering_nsec3(closer), zone.covering_nsec3(f.N("*." + encloser.to_text()))


def test_an_nsec3_nxdomain_needs_each_part_of_its_proof():
    h = build(owner_nsec3=True)
    zone = h.zones[f.N("example.test.")]
    name = f.N("_x._knight-authorization.app.example.test.")
    encloser, cover, wildcard = nsec3_parts(zone, name)
    assert cover[0].name != wildcard[0].name
    cases = [
        ((*cover, *wildcard), "no closest encloser"),
        ((*encloser, *wildcard), "nothing covers"),
        ((*encloser, *cover), "nothing proves there is no wildcard"),
    ]
    for records, message in cases:
        v, _ = validator(h, when(name.to_text(), "TXT", forge_missing(dns.rcode.NXDOMAIN, *records)))
        with pytest.raises(doh.DnsError, match=message):
            v.txt(name)


def test_an_opt_out_record_cannot_prove_a_name_missing():
    h = f.Hierarchy()
    root, tld = h.add(f.Zone(".")), h.add(f.Zone("test."))
    owner = h.add(f.Zone("example.test.", nsec3=True, opt_out=True))
    root.delegate(tld)
    tld.delegate(owner)
    owner.add(REC.to_text(), "TXT", '"x"')
    v, _ = validator(h.finish())
    with pytest.raises(doh.DnsError, match="an opt-out NSEC3 record cannot prove"):
        v.txt(f.N("_x._knight-authorization.app.example.test."))


# --- NSEC3 parameters -----------------------------------------------------------------


def nsec3_tld(**kw) -> f.Hierarchy:
    h = f.standard()
    del h.zones[f.N("test.")]
    tld = h.add(f.Zone("test.", nsec3=True, **kw))
    h.zones[dns.name.root].delegations.clear()
    h.zones[dns.name.root].delegate(tld)
    tld.delegate(h.zones[f.N("unsigned.test.")])
    tld.delegate(h.zones[f.N("example.test.")])
    h.zones[f.N("unsigned.test.")].add(UREC.to_text(), "TXT", '"x"')
    return h.finish()


def test_nsec3_with_too_many_iterations_is_refused():
    v, _ = validator(nsec3_tld(iterations=151))
    with pytest.raises(doh.DnsError, match="151 iterations"):
        v.txt(UREC)


def test_an_unknown_nsec3_hash_algorithm_is_refused():
    v, _ = validator(nsec3_tld(nsec3_algorithm=2))
    with pytest.raises(doh.DnsError, match="algorithm 2 is not SHA-1"):
        v.txt(UREC)


def test_nsec3_records_that_disagree_on_parameters_are_refused():
    h = build(tld_nsec3=True, tld_opt_out=True)
    tld = h.zones[f.N("test.")]
    first = tld.denials[tld.origin][0]
    rd = first[0]
    text = f"1 1 2 aabb {doh._b32hex(rd.next).upper()} " + " ".join(dns.rdatatype.to_text(t) for t in sorted(doh._types(rd)))
    odd = dns.rrset.from_text(first.name, 300, "IN", "NSEC3", text)
    cover = tld.covering_nsec3(f.N("unsigned.test."))
    v, _ = validator(h, when("unsigned.test.", "DS", deny_with(odd, tld._sign(odd, tld.zsk), *cover)))
    with pytest.raises(doh.DnsError, match="disagree on their hash parameters"):
        v.txt(UREC)


def test_an_nsec3_record_from_another_zone_is_refused():
    h = build(tld_nsec3=True)
    tld = h.zones[f.N("test.")]
    real = tld.denials[f.N("unsigned.test.")][0]
    moved = dns.rrset.from_text(dns.name.Name(real.name.labels[:1]) + f.N("example.test."), 300, "IN", "NSEC3", real[0].to_text())
    v, _ = validator(h, when("unsigned.test.", "DS", deny_with(moved, tld._sign(moved, tld.zsk))))
    with pytest.raises(doh.DnsError, match="is not from test."):
        v.txt(UREC)


def test_a_deep_name_under_an_opt_out_parent_walks_to_its_unsigned_zone():
    h = f.standard(tld_nsec3=True, tld_opt_out=True)
    deep = h.add(f.Zone("a.b.test.", signed=False))
    h.zones[f.N("test.")].delegate(deep)
    deep.add("_tok._knight-authorization.a.b.test.", "TXT", '"x"')
    v, _ = validator(h.finish())
    assert v.txt(f.N("_tok._knight-authorization.a.b.test.")).dnssec == "unsigned"


def test_an_nsec3_cover_that_wraps_around_the_chain():
    zone = f.N("test.")
    hashed = dns.dnssec.nsec3_hash(f.N("x.test."), "aabb", 1, 1).lower()
    # One record whose next hash is its own: it covers every other hash, wrapping round.
    other = "0" * 32 if hashed != "0" * 32 else "1" * 32
    rr = dns.rrset.from_text(dns.name.Name((other.encode(),)) + zone, 300, "IN", "NSEC3", f"1 0 1 aabb {other.upper()} NS")
    assert doh._Chain(zone, [rr]).cover(f.N("x.test.")) is not None


# --- the resolver exchange -------------------------------------------------------


def test_a_resolver_http_error_is_refused():
    with pytest.raises(doh.DnsError, match="answered HTTP 503"):
        doh.ask(lambda u, b, h: (503, {}, b""), URL, REC, dns.rdatatype.TXT)


def test_an_answer_that_does_not_parse_is_refused():
    with pytest.raises(doh.DnsError, match="does not parse"):
        doh.ask(lambda u, b, h: (200, {}, b"\x00\x01"), URL, REC, dns.rdatatype.TXT)


def test_an_answer_to_another_question_is_refused():
    other = dns.message.make_response(dns.message.make_query("elsewhere.test.", "TXT"))
    with pytest.raises(doh.DnsError, match="different question"):
        doh.ask(lambda u, b, h: (200, {}, other.to_wire()), URL, REC, dns.rdatatype.TXT)


def test_a_servfail_is_refused():
    def fail(url, body, headers):
        resp = dns.message.make_response(dns.message.from_wire(body))
        resp.set_rcode(dns.rcode.SERVFAIL)
        return 200, {}, resp.to_wire()

    with pytest.raises(doh.DnsError, match="SERVFAIL"):
        doh.ask(fail, URL, REC, dns.rdatatype.TXT)


def test_the_query_asks_for_signatures_and_disables_checking():
    seen = {}

    def capture(url, body, headers):
        seen["q"] = dns.message.from_wire(body)
        seen["headers"] = headers
        return 200, {}, dns.message.make_response(seen["q"]).to_wire()

    doh.ask(capture, URL, REC, dns.rdatatype.TXT)
    q = seen["q"]
    assert q.flags & dns.flags.CD and q.ednsflags & dns.flags.DO and q.id == 0
    assert seen["headers"]["content-type"] == "application/dns-message"


# --- trust anchors ---------------------------------------------------------------


def test_the_bundled_root_anchors_are_the_two_current_keys():
    anchors = doh.load_anchors(repo_root() / "config" / "authorization" / "root-anchors.xml", f.NOW)
    assert sorted(a.key_tag for a in anchors) == [20326, 38696]


def test_an_anchor_file_with_nothing_valid_is_refused():
    with pytest.raises(doh.DnsError, match="no root trust anchor valid now"):
        doh.load_anchors(repo_root() / "config" / "authorization" / "root-anchors.xml", datetime(2000, 1, 1, tzinfo=UTC))


def test_a_missing_anchor_file_is_refused(tmp_path):
    with pytest.raises(doh.DnsError, match="cannot read the root trust anchor"):
        doh.load_anchors(tmp_path / "none.xml", f.NOW)


# --- the HTTPS client ------------------------------------------------------------


def _certificate(tmp_path: Path) -> tuple[Path, Path]:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    import ipaddress

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(datetime.now(UTC) - timedelta(days=1)).not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


@pytest.fixture
def server(tmp_path, monkeypatch):
    cert, key = _certificate(tmp_path)

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _answer(self):
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "https://elsewhere.test/")
                self.end_headers()
            elif self.path == "/big":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"x" * (doh.DOH_LIMIT + 10))
            elif self.path == "/ok":
                length = int(self.headers.get("content-length") or 0)
                body = self.rfile.read(length)
                self.send_response(200)
                self.send_header("X-Got", str(len(body)))
                self.end_headers()
                self.wfile.write(b"hello")
            else:
                self.send_response(404)
                self.end_headers()

        do_GET = _answer
        do_POST = _answer

    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    base = f"https://localhost:{httpd.server_address[1]}"
    yield base, cert
    httpd.shutdown()


def test_https_checks_the_certificate(server):
    base, _ = server
    with pytest.raises(doh.DnsError, match="cannot reach"):
        doh.https(base + "/ok")


def test_https_reads_an_answer_and_follows_no_redirect(server, monkeypatch):
    base, cert = server
    real = ssl.create_default_context
    monkeypatch.setattr(doh.ssl, "create_default_context", lambda: real(cafile=str(cert)))
    status, headers, body = doh.https(base + "/ok", b"abc", {"content-type": "text/plain"})
    assert (status, headers["x-got"], body) == (200, "3", b"hello")
    status, headers, _ = doh.https(base + "/redirect")
    assert status == 302 and headers["location"] == "https://elsewhere.test/"
    assert doh.https(base + "/missing")[0] == 404
    with pytest.raises(doh.DnsError, match="more than"):
        doh.https(base + "/big")


def test_https_refuses_plain_http():
    with pytest.raises(doh.DnsError, match="is not an HTTPS address"):
        doh.https("http://example.test/")



@pytest.fixture
def raw_tls(tmp_path):
    """A TLS server that misbehaves on purpose: `mode` picks garbage, a drip, or silence before the handshake."""
    import socket as sk
    import time

    cert, key = _certificate(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    listener = sk.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(5)
    state = {"mode": "garbage", "stop": False}

    def serve():
        while not state["stop"]:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            if state["mode"] == "silent":
                time.sleep(3)
                conn.close()
                continue
            try:
                tls = ctx.wrap_socket(conn, server_side=True)
                tls.recv(65536)
                if state["mode"] == "garbage":
                    tls.sendall(b"NONSENSE\r\n\r\n")
                else:
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
                    for _ in range(10):
                        time.sleep(0.5)
                        tls.sendall(b"x")
                tls.close()
            except OSError:
                pass

    threading.Thread(target=serve, daemon=True).start()
    yield f"https://localhost:{listener.getsockname()[1]}/", cert, state
    state["stop"] = True
    listener.close()


def trust(monkeypatch, cert):
    real = ssl.create_default_context
    monkeypatch.setattr(doh.ssl, "create_default_context", lambda: real(cafile=str(cert)))


def test_a_server_that_breaks_http_is_a_dns_error(raw_tls, monkeypatch):
    url, cert, state = raw_tls
    trust(monkeypatch, cert)
    with pytest.raises(doh.DnsError, match="cannot reach"):
        doh.https(url)


@pytest.mark.parametrize("mode", ["drip", "silent"])
def test_a_slow_server_is_cut_off_at_the_deadline(raw_tls, monkeypatch, mode):
    url, cert, state = raw_tls
    state["mode"] = mode
    trust(monkeypatch, cert)
    monkeypatch.setattr(doh, "DEADLINE_SECONDS", 1)
    monkeypatch.setattr(doh, "TIMEOUT_SECONDS", 2)
    with pytest.raises(doh.DnsError, match="did not answer within 1 seconds"):
        doh.https(url)


# --- empty non-terminals, delegated record names, a record name at a zone apex ---


def delegated_record(nsec3: bool = False, owner_nsec3: bool = False) -> tuple[f.Hierarchy, f.Zone, f.Zone]:
    """example.test delegates the record name itself to a signed zone, with an empty non-terminal between them."""
    h = f.standard(owner_nsec3=owner_nsec3)
    owner = h.zones[f.N("example.test.")]
    child = h.add(f.Zone(REC.to_text(), nsec3=nsec3))
    child.add(REC.to_text(), "TXT", '"v=knight1 real"')
    owner.delegate(child)
    return h.finish(), owner, child


def test_a_flipped_answer_code_at_an_empty_non_terminal_does_not_end_the_walk():
    # The empty non-terminal's honest covering record with NXDOMAIN used to stop the walk, and the
    # parent's record at the delegation then read as "no record".
    h, owner, _ = delegated_record()
    honest, _ = validator(h)
    assert honest.txt(REC) == doh.Answer(True, ["v=knight1 real"], "validated")
    ent = f.N("_knight-authorization.example.test.")

    def attack(query, resp):
        q = query.question[0]
        if q.name == ent and q.rdtype == dns.rdatatype.DS:
            resp.set_rcode(dns.rcode.NXDOMAIN)
        elif q.name == REC and q.rdtype == dns.rdatatype.TXT:
            resp.answer = []
            resp.set_rcode(dns.rcode.NOERROR)
            resp.authority = list(owner.denials[REC])
        return resp

    v, _ = validator(h, attack)
    with pytest.raises(doh.DnsError, match="is signed by example.test., but the zone holding it is _tok._knight-authorization.example.test."):
        v.txt(REC)


@pytest.mark.parametrize("owner_nsec3", [False, True])
def test_the_parents_record_at_a_delegation_cannot_deny_the_childs_data(owner_nsec3):
    h, owner, _ = delegated_record(owner_nsec3=owner_nsec3)
    v, _ = validator(h)
    _, keys = v.locate(f.N("x.example.test."))
    msg = dns.message.make_response(dns.message.make_query(REC, "TXT"))
    msg.authority = list(owner.denials[REC])
    with pytest.raises(doh.DnsError, match="parent's side of a delegation"):
        v._negative(REC, owner.origin, keys, msg)


def test_a_missing_name_denial_at_a_zone_apex_is_refused_without_crashing():
    # The encloser search used to climb past the zone and raise dns.name.NoParent.
    h, _, child = delegated_record(nsec3=True)

    def nxdomain(resp):
        resp.answer = []
        resp.set_rcode(dns.rcode.NXDOMAIN)
        resp.authority = list(child.denials[REC])

    v, _ = validator(h, when(REC.to_text(), "TXT", nxdomain))
    with pytest.raises(doh.DnsError, match="no closest encloser for _tok._knight-authorization.example.test."):
        v.txt(REC)
