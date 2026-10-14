"""DNS over HTTPS and Knight's own DNSSEC validation (src/knight/doh.py).

Every test runs against a fake hierarchy with real signatures (fakedns.py),
so each refusal is a real answer the validator saw, not a mocked one.
"""

from __future__ import annotations

import http.server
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


def test_a_signed_ds_under_an_unsigned_parent_counts_as_unsigned():
    # unsigned.test carries a DS for its child, but nothing above vouches for unsigned.test itself.
    h = f.standard()
    child = h.add(f.Zone("sub.unsigned.test."))
    h.zones[f.N("unsigned.test.")].delegate(child, ds=True)
    child.add("_tok._knight-authorization.sub.unsigned.test.", "TXT", '"x"')
    h.finish()
    parent = h.zones[f.N("unsigned.test.")]
    # Sign the DS as if unsigned.test had keys; its own parent still proves it unsigned.
    ds_key = (child.origin, dns.rdatatype.DS)
    parent.sigs[ds_key] = parent._sign(parent.records[ds_key], parent.zsk)
    v, _ = validator(h)
    assert v.keys(child.origin) is None


# --- refusals --------------------------------------------------------------------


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


def test_a_cname_is_refused():
    h = f.standard()
    h.zones[f.N("example.test.")].add(REC.to_text(), "CNAME", "elsewhere.example.test.")
    v, _ = validator(h.finish())
    with pytest.raises(doh.DnsError, match="is a CNAME"):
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


def test_a_record_signed_by_two_zones_is_refused():
    h = build()
    tld = h.zones[f.N("test.")]
    stray = tld._sign(h.zones[f.N("example.test.")].records[(REC, dns.rdatatype.TXT)], tld.zsk)

    def two(resp):
        resp.answer[1] = dns.rrset.from_rdata(REC, 300, resp.answer[1][0], stray[0])

    v, _ = validator(h, when(REC.to_text(), "TXT", two))
    with pytest.raises(doh.DnsError, match="signed by more than one zone"):
        v.txt(REC)


def test_a_record_signed_by_a_zone_that_is_not_its_parent_is_refused():
    h = build()
    other = h.zones[f.N("unsigned.test.")]
    alien = other._sign(h.zones[f.N("example.test.")].records[(REC, dns.rdatatype.TXT)], other.zsk)

    def swap(resp):
        resp.answer[1] = dns.rrset.from_rdata(REC, 300, alien[0])

    v, _ = validator(h, when(REC.to_text(), "TXT", swap))
    with pytest.raises(doh.DnsError, match="not one of its parent zones"):
        v.txt(REC)


def test_an_unsigned_ds_under_a_signed_parent_is_refused():
    def strip(resp):
        resp.answer = [r for r in resp.answer if r.rdtype != dns.rdatatype.RRSIG]

    v, _ = validator(build(), when("example.test.", "DS", strip))
    with pytest.raises(doh.DnsError, match="DS record for example.test. carries no signature"):
        v.txt(REC)


def test_an_unsigned_ds_under_an_unsigned_parent_counts_as_unsigned():
    h = f.standard()
    child = h.add(f.Zone("sub.unsigned.test."))
    h.zones[f.N("unsigned.test.")].delegate(child, ds=True)
    v, _ = validator(h.finish())
    assert v.keys(child.origin) is None


def test_a_ds_signed_by_the_zone_itself_is_refused():
    h = build()
    owner = h.zones[f.N("example.test.")]
    ds = h.zones[f.N("test.")].records[(owner.origin, dns.rdatatype.DS)]
    self_sig = owner._sign(ds, owner.zsk)

    def swap(resp):
        resp.answer[1] = self_sig

    v, _ = validator(h, when("example.test.", "DS", swap))
    with pytest.raises(doh.DnsError, match="signed by the zone itself"):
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
    h = build()
    stranger = f.Zone("stranger.")

    def swap(resp):
        resp.answer = [dns.rrset.from_rdata(f.N("example.test."), 300, stranger.ksk_rd)]

    v, _ = validator(h, when("example.test.", "DNSKEY", swap))
    with pytest.raises(doh.DnsError, match="no DNSKEY of example.test. matches its DS"):
        v.txt(REC)


def test_a_denial_from_a_parent_that_says_the_zone_does_not_exist_is_refused():
    v, _ = validator(build(), when("unsigned.test.", "DS", lambda r: r.set_rcode(dns.rcode.NXDOMAIN)))
    with pytest.raises(doh.DnsError, match="says it does not exist"):
        v.txt(UREC)


def test_a_signed_parent_with_no_denial_is_refused():
    def strip(resp):
        resp.authority = [r for r in resp.authority if r.rdtype not in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3) and r.covers not in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3)]

    v, _ = validator(build(), when("unsigned.test.", "DS", strip))
    with pytest.raises(doh.DnsError, match="nothing proves unsigned.test. is unsigned"):
        v.txt(UREC)


def test_a_no_ds_answer_with_no_parent_zone_is_refused():
    v, _ = validator(build(), when("unsigned.test.", "DS", lambda r: setattr(r, "authority", [])))
    with pytest.raises(doh.DnsError, match="names no parent zone"):
        v.txt(UREC)


def test_a_denial_without_its_signature_is_refused():
    def strip(resp):
        resp.authority = [r for r in resp.authority if not (r.rdtype == dns.rdatatype.RRSIG and r.covers == dns.rdatatype.NSEC)]

    v, _ = validator(build(), when("unsigned.test.", "DS", strip))
    with pytest.raises(doh.DnsError, match="denial record unsigned.test. carries no signature"):
        v.txt(UREC)


def test_a_denial_signed_by_two_zones_is_refused():
    h = build()
    root = h.zones[dns.name.root]
    tld = h.zones[f.N("test.")]
    extra_name = f.N("zzz.test.")
    extra = dns.rrset.from_text(extra_name, 300, "IN", "NSEC", "test. NS RRSIG NSEC")

    def add(resp):
        resp.authority += [extra, root._sign(extra, root.zsk)]

    v, _ = validator(h, when("unsigned.test.", "DS", add))
    assert tld  # the real denial stays; the stray one comes from the root
    with pytest.raises(doh.DnsError, match="signed by more than one zone"):
        v.txt(UREC)


def test_a_denial_from_a_zone_that_is_not_the_parent_is_refused():
    h = build()
    owner = h.zones[f.N("example.test.")]
    fake = dns.rrset.from_text(f.N("unsigned.test."), 300, "IN", "NSEC", "zzz.unsigned.test. NS RRSIG NSEC")

    def swap(resp):
        resp.authority = [r for r in resp.authority if r.rdtype == dns.rdatatype.SOA or (r.rdtype == dns.rdatatype.RRSIG and r.covers == dns.rdatatype.SOA)]
        resp.authority += [fake, dns.rrset.from_rdata(fake.name, 300, owner._sign(fake, owner.zsk)[0])]

    v, _ = validator(h, when("unsigned.test.", "DS", swap))
    with pytest.raises(doh.DnsError):
        v.txt(UREC)


def test_a_denial_signed_by_the_zone_itself_is_refused():
    h = f.standard()
    child = h.add(f.Zone("sub.example.test."))
    h.zones[f.N("example.test.")].delegate(child, ds=False)
    h.finish()
    own = child.denials[child.origin]

    def swap(resp):
        resp.authority = list(own)

    v, _ = validator(h, when("sub.example.test.", "DS", swap))
    with pytest.raises(doh.DnsError, match="which is not its parent"):
        v.keys(child.origin)


def test_a_denial_whose_signature_is_bad_is_refused():
    h = build()
    tld = h.zones[f.N("test.")]

    def change(resp):
        for i, r in enumerate(resp.authority):
            if r.rdtype == dns.rdatatype.NSEC:
                resp.authority[i] = dns.rrset.from_text(r.name, 300, "IN", "NSEC", "zzz.test. NS RRSIG NSEC")

    v, _ = validator(h, when("unsigned.test.", "DS", change))
    assert tld
    with pytest.raises(doh.DnsError, match="does not validate"):
        v.txt(UREC)


def test_an_nsec_that_lists_ds_proves_nothing():
    h = build()
    tld = h.zones[f.N("test.")]
    lying = dns.rrset.from_text(f.N("unsigned.test."), 300, "IN", "NSEC", "zzz.test. NS DS RRSIG NSEC")

    def swap(resp):
        resp.authority = [r for r in resp.authority if r.rdtype in (dns.rdatatype.SOA,) or (r.rdtype == dns.rdatatype.RRSIG and r.covers == dns.rdatatype.SOA)]
        resp.authority += [lying, tld._sign(lying, tld.zsk)]

    v, _ = validator(h, when("unsigned.test.", "DS", swap))
    with pytest.raises(doh.DnsError, match="does not prove unsigned.test. is unsigned"):
        v.txt(UREC)


def test_an_nsec3_match_that_lists_ds_proves_nothing():
    h = build(tld_nsec3=True)
    tld = h.zones[f.N("test.")]
    real = tld.denials[f.N("unsigned.test.")][0]
    rd = real[0]
    lying = dns.rrset.from_text(real.name, 300, "IN", "NSEC3", f"1 0 1 aabb {doh._b32hex(rd.next).upper()} NS DS")

    def swap(resp):
        resp.authority = [r for r in resp.authority if r.rdtype == dns.rdatatype.SOA or (r.rdtype == dns.rdatatype.RRSIG and r.covers == dns.rdatatype.SOA)]
        resp.authority += [lying, tld._sign(lying, tld.zsk)]

    v, _ = validator(h, when("unsigned.test.", "DS", swap))
    with pytest.raises(doh.DnsError, match="does not prove"):
        v.txt(UREC)


def test_an_opt_out_cover_without_the_flag_proves_nothing():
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
    with pytest.raises(doh.DnsError, match="does not prove"):
        v.txt(UREC)


def test_an_nsec3_closest_encloser_that_never_matches_proves_nothing():
    h = build(tld_nsec3=True, tld_opt_out=True)
    tld = h.zones[f.N("test.")]

    def only_cover(resp):
        apex = tld.denials[tld.origin][0].name
        keep = []
        for r in resp.authority:
            if r.name == apex:
                continue
            keep.append(r)
        resp.authority = keep

    v, _ = validator(h, when("unsigned.test.", "DS", only_cover))
    with pytest.raises(doh.DnsError, match="does not prove"):
        v.txt(UREC)


def test_a_deep_name_walks_up_to_its_closest_encloser():
    # deep.unsigned.test sits two labels under test.; the opt-out proof starts at test. itself.
    h = f.standard(tld_nsec3=True, tld_opt_out=True)
    deep = h.add(f.Zone("a.b.test.", signed=False))
    h.zones[f.N("test.")].delegate(deep)
    deep.add("_tok._knight-authorization.a.b.test.", "TXT", '"x"')
    v, _ = validator(h.finish())
    assert v.txt(f.N("_tok._knight-authorization.a.b.test.")).dnssec == "unsigned"


def test_nsec3_with_too_many_iterations_is_refused():
    h = f.standard()
    del h.zones[f.N("test.")]
    tld = h.add(f.Zone("test.", nsec3=True, iterations=151))
    tld.delegate(h.zones[f.N("unsigned.test.")])
    tld.delegate(h.zones[f.N("example.test.")])
    h.zones[f.N("unsigned.test.")].add(UREC.to_text(), "TXT", '"x"')
    v, _ = validator(h.finish())
    with pytest.raises(doh.DnsError, match="151 iterations"):
        v.txt(UREC)


def test_an_unknown_nsec3_hash_algorithm_is_refused():
    h = f.standard()
    del h.zones[f.N("test.")]
    tld = h.add(f.Zone("test.", nsec3=True, nsec3_algorithm=2))
    tld.delegate(h.zones[f.N("unsigned.test.")])
    tld.delegate(h.zones[f.N("example.test.")])
    h.zones[f.N("unsigned.test.")].add(UREC.to_text(), "TXT", '"x"')
    v, _ = validator(h.finish())
    with pytest.raises(doh.DnsError, match="algorithm 2 is not SHA-1"):
        v.txt(UREC)


def test_nsec3_records_that_disagree_on_parameters_are_refused():
    h = build(tld_nsec3=True, tld_opt_out=True)
    tld = h.zones[f.N("test.")]

    def mix(resp):
        out = []
        first = True
        for r in resp.authority:
            if r.rdtype == dns.rdatatype.NSEC3 and first:
                first = False
                rd = r[0]
                text = f"1 1 2 aabb {doh._b32hex(rd.next).upper()} " + " ".join(dns.rdatatype.to_text(t) for t in sorted(doh._types(rd)))
                fixed = dns.rrset.from_text(r.name, 300, "IN", "NSEC3", text.strip())
                out += [fixed, tld._sign(fixed, tld.zsk)]
            elif not (r.rdtype == dns.rdatatype.RRSIG and r.covers == dns.rdatatype.NSEC3 and r.name == next(x.name for x in resp.authority if x.rdtype == dns.rdatatype.NSEC3)):
                out.append(r)
        resp.authority = out

    v, _ = validator(h, when("unsigned.test.", "DS", mix))
    with pytest.raises(doh.DnsError, match="disagree on their hash parameters"):
        v.txt(UREC)


def test_an_nsec3_record_from_another_zone_is_refused():
    h = build(tld_nsec3=True)
    tld = h.zones[f.N("test.")]
    real = tld.denials[f.N("unsigned.test.")][0]
    moved = dns.rrset.from_text(dns.name.Name(real.name.labels[:1]) + f.N("example.test."), 300, "IN", "NSEC3", real[0].to_text())
    # Signed by test. so the signer check passes and the NSEC3 owner check is what refuses it.
    sig = tld._sign(moved, tld.zsk)

    def swap(resp):
        resp.authority = [r for r in resp.authority if r.rdtype == dns.rdatatype.SOA or (r.rdtype == dns.rdatatype.RRSIG and r.covers == dns.rdatatype.SOA)]
        resp.authority += [moved, sig]

    v, _ = validator(h, when("unsigned.test.", "DS", swap))
    with pytest.raises(doh.DnsError, match="is not from test."):
        v.txt(UREC)


def test_no_zone_for_a_name_is_refused():
    v, _ = validator(build(), when(UREC.to_text(), "SOA", lambda r: setattr(r, "authority", [])))
    with pytest.raises(doh.DnsError, match="no zone answers"):
        v.txt(UREC)


def test_an_apex_soa_names_its_own_zone():
    v, _ = validator(build())
    assert v.zone_of(f.N("example.test.")) == f.N("example.test.")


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


def test_a_denial_signed_by_a_zone_under_an_unsigned_parent_counts_as_unsigned():
    # sub.unsigned.test is signed, but nothing above vouches for it, so its denial for a child proves nothing either way.
    h = f.standard()
    sub = h.add(f.Zone("sub.unsigned.test."))
    child = h.add(f.Zone("c.sub.unsigned.test.", signed=False))
    h.zones[f.N("unsigned.test.")].delegate(sub)
    sub.delegate(child)
    v, _ = validator(h.finish())
    assert v.keys(child.origin) is None


def test_an_encloser_with_no_cover_for_the_next_closer_name_proves_nothing():
    salt, parent, zone = "aabb", f.N("test."), f.N("unsigned.test.")
    apex = dns.dnssec.nsec3_hash(parent, salt, 1, 1).lower()
    digits = "0123456789abcdefghijklmnopqrstuv"
    assert apex[-1] != "v"
    # The apex record matches test. and covers only the sliver up to the next hash, which unsigned.test. is not in.
    nxt = apex[:-1] + digits[digits.index(apex[-1]) + 1]
    assert not apex < dns.dnssec.nsec3_hash(zone, salt, 1, 1).lower() < nxt
    rrset = dns.rrset.from_text(dns.name.Name((apex.encode(),)) + parent, 300, "IN", "NSEC3", f"1 1 1 {salt} {nxt.upper()} NS SOA")
    assert doh._nsec3_denies_ds(zone, parent, [rrset]) is False
