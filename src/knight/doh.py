"""DNS over HTTPS lookups, and DNSSEC validation that Knight does itself.

The owner's record is read through public resolvers over HTTPS (RFC 8484:
DNS wire format in a POST body). Each query sets the DNSSEC OK bit, so the
resolver returns signatures, and the checking disabled bit, so it returns
them even when it would call the answer bogus. Knight then checks the
signatures itself, from the root trust anchor bundled in
`config/authorization/root-anchors.xml` down to the record. A resolver's
own "authenticated data" bit is never read.

`Validator.txt` answers one of three ways for a name:

- the record is there and its signatures chain to the root (`validated`)
- the record is there and the chain proves its zone is unsigned, with a
  signed denial of the zone's DS record at its parent (`unsigned`)
- the record is not there (`found` is false)

Anything else raises `DnsError`: a broken signature, a missing proof, a
wildcard answer, a name that is a CNAME, or a resolver that fails. Only the
harness calls this module; the policy gate has no network.

Acronyms: Domain Name System (DNS), DNS Security Extensions (DNSSEC),
Hypertext Transfer Protocol Secure (HTTPS), Request for Comments (RFC),
Delegation Signer (DS), Next Secure (NSEC, NSEC3).
"""

from __future__ import annotations

import base64
import ssl
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

import dns.dnssec
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset

# Fetch(url, body, headers) -> (HTTP status, response headers, body). The default sends HTTPS only.
Fetch = Callable[[str, bytes | None, dict[str, str]], tuple[int, dict[str, str], bytes]]

# RFC 9276: NSEC3 iteration counts above this are refused, as validators do.
NSEC3_MAX_ITERATIONS = 150
DOH_LIMIT = 65536
TIMEOUT_SECONDS = 10
# RFC 8624 rules for which algorithms and digests a validator may use.
POLICY = dns.dnssec.rfc_8624_policy
ROOT = dns.name.root


class DnsError(Exception):
    """A lookup failed or its answer cannot be trusted."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001 - urllib's signature
        return None


def https(url: str, body: bytes | None = None, headers: dict[str, str] | None = None, limit: int = DOH_LIMIT) -> tuple[int, dict[str, str], bytes]:
    """One HTTPS request with certificate checks, no redirects followed and a size cap. Network failures raise DnsError."""
    if not url.startswith("https://"):
        raise DnsError(f"{url} is not an HTTPS address")
    request = urllib.request.Request(url, data=body, headers=headers or {}, method="POST" if body is not None else "GET")
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as resp:
            data = resp.read(limit + 1)
            status, got = resp.status, {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in (exc.headers or {}).items()}, b""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        raise DnsError(f"cannot reach {url}: {exc}") from exc
    if len(data) > limit:
        raise DnsError(f"{url} sent more than {limit} bytes")
    return status, got, data


def ask(fetch: Fetch, resolver: str, name: dns.name.Name, rdtype: dns.rdatatype.RdataType) -> dns.message.Message:
    """Send one query to a DNS over HTTPS resolver and return its answer."""
    query = dns.message.make_query(name, rdtype, want_dnssec=True, payload=4096)
    query.flags |= dns.flags.CD
    # RFC 8484 asks for id 0 so answers cache well; the question is checked instead.
    query.id = 0
    status, _, body = fetch(resolver, query.to_wire(), {"content-type": "application/dns-message", "accept": "application/dns-message"})
    shown = f"{name.to_text()} {dns.rdatatype.to_text(rdtype)}"
    if status != 200:
        raise DnsError(f"{resolver} answered HTTP {status} for {shown}")
    try:
        answer = dns.message.from_wire(body)
    except dns.exception.DNSException as exc:
        raise DnsError(f"{resolver} sent an answer for {shown} that does not parse: {exc}") from exc
    if not answer.flags & dns.flags.QR or answer.question != query.question:
        raise DnsError(f"{resolver} answered a different question than {shown}")
    if answer.rcode() not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
        raise DnsError(f"{resolver} answered {dns.rcode.to_text(answer.rcode())} for {shown}")
    return answer


def load_anchors(path: Path, now: datetime) -> list[dns.rdata.Rdata]:
    """The root zone's DS trust anchors from IANA's root-anchors.xml that are valid at `now`."""
    try:
        tree = ET.fromstring(path.read_text(encoding="utf-8"))
    except (OSError, ET.ParseError) as exc:
        raise DnsError(f"cannot read the root trust anchor {path}: {exc}") from exc
    anchors = []
    for kd in tree.findall("KeyDigest"):
        start = datetime.fromisoformat(kd.attrib["validFrom"])
        end = datetime.fromisoformat(kd.attrib["validUntil"]) if "validUntil" in kd.attrib else None
        if start <= now and (end is None or now < end):
            text = " ".join(kd.findtext(f, "") for f in ("KeyTag", "Algorithm", "DigestType", "Digest"))
            anchors.append(dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.DS, text))
    if not anchors:
        raise DnsError(f"{path} holds no root trust anchor valid now")
    return anchors


@dataclass
class Answer:
    found: bool
    strings: list[str] = field(default_factory=list)
    dnssec: str = "not_applicable"


def _b32hex(data: bytes) -> str:
    return base64.b32hexencode(data).decode("ascii").rstrip("=").lower()


class Validator:
    """Validates answers from one resolver. `ask(name, type)` sends the query; keys are remembered per zone."""

    def __init__(self, ask: Callable[[dns.name.Name, dns.rdatatype.RdataType], dns.message.Message], anchors: list[dns.rdata.Rdata], now: float) -> None:
        self._ask = ask
        self._anchors = anchors
        self._now = now
        # A zone's validated DNSKEY set, or None for a zone proven unsigned.
        self._keys: dict[dns.name.Name, dns.rdataset.Rdataset | None] = {}

    @staticmethod
    def _find(msg: dns.message.Message, section: list[dns.rrset.RRset], name: dns.name.Name, rdtype: dns.rdatatype.RdataType, covers: dns.rdatatype.RdataType = dns.rdatatype.NONE) -> dns.rrset.RRset | None:
        for rrset in section:
            if rrset.name == name and rrset.rdtype == rdtype and rrset.covers == covers:
                return rrset
        return None

    def _check(self, rrset: dns.rrset.RRset, sigs: dns.rrset.RRset | None, signer: dns.name.Name, keys: dns.rdataset.Rdataset) -> None:
        shown = f"{rrset.name.to_text()} {dns.rdatatype.to_text(rrset.rdtype)}"
        if sigs is None:
            raise DnsError(f"{shown} carries no signature, but its zone {signer.to_text()} is signed")
        try:
            dns.dnssec.validate(rrset, sigs, {signer: keys}, now=self._now, policy=POLICY)
        except (dns.dnssec.ValidationFailure, dns.dnssec.UnsupportedAlgorithm) as exc:
            raise DnsError(f"the signature on {shown} does not validate: {exc}") from exc

    @staticmethod
    def _signer(sigs: dns.rrset.RRset, owner: dns.name.Name) -> dns.name.Name:
        signers = {s.signer for s in sigs}
        if len(signers) != 1:
            raise DnsError(f"{owner.to_text()} is signed by more than one zone")
        signer = signers.pop()
        if not owner.is_subdomain(signer):
            raise DnsError(f"{owner.to_text()} is signed by {signer.to_text()}, which is not one of its parent zones")
        return signer

    def _root_keys(self) -> dns.rdataset.Rdataset:
        msg = self._ask(ROOT, dns.rdatatype.DNSKEY)
        keys = self._find(msg, msg.answer, ROOT, dns.rdatatype.DNSKEY)
        if keys is None:
            raise DnsError("the root zone answered with no DNSKEY records")
        anchored = [k for k in keys if any(_ds_matches(ROOT, k, a) for a in self._anchors)]
        if not anchored:
            raise DnsError("no root DNSKEY matches the bundled trust anchor")
        self._check(keys, self._find(msg, msg.answer, ROOT, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY), ROOT, dns.rdataset.from_rdata_list(keys.ttl, anchored))
        return keys.to_rdataset()

    def keys(self, zone: dns.name.Name) -> dns.rdataset.Rdataset | None:
        """The zone's validated DNSKEY set, or None when the chain proves the zone is unsigned."""
        if zone not in self._keys:
            self._keys[zone] = self._root_keys() if zone == ROOT else self._zone_keys(zone)
        return self._keys[zone]

    def _zone_keys(self, zone: dns.name.Name) -> dns.rdataset.Rdataset | None:
        msg = self._ask(zone, dns.rdatatype.DS)
        ds = self._find(msg, msg.answer, zone, dns.rdatatype.DS)
        if ds is None:
            return self._unsigned(zone, msg)
        sigs = self._find(msg, msg.answer, zone, dns.rdatatype.RRSIG, dns.rdatatype.DS)
        if sigs is None:
            parent = self.zone_of(zone.parent())
            if self.keys(parent) is None:
                return None
            raise DnsError(f"the DS record for {zone.to_text()} carries no signature, but its parent {parent.to_text()} is signed")
        parent = self._signer(sigs, zone)
        if parent == zone:
            raise DnsError(f"the DS record for {zone.to_text()} is signed by the zone itself, not its parent")
        parent_keys = self.keys(parent)
        if parent_keys is None:
            return None
        self._check(ds, sigs, parent, parent_keys)
        # RFC 4035 section 5.2: a zone whose DS records all use unsupported algorithms is treated as unsigned.
        usable = [d for d in ds if d.digest_type in _DIGESTS and POLICY.ok_to_validate_ds(d.digest_type) and dns.dnssec.Algorithm.make(d.algorithm) in _SUPPORTED]
        if not usable:
            return None
        kmsg = self._ask(zone, dns.rdatatype.DNSKEY)
        keys = self._find(kmsg, kmsg.answer, zone, dns.rdatatype.DNSKEY)
        if keys is None:
            raise DnsError(f"{zone.to_text()} has a DS record at its parent but answered with no DNSKEY records")
        matched = [k for k in keys if k.flags & dns.dnssec.Flag.ZONE and any(_ds_matches(zone, k, d) for d in usable)]
        if not matched:
            raise DnsError(f"no DNSKEY of {zone.to_text()} matches its DS record at the parent")
        self._check(keys, self._find(kmsg, kmsg.answer, zone, dns.rdatatype.RRSIG, dns.rdatatype.DNSKEY), zone, dns.rdataset.from_rdata_list(keys.ttl, matched))
        return keys.to_rdataset()

    def _unsigned(self, zone: dns.name.Name, msg: dns.message.Message) -> None:
        """Return None if the answer proves `zone` has no DS record at a signed parent, or the parent is unsigned; raise otherwise."""
        if msg.rcode() != dns.rcode.NOERROR:
            raise DnsError(f"the parent of {zone.to_text()} says it does not exist")
        denials = [r for r in msg.authority if r.rdtype in (dns.rdatatype.NSEC, dns.rdatatype.NSEC3)]
        if not denials:
            soa = next((r for r in msg.authority if r.rdtype == dns.rdatatype.SOA), None)
            if soa is None or soa.name == zone or not zone.is_subdomain(soa.name):
                raise DnsError(f"the answer for the DS record of {zone.to_text()} names no parent zone")
            if self.keys(soa.name) is None:
                return None
            raise DnsError(f"nothing proves {zone.to_text()} is unsigned: its parent {soa.name.to_text()} is signed and sent no denial")
        signed = []
        for rrset in denials:
            sigs = self._find(msg, msg.authority, rrset.name, dns.rdatatype.RRSIG, rrset.rdtype)
            if sigs is None:
                raise DnsError(f"the denial record {rrset.name.to_text()} carries no signature")
            signed.append((rrset, sigs, self._signer(sigs, rrset.name)))
        parents = {s for _, _, s in signed}
        if len(parents) != 1:
            raise DnsError(f"the denial for {zone.to_text()} is signed by more than one zone")
        parent = parents.pop()
        if parent == zone or not zone.is_subdomain(parent):
            raise DnsError(f"the denial for {zone.to_text()} comes from {parent.to_text()}, which is not its parent")
        parent_keys = self.keys(parent)
        if parent_keys is None:
            return None
        for rrset, sigs, _ in signed:
            self._check(rrset, sigs, parent, parent_keys)
        nsec = [r for r, _, _ in signed if r.rdtype == dns.rdatatype.NSEC]
        nsec3 = [r for r, _, _ in signed if r.rdtype == dns.rdatatype.NSEC3]
        if _nsec_denies_ds(zone, nsec) or _nsec3_denies_ds(zone, parent, nsec3):
            return None
        raise DnsError(f"the answer does not prove {zone.to_text()} is unsigned")

    def zone_of(self, name: dns.name.Name) -> dns.name.Name:
        """The apex of the zone holding `name`, from the SOA record an answer for it carries."""
        msg = self._ask(name, dns.rdatatype.SOA)
        if self._find(msg, msg.answer, name, dns.rdatatype.SOA) is not None:
            return name
        for rrset in msg.authority:
            if rrset.rdtype == dns.rdatatype.SOA and name.is_subdomain(rrset.name):
                return rrset.name
        raise DnsError(f"no zone answers for {name.to_text()}")

    def txt(self, name: dns.name.Name) -> Answer:
        """The TXT strings at `name`, with the DNSSEC result. Raises DnsError on anything that cannot be trusted."""
        msg = self._ask(name, dns.rdatatype.TXT)
        if self._find(msg, msg.answer, name, dns.rdatatype.CNAME) is not None:
            raise DnsError(f"{name.to_text()} is a CNAME; the TXT record must be published at that name itself")
        if msg.rcode() == dns.rcode.NXDOMAIN:
            return Answer(False)
        txt = self._find(msg, msg.answer, name, dns.rdatatype.TXT)
        if txt is None:
            return Answer(False)
        strings = sorted(b"".join(r.strings).decode("utf-8", "replace") for r in txt)
        sigs = self._find(msg, msg.answer, name, dns.rdatatype.RRSIG, dns.rdatatype.TXT)
        if sigs is None:
            zone = self.zone_of(name)
            if self.keys(zone) is not None:
                raise DnsError(f"{name.to_text()} TXT carries no signature, but its zone {zone.to_text()} is signed")
            return Answer(True, strings, "unsigned")
        if any(s.labels < len(name) - 1 for s in sigs):
            # A wildcard would answer for every token; the record must sit at its own name.
            raise DnsError(f"{name.to_text()} was answered from a wildcard, which Knight does not accept")
        signer = self._signer(sigs, name)
        keys = self.keys(signer)
        if keys is None:
            return Answer(True, strings, "unsigned")
        self._check(txt, sigs, signer, keys)
        return Answer(True, strings, "validated")


_SUPPORTED = {
    dns.dnssec.Algorithm.RSASHA1,
    dns.dnssec.Algorithm.RSASHA1NSEC3SHA1,
    dns.dnssec.Algorithm.RSASHA256,
    dns.dnssec.Algorithm.RSASHA512,
    dns.dnssec.Algorithm.ECDSAP256SHA256,
    dns.dnssec.Algorithm.ECDSAP384SHA384,
    dns.dnssec.Algorithm.ED25519,
    dns.dnssec.Algorithm.ED448,
}


# DS digests Knight can compute: SHA-1, SHA-256 and SHA-384.
_DIGESTS = {1, 2, 4}


def _ds_matches(zone: dns.name.Name, key: dns.rdata.Rdata, ds: dns.rdata.Rdata) -> bool:
    try:
        return dns.dnssec.make_ds(zone, key, ds.digest_type, policy=POLICY, validating=True) == ds
    except (dns.dnssec.UnsupportedAlgorithm, dns.dnssec.DeniedByPolicy, ValueError):
        return False


def _types(rdata: dns.rdata.Rdata) -> set[dns.rdatatype.RdataType]:
    found = set()
    for window, bitmap in rdata.windows:
        for i, byte in enumerate(bitmap):
            for bit in range(8):
                if byte & (0x80 >> bit):
                    found.add(dns.rdatatype.RdataType.make(window * 256 + i * 8 + bit))
    return found


def _delegation_without_ds(types: set[dns.rdatatype.RdataType]) -> bool:
    # The parent's side of a cut: NS and no DS. SOA would mean the record came from the child.
    return dns.rdatatype.NS in types and dns.rdatatype.DS not in types and dns.rdatatype.SOA not in types


def _nsec_denies_ds(zone: dns.name.Name, nsec: list[dns.rrset.RRset]) -> bool:
    return any(r.name == zone and _delegation_without_ds(_types(r[0])) for r in nsec)


def _nsec3_denies_ds(zone: dns.name.Name, parent: dns.name.Name, nsec3: list[dns.rrset.RRset]) -> bool:
    """RFC 5155 sections 8.5 and 8.6: a matching NSEC3 without DS, or an opt-out NSEC3 covering the next closer name."""
    if not nsec3:
        return False
    records = []
    params = set()
    for rrset in nsec3:
        if rrset.name.parent() != parent:
            raise DnsError(f"the NSEC3 record {rrset.name.to_text()} is not from {parent.to_text()}")
        rd = rrset[0]
        params.add((rd.algorithm, rd.iterations, rd.salt))
        records.append((rrset.name.labels[0].decode("ascii").lower(), _b32hex(rd.next), rd.flags, _types(rd)))
    if len(params) != 1:
        raise DnsError(f"the NSEC3 records from {parent.to_text()} disagree on their hash parameters")
    algorithm, iterations, salt = params.pop()
    if algorithm != 1:
        raise DnsError(f"NSEC3 hash algorithm {algorithm} is not SHA-1, the only one defined")
    if iterations > NSEC3_MAX_ITERATIONS:
        raise DnsError(f"NSEC3 records from {parent.to_text()} use {iterations} iterations, more than the {NSEC3_MAX_ITERATIONS} validators accept")

    def h(name: dns.name.Name) -> str:
        return dns.dnssec.nsec3_hash(name, salt, iterations, algorithm).lower()

    def matching(name: dns.name.Name) -> tuple | None:
        hashed = h(name)
        return next((r for r in records if r[0] == hashed), None)

    def covering(name: dns.name.Name) -> tuple | None:
        hashed = h(name)
        for owner, nxt, flags, types in records:
            if owner < hashed < nxt or (nxt <= owner and (hashed > owner or hashed < nxt)):
                return owner, nxt, flags, types
        return None

    exact = matching(zone)
    if exact is not None:
        return _delegation_without_ds(exact[3])
    # Closest provable encloser, then the next closer name under it must be covered with opt-out set.
    closer = zone
    encloser = zone.parent()
    while True:
        if matching(encloser) is not None:
            cover = covering(closer)
            return cover is not None and bool(cover[2] & 1)
        if encloser == parent:
            return False
        closer, encloser = encloser, encloser.parent()
