"""A fake DNS hierarchy with real DNSSEC signatures, served as DNS over HTTPS.

Tests build zones (root, a top-level domain, owner domains), sign them with
real keys, and route Knight's DNS over HTTPS requests to `Resolver.fetch`.
Each resolver can rewrite answers through `tamper`, to play a resolver that
lies, strips signatures or disagrees with the others. `World` puts two
resolvers, some web pages, some files served from one address for one name
and a clock over that hierarchy, for the prover's tests and for target name
lookups. `reverse_zones` builds the chain of
reverse DNS zones (`arpa.` down to an address's /24 or /48) that a World
delegates from the root.
"""

from __future__ import annotations

import base64
import copy
import ipaddress
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import dns.dnssec
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from knight import authorize

NOW = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)
TTL = 300
R1, R2 = "https://r1.test/dns-query", "https://r2.test/dns-query"

# Generating keys is the slow part; zones of the same name and algorithm reuse them across tests.
_KEYS: dict[tuple[str, int, int], object] = {}
# The RSA algorithms a zone may sign with: RSASHA1 and RSASHA1NSEC3SHA1 play a zone still signed with SHA-1.
RSA = {dns.dnssec.Algorithm.RSASHA1, dns.dnssec.Algorithm.RSASHA1NSEC3SHA1, dns.dnssec.Algorithm.RSASHA256, dns.dnssec.Algorithm.RSASHA512}


def _key(origin: str, algorithm: int, flags: int):
    found = _KEYS.get((origin, algorithm, flags))
    if found is None:
        found = rsa.generate_private_key(65537, 2048) if algorithm in RSA else ed25519.Ed25519PrivateKey.generate()
        _KEYS[(origin, algorithm, flags)] = found
    return found


def N(text: str) -> dns.name.Name:
    return dns.name.from_text(text)


class Zone:
    def __init__(self, origin: str, signed: bool = True, algorithm: int = dns.dnssec.Algorithm.ED25519, nsec3: bool = False, opt_out: bool = False, iterations: int = 1, nsec3_algorithm: int = 1, ds_digests: tuple[str, ...] = ("SHA256",), unserved_ds_digests: tuple[str, ...] = ()) -> None:
        self.origin = N(origin)
        # The digests of the DS records the parent publishes for this zone's key signing key, one record each.
        self.ds_digests = ds_digests
        # The digests the parent also publishes for a key signing key this zone does not serve, as mid-rollover.
        self.unserved_ds_digests = unserved_ds_digests
        self.iterations = iterations
        self.nsec3_algorithm = nsec3_algorithm
        self.signed = signed
        self.nsec3 = nsec3
        self.opt_out = opt_out
        self.algorithm = algorithm
        self.records: dict[tuple[dns.name.Name, int], dns.rrset.RRset] = {}
        self.delegations: set[dns.name.Name] = set()
        self.ksk = _key(origin, algorithm, 257)
        self.zsk = _key(origin, algorithm, 256)
        self.ksk_rd = dns.dnssec.make_dnskey(self.ksk.public_key(), algorithm, flags=257)
        self.zsk_rd = dns.dnssec.make_dnskey(self.zsk.public_key(), algorithm, flags=256)
        host = "" if origin == "." else origin
        self.add(origin, "SOA", f"ns.{host} host.{host} 1 7200 3600 1209600 300".replace("..", "."))
        self.add(origin, "NS", f"ns.{host}" if host else "ns.")
        self.sigs: dict[tuple[dns.name.Name, int], dns.rrset.RRset] = {}
        self.denials: dict[dns.name.Name, list[dns.rrset.RRset]] = {}

    def clone(self) -> Zone:
        """The same zone, keys included, with records of its own, for a second resolver's hierarchy."""
        twin = copy.copy(self)
        twin.records = dict(self.records)
        twin.delegations = set(self.delegations)
        twin.sigs, twin.denials = {}, {}
        return twin

    def add(self, name: str, rdtype: str, *texts: str) -> None:
        owner = N(name)
        rrset = dns.rrset.from_text_list(owner, TTL, "IN", rdtype, list(texts))
        self.records[(owner, rrset.rdtype)] = rrset

    def remove(self, name: str, rdtype: str) -> None:
        self.records.pop((N(name), dns.rdatatype.from_text(rdtype)), None)

    def delegate(self, child: Zone, ds: bool = True) -> None:
        self.delegations.add(child.origin)
        self.add(child.origin.to_text(), "NS", f"ns.{child.origin.to_text()}")
        if child.signed and ds:
            # validating=True: dnspython refuses to make a SHA-1 digest, though RFC 8624 lets a validator check one.
            rds = [dns.dnssec.make_ds(child.origin, child.ksk_rd, d, validating=True) for d in child.ds_digests]
            if child.unserved_ds_digests:
                retired = dns.dnssec.make_dnskey(_key(f"retired.{child.origin}", child.algorithm, 257).public_key(), child.algorithm, flags=257)
                rds += [dns.dnssec.make_ds(child.origin, retired, d, validating=True) for d in child.unserved_ds_digests]
            self.records[(child.origin, dns.rdatatype.DS)] = dns.rrset.from_rdata_list(child.origin, TTL, rds)

    def names(self) -> set[dns.name.Name]:
        found = {n for n, _ in self.records}
        # Empty non-terminals exist too.
        for n in list(found):
            while n != self.origin and n.parent().is_subdomain(self.origin):
                n = n.parent()
                found.add(n)
        return found

    def _sign(self, rrset: dns.rrset.RRset, key) -> dns.rrset.RRset:
        dnskey = self.ksk_rd if key is self.ksk else self.zsk_rd
        rrsig = dns.dnssec.sign(rrset, key, self.origin, dnskey, inception=NOW - timedelta(days=1), expiration=NOW + timedelta(days=30))
        return dns.rrset.from_rdata(rrset.name, rrset.ttl, rrsig)

    def finish(self) -> Zone:
        self.sigs.clear()
        self.denials.clear()
        if not self.signed:
            return self
        keys = dns.rrset.from_rdata(self.origin, TTL, self.ksk_rd, self.zsk_rd)
        self.records[(self.origin, dns.rdatatype.DNSKEY)] = keys
        for key, rrset in self.records.items():
            name, rdtype = key
            if rdtype == dns.rdatatype.NS and name in self.delegations:
                continue
            self.sigs[key] = self._sign(rrset, self.ksk if rdtype == dns.rdatatype.DNSKEY else self.zsk)
        if self.nsec3:
            self._nsec3()
        else:
            self._nsec()
        return self

    def types_at(self, name: dns.name.Name) -> list[str]:
        return sorted(dns.rdatatype.to_text(t) for n, t in self.records if n == name)

    def _nsec(self) -> None:
        ordered = sorted(n for n in self.names() if any(k[0] == n for k in self.records))
        for i, name in enumerate(ordered):
            nxt = ordered[(i + 1) % len(ordered)]
            types = self.types_at(name) + ["RRSIG", "NSEC"]
            rrset = dns.rrset.from_text(name, TTL, "IN", "NSEC", f"{nxt.to_text()} {' '.join(types)}")
            self.denials[name] = [rrset, self._sign(rrset, self.zsk)]

    def _hash(self, name: dns.name.Name) -> str:
        return dns.dnssec.nsec3_hash(name, "aabb", self.iterations, 1).lower()

    def _nsec3(self) -> None:
        names = self.names()
        if self.opt_out:
            # Opt-out leaves out unsigned delegations, and empty non-terminals that lead only to them (RFC 5155 section 7.1).
            skipped = {n for n in self.delegations if (n, dns.rdatatype.DS) not in self.records}
            held = {n for n, _ in self.records} - skipped
            names = {n for n in names if n not in skipped and (n in held or any(h.is_subdomain(n) and h not in skipped for h in held if h != n))}
        hashed = sorted((self._hash(n), n) for n in names)
        flags = 1 if self.opt_out else 0
        for i, (h, name) in enumerate(hashed):
            nxt = hashed[(i + 1) % len(hashed)][0]
            types = self.types_at(name)
            if name == self.origin:
                types = types + ["RRSIG", "NSEC3PARAM"]
            elif types and name not in self.delegations:
                types = types + ["RRSIG"]
            owner = dns.name.Name((h.encode(),)) + self.origin
            rrset = dns.rrset.from_text(owner, TTL, "IN", "NSEC3", f"{self.nsec3_algorithm} {flags} {self.iterations} aabb {nxt.upper()} {' '.join(types)}")
            self.denials[name] = [rrset, self._sign(rrset, self.zsk)]

    def nsec_covering(self, name: dns.name.Name) -> list[dns.rrset.RRset]:
        for rrsets in self.denials.values():
            owner, nxt = rrsets[0].name, rrsets[0][0].next
            if owner < name < nxt or (nxt <= owner and (name > owner or name < nxt)):
                return list(rrsets)
        return []

    def covering_nsec3(self, name: dns.name.Name) -> list[dns.rrset.RRset]:
        h = self._hash(name)
        for rrsets in self.denials.values():
            rd = rrsets[0][0]
            owner = rrsets[0].name.labels[0].decode()
            nxt = base64.b32hexencode(rd.next).decode().lower()
            if owner < h < nxt or (nxt <= owner and (h > owner or h < nxt)):
                return list(rrsets)
        return []


class Hierarchy:
    """Root, `test.` and any owner zones, wired together with delegations."""

    def __init__(self) -> None:
        self.zones: dict[dns.name.Name, Zone] = {}

    def add(self, zone: Zone) -> Zone:
        self.zones[zone.origin] = zone
        return zone

    def anchors(self) -> list[dns.rdata.Rdata]:
        root = self.zones[dns.name.root]
        return [dns.dnssec.make_ds(dns.name.root, root.ksk_rd, "SHA256")]

    def finish(self) -> Hierarchy:
        for zone in self.zones.values():
            zone.finish()
        return self

    def holding(self, name: dns.name.Name) -> Zone:
        """The deepest zone `name` falls in, which is where a record for it is written."""
        return max((z for z in self.zones.values() if name.is_subdomain(z.origin)), key=lambda z: len(z.origin))

    def zone_for(self, name: dns.name.Name, rdtype: int) -> Zone:
        best = None
        for origin, zone in self.zones.items():
            if not name.is_subdomain(origin):
                continue
            if rdtype == dns.rdatatype.DS and name == origin and origin != dns.name.root:
                continue
            if best is None or len(origin) > len(best.origin):
                best = zone
        assert best is not None
        return best

    def answer(self, query: dns.message.Message) -> dns.message.Message:
        q = query.question[0]
        name, rdtype = q.name, q.rdtype
        zone = self.zone_for(name, rdtype)
        resp = dns.message.make_response(query)
        resp.flags |= dns.flags.RA

        def put(section: list, key: tuple) -> None:
            section.append(zone.records[key])
            if key in zone.sigs:
                section.append(zone.sigs[key])

        if (name, rdtype) in zone.records:
            put(resp.answer, (name, rdtype))
            return resp
        if (name, dns.rdatatype.CNAME) in zone.records:
            put(resp.answer, (name, dns.rdatatype.CNAME))
            return resp
        exists = name in zone.names()
        put(resp.authority, (zone.origin, dns.rdatatype.SOA))
        if not exists:
            resp.set_rcode(dns.rcode.NXDOMAIN)
        if not zone.signed:
            return resp
        proof: list[dns.rrset.RRset] = []
        if exists and name in zone.denials:
            proof += zone.denials[name]
        elif exists and not zone.nsec3:
            # An empty non-terminal: the record that covers it.
            proof += zone.nsec_covering(name)
        else:
            # The closest provable encloser, the record covering the next closer name and, for a missing name, the wildcard.
            names = zone.names() if not zone.nsec3 else set(zone.denials)
            encloser = name.parent()
            while encloser not in names:
                encloser = encloser.parent()
            closer = name
            while closer.parent() != encloser:
                closer = closer.parent()
            wildcard = dns.name.Name([b"*"]).concatenate(encloser)
            if zone.nsec3:
                proof += zone.denials[encloser] + zone.covering_nsec3(closer)
                if not exists:
                    proof += zone.covering_nsec3(wildcard)
            else:
                proof += zone.nsec_covering(name) + zone.nsec_covering(wildcard)
        seen = set()
        for rrset in proof:
            key = (rrset.name, rrset.rdtype, rrset.covers)
            if key not in seen:
                seen.add(key)
                resp.authority.append(rrset)
        return resp


class Resolver:
    """One DNS over HTTPS resolver over a hierarchy. `tamper(query, response)` may rewrite or replace the answer."""

    def __init__(self, url: str, hierarchy: Hierarchy, tamper: Callable[[dns.message.Message, dns.message.Message], dns.message.Message] | None = None) -> None:
        self.url = url
        self.hierarchy = hierarchy
        self.tamper = tamper
        self.queries: list[tuple[str, str]] = []

    def __call__(self, body: bytes) -> tuple[int, dict[str, str], bytes]:
        query = dns.message.from_wire(body)
        q = query.question[0]
        self.queries.append((q.name.to_text(), dns.rdatatype.to_text(q.rdtype)))
        resp = self.hierarchy.answer(query)
        if self.tamper is not None:
            resp = self.tamper(query, resp)
        return 200, {"content-type": "application/dns-message"}, resp.to_wire()


class Web:
    """Routes Knight's fetches: DNS over HTTPS to resolvers, other HTTPS addresses to fixed answers.

    `at` stands in for doh.https_at: `served` maps (address, name) to the answer the server at that address gives for
    the name, and `dialled` records each (address, name, path) asked.
    """

    def __init__(self, resolvers: list[Resolver], pages: dict[str, tuple[int, dict[str, str], bytes]] | None = None, served=None) -> None:
        self.resolvers = {r.url: r for r in resolvers}
        self.pages = pages or {}
        self.fetched: list[str] = []
        self.served = served or {}
        self.dialled: list[tuple[str, str, str]] = []

    def at(self, address: str, name: str, path: str, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        self.dialled.append((address, name, path))
        answer = self.served.get((address, name), (404, {}, b""))
        if isinstance(answer, Exception):
            raise answer
        return answer

    def __call__(self, url: str, body: bytes | None, headers: dict[str, str]) -> tuple[int, dict[str, str], bytes]:
        self.fetched.append(url)
        if url in self.resolvers:
            assert body is not None
            return self.resolvers[url](body)
        if url in self.pages:
            answer = self.pages[url]
            if isinstance(answer, Exception):
                raise answer
            return answer
        return 404, {}, b""


def standard(owner_signed: bool = True, tld_nsec3: bool = False, tld_opt_out: bool = False, owner_nsec3: bool = False) -> Hierarchy:
    """Root and `test.` signed; `example.test.` signed or not; `unsigned.test.` never signed."""
    h = Hierarchy()
    root = h.add(Zone("."))
    tld = h.add(Zone("test.", nsec3=tld_nsec3, opt_out=tld_opt_out))
    owner = h.add(Zone("example.test.", signed=owner_signed, nsec3=owner_nsec3))
    unsigned = h.add(Zone("unsigned.test.", signed=False))
    root.delegate(tld)
    tld.delegate(owner)
    tld.delegate(unsigned)
    return h


def reverse_zones(network: str, signed: bool = True) -> tuple[Zone, ...]:
    """`arpa.`, `in-addr.arpa.` or `ip6.arpa.`, and the reverse zone of the /24 (IPv4) or /48 (IPv6) holding `network`.

    The chain is signed down to the last zone, which `signed` decides. Pass them, in this order, as a World's
    `extra_zones`; each is delegated from the zone above it.
    """
    net = ipaddress.ip_network(network, strict=False)
    parent, step = (24, 8) if net.version == 4 else (48, 4)
    labels = net.supernet(new_prefix=parent).network_address.reverse_pointer.split(".")
    last = ".".join(labels[(net.max_prefixlen - parent) // step:]) + "."
    return (Zone("arpa."), Zone("in-addr.arpa." if net.version == 4 else "ip6.arpa."), Zone(last, signed=signed))


class World:
    """A fake internet: a signed hierarchy, two resolvers and some web pages, with a clock tests can move."""

    def __init__(self, records: dict[str, list[str]] | None = None, pages=None, tampers=(None, None), extra_zones=(), second: dict[str, list[str]] | None = None, served=None) -> None:
        """`second`, when given, is what the second resolver sees instead: a resolver with other, validly signed data."""
        self.h = self._hierarchy(extra_zones)
        # A second resolver's view gets zones of its own, so what it is told to publish never reaches the first.
        self.h2 = self._hierarchy([z.clone() for z in extra_zones]) if second is not None else self.h
        self.records = records or {}
        self.second = second
        self.clock = [NOW]
        self.resolvers = [Resolver(R1, self.h, tampers[0]), Resolver(R2, self.h2, tampers[1])]
        self.web = Web(self.resolvers, pages, served)
        # Bound once, so a test that swaps `web` for a plain function keeps the served-file client it was built with.
        self._served_at = self.web.at
        self.publish()

    @staticmethod
    def _hierarchy(extra_zones) -> Hierarchy:
        """The standard hierarchy plus `extra_zones`, each delegated from the deepest zone already above it.

        `lab.test.` hangs from `test.`, and a reverse chain from the root: `arpa.`, then `in-addr.arpa.`, then the
        address's own reverse zone, given parent first.
        """
        h = standard()
        for zone in extra_zones:
            parent = h.holding(zone.origin.parent())
            h.add(zone)
            parent.delegate(zone)
        return h

    def publish(self) -> None:
        pairs = [(self.h, self.records)] + ([(self.h2, self.second)] if self.second is not None else [])
        for h, records in pairs:
            for zone in h.zones.values():
                for key in [k for k in zone.records if k[1] == dns.rdatatype.TXT]:
                    del zone.records[key]
            for name, texts in records.items():
                owner = N(name)
                # A TXT string holds 255 bytes, so a long value (an RSA key) is published as several strings, as DNS does.
                h.holding(owner).records[(owner, dns.rdatatype.TXT)] = dns.rrset.from_text_list(owner, 300, "IN", "TXT", [" ".join(f'"{t[i:i + 255]}"' for i in range(0, len(t), 255)) for t in texts])
            h.finish()

    def _views(self, resolver: str | None) -> list[Hierarchy]:
        """The hierarchies a write reaches: one resolver's, or every distinct one."""
        if resolver is None:
            return [self.h] if self.h2 is self.h else [self.h, self.h2]
        # Without `second` both resolvers read one hierarchy, so a write meant for one would reach both.
        if self.second is None:
            raise ValueError(f"a write for {resolver!r} alone needs a World built with second=")
        return [{R1: self.h, R2: self.h2}[resolver]]

    def address(self, name: str, *ips: str, resolver: str | None = None) -> None:
        """Publish `name`'s addresses: an A record for the IPv4 ones and an AAAA record for the IPv6 ones, replacing that type's old set."""
        owner = N(name)
        by_type = {"A": [ip for ip in ips if ipaddress.ip_address(ip).version == 4], "AAAA": [ip for ip in ips if ipaddress.ip_address(ip).version == 6]}
        for h in self._views(resolver):
            zone = h.holding(owner)
            for rdtype, found in by_type.items():
                if found:
                    zone.add(owner.to_text(), rdtype, *found)
            h.finish()

    def alias(self, name: str, target: str, resolver: str | None = None) -> None:
        """Publish a CNAME at `name` pointing at `target`."""
        owner = N(name)
        for h in self._views(resolver):
            h.holding(owner).add(owner.to_text(), "CNAME", N(target).to_text())
            h.finish()

    def prover(self, scope_path: Path | None = None, recheck: int | None = None, monotonic: Callable[[], float] | None = None, public_key: Path | None = None) -> authorize.Prover:
        # The lookup budget's clock is passed only when a test brings one, so every other prover keeps its own default.
        # `public_key` is the operator's key, which reads the signed phone callback in letter mode (decision 0030, OQ6).
        clock = {} if monotonic is None else {"monotonic": monotonic}
        return authorize.Prover(scope_path, fetch=self.web, fetch_at=self._served_at, now=lambda: self.clock[0], resolver_urls=[R1, R2], anchors=self.h.anchors(), recheck=recheck,
                                public_key=public_key, **clock)

    def queries(self) -> int:
        return sum(len(r.queries) for r in self.resolvers)
