"""Proof from the target's owner that they agreed to this engagement (decision 0014).

The operator signs the scope, but a signature only says who wrote it. In
`letter` mode Knight also needs the owner of each target to say yes, in a
way only the owner can:

- **A DNS record.** The owner publishes a text record (TXT) at
  `_<token>._knight-authorization.<domain>`, where the token is a random
  label in the scope, holding `v=knight1; scope=<hash>; expires=<UTC>`. The
  hash is the SHA-256 of the authorization summary: the engagement, token,
  targets, exclusions, decoys, the addresses recorded for them, window, mode
  and letter hash. A record at a parent
  domain covers a listed subdomain, up to the registrable domain from the
  bundled Public Suffix List, never a domain the scope does not list.
  Knight asks every resolver in `config/knight.toml` (at least two, each
  one Knight ships in `config/authorization/resolvers.toml`) over HTTPS,
  validates DNSSEC itself (doh.py), and every resolver must give the
  same answer. The same resolvers and the same validation look up target
  names off the lab, below.
- **A file on one host.** For a host listed under `authorization.well_known`,
  the same value at `https://<host>/.well-known/knight-authorization.txt`,
  over HTTPS with a valid certificate. It covers that host only.
- **A record in the reverse DNS zone, for a public address.** The same
  record at `_<token>._knight-authorization.<reverse name>`, where the
  reverse name is the address's own (for 203.0.113.5, `5.` before
  `113.0.203.in-addr.arpa`) or that of the /24 for IPv4 or the /48 for IPv6 holding it, never wider
  (`reverse_names`). Whoever holds the reverse zone holds the address, so
  the proof is `bound` to the address and opens any call to it. It is read
  as the DNS record is, through every resolver with DNSSEC validated, and an
  alias on the way (RFC 2317 classless delegation) refuses it.
- **The file served from a public address, for one host.** For a host
  listed under `authorization.well_known`, the same file fetched from the
  address Knight connects to for that host (`doh.https_at`: the address
  dialled, the host named in TLS and the Host header, a certificate valid
  for the host). Whoever serves it holds the address only for that name, so
  the proof is `bound` to the host and the gate opens with it a one port
  web call that names the host, never a scan. Knight asks the reverse zone
  first and fetches the file when that gives no proof or a weak one (an
  unsigned zone, or one held through SHA-1); the gate then takes whichever
  of the two proofs opens the call.
- **An attestation, for a private address.** A private, loopback, link
  local or carrier shared range has no registry owner, so the operator's
  attestation stands alone for it, marked `attested`; `verified` stays for
  proofs Knight checks itself. For a public range Knight still looks the
  attestation up over RDAP (the range must sit inside the registry's block
  and name that owner), and keeps a match as `supporting` evidence only: it
  never proves a public address (decision 0014, OQ2).

Each proof that holds carries a `strength`, and the gate opens call classes
by it (decision 0030, 07 AUTHZ-05). A DNS record in a zone validated from
the root with no SHA-1 signature on the chain is `validated`; a record in
the reverse zone validated the same way, and the file served from the
address, are `address_bound`; a private range's attestation is
`attested_private`. Each of these opens every class. A record whose chain
holds a SHA-1 signature (RSASHA1 or RSASHA1NSEC3SHA1), or a link its
parent holds only by a SHA-1 DS digest, is `validated_legacy`, a record in an unsigned zone, forward or reverse, is
`unsigned`, and the file on one host is `well_known`: each opens recon and
scan calls only. A proof the gate sees with no strength reads as the
weakest.

A name proves nothing about the address it points to, so in `letter` mode
the address Knight connects to (the lowest address every resolver returned
for the name) needs its owner's proof too (`authorization.address_proofs`),
or the gate refuses the call: an attested range for a private address, and
the reverse zone record or the served file for a public one. A public
address or range named as a target is proven by its reverse zone record the
same way. An address proof is remembered under the scope's summary hash and
`address:<address>`, or `address:<address>|<host>` for a served file, so
the run credential's recheck asks again for it as for any entry, and a
deleted record or file stops the run.

The harness writes each result into the verified scope as
`authorization.domain_proofs.<entry>`, after discarding any value the file
held, and the gate refuses a `letter` mode target without one that holds.
`internal` mode reaches the private ranges and the administrator's list
(src/knight/ranges.py) with no proof, and needs the proof letter mode needs
for any other address, a name's own proof included when it resolved there
(decision 0030). `self_owned` mode is unchanged.

Each run checks a target before its first call and keeps the answer for
recheck_minutes, or until the record's own expiry if that comes first. The
interval is the client's choice, signed as `authorization.recheck_minutes` in
the scope and bound into the owner's record: five minutes by default, fifteen
at most, the run credential's lifetime. knight.toml's `recheck_minutes` may
only shorten it. The run credential of a
`knight run --calls` batch renews every minute and checks again any answer
that is due, so a record that disappears, stops matching or expires stops
the run within about recheck_minutes plus one minute; a single call is its
own run and always checks afresh. Every lookup goes into the audit chain.

A check Knight cannot make, because every failure was transport (a resolver,
the host or the registry that cannot be reached, a request deadline, a
resolver's HTTP error status), is unknown (ProofUnknown); a refusal any
resolver gives and resolvers that disagree still refuse. An unknown proof
refuses new calls on its target, and the refusal is `infra_transient`, which
no run credential counts. A proof that held keeps its last holding answer
while unknown, so running work goes on: the renewal asks again after 5, 10
and 20 seconds while each pause ends by decision 0014's bound, the last
answer that held plus recheck_minutes plus one renewal, writes one
`proof_unknown` entry when the proof goes unknown, and at the bound revokes
the run credential with the cause `proof_stale` and kills the engagement's
running containers. A call that kill ended is recorded halted with that cause.
A file Knight pins that changed (trust.PINNED), the certificate bundle every
request trusts included, refuses a proof before any request as Knight's own
fault: the refusal is `infra_fatal`, and a proof that held stops the run
with that cause, never as the owner's.

The client may also co-sign the authorization summary with OpenSSH
(`ssh-keygen -Y sign -n knight-scope`) and publish the public key at
`_<token>._knight-key.<domain>`. Knight verifies and records the signature;
it is never required.

Target names off the lab (decision 0023). `knight run` looks every hostname
target off the lab up here, in every authorization mode, never in a
container: `Prover.target_address` asks each resolver for the name's A and
AAAA records over DNS over HTTPS, DNSSEC validated where the zone is signed
and each CNAME hop validated in its own zone. Every resolver must answer,
and in each address family the pick is the lowest address in every
resolver's answer. The call connects over the family it names, 4 unless it
names 6: a family 4 call on a name with only IPv6 addresses is refused as
untested in that family, with its addresses recorded, and a family 6 call
takes its IPv6 pick, which knight run connects to where knight-egress and this
machine give it an IPv6 path and refuses as untested before the claim where
they do not. `screen` then matches every address any resolver
returned, every IPv4 address an AAAA answer carries and every alias against
the scope's exclusions and decoys, whether or not the call's family has a
pick, and refuses agreed addresses no target off the lab can be, inside
Knight's own networks, or private or special-use with no scope range
covering them. Address facts come from addresses.py. A lookup refused
only because Knight could not ask (a resolver that cannot be reached, the
request deadline, an HTTP error status, the lookup's budget) or because the
screen could not read Knight's own networks carries the failure class
`infra_transient`, and the run credential never counts it; a DNSSEC
failure, resolvers that disagree, a response code such as SERVFAIL and a
refusal of the screen's own still count.

Acronyms: Domain Name System (DNS), DNS Security Extensions (DNSSEC),
Hypertext Transfer Protocol Secure (HTTPS), DNS over HTTPS (DoH),
Registration Data Access Protocol (RDAP), Secure Hash Algorithm 1 (SHA-1),
Secure Hash Algorithm 256 (SHA-256), Coordinated Universal Time (UTC), Internet Protocol (IP), IP
version 4 and 6 (IPv4, IPv6), text record (TXT), address record (A), IPv6
address record (AAAA), canonical name record (CNAME), Delegation Signer
(DS), DNS public key record (DNSKEY).
"""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import ipaddress
import itertools
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import dns.name
import dns.rcode
import dns.rdatatype

from knight import addresses, audit, callback, container, credential, daemons, doh, failure, guard, lab, mac_ranges, trust
from knight import ranges as internal_ranges
from knight import scope as scope_file
from knight.gate import repo_root

if TYPE_CHECKING:
    from knight import signer

# How long a run reuses an owner's answer before asking again, unless the scope signs `authorization.recheck_minutes`.
# Five minutes matches the common 300 second TXT time to live: resolvers cache to it, so asking sooner learns nothing.
DEFAULT_RECHECK_MINUTES = 5
RECHECK_MINUTES_MIN = 1
# The longest interval a scope may sign, equal to a run credential's lifetime (credential.LIFETIME), so an owner's
# withdrawal stops a run within one credential's life. knight.toml may only shorten the interval, never past this.
RECHECK_CEILING_MINUTES = 15
RECHECK_MINUTES_MAX = RECHECK_CEILING_MINUTES
# The pauses, in seconds, before each new try at a due proof that held and could not be checked, all inside one
# renewal and never past decision 0014's bound (Prover.recheck).
RETRY_SECONDS = (5, 10, 20)
# The audit chain entry written once when a proof that held can no longer be checked; decision.NO_FACT lists it.
PROOF_UNKNOWN = "proof_unknown"
# The cause a run credential and a killed call carry when a proof that could not be checked reached the bound.
PROOF_STALE = "proof_stale"
# The `entry` of the authorization_revoked that stops a run whose scope file was signed again with another summary.
SUMMARY_ENTRY = "summary_sha256"
# How a proof refused because a file Knight pins changed reads, and how its stop is worded: never as the owner's.
PINNED_CHANGED = "its own pinned data changed"
MIN_RESOLVERS = 2
FILE_LIMIT = 4096
STAMP = "%Y-%m-%dT%H:%M:%SZ"
# A label is at most 63 octets and the record name puts an underscore before the token.
TOKEN = re.compile(r"[a-z0-9]{16,62}")
RECORD = re.compile(r"v=knight1; scope=([0-9a-f]{64}); expires=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)")
COSIGN_NAMESPACE = "knight-scope"
COSIGN_SUFFIX = ".cosig"
# Client co-signature keys Knight accepts, and the RSA floor it shares with the passkey verifier.
COSIGN_KEY_TYPES = ("ssh-ed25519", "sk-ssh-ed25519@openssh.com", "ecdsa-sha2-nistp256", "ssh-rsa")
COSIGN_RSA_MIN_BITS = 2048
# The fields every owner's record covers. The client's choices in the rules of engagement (autonomy,
# standing_approvals, capture, techniques, disguise_accepted and authorization.recheck_minutes) join only when present
# (summary), since the gate reads each absence as the narrow choice: autonomy ask, no standing approval, no capture, no
# technique in letter mode, no target that accepts a disguised crawl, and the default recheck. A scope that sets none
# keeps the record its owner already published. The capture
# sensors and consent join beside the capture list, since they say how much of whose traffic is kept and which machine
# records it: before, whole packets could stand on a record its owner published for 128 bytes.
SUMMARY_FIELDS = ("engagement", "targets", "excluded", "flagged_decoys", "resolved", "window")
# The client's choices that join the owner's record when the scope has them, and the one inside authorization.
# disguise_accepted joined: the gate runs a disguised call only on a target it names.
ROE_FIELDS = ("autonomy", "standing_approvals", "capture", "capture_sensors", "capture_consent", "techniques", "disguise_accepted")
ROE_AUTH_FIELDS = ("recheck_minutes",)
# The widest range an attestation may cover in letter mode, as a prefix length.
ATTEST_MIN_PREFIX_V4 = 16
ATTEST_MIN_PREFIX_V6 = 48
# The shortest owner name an attestation may give; it must match a whole name or whole words in the registry record.
OWNER_MIN_LENGTH = 3
# The registry blocks a reason and the supporting record list; past this many, a registry chose how much the chain
# held, so the blocks are given by their count and the SHA-256 of their sorted list (_blocks_shown).
REGISTRY_BLOCKS_SHOWN = 8
# The security.txt contacts the contact check lists, each by its length and SHA-256; past this many, the host chose how
# much the chain held, so they are given by their count, their length and one SHA-256 (_contacts_shown).
CONTACTS_SHOWN = 8
# The refused client keys and the registry's registrant names a reason and the record list, each by its length and
# SHA-256. A hash is longer than a short text, so past this many a zone or a registry chose how much the chain held at
# each check of the proof, and they are given by their count, their length and one SHA-256 (_counted).
REFUSED_KEYS_SHOWN = 8
REGISTRANTS_SHOWN = 8
# Words that say nothing about who owns a range; an attested owner must name more than these.
OWNER_STOPWORDS = frozenset(
    "inc llc ltd corp co company net network networks technologies services communications cloud hosting limited gmbh sa ag bv plc group holdings".split()
)
# The only ranges an attestation may prove on the operator's word alone (addresses.py has the list and why).
ATTEST_ONLY = addresses.ATTEST_ONLY
# What a public address needs instead, said the same way by the gate's refusal and the harness's reasons.
ATTEST_LIMIT = "an attestation proves only a private, loopback, link local or carrier shared address"
PUBLIC_PROOF = "a public address needs proof tied to it"
# Ranges that carry or translate another address, so their owner says nothing about the host behind them: the
# gate's own list (NAT64, the local NAT64 prefix, 6to4, Teredo, IPv4-compatible) and IPv4-mapped. Letter mode refuses
# them as ranges and as addresses, but for `::` and `::1`, which carry nothing (_translated).
TRANSLATED = (*addresses.CARRYING, addresses.MAPPED)
# The widest network one reverse DNS zone record proves: the /24 (IPv4) or /48 (IPv6) zone an address sits in.
# Plain names so config/facts.yaml can read them (reverse_zone_prefix_v4, reverse_zone_prefix_v6).
REVERSE_PARENT_V4 = 24
REVERSE_PARENT_V6 = 48
REVERSE_PARENT = {4: REVERSE_PARENT_V4, 6: REVERSE_PARENT_V6}
# Prover memory and audit entries key an address's own proof as `address:<address>`, apart from a scope entry.
ADDRESS_KEY = "address:"
REVERSE_CHECKED = "Knight checked the reverse zone: "
# What a proof that holds opens, by its strength (decision 0030): the gate's strong_proofs, weak_proofs and
# weak_classes, which tests/test_authorize.py holds equal to these.
STRONG = ("validated", "address_bound", "attested_private")
WEAK = ("validated_legacy", "unsigned", "well_known")
WEAK_CLASSES = ("recon", "scan")
# A file served from an address for one host is remembered as `address:<address>|<host>`.
SERVED_SEPARATOR = "|"
SERVED_CHECKED = "Knight fetched the file served from it: "
# How a refusal of the file on a host under well_known names the DNS record Knight looked for first.
RECORD_CHECKED = "Knight looked for the owner's DNS record first: "
WELL_KNOWN_PATH = "/.well-known/knight-authorization.txt"
SECURITY_TXT_PATH = "/.well-known/security.txt"
# The contact check's reason when the host's name gives no address Knight may dial (Prover.screened_address).
SECURITY_TXT_UNSCREENED = "not fetched: Knight fetches it only from an address its resolvers agree on and the scope's lists allow, and this name gave none"
# No lookup request for a target name off the lab starts after this many seconds, the list scan's old timeout; a
# request already sent still ends within doh.DEADLINE_SECONDS.
RESOLVE_SECONDS = 60
# Names public DNS never answers; each, and every name under it, is refused before any query.
SPECIAL_USE = ("localhost", "local", "onion", "alt", "internal", "home.arpa", "invalid", "lab.test")
# Reserved and never delegated (RFC 6761 sections 6.2 and 6.5), so the Public Suffix List leaves them out; allowed,
# which keeps the fake hierarchy of the tests usable.
OPEN_TLDS = ("test", "example")
# Why a family 4 call looks a target's IPv6 family up, screens and records it, but never connects to it.
UNTESTED_V6 = "a family 4 call connects over IPv4 alone"
FAMILY_TYPES = {4: "A", 6: "AAAA"}
# The scope lists every answer is matched against, in order, whether a match stops the lane, and how a refusal ends.
TRIPWIRES = (("flagged_decoys", True, "which the scope flags as a decoy, lane stops"), ("excluded", False, "which the scope excludes"))
# Where this machine's read-only interface commands are looked for, and how long one may take.
HOST_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
HOST_SECONDS = 10


class AuthorizationError(Exception):
    """The owner's proof cannot be checked, or no longer holds.

    `outside` holds the values from outside Knight that the message gives as they are, by kind: the address blocks a
    registry answered ("blocks"), each in Knight's canonical form and at most REGISTRY_BLOCKS_SHOWN of them, and never
    a text the registry, a zone or a host wrote, which a message names by its length and SHA-256 alone.
    Prover.check keeps them in the proof's `outside` field beside its reason, and the report's sanitized tier learns
    them from there (report.OWNER_SIDE), since a reason is free text."""

    def __init__(self, message: str = "", outside: dict[str, list[str]] | None = None) -> None:
        super().__init__(message)
        self.outside = {kind: list(values) for kind, values in (outside or {}).items() if values}


class DecoyAnswer(AuthorizationError):
    """A host's own file is not fetched since its name points at an address or alias the scope flags as a decoy. The proof
    carries `decoy`, and the call stops its lane on it as the screen would have stopped it (Prover.decoy_reason)."""


class PinnedFileError(AuthorizationError):
    """A file in config/authorization that Knight pins cannot be read or differs from its SHA-256 in trust.PINNED."""


class ProofUnknown(AuthorizationError):
    """Knight could not check an owner's proof: every failure was transport (doh.DnsTransportError).

    `answer` is the TXT answer the resolvers that did answer agree on, or None when none answered. A refusal in it
    still decides the proof; a pass waits for the resolvers that could not be asked.
    """

    def __init__(self, message: str, answer: doh.Answer | None = None) -> None:
        super().__init__(message)
        self.answer = answer


def _sleep(seconds: float) -> bool:
    """Prover.wait when no run credential gives one: sleep, and never report the run as over."""
    time.sleep(seconds)
    return False


def data_dir() -> Path:
    return repo_root() / "config" / "authorization"


def pinned(name: str) -> bytes:
    """The bytes of `name` in data_dir(), read once and checked against its pin; PinnedFileError otherwise."""
    try:
        return trust.verified(name, data_dir())
    except trust.TrustError as exc:
        raise PinnedFileError(str(exc)) from exc


def new_token() -> str:
    """A random DNS label for one engagement: 26 lower-case letters and digits, 128 bits."""
    return base64.b32encode(secrets.token_bytes(16)).decode("ascii").rstrip("=").lower()


def summary(scope: dict[str, Any]) -> dict[str, Any]:
    """The part of the scope the owner agrees to, with the client's choices in the rules of engagement and, when the
    scope has a campaign block, the loop's goal and its five limits. Operator settings such as rate limits are left
    out."""
    auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
    body = {f: scope.get(f) for f in SUMMARY_FIELDS}
    # The family fields and the client's choices join only when the scope has them, so a scope without them keeps the
    # summary, and the owner's record, it had before they existed. Never move them into SUMMARY_FIELDS, which writes a
    # null for an absent key.
    body.update({f: scope[f] for f in ("address_families", "resolved_families", *ROE_FIELDS) if f in scope})
    body.update({f: auth[f] for f in ROE_AUTH_FIELDS if f in auth})
    if "campaign" in scope:
        # The campaign loop's goal and budgets (the campaign loop's decision record, point 3): the block and, under
        # `loop_limits`, each of the five loop limits scope.py names that the scope sets. Nothing else in `limits`
        # joins. As above, only a scope with the block gains the two keys, so every other scope keeps its record. The
        # limits are read as written, since knight authorize record prints the summary of a scope nobody has verified
        # yet; a block whose limits are unsound is refused when the scope is signed and verified
        # (scope.campaign_problem).
        limits = scope.get("limits")
        fields = (*scope_file.LOOP_BUDGETS, scope_file.LOOP_NO_PROGRESS)
        loop_limits = {f: limits[f] for f in fields if f in limits} if isinstance(limits, dict) else {}
        body.update(campaign=scope["campaign"], loop_limits=loop_limits)
    if "obtain" in scope:
        # The second tier's consent: the obtain block as written, its consent hash, each secret's
        # label, endpoint, form, system and objective, and each system. As above, only a scope with the block gains the
        # key, and a block that is unsound is refused when the scope is signed and verified (scope.obtain_problem).
        body.update(obtain=scope["obtain"])
    lane = scope.get("osint")
    if isinstance(lane, dict) and lane.get("may_hear"):
        # The outside services a program may tell the client's name to, as written, each with the hash of the row that says who it
        # is: whose name goes out is the owner's to see. A list that is missing or empty lets no program ask anybody and
        # joins nothing, so such a scope keeps its record, and nothing else of the lane joins.
        body.update(osint_may_hear=lane["may_hear"])
    endpoints = scope.get("ai_endpoints")
    accepted = [e for e in endpoints if isinstance(e, dict) and e.get("provider_risk_accepted") is True] if isinstance(endpoints, list) else []
    if accepted:
        # Each ai_endpoints entry whose provider's risk the client accepted, as written: the gate lets a probe reach
        # only such an entry (gate.rego endpoints_accepted), so it is consent the owner's record covers. An entry that
        # accepts nothing is no consent and joins nothing, so a scope that accepts no risk keeps its record.
        body.update(provider_risk_accepted=accepted)
    body.update(token=auth.get("token"), mode=auth.get("mode"), letter_sha256=auth.get("letter_sha256"))
    return body


def summary_bytes(scope: dict[str, Any]) -> bytes:
    return json.dumps(summary(scope), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def summary_sha256(scope: dict[str, Any]) -> str:
    return hashlib.sha256(summary_bytes(scope)).hexdigest()


def record_name(token: str, domain: str) -> str:
    return f"_{token}._knight-authorization.{domain}"


def key_name(token: str, domain: str) -> str:
    return f"_{token}._knight-key.{domain}"


def record_value(scope: dict[str, Any], expires: str) -> str:
    return f"v=knight1; scope={summary_sha256(scope)}; expires={expires}"


def _canonical(entry: str) -> str:
    # Imported here: plan imports run, which imports this module.
    from knight import plan

    return plan._gate_canonical(entry)


def is_address(entry: str) -> bool:
    try:
        ipaddress.ip_network(_canonical(entry), strict=False)
    except ValueError:
        return False
    return True


def reverse_names(entry: str) -> list[str]:
    """The reverse DNS names whose record proves `entry`, the most specific first. Empty when it is wider than one zone.

    A single address has its own name (for 203.0.113.5, `5.` before `113.0.203.in-addr.arpa`); every address or range inside a /24 (IPv4) or a
    /48 (IPv6) has that zone's name (`113.0.203.in-addr.arpa`). A wider range spans several zones, and no record in
    one of them speaks for the others.
    """
    net = ipaddress.ip_network(_canonical(entry), strict=False)
    parent = REVERSE_PARENT[net.version]
    if net.prefixlen < parent:
        return []
    names = [net.network_address.reverse_pointer] if net.num_addresses == 1 else []
    labels = net.supernet(new_prefix=parent).network_address.reverse_pointer.split(".")
    # in-addr.arpa has one label per octet, ip6.arpa one per nibble.
    names.append(".".join(labels[(net.max_prefixlen - parent) // (8 if net.version == 4 else 4):]))
    return names


# --- Public Suffix List ---------------------------------------------------------


class Suffixes:
    """The Public Suffix List's matching rules (https://publicsuffix.org/list/), for ASCII names."""

    def __init__(self, text: str) -> None:
        self.rules: set[str] = set()
        self.wildcards: set[str] = set()
        self.exceptions: set[str] = set()
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0]
            kind = self.rules
            if rule.startswith("!"):
                kind, rule = self.exceptions, rule[1:]
            elif rule.startswith("*."):
                kind, rule = self.wildcards, rule[2:]
            try:
                kind.add(rule.encode("idna").decode("ascii").lower())
            except UnicodeError:
                continue

    def public_suffix(self, name: str) -> str:
        labels = name.split(".")
        best = labels[-1:]
        for i in range(len(labels)):
            tail = ".".join(labels[i:])
            if tail in self.exceptions:
                return ".".join(labels[i + 1 :])
            if tail in self.rules and len(labels) - i > len(best):
                best = labels[i:]
            if i > 0 and tail in self.wildcards and len(labels) - i + 1 > len(best):
                best = labels[i - 1 :]
        return ".".join(best)

    def registrable(self, name: str) -> str | None:
        """The registrable domain (public suffix plus one label), or None for a public suffix itself."""
        suffix = self.public_suffix(name)
        if name == suffix or not name.endswith("." + suffix):
            return None
        head = name[: -len(suffix) - 1].split(".")
        return f"{head[-1]}.{suffix}"


_SUFFIXES: Suffixes | None = None
_SUFFIX_LOCK = threading.Lock()


def suffixes() -> Suffixes:
    """The bundled Public Suffix List, read once. A list that cannot be read, missing or not UTF-8, raises
    AuthorizationError and is read again on the next call."""
    global _SUFFIXES
    with _SUFFIX_LOCK:
        if _SUFFIXES is None:
            path = data_dir() / "public_suffix_list.dat"
            raw = pinned("public_suffix_list.dat")
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise AuthorizationError(f"cannot read {str(path)!r}: {exc}") from exc
            _SUFFIXES = Suffixes(text)
        return _SUFFIXES


def candidates(domain: str, psl: Suffixes | None = None) -> list[str]:
    """Where a record for `domain` may sit: the domain, then each parent up to its registrable domain."""
    domain = _canonical(domain)
    top = (psl or suffixes()).registrable(domain)
    if top is None:
        raise AuthorizationError(f"{domain} is a public suffix, which no single owner controls")
    names = [domain]
    while names[-1] != top:
        names.append(names[-1].split(".", 1)[1])
    return names


# --- configuration --------------------------------------------------------------


def _config(path: Path | None) -> tuple[Path, dict[str, Any]]:
    path = path or repo_root() / "config" / "knight.toml"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise AuthorizationError(f"cannot read {path}: {exc}") from exc
    section = doc.get("authorization")
    return path, section if isinstance(section, dict) else {}


def recheck_minutes(path: Path | None = None) -> int:
    """The longest an operator lets an owner's answer be reused within a run: `[authorization] recheck_minutes` in
    knight.toml, a whole number from 1 to 15. It may only shorten the interval the scope signs (Prover.after)."""
    path, section = _config(path)
    value = section.get("recheck_minutes", DEFAULT_RECHECK_MINUTES)
    if type(value) is not int or not RECHECK_MINUTES_MIN <= value <= RECHECK_MINUTES_MAX:
        raise AuthorizationError(f"{path} [authorization] recheck_minutes must be a whole number from {RECHECK_MINUTES_MIN} to {RECHECK_MINUTES_MAX}, not {value!r}")
    return value


def shipped_resolvers() -> list[str]:
    """The resolver URLs in config/authorization/resolvers.toml, the pinned list Knight ships."""
    # One parser of the file, trust.resolver_urls; a fault in it is a pinned file fault here.
    try:
        return list(trust.resolver_urls(data_dir()))
    except trust.TrustError as exc:
        raise PinnedFileError(str(exc)) from exc


def resolvers(path: Path | None = None) -> list[str]:
    """The DNS over HTTPS resolvers from `[authorization]` in knight.toml: at least two, each HTTPS, on different hosts,
    and each one Knight ships (resolvers.toml), so an edit to knight.toml cannot route the owner's proof elsewhere."""
    path, section = _config(path)
    found = section.get("resolvers")
    if not isinstance(found, list) or not all(isinstance(r, str) and r.startswith("https://") for r in found):
        raise AuthorizationError(f"{path} [authorization] resolvers must be a list of https:// addresses")
    for r in found:
        # A URL with no host would count as one more resolver here and fail only when asked, as a refused call.
        if not urllib.parse.urlsplit(r).hostname:
            raise AuthorizationError(f"{path} [authorization] resolver {r!r} names no host")
    hosts = {(urllib.parse.urlsplit(r).hostname or "").lower() for r in found}
    if len(hosts) != len(found) or len(found) < MIN_RESOLVERS:
        raise AuthorizationError(f"{path} [authorization] needs at least {MIN_RESOLVERS} resolvers on different hosts, found {len(hosts)}")
    shipped = shipped_resolvers()
    for r in found:
        if r not in shipped:
            raise AuthorizationError(f"{path} [authorization] resolver {r!r} is not one Knight ships; name two or more of "
                                     f"{', '.join(shipped)} (config/authorization/resolvers.toml)")
    return found


# --- the checks -----------------------------------------------------------------


def _parse_stamp(text: str) -> datetime:
    return datetime.strptime(text, STAMP).replace(tzinfo=UTC)


def _as_sent(text: str) -> bytes:
    """The bytes of a text a target, a zone or a registry wrote. A byte that is not UTF-8 was read as a surrogate escape
    (doh._strings, security_txt) and comes back as it was sent, so two texts that differ in any byte hash apart; a lone
    surrogate a registry's JSON spelled is no such byte, and is encoded as it stands."""
    try:
        return text.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        return text.encode("utf-8", "surrogatepass")


def hashed(text: str) -> str:
    """Text a target, its zone or a resolver wrote, as a reason may name it: its length and its SHA-256, never the text."""
    return f"{len(text)} characters with SHA-256 {hashlib.sha256(_as_sent(text)).hexdigest()}"


def failed(exc: BaseException) -> str:
    """An exception a target's zone may have caused, as run.py's screen handler names it in the call's reason, which the
    chain's call entry holds: its type and its text's length and SHA-256 (doh._failure), never the text."""
    return doh._failure(exc)


def _counted(texts: list[str], what: str) -> str:
    """More texts than Knight lists: how many, their length and the SHA-256 of them all as a JSON list."""
    whole = _as_sent(json.dumps(texts, ensure_ascii=False))
    return f"{len(texts)} {what} of {sum(map(len, texts))} characters with SHA-256 {hashlib.sha256(whole).hexdigest()}"


def txt_shown(strings: list[str]) -> str:
    """One resolver's TXT strings as a reason may name them: how many, their length and the SHA-256 of them all.

    The target's zone writes these strings, and a reason that names them reaches the authorization_check entry, the
    call's refusal, the run credential's revocation and both report tiers. The hash covers the strings as a JSON list,
    so two answers that differ in any string differ in it, and two that are the same give the same line.
    """
    whole = _as_sent(json.dumps(strings, ensure_ascii=False))
    count = f"{len(strings)} TXT string{'' if len(strings) == 1 else 's'}"
    return f"{count} of {sum(map(len, strings))} characters with SHA-256 {hashlib.sha256(whole).hexdigest()}"


def match_record(strings: list[str], expect: str, now: datetime) -> tuple[str | None, str | None]:
    """(expiry, None) for a current record over `expect`, or (None, why not)."""
    parsed = [m for s in strings if (m := RECORD.fullmatch(s.strip()))]
    if not parsed:
        return None, "it holds no v=knight1 record"
    good = [m for m in parsed if m.group(1) == expect]
    if not good:
        return None, f"it is for a different scope (hash {parsed[0].group(1)[:12]}, this scope is {expect[:12]}); publish the record knight authorize record prints"
    try:
        latest = max(_parse_stamp(m.group(2)) for m in good)
    except ValueError:
        return None, "its expiry is not a real date"
    if latest <= now:
        return None, f"it expired at {latest.strftime(STAMP)}"
    return latest.strftime(STAMP), None


def opens(strength: Any) -> str:
    """What a proof of `strength` opens, in the gate's words; a strength the harness did not write reads as the weakest."""
    if strength in STRONG:
        return "opens every class"
    return f"opens {' and '.join(WEAK_CLASSES)} only; analyze, verify, exploit and capture calls need a stronger proof"


def _record_strength(answer: doh.Answer, strong: str) -> str:
    """A DNS record's strength: `strong` from a zone validated with no SHA-1 signature on its chain, else the weak one."""
    if answer.dnssec != "validated":
        return "unsigned"
    return "validated_legacy" if answer.legacy else strong


def holds(proof: dict[str, Any]) -> bool:
    """A proof the gate accepts: verified by Knight, or attested by a person for a private, loopback, link local or
    carrier shared range. The harness never marks a public range attested; a registry match on one is `supporting`."""
    return proof.get("verified") is True or proof.get("attested") is True


def pinned_refused(scope: dict[str, Any]) -> bool:
    """Whether an owner's proof Prover.attach or attach_address wrote failed because a file Knight pins changed.

    No owner and no target causes that, so run.execute classes the gate's refusal infra_fatal (Prover.check).
    """
    if not Prover.wanted(scope):
        return False
    auth = scope["authorization"]
    proofs = [*(auth.get("domain_proofs") or {}).values(), *(auth.get("address_proofs") or {}).values()]
    return any(isinstance(p, dict) and p.get("failure_class") == failure.INFRA_FATAL for p in proofs)


def only_unknown(scope: dict[str, Any]) -> bool:
    """Whether the owner's proofs Prover.attach and attach_address wrote fail only because Knight could not check one.

    True in letter mode, and in internal mode outside the free ranges, when no domain proof for the call's target holds
    and every one of them is unknown, or when the domain proofs hold and the address proof is unknown. A validated negative beside an unknown proof makes it False. run.execute reads it beside a gate refusal with that one reason, since the
    gate refuses a letter mode target in scope whose proofs all fail with exactly one reason for it.
    """
    if not Prover.wanted(scope):
        return False
    auth = scope["authorization"]
    domain = [p for p in (auth.get("domain_proofs") or {}).values() if isinstance(p, dict)]
    address = [p for p in (auth.get("address_proofs") or {}).values() if isinstance(p, dict)]
    if domain and not any(holds(p) for p in domain):
        return all(p.get("unknown") is True for p in domain)
    return bool(address) and all(p.get("unknown") is True for p in address)


def _lost(entry: str, result: dict[str, Any]) -> str:
    """Why a proof that held stopped the run: the owner's proof no longer holds, or Knight's own pinned data changed."""
    if result.get("failure_class") == failure.INFRA_FATAL:
        # The reason already says the pinned data changed; the stop says it is Knight's, never the owner's.
        return f"Knight cannot check the owner's proof for {entry}: {result.get('reason')}"
    return f"the owner's proof for {entry} no longer holds: {result.get('reason')}"


def _weakened(before: dict[str, Any], after: dict[str, Any]) -> bool:
    """A proof that held at a strength in STRONG and holds now at one outside it."""
    return holds(before) and holds(after) and before.get("strength") in STRONG and after.get("strength") not in STRONG


def _weaker(entry: str, before: dict[str, Any], after: dict[str, Any]) -> str:
    """Why a proof that fell from a strong strength to a weak one stopped the run: work the strong one opened may be running."""
    return f"the owner's proof for {entry} fell from strength {before.get('strength')} to {after.get('strength')}, which {opens(after.get('strength'))}, so work it no longer opens may be running"


def _expired(proof: dict[str, Any], now: datetime) -> bool:
    expires = proof.get("expires")
    return isinstance(expires, str) and _parse_stamp(expires) <= now


def halt_ends(engagement: str) -> str:
    return f"Run knight halt {engagement} to kill what still runs"


def may_still_run(engagement: str, lane: str | None = None) -> str:
    """For a kill that is not over: the calls whose containers may still run, by the starts the chain holds open, of one
    lane when `lane` is given. Never raises."""
    where = f"of engagement {engagement}" if lane is None else f"in lane {lane} of engagement {engagement}"
    try:
        starts = [(e["seq"], e["data"]) for e in audit.open_starts(audit.entries(engagement)) if isinstance(e.get("data"), dict)]
    except Exception as exc:  # noqa: BLE001 - said at the end of a run, which nothing here may break
        return f"which calls {where} may still run is not known, since the audit chain could not be read ({type(exc).__name__})"
    calls = [f"{d.get('tool')} on {d.get('target')} (run {d.get('run_id')}, audit chain entry {seq})" for seq, d in starts if lane is None or d.get("lane") == lane]
    return f"the calls {where} that may still run: {', '.join(calls)}" if calls else f"the audit chain holds no call {where} open"


def _say(line: str) -> None:
    """One line on the screen of whoever runs this, or in knightd's log. Never raises: nothing here may end a stop."""
    from knight.output import terminal

    with contextlib.suppress(Exception):
        print(terminal(line), file=sys.stderr, flush=True)


class Prover:
    """Checks and remembers owner proofs for one run, and looks target names off the lab up (decision 0023).

    An owner's answer older than `after(scope)` is checked again. `fetch`, `fetch_at` and `monotonic` default to
    None, so doh.https, doh.https_at and time.monotonic are read when each request is made, never when the prover was
    built: a test or a wrapper that replaces one reaches a default prover too.
    """

    def __init__(
        self,
        scope_path: Path | None = None,
        fetch: doh.Fetch | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        resolver_urls: list[str] | None = None,
        anchors: list[Any] | None = None,
        recheck: int | None = None,
        monotonic: Callable[[], float] | None = None,
        fetch_at: doh.FetchAt | None = None,
        public_key: Path | None = None,
    ) -> None:
        self.scope_path = scope_path
        # The operator's public key, the one the scope verified with: the only key a phone callback record is checked
        # with (callback.standing). Without it no callback counts, so letter mode refuses every call.
        self.public_key = public_key
        # The pair a callback of this run was first confirmed under, held to its end (_read_authority).
        self._pair: signer.PublicPair | None = None
        # Read once, when the run starts; a broken setting stops the run before any call. It only ever shortens the
        # interval the scope signs (after); `recheck` stands in for knight.toml in tests.
        self.recheck_after = timedelta(minutes=recheck if recheck is not None else recheck_minutes())
        self._anchors = anchors
        self._fetch = fetch
        self._fetch_at = fetch_at
        self._monotonic = monotonic
        self._now = now
        self._resolvers = resolver_urls
        self._lock = threading.Lock()
        # Called with the reason when a proof stops holding, and with kills=True and the cause when a proof that could
        # not be checked reached decision 0014's bound; the dispatcher points it at the run credential.
        self.on_revoke: Callable[..., None] | None = None
        # The entries the chain did not take, by kind, oldest first: each is tried again before the next check's own
        # (_write_late) and as the run ends (finish).
        self._late: list[tuple[str, Callable[[], None]]] = []
        # How many stops are at work, how many ever began, and whether one's own entry is in the chain, which sets the
        # legal hold.
        self._stopping = threading.Condition()
        self._stops = self._stops_begun = 0
        self._stop_written = False
        # The pause before each retry of a due proof that could not be checked; True means the run is over, so stop
        # asking. The dispatcher points it at the run credential, whose end wakes it.
        self.wait: Callable[[float], bool] = _sleep
        # Whether the run is over: a proof then never goes stale, so nothing is revoked or killed for a run that ended,
        # whose engagement may hold another run's containers. The dispatcher points it at the run credential.
        self.ended: Callable[[], bool] = lambda: False
        # (summary hash, entry) -> (checked at, proof)
        self._cache: dict[tuple[str, str], tuple[datetime, dict[str, Any]]] = {}
        # summary hash -> the latest scope a renewal verified for it, else the one its first proof was cached for, so
        # each recheck checks a proof with the latest signed scope of its own summary, whatever the scope file on disk
        # says now: a call that started before a re-sign stands on these.
        self._cache_scopes: dict[str, dict[str, Any]] = {}
        # (summary hash, entry) -> the latest unknown answer for a proof whose holding answer the cache keeps.
        self._unknown: dict[tuple[str, str], dict[str, Any]] = {}
        # Keys whose proof_unknown entry could not be written; the next check that finds them unknown writes it.
        self._owed: set[tuple[str, str]] = set()
        # engagement -> the hash of the administrator's list last recorded in its chain by this prover.
        self._recorded_ranges: dict[str, str] = {}
        # summary hash -> the phone callback state last read from the chain; read once, then again at each recheck.
        self._authority: dict[str, dict[str, Any]] = {}
        # summary hash -> the scope this run's calls carried it for, so each recheck reads its callback again whatever
        # the scope file on disk says now, until a stop for a changed summary ends it.
        self._authority_scopes: dict[str, dict[str, Any]] = {}
        # Summary hashes a stop for a changed summary set aside, so a call that still carries one never keeps it again.
        self._authority_set_aside: set[str] = set()
        # Summary hashes whose callback this run has seen confirmed on a verified read, until a withdrawal stops it.
        self._authority_held: set[str] = set()

    def after(self, scope: dict[str, Any]) -> timedelta:
        """How long this run reuses an owner's answer for `scope`: the scope's signed `authorization.recheck_minutes`,
        or DEFAULT_RECHECK_MINUTES without one, shortened and never lengthened by knight.toml, and never past
        RECHECK_CEILING_MINUTES. A signed value outside 1 to the ceiling, which the schema refuses, reads as the default.
        """
        auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
        signed = auth.get("recheck_minutes", DEFAULT_RECHECK_MINUTES)
        if type(signed) is not int or not RECHECK_MINUTES_MIN <= signed <= RECHECK_CEILING_MINUTES:
            signed = DEFAULT_RECHECK_MINUTES
        return min(timedelta(minutes=signed), self.recheck_after, timedelta(minutes=RECHECK_CEILING_MINUTES))

    # --- what needs a proof

    @staticmethod
    def required(scope: dict[str, Any]) -> bool:
        auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
        return auth.get("mode") == "letter"

    @staticmethod
    def wanted(scope: dict[str, Any]) -> bool:
        """Letter and internal mode; in internal mode, attach and attach_address skip free entries and addresses (decision 0030)."""
        auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
        return auth.get("mode") in ("letter", "internal")

    @staticmethod
    def internal(scope: dict[str, Any]) -> bool:
        auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
        return auth.get("mode") == "internal"

    def admin_ranges(self, scope: dict[str, Any]) -> list[str]:
        """The administrator's list in force, recorded in the engagement's chain when it changed. Never raises.

        A file that cannot be trusted or read, or a chain that cannot take the record, gives no list: internal mode
        then reaches the private ranges only, and an address on the list needs its owner's proof. A file refused whole
        is recorded as the empty list in force, so the chain never shows an earlier list as the reach. The chain gets the
        list's size, its keyed hash and the ranges this scope's own targets meet, never the rest (ranges.record).
        """
        engagement = str(scope.get("engagement", ""))
        try:
            try:
                listed, refused = internal_ranges.admin_ranges(), False
            except internal_ranges.RangesError:
                listed, refused = [], True
            digest = internal_ranges.sha256([*listed, *internal_ranges.own(scope.get("targets"), listed)])
            with self._lock:
                seen = self._recorded_ranges.get(engagement)
            if seen != digest:
                internal_ranges.record(engagement, listed, scope.get("targets"), refused=refused)
                with self._lock:
                    self._recorded_ranges[engagement] = digest
        except (audit.AuditError, OSError, UnicodeDecodeError, ValueError):
            return []
        return listed

    @staticmethod
    def entries_for(scope: dict[str, Any], target: Any) -> list[str]:
        """The scope target entries this call target falls under, as the gate's `matches` reads them."""
        from knight import graph, plan

        if not isinstance(target, str) or not target:
            return []
        try:
            canonical = graph.canonical_target(target)
        except graph.GraphError:
            return []
        entries = scope.get("targets") if isinstance(scope.get("targets"), list) else []
        return [e for e in entries if isinstance(e, str) and e.isascii() and plan._matches_one(canonical, _canonical(e))]

    # --- running checks

    def attach(self, scope: dict[str, Any], target: Any, artifact: Any = None) -> dict[str, Any]:
        """The scope with `authorization.domain_proofs` for each entry the target falls under, and, for a call that names
        an `artifact` in place of a target, `authorization.artifact_proofs` for it and its lineage. Never raises."""
        out = copy.deepcopy(scope)
        auth = out.get("authorization")
        if not isinstance(auth, dict):
            return out
        # Only the harness writes these; a value from the file, or from whoever handed over this scope, is never trusted.
        # artifact_proofs is set again below for a call that names an artifact, in every mode, and attach_address, which
        # every run path calls on this method's output, keeps it as it finds it.
        auth.pop("domain_proofs", None)
        auth.pop("address_proofs", None)
        auth.pop("admin_ranges", None)
        auth.pop("authority_check", None)
        auth.pop("artifact_proofs", None)
        if artifact is not None:
            auth["artifact_proofs"] = self.artifact_proofs(scope, artifact)
        auth.pop("admin_cloud_subjects", None)
        if self.required(scope):
            auth["authority_check"] = self.authority(scope)
        if not self.wanted(scope):
            return out
        entries = self.entries_for(scope, target)
        if self.internal(scope):
            admin = self.admin_ranges(scope)
            auth["admin_ranges"] = admin
            # A name is judged at the address it resolves to (attach_address), and an address under a free entry
            # needs nothing.
            if not isinstance(target, str) or not is_address(target) or any(internal_ranges.free_entry(e, admin) for e in entries):
                entries = []
        proofs = {}
        for entry in entries:
            proofs[_canonical(entry)] = self.proof(scope, entry)
        auth["domain_proofs"] = proofs
        return out

    @staticmethod
    def artifact_proofs(scope: dict[str, Any], artifact: Any) -> dict[str, dict[str, Any]]:
        """The proofs of the artifact a call names, from the verified chain of the scope's engagement (artifacts.proofs).
        Never raises: a chain that cannot be read and verified proves nothing, so the gate refuses the call."""
        from knight import artifacts

        try:
            return artifacts.proofs(str(scope.get("engagement")), artifact)
        except (audit.AuditError, UnicodeDecodeError, OSError, ValueError):
            return {}

    def attach_cloud(self, scope: dict[str, Any]) -> dict[str, Any]:
        """The scope as a cloud-audit call's gate reads it: no owner's proof of any kind, since the provider's
        host is the provider's and the gate asks none, and `authorization.admin_cloud_subjects`, the cloud subjects the
        administrator's root-owned file lists (ranges.admin_cloud_subjects), in internal mode alone. A file that cannot
        be trusted gives no list, so the gate refuses every cloud subject. Never raises."""
        out = copy.deepcopy(scope)
        auth = out.get("authorization")
        if not isinstance(auth, dict):
            return out
        for harness_field in ("domain_proofs", "address_proofs", "admin_ranges", "authority_check", "admin_cloud_subjects"):
            auth.pop(harness_field, None)
        if self.internal(scope):
            try:
                auth["admin_cloud_subjects"] = internal_ranges.admin_cloud_subjects()
            except (internal_ranges.RangesError, OSError, ValueError):
                auth["admin_cloud_subjects"] = []
        return out

    def attach_subject(self, scope: dict[str, Any], kind: str, subject: str) -> dict[str, Any]:
        """The scope one lookup by a program of another maker is judged by: in letter mode the owner's proof for `subject`
        itself and the state of the letter's call back, which the gate asks for before the name is told (osint_owner_ok).

        A copy for that lookup alone. The proofs of the call targets never stand in it, nor this one in theirs:
        pinned_refused and only_unknown read every proof of a scope together, so one of the other kind would change what
        a refusal is called. Knight's own lookups need no proof (decision 0018) and take the scope as it is. The proof is
        remembered and checked again as a target's is, so one that stops holding stops the run (recheck).

        A subject without its kind's shape, or one the scope does not list under that kind (osint.recordable), is asked about
        nowhere: it gets no proof, and the gate refuses it. So a mistyped name reaches no resolver, and a person's address
        that ends in a listed domain reaches neither a resolver nor the chain. As `attach` does, this lets the chain's own
        error through when the chain does not take the check's entry; the caller then tells no service anything.
        """
        from knight import osint

        out = copy.deepcopy(scope)
        auth = out.get("authorization")
        if not isinstance(auth, dict):
            return out
        for written in ("domain_proofs", "address_proofs", "admin_ranges", "authority_check"):
            auth.pop(written, None)
        if self.required(scope):
            auth["authority_check"] = self.authority(scope)
            auth["domain_proofs"] = {_canonical(subject): self.proof(scope, subject)} if osint.recordable(scope, kind, subject) else {}
        return out

    def attach_address(self, scope: dict[str, Any], address: str, host: Any = None) -> dict[str, Any]:
        """The scope with `authorization.address_proofs` for the address a call will reach. Never raises.

        A name's owner can point it at any address, so in letter mode the address needs its owner's proof too:
        an attested range for a private, loopback, link local or carrier shared address, and proof tied to the
        address for any other; otherwise the gate refuses the call. `host` is the name the call targets, which a
        refusal names.
        """
        out = copy.deepcopy(scope)
        auth = out.get("authorization")
        if not isinstance(auth, dict):
            return out
        auth.pop("address_proofs", None)
        if self.internal(scope):
            return self._internal_address(out, scope, address, host)
        if not self.required(scope):
            return out
        auth["address_proofs"] = {_canonical(address): self.address_proof(scope, address, host)}
        return out

    def _internal_address(self, out: dict[str, Any], scope: dict[str, Any], address: str, host: Any) -> dict[str, Any]:
        """internal mode's second ask: nothing for a free or never-connect address; otherwise the address's own proof,
        and the proofs of the entries the name falls under, since a name's owner can point it anywhere (decision 0030)."""
        auth = out["authorization"]
        # Read again here, never taken from the scope handed in, so only this prover's reading reaches the gate.
        admin = self.admin_ranges(scope)
        auth["admin_ranges"] = admin
        if internal_ranges.free_address(address, admin) or mac_ranges.never_kind(address) is not None:
            return out
        auth["address_proofs"] = {_canonical(address): self.address_proof(scope, address, host)}
        if isinstance(host, str) and not is_address(host):
            proofs = auth.get("domain_proofs") if isinstance(auth.get("domain_proofs"), dict) else {}
            for entry in self.entries_for(scope, host):
                proofs[_canonical(entry)] = self.proof(scope, entry)
            auth["domain_proofs"] = proofs
        return out

    def address_proof(self, scope: dict[str, Any], address: str, host: Any = None) -> dict[str, Any]:
        try:
            ip = ipaddress.ip_address(_canonical(address))
        except ValueError:
            return {"attested": False, "reason": f"{address!r} is not an IP address"}
        never = mac_ranges.never_kind(ip)
        # No target off the lab can be one (decision 0030), so Knight neither looks it up nor dials it for a file. A
        # loopback address is left to its range's attestation, which dials nothing, as the run loop refuses it itself.
        if never is not None and never != "loopback":
            return {"attested": False, "reason": f"the address {ip} is {never} on the never-connect list, which no target can be; Knight looks up no proof for it and never connects to it"}
        if _translated(ipaddress.ip_network(ip)):
            return {"attested": False, "reason": f"the address {ip} carries or translates another address (IPv4-mapped, 6to4, Teredo or NAT64), so no range owner speaks for the host behind it"}
        ranges = []
        for att in (scope.get("authorization") or {}).get("attested") or []:
            try:
                if isinstance(att, dict) and isinstance(att.get("range"), str) and ip in ipaddress.ip_network(_canonical(att["range"]), strict=False):
                    ranges.append(att["range"])
            except ValueError:
                continue
        if not _attest_only(ipaddress.ip_network(ip)):
            # A public address stands on no attestation (decision 0014, OQ2): it needs proof tied to it.
            return self._public_address(scope, ip, ranges, host)
        if not ranges:
            return {"attested": False, "reason": f"the address {ip} is in no attested range; attest the private range that hosts it under authorization.attested"}
        reasons = []
        unknown = True
        for entry in ranges:
            proof = self.proof(scope, entry)
            if holds(proof):
                return {"attested": True, "range": entry, "strength": "attested_private"}
            unknown = unknown and proof.get("unknown") is True
            reasons.append(f"{entry}: {proof.get('reason') or 'its attestation did not hold'}")
        # The address sits in attested ranges whose own proof does not hold (one wider than the widest range letter
        # mode accepts, say): every address in them fails alike, so the gate reports it as the run's problem, never the
        # target's. A range inside the private, loopback, link local or carrier shared rows dials nothing, so the proof
        # is unknown (only_unknown) only for a public range around the address whose reverse zone Knight could not ask.
        return {"attested": False, "range_failed": True, "reason": "; ".join(reasons), **({"unknown": True} if unknown else {})}

    def _public_address(self, scope: dict[str, Any], ip: ipaddress.IPv4Address | ipaddress.IPv6Address, ranges: list[str], host: Any) -> dict[str, Any]:
        """A public address's own proof: a record in its reverse DNS zone, remembered as `address:<address>`, or the
        scope's file served from it for the host the call names, remembered as `address:<address>|<host>`.

        An attested range around it gives supporting evidence only, whatever its own proof says, so a range the
        operator's word or the registry stands behind never opens the address. The reverse zone is asked first; the
        file is fetched only when it gives no proof, or a weak one, the host is listed under
        `authorization.well_known` and the scope neither excludes the address nor flags it as a decoy, and that proof
        is bound to the host. Beside a weak reverse proof it is written
        under `served`. A refusal counts against the target. It is unknown when Knight could not ask the reverse zone,
        whose record may still hold, whatever the served file said (only_unknown); a validated negative there beside a
        served file Knight could not fetch still counts.
        """
        supporting = []
        for entry in ranges:
            proof = self.proof(scope, entry)
            if isinstance(proof.get("supporting"), dict):
                # The registry agrees with the operator about the range: evidence about who holds it, never the
                # owner's agreement to this scope.
                supporting.append({"range": entry, **proof["supporting"]})
        kept = {"supporting": supporting} if supporting else {}
        reverse = self.proof(scope, ADDRESS_KEY + str(ip))
        if reverse.get("failure_class") == failure.INFRA_FATAL:
            # Knight's own data changed: no request left, and the served file would refuse the same way.
            return {"attested": False, **kept, "reason": f"the address {ip} cannot be checked: {reverse.get('reason')}", "failure_class": failure.INFRA_FATAL}
        name = _canonical(host) if isinstance(host, str) and host.isascii() and not is_address(host) else ""
        listed = bool(name) and name in {_canonical(h) for h in self._well_known(scope)}
        # The run loop's screen refuses a decoy or an excluded answer before it gets here; `knight gate check` hands the
        # call file's address over with no screen in front, so the served file is never fetched from one.
        held_back = _held_back(scope, ip) if listed else None
        listed = listed and held_back is None
        # Only a proof Knight verified and bound to the address: an attested answer here never stands for one.
        if reverse.get("verified") is True and reverse.get("bound") == "address":
            if reverse.get("strength") in STRONG or not listed:
                return {**reverse, **kept}
            # A record in an unsigned or SHA-1 reverse zone opens recon and scan only, so the file served for the host
            # is checked too and written beside it; the gate takes whichever of the two opens the call.
            served = self.proof(scope, f"{ADDRESS_KEY}{ip}{SERVED_SEPARATOR}{name}")
            if served.get("verified") is True and served.get("bound") == "host" and served.get("host") == name:
                return {**reverse, "served": served, **kept}
            return {**reverse, **kept}
        reason = (f"the address {ip} is public, and {ATTEST_LIMIT}; {PUBLIC_PROOF}: a TXT record holding the scope's record value in its "
                  f"reverse DNS zone, or that record served over HTTPS from it for {name or 'the host a call names'}. "
                  f"{REVERSE_CHECKED}{reverse.get('reason') or 'it gave no proof Knight verified'}")
        unknown = reverse.get("unknown") is True
        # Knight dials the address for a host the scope lists under well_known, and for no other name.
        if listed:
            served = self.proof(scope, f"{ADDRESS_KEY}{ip}{SERVED_SEPARATOR}{name}")
            if served.get("verified") is True and served.get("bound") == "host" and served.get("host") == name:
                return {**served, **kept}
            reason += f". {SERVED_CHECKED}{served.get('reason') or 'it gave no proof Knight verified'}"
        if held_back is not None:
            reason += f". {held_back}"
        if supporting:
            reason += f". The registry match on {', '.join(s['range'] for s in supporting)} is kept as supporting evidence"
        return {"attested": False, **kept, "reason": reason, **({"unknown": True} if unknown else {})}

    def proof(self, scope: dict[str, Any], entry: str, fresh: bool = False) -> dict[str, Any]:
        """The proof for one scope entry, from this run's memory if checked within `after(scope)`.

        A failed answer is remembered too, so a batch of calls to a target whose owner has not agreed
        asks the resolvers once for the whole batch; each refused call still revokes the run credential
        at its next renewal, and the next run checks afresh. An unknown answer, a check Knight could not make
        (ProofUnknown), is remembered the same way and its refusal is never counted. When a proof that held is due
        and its check cannot be made, memory keeps the holding answer and its time, and the calls get the unknown
        answer, which the gate refuses: they reuse it, and the run credential's renewal asks again (recheck).
        """
        key = (summary_sha256(scope), _canonical(entry))
        now = self._now()
        with self._lock:
            cached = self._cache.get(key)
            # An unknown answer whose proof_unknown entry is still owed is checked again, so that check writes it.
            pending = self._unknown.get(key) if key not in self._owed else None
        if not fresh and cached and now - cached[0] < self.after(scope) and not _expired(cached[1], now):
            return cached[1]
        if not fresh and cached and pending is not None and now < self._stale_at(scope, cached[0]) and not _expired(cached[1], now):
            return pending
        result, lookups = self._ask(scope, entry)

        def own() -> None:
            self._write_check(scope, entry, result, lookups)

        with self._lock:
            current = self._cache.get(key)
        if holds(result) or current is None or not holds(current[1]):
            # The check's entry first: an answer the chain did not take is not remembered, and no call runs on it.
            self._write(own)
            return self._settle(scope, entry, key, result)
        # The answer that held does not any more: it is judged and acted on first, and the entry comes after.
        return self._settle(scope, entry, key, result, own)

    def _write(self, own: Callable[[], None]) -> None:
        """Write a check's entry, `own`, behind those the chain still owes."""
        self._write_late()
        own()

    def _write_late(self) -> None:
        """Write the entries the chain did not take (`_late`), oldest first. The first it still does not take is kept
        with those behind it, and its error raised, a Ctrl-C that ends the wait for the chain's lock too."""
        while True:
            with self._lock:
                if not self._late:
                    return
                kind, write = self._late.pop(0)
            try:
                write()
            except BaseException:
                with self._lock:
                    self._late.insert(0, (kind, write))
                raise

    def finish(self, cred: credential.RunCredential) -> list[str]:
        """The end of a run: wait for a stop still at work, then try the entries the chain did not take once more. The
        kinds it still does not take, said on the screen too; empty when nothing is owed. Never raises for the chain.

        A stop kills first and writes after, so the call it kills can end the run before its entries are
        written, and those entries set the legal hold. The wait ends at credential.STOP_END_SECONDS.
        The revocation's entry, which sets the hold too, is written before that wait, since Ctrl-C or a terminate signal
        can end it, and whatever ends it the rest is written and said before the run goes.
        """
        try:
            if not self._stops_over(credential.RENEWER_END_SECONDS):
                _say("the run is over, and its stop is still at work: waiting for the kill, then for its entries in the audit chain, which set the legal "
                     f"hold, {credential.STOP_END_SECONDS:g} seconds at most, then up to {audit.LOCK_SECONDS:g} seconds for each entry still missing")
                with contextlib.suppress(Exception):
                    cred.write_owed()
                self._stops_over(credential.STOP_END_SECONDS)
        finally:
            missing = self._write_end(cred)
        return missing

    def _stops_over(self, seconds: float) -> bool:
        """Wait up to `seconds` for every stop at work; whether they are over."""
        with self._stopping:
            return self._stopping.wait_for(lambda: self._stops == 0, seconds)

    def _write_end(self, cred: credential.RunCredential) -> list[str]:
        """Write what the chain still owes as a run ends, and say what is missing and what may still run (finish)."""
        cut_off, why = self._stops > 0, ""
        if cut_off:
            # Said before anything is written, since a drive that stalls can hold a write.
            why = "its stop is still at work"
            _say(f"warning: the stop of this run is still at work and this run no longer waits for it, so what its kill reached is not known. {halt_ends(cred.engagement)}")
        try:
            for write in (self._write_late, cred.write_owed):
                try:
                    write()
                except Exception as exc:  # noqa: BLE001 - said below, by name, and the run ends red for it
                    why = why or str(exc) or type(exc).__name__
        except BaseException as exc:
            why = why or f"this end was interrupted by {type(exc).__name__}"
            raise
        finally:
            missing = self._say_missing(cred, cut_off, why)
        return missing

    def _say_missing(self, cred: credential.RunCredential, cut_off: bool, why: str) -> list[str]:
        """The kinds the chain did not take as a run ended, said on the screen with what may still run (_write_end)."""
        with self._lock:
            missing = [kind for kind, _ in self._late] + (["credential_revoke"] if cred.owes else [])
            held = self._stop_written or not cred.owes
            if cut_off and (left := "authorization_check" if self._stop_written else "authorization_revoked") not in missing:
                missing.append(left)
        if missing:
            _say(f"warning: this run ends with entries the audit chain did not take: {', '.join(missing)} ({why})"
                 + ("" if held else f". So no legal hold stands for why it stopped ({cred.revoked_reason}): keep the evidence of {cred.engagement} yourself, and close or shred nothing of it"))
        if cut_off:
            _say(may_still_run(cred.engagement))
        return missing

    def _stale_at(self, scope: dict[str, Any], checked: datetime) -> datetime:
        """Decision 0014's bound for a proof of `scope` whose last holding answer was checked at `checked`."""
        return checked + self.after(scope) + credential.RENEW_EVERY

    def _settle(self, scope: dict[str, Any], entry: str, key: tuple[str, str], result: dict[str, Any], own: Callable[[], None] | None = None) -> dict[str, Any]:
        """Keep a fresh answer and act on it: revoke when a holding proof stops holding, or note that it went unknown.
        `own` writes the check's own entry, when it is not written yet: after the kill of a proof that stopped holding. One
        the chain does not take is kept (`_late`)."""
        now = self._now()
        kept_at: datetime | None = None
        first = stale = revoke = False
        weaker: str | None = None
        with self._lock:
            # Compared with what is stored now, under the lock: of several workers that noticed at once, one acts.
            current = self._cache.get(key)
            held = current is not None and holds(current[1])
            if current is not None and held and result.get("unknown") is True:
                if _expired(current[1], now):
                    # The holding answer ran out at the record's own expiry and nobody could say it was renewed, so it
                    # no longer holds, as when a resolver shows the record expired.
                    result = {**{k: v for k, v in result.items() if k != "unknown"}, "reason": f"it expired at {current[1].get('expires')} and could not be checked again: {result.get('reason')}"}
                elif now >= self._stale_at(scope, current[0]) and not self.ended():
                    result, stale = self._stale(scope, current[0], result), True
                else:
                    # Due and unanswered: the holding answer stays with its time, and this one answers the calls.
                    kept_at, first = current[0], key not in self._unknown or key in self._owed
                    self._unknown[key] = result
                    self._owed.discard(key)
            if kept_at is None:
                revoke = held and not holds(result)
                if not revoke and current is not None and _weakened(current[1], result):
                    # A strong proof fell to a weak one: the gate refuses new strong work, and the run stops what runs.
                    revoke, weaker = True, _weaker(entry, current[1], result)
                self._cache[key] = (now, result)
                if key[0] not in self._cache_scopes:
                    self._cache_scopes[key[0]] = copy.deepcopy(scope)
                self._unknown.pop(key, None)
                self._owed.discard(key)
        if kept_at is not None:
            if own is not None:
                try:
                    self._write(own)
                except (audit.AuditError, OSError):
                    # The calls get the unknown answer, which the gate refuses, and the bound must be looked at whether
                    # or not this check could be written (decision 0014). The next check writes it, or the end of the run.
                    with self._lock:
                        self._late.append(("authorization_check", own))
            if first:
                # One entry when a holding proof goes unknown, never one per retry; every check has its own entry too.
                try:
                    audit.append(str(scope.get("engagement", "")), PROOF_UNKNOWN, {"entry": entry, "reason": result.get("reason"), "held_at": kept_at.strftime(STAMP), "stale_at": self._stale_at(scope, kept_at).strftime(STAMP)})
                except (audit.AuditError, OSError):
                    # The chain lock timed out or the disk is full: the entry stays owed, so the next check that finds
                    # the proof unknown writes it, and this one still answers unknown, since attach never raises. The
                    # proof stays unknown meanwhile, so its retries and its stop at the bound go on as before.
                    with self._lock:
                        if self._unknown.get(key) is result:
                            self._owed.add(key)
            return result
        if revoke:
            self._stop(scope, entry, result if weaker is None else {**result, "reason": weaker}, stale, why=weaker, own=own)
        elif own is not None:
            self._write(own)
        return result

    def _stale(self, scope: dict[str, Any], checked: datetime, result: dict[str, Any]) -> dict[str, Any]:
        """The answer for a proof that held and could not be checked again within decision 0014's bound."""
        return {
            "verified": False,
            "method": result.get("method"),
            "cause": PROOF_STALE,
            "reason": f"{PROOF_STALE}: it could not be checked again by {self._stale_at(scope, checked).strftime(STAMP)}, the last answer that held "
                      f"({checked.strftime(STAMP)}) plus recheck_minutes plus one renewal (decision 0014): {result.get('reason')}",
            "checked_at": result.get("checked_at"),
            # The wrapped reason quotes what the last one quoted.
            **({"outside": result["outside"]} if result.get("outside") else {}),
        }

    def _stop(self, scope: dict[str, Any], entry: str, result: dict[str, Any], stale: bool, why: str | None = None, own: Callable[[], None] | None = None) -> None:
        """_stop_now, marked as at work until it is over, so the end of the run waits for it (finish)."""
        with self._stopping:
            self._stops += 1
            self._stops_begun += 1
        try:
            self._stop_now(scope, entry, result, stale, why, own)
        finally:
            with self._stopping:
                self._stops -= 1
                self._stopping.notify_all()

    def _stop_now(self, scope: dict[str, Any], entry: str, result: dict[str, Any], stale: bool, why: str | None, own: Callable[[], None] | None) -> None:
        """Whatever noticed first, a call or the credential's check, the run stops here: the credential is revoked in
        memory, the containers are killed, and only then is anything written, since each entry can wait for the chain's
        lock as long as another process holds it. `own` writes the check's own entry, tried once more after the stop's
        own when the chain did not take it. What it takes neither time is kept for the end of the run (finish)."""
        engagement = str(scope.get("engagement", ""))
        why = why or _lost(entry, result)
        done: list[audit.Killed] = []
        unwritten: list[Callable[[], None]] = []

        def kill() -> None:
            # Once, called by the revocation, or below when nothing takes one.
            if done:
                return
            # Said at once, since the kill waits for every daemon, and it may be all that ever says it: on a full disk no
            # entry can be written.
            _say(f"the run is stopped: {why}; killing what runs, no new call starts")
            done.append(audit.stop_containers(engagement))
            missed = "; ".join(getattr(done[0], "errors", []))
            _say(f"killed {len(done[0])} running container{'' if len(done[0]) == 1 else 's'} of this engagement"
                 + (f". Not every kill was confirmed: {missed}" if missed else ""))
            if own is not None:
                try:
                    self._write(own)
                except Exception:  # noqa: BLE001 - tried again below: the revocation's and the stop's entries come first
                    unwritten.append(own)

        if self.on_revoke is not None:
            # No new calls start: the run credential every worker checks is revoked first. A stale proof's revocation
            # also says it kills, so a call whose tool the kill ends is recorded halted with its cause.
            if stale:
                self.on_revoke(why, kills=True, cause=PROOF_STALE, after=kill)
            else:
                self.on_revoke(why, after=kill)
        kill()
        # Read whole, not by its number, so the walk over the reasons (tests/test_authorize.py) follows it to the kill above.
        killed = next(iter(done))

        def stop_line() -> None:
            self._write_stop(engagement, entry, result, stale, killed)

        written = False
        missing = f"this stop's entry, authorization_revoked{', nor the entry of the check behind it, authorization_check' if unwritten else ''}"
        try:
            stop_line()
            written = True
            missing = "the entry of the check behind this stop, authorization_check; the stop's own is written"
            while unwritten:
                self._write(unwritten[0])
                unwritten.pop()
        except Exception as exc:
            with self._lock:
                self._late += [("authorization_check", write) for write in unwritten]
                if not written:
                    self._late.append(("authorization_revoked", stop_line))
            # One call by hand has no run credential, so no revocation's entry sets the hold and no end of a run says so (finish).
            _say(f"warning: the audit chain did not take {missing} ({exc}); "
                 + ("not every kill was confirmed, and no new call starts" if getattr(killed, "errors", []) else "what ran is killed and no new call starts all the same")
                 + ("" if written or self.on_revoke is not None else f". So no legal hold stands: keep the evidence of {engagement} yourself, and close or shred nothing of it"))
            raise

    def _write_stop(self, engagement: str, entry: str, result: dict[str, Any], stale: bool, killed: audit.Killed) -> None:
        # Every daemon the kill did not reach is named, so nothing reads as stopped that was never reached.
        audit.append(engagement, "authorization_revoked", {"entry": entry, "reason": result.get("reason"), **({"outside": result["outside"]} if result.get("outside") else {}),
                                                           "containers_killed": list(killed), "containers_swept": list(getattr(killed, "swept", [])), "containers_left": list(getattr(killed, "left", [])), "kill_error": "; ".join(getattr(killed, "errors", [])) or None, "stopped_error": "; ".join(getattr(killed, "stopped_errors", [])) or None,
                                                           **({"cause": PROOF_STALE} if stale else {}),
                                                           **({"failure_class": failure.INFRA_FATAL} if result.get("failure_class") == failure.INFRA_FATAL else {})})
        self._stop_written = True

    def recheck(self, scope: dict[str, Any]) -> dict[str, Any]:
        """For the run credential: check again every proof older than `after` of its summary's scope. A proof that stopped holding stops the run.

        A validated negative (the record gone, for another scope or expired, as any resolver answers it) stops the run
        at once. A proof that held and cannot be checked now is unknown: it is asked again after each pause of
        RETRY_SECONDS, inside this renewal, while the pause and one more whole check (_check_budget) end by decision
        0014's bound, the last answer that held
        plus `after(scope)` plus one renewal (RENEW_EVERY). The first renewal that finds a proof due comes inside that
        bound and the next one after it, so a proof still unknown after the last retry that fits goes stale here: the
        run credential is revoked with kills, every container of the engagement is killed, and this raises with the
        cause proof_stale. When `wait` or `ended` says the run is over, the check ends without a verdict, and nothing is
        revoked or killed for it.

        Every proof in this run's memory is checked when due, under whichever summary it was cached, not only under
        `scope`'s: once the file is signed again with another summary, a call that started before still stands on the
        proofs of its own, so each is checked with the scope its summary was cached for (_cache_scopes), and a proof of
        `scope`'s summary with `scope`, as before. `scope` then becomes the one kept for its summary, so a later recheck
        under another summary reads the latest scope signed for this one, not the first; a call's check never replaces
        it (_settle keeps the first only when none is kept).

        In letter mode the phone callback is read again too, for every summary this run's calls carried and for `scope`'s
        (_recheck_authority): a withdrawal, or `scope` signed with another summary than the run's, stops the run. It is
        read once every due proof was asked, since that read can wait for the chain's lock and an owner's no must not
        wait behind it, and before an unknown proof is asked again, whose pauses can take minutes. An error of a proof's
        own check, such as an entry the chain did not take, is raised last.
        """
        sha = summary_sha256(scope)
        now = self._now()
        with self._lock:
            if any(s == sha for s, _ in self._cache):
                self._cache_scopes[sha] = copy.deepcopy(scope)
            kept = {s: scope if s == sha else self._cache_scopes.get(s, scope) for s, _ in self._cache}
            due = [(k, v) for k, v in self._cache.items() if now - v[0] >= self.after(kept[k[0]]) or _expired(v[1], now)]
        unknown: list[tuple[dict[str, Any], str, datetime, dict[str, Any]]] = []
        failed: Exception | None = None
        begun = self._stops_begun
        for (summary_hash, entry), (checked, before) in due:
            held = kept[summary_hash]
            try:
                asked = self.proof(held, entry, fresh=True)
            except (audit.AuditError, OSError) as exc:
                if self._stops_begun != begun:
                    raise  # this run is stopped, and only an entry of that stop is missing
                # The next owner is asked all the same: a no is acted on before anything is written.
                failed = failed or exc
                continue
            if self.ended():
                # The run ended while this check ran: no verdict acts on it.
                return scope
            if holds(before) and asked.get("unknown") is True:
                unknown.append((held, entry, checked, before))
            elif holds(before) and not holds(asked):
                raise AuthorizationError(_lost(entry, asked))
            elif _weakened(before, asked):
                raise AuthorizationError(_weaker(entry, before, asked))
        self._recheck_authority(scope, sha)
        for held, entry, checked, before in unknown:
            after = self._retry(held, entry, checked)
            if after is None:
                return scope
            if not holds(after):
                raise AuthorizationError(_lost(entry, after))
            if _weakened(before, after):
                raise AuthorizationError(_weaker(entry, before, after))
        if failed is not None:
            raise failed
        return scope

    def ask_behind(self, scope: dict[str, Any], engagement: str) -> None:
        """recheck for a run of `engagement` whose credential is revoked already, for its scope file: a proof or a callback that no
        longer holds kills what runs and writes its own entry. Never raises. No later recheck comes, so what could not be asked is
        said on the screen, beside the one thing that still ends a call."""
        begun = self._stops_begun
        try:
            self.recheck(scope)
            state, seen = self._read_authority(scope) if self.required(scope) else ({}, {})
            if seen is not None:
                return
            why = str(state.get("reason"))
        except AuthorizationError:
            return  # asked and answered: whoever noticed it stopped the run
        except Exception as exc:  # noqa: BLE001 - the run is over whatever this says, and its revocation must still be written
            if self._stops_begun != begun:
                return  # stopped, and what failed is an entry of that stop, which said so itself
            why = doh._failure(exc)
        _say(f"warning: this run is over, and its owner's side could not be asked ({why}), so a call that still runs was not stopped for a "
             f"withdrawal nobody has seen. {halt_ends(engagement)}")

    # --- the signed phone callback (decision 0030, OQ6)

    def authority(self, scope: dict[str, Any]) -> dict[str, Any]:
        """The phone callback state for `scope`'s summary, as the gate reads it under `authorization.authority_check`. Never raises.

        Read from the engagement's chain the first time it is asked for, then kept until the next recheck reads it again.
        The summary and its scope are kept as the run's, which each recheck reads again.
        """
        sha = summary_sha256(scope)
        with self._lock:
            # Kept on every call, before memory answers: a renewal that came before the run's first call may already
            # have read this summary's state, and the summary is the run's all the same. One a stop set aside stays out.
            if sha not in self._authority_scopes and sha not in self._authority_set_aside:
                self._authority_scopes[sha] = copy.deepcopy(scope)
            known = self._authority.get(sha)
        if known is not None:
            return dict(known)
        state, seen = self._read_authority(scope)
        with self._lock:
            self._authority.setdefault(sha, state)
            if seen is not None and seen.get("confirmed") is True:
                self._authority_held.add(sha)
            return dict(self._authority[sha])

    def _read_authority(self, scope: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        """The callback state from a verified read of the chain, read two ways. Never raises.

        The first is for a call about to start: read with the operator's key as its file and the anchor give it now. The second is
        for the calls that run: read with the pair a callback was first confirmed under, the only one that can have opened a call,
        so a key file that is gone, or another's in its place, hides no withdrawal and makes none. It alone says that a
        confirmation is gone (_recheck_authority), and it never opens a call. While no pair is held it is the first answer, and
        None when nobody can say: the chain does not verify, or no key can be used."""
        try:
            entries = audit.entries(str(scope.get("engagement", "")))
        except (audit.AuditError, OSError, UnicodeDecodeError, ValueError) as exc:
            return {"confirmed": False, "reason": f"the audit chain does not verify, so the phone callback cannot be read: {exc}"}, None
        now = self._key_now()
        # The pair as it was loaded, never its file a second time, so nothing that happens to the file in between is read as a word.
        state = callback.standing(entries, scope, self.public_key if now is None else now)
        if state is None:
            state = {"confirmed": False, "reason": "Knight did not look for one"}
        if now is None and state.get("confirmed") is True:
            # standing loaded the file itself, a moment later: no call opens on a pair this run cannot hold.
            state = {"confirmed": False, "reason": "the operator's public key could not be read a moment ago"}
        with self._lock:
            # Never a pair that only loads: a wrong key in the file at the run's first look would be watched to its end.
            if self._pair is None and state.get("confirmed") is True:
                self._pair = now
            pair = self._pair
        if pair is None:
            return state, state if now is not None or self.public_key is None else None
        return state, state if now == pair else callback.standing(entries, scope, pair)

    def _key_now(self) -> signer.PublicPair | None:
        """The operator's pair as its file and the anchor give it now, or None."""
        if self.public_key is None:
            return None
        try:
            return scope_file.public_pair(self.public_key)
        except Exception:  # noqa: BLE001 - loading the key, not a verify: callback.standing says why in its own reason
            return None

    def _recheck_authority(self, scope: dict[str, Any], sha: str) -> None:
        """Read the callback again for every summary this run's calls carried and for `scope`'s; stop the run on a withdrawal or a change.

        `scope` is the one the run credential's renewal verified from disk now (`sha` its summary), which may differ
        from the scope the run's calls carry. A confirmation this run held that a verified read no longer finds (a
        later record that did not confirm, for any summary of the letter) stops the run, and so does a summary the
        run's calls carry that is no longer `scope`'s: the file was signed again with another summary, such as a
        changed rules of engagement choice. The stop revokes the run credential, kills the engagement's containers and
        writes `authorization_revoked`, which sets the legal hold. The credential is revoked before that entry is
        written and stays revoked in memory when the chain refuses the entry; its own `credential_revoke` entry, which
        sets the legal hold too, is written best effort. A revoked credential is never renewed again, so no later
        recheck retries the entry. A chain that does not verify refuses every call through the gate and revokes
        nothing, since nothing in it can be read as a withdrawal. Nothing is revoked or killed for a run that is over
        (`ended`).
        """
        with self._lock:
            run = dict(self._authority_scopes)
        reads = dict(run)
        if self.required(scope):
            reads.setdefault(sha, scope)
        states = {s: self._read_authority(sc) for s, sc in reads.items()}
        withdrawn: list[str] = []
        with self._lock:
            for s, (state, seen) in states.items():
                if s not in self._authority_scopes and s != sha:
                    continue  # set aside by a stop made while this read ran
                self._authority[s] = state
                if seen is not None and seen.get("confirmed") is True:
                    self._authority_held.add(s)
                elif seen is not None and s in self._authority_held:
                    withdrawn.append(s)
            changed = [s for s in self._authority_scopes if s != sha]
            changed_scope = self._authority_scopes[changed[0]] if changed else None
        if not (withdrawn or changed) or self.ended():
            return
        if withdrawn:
            state = states[withdrawn[0]][1] or {}
            why = f"the signer's authority is no longer confirmed: {state.get('reason')}"
            self._stop(run.get(withdrawn[0], scope), callback.KIND, state, False, why=why)
        else:
            why = (f"the scope was signed again with another summary ({sha[:16]}) than this run's ({changed[0][:16]}), so the "
                   "owner's record and the phone callback this run holds are for a scope that is no longer the one signed; "
                   "start a new run with the scope as it is signed now")
            self._stop(changed_scope or scope, SUMMARY_ENTRY, {"reason": why}, False, why=why)
        # Set aside what the stop acted on once its entry is written, so this Prover acts on it once. A run asks for no
        # later recheck after a stop whose entry the chain refused: its credential is already revoked.
        with self._lock:
            self._authority_held.difference_update(withdrawn)
            self._authority_set_aside.update(changed)
            for s in changed:
                self._authority_scopes.pop(s, None)
                if s not in withdrawn:
                    self._authority[s] = {"confirmed": False, "reason": why}
        raise AuthorizationError(why)

    def _retry(self, scope: dict[str, Any], entry: str, checked: datetime) -> dict[str, Any] | None:
        """Ask again after each pause that ends by the bound; the first answer that is not unknown decides, else it goes stale."""
        bound = self._stale_at(scope, checked)
        for pause in RETRY_SECONDS:
            # The pause and the whole check after it must end by the bound, so a check of resolvers that never answer
            # cannot carry the stop past it.
            if self._now() + timedelta(seconds=pause) + self._check_budget() > bound:
                break
            if self.wait(pause):
                return None
            after = self.proof(scope, entry, fresh=True)
            if after.get("unknown") is not True:
                return after
        return self._give_up(scope, entry, checked)

    def _check_budget(self) -> timedelta:
        """The longest one check can take: each resolver asked in turn, each request ending by doh.DEADLINE_SECONDS."""
        try:
            count = len(self._resolver_list())
        except (AuthorizationError, OSError, ValueError):
            # The checks themselves fail on a broken setting; the budget still counts the fewest resolvers allowed.
            count = MIN_RESOLVERS
        return timedelta(seconds=doh.DEADLINE_SECONDS * max(count, MIN_RESOLVERS))

    def _give_up(self, scope: dict[str, Any], entry: str, checked: datetime) -> dict[str, Any] | None:
        """Mark a proof still unknown after its last retry stale and stop the run, unless an answer since then decided it.

        None when the run ended meanwhile, during the last retry's check included: nothing is revoked or killed then.
        """
        key = (summary_sha256(scope), _canonical(entry))
        now = self._now()
        with self._lock:
            if self.ended():
                return None
            current = self._cache.get(key)
            pending = self._unknown.get(key)
            if current is None or current[0] != checked or not holds(current[1]) or pending is None:
                # A call's check since then held, refused or already went stale: that answer stands.
                return current[1] if current is not None else {"verified": False, "reason": "no answer is remembered for this proof"}
            result = self._stale(scope, checked, pending)
            self._cache[key] = (now, result)
            del self._unknown[key]
            self._owed.discard(key)
        self._stop(scope, entry, result, stale=True)
        return result

    # --- target names off the lab (decision 0023)

    def target_address(self, target: str, family: int = 4, stopped: Callable[[], str | None] | None = None) -> TargetAddress:
        """Look one target name off the lab up, for its A and AAAA records, through every configured resolver. Never raises.

        `family` is the one the call connects over, 4 or 6; any other is refused before any query. A name public DNS never answers is
        refused before any query (name_problem), and so is every CNAME target it leads to; a suffix list that cannot be
        read refuses there too, with no record. A pinned file that differs from its pin (trust.PINNED) refuses before any
        query, classed infra_fatal. Resolvers are asked one after another in config order, each for A and
        then AAAA through one validator, so each zone's DS and DNSKEY step is asked once. Before every request
        `stopped()` is asked and the budget checked: a reason, or a lookup RESOLVE_SECONDS old, ends it, and since the
        AAAA answers carry decoy tripwires the call is refused (decision 0023 item 13, owner decision 3). Each family is
        agreed on its own (agree). The lookup is refused when a resolver fails on either type, or when the call's own
        family has no pick; for a family 4 call, a name whose only pick is IPv6 is marked `family_untested`. Every return
        after the first request carries the record, with what was gathered so far.
        """
        name = target.lower().rstrip(".")
        found = TargetAddress(None, None, None, family=family, name=name)
        if family not in FAMILY_TYPES:
            found.reason = f"address family {family!r} is not 4 or 6, so nothing was looked up"
            return found
        try:
            found.reason = name_problem(target)
        except PinnedFileError as exc:
            # Knight's own data changed, which no target can cause and no retry mends.
            found.reason = f"cannot look up {target!r}: {exc}"
            found.failure_class = failure.INFRA_FATAL
        except AuthorizationError as exc:
            # The bundled suffix list cannot be read (suffixes), and no request has left, so there is no record.
            found.reason = f"cannot look up {target!r}: {exc}"
        except Exception as exc:  # noqa: BLE001 - fail closed, as the lookup below does
            # Named by its type and hash alone (doh._failure), since Knight did not write its text.
            found.reason = f"cannot look up {target!r}: its name check raised {doh._failure(exc)}"
        if found.reason:
            return found
        lookups: list[dict[str, Any]] = []
        answers: dict[str, dict[str, doh.Addresses] | str] = {}
        record: dict[str, Any] = {"via": "doh", "name": name, "resolvers": [], "family": family, "address": None, "dnssec": None,
                                  "families": {}, "embedded": {"exact": [], "possible": []}, "answers": {}, "lookups": lookups}
        clock = self._monotonic or time.monotonic
        started = clock()
        sent: list[bool] = []

        def check() -> None:
            # Neither is a DnsError, so neither reads as one resolver's failure, and the reason is given once.
            why = stopped() if stopped is not None else None
            if why:
                raise _Stopped(why)
            if clock() - started >= RESOLVE_SECONDS:
                raise _OverBudget(f"the lookup of {target!r} ran past its {RESOLVE_SECONDS} second budget")
            sent.append(True)

        def hop(alias: dns.name.Name) -> str | None:
            # The alias is the zone's name, so the reason holds none of it; doh names it by its hash.
            kind = _name_kind(alias.to_text(omit_final_dot=True))
            return f"it {kind}" if kind else None

        reason = None
        # Whether the refusal can be Knight's own: the budget ran out, or resolvers failed (not a stop, not a raise).
        unasked = False
        try:
            qname = dns.name.from_text(name)
            validators = self._validators(self._now(), lookups, before=check, follow_aliases=True)
            record["resolvers"] = list(validators)

            def read(url: str, validator: doh.Validator) -> dict[str, doh.Addresses]:
                got: dict[str, doh.Addresses] = {}
                # In place before the walk, so a stop during the AAAA walk leaves the A answer in the record.
                answers[url] = got
                for rdtype in doh.ADDRESS_TYPES:
                    got[dns.rdatatype.to_text(rdtype)] = validator.addresses(qname, rdtype, hop)
                return got

            self._ask_every(validators, read, answers)
        except _Stopped as exc:
            reason = str(exc)
        except _OverBudget as exc:
            reason = str(exc)
            unasked = True
        except PinnedFileError as exc:
            # A changed root anchor or resolver list is refused before any query, as Knight's own fault.
            reason = f"cannot look up {target!r}: {exc}"
            found.failure_class = failure.INFRA_FATAL
        except (AuthorizationError, doh.DnsError) as exc:
            reason = f"cannot look up {target!r}: {exc}"
        except Exception as exc:  # noqa: BLE001 - fail closed: the zone belongs to the target, so anything it causes refuses
            # The zone may have chosen the text, so the refusal names the type and hash alone (doh._failure).
            reason = f"cannot look up {target!r}: the lookup raised {doh._failure(exc)}"
        errors = {u: a for u, a in answers.items() if isinstance(a, str)}
        if reason is None and errors:
            reason = f"cannot look up {target!r}: " + "; ".join(f"{u} gave {a}" for u, a in errors.items())
            unasked = True
        # Knight's own failure only when it could not ask: the budget, or resolver failures that were all transport.
        # A stop keeps its own handling, and a zone's failure beside a transport one still counts.
        if unasked and all(isinstance(a, Failed) and a.transport for a in errors.values()):
            found.failure_class = failure.INFRA_TRANSIENT
        if sent and not errors:
            found.families = _families(target, answers, record["resolvers"])
        found.answered = reason is None and bool(found.families)
        found.embedded = _embedded(answers)
        found.aliases = _aliases(answers)
        found.reason = reason or _pick(target, found)
        if sent:
            found.record = record
            record.update(address=found.address, families={str(f): fam.shown() for f, fam in found.families.items()}, embedded=found.embedded,
                          answers={u: _answer_shown(a) for u, a in answers.items()})
            if found.address is not None:
                record["dnssec"] = found.families[family].dnssec
            if found.reason:
                record["refused"] = found.reason
        return found

    def check(self, scope: dict[str, Any], entry: str) -> dict[str, Any]:
        """Check one entry now and record the result, with every lookup, in the audit chain."""
        result, lookups = self._ask(scope, entry)
        self._write_check(scope, entry, result, lookups)
        return result

    @staticmethod
    def _write_check(scope: dict[str, Any], entry: str, result: dict[str, Any], lookups: list[dict[str, Any]]) -> None:
        audit.append(str(scope.get("engagement", "")), "authorization_check", {"entry": entry, **result, "lookups": lookups})

    def _ask(self, scope: dict[str, Any], entry: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Check one entry now: the result and every lookup, written nowhere yet."""
        lookups: list[dict[str, Any]] = []
        now = self._now()
        if entry.startswith(ADDRESS_KEY) and SERVED_SEPARATOR in entry:
            # The file served from an address for one host (_public_address), reached the same way.
            method, how = "served", self._served
        elif entry.startswith(ADDRESS_KEY):
            # An address's own proof (_public_address); recheck reaches it here through the key it is remembered under.
            method, how = "reverse_zone", self._address_reverse
        elif is_address(entry):
            method, how = "attested", self._attested
        elif _canonical(entry) in {_canonical(h) for h in self._well_known(scope)}:
            method, how = "well_known", self._record_or_file
        else:
            method, how = "dns", self._dns
        try:
            result = how(scope, entry, now, lookups)
        except ProofUnknown as exc:
            # Knight could not ask: neither the owner nor any resolver said no, so the proof is neither held nor refused.
            result = {"verified": False, "unknown": True, "method": method, "reason": str(exc)}
        except PinnedFileError as exc:
            # Knight's own data changed (threat T-102): no owner refused, and no retry mends it.
            result = {"verified": False, "method": method, "failure_class": failure.INFRA_FATAL, "reason": f"{PINNED_CHANGED}: {exc}"}
        except (AuthorizationError, doh.DnsError) as exc:
            # The outside values the reason quotes go beside it, so the report's sanitized tier can learn them.
            outside = getattr(exc, "outside", None)
            result = {"verified": False, "method": method, "reason": str(exc), **({"outside": outside} if outside else {}), **({"decoy": True} if isinstance(exc, DecoyAnswer) else {})}
        except Exception as exc:  # noqa: BLE001 - fail closed: any other failure is a failed proof, with its reason
            # A target, its zone or a registry may have written the text, and this entry outlives the evidence, so it
            # names the type and hash alone (doh._failure). Knight's own errors above keep their words.
            result = {"verified": False, "method": method, "reason": f"the proof check raised {doh._failure(exc)}"}
        result["checked_at"] = now.strftime(STAMP)
        return result, lookups

    @staticmethod
    def _well_known(scope: dict[str, Any]) -> list[str]:
        hosts = (scope.get("authorization") or {}).get("well_known") or []
        return [h for h in hosts if isinstance(h, str)]

    def _resolver_list(self) -> list[str]:
        return self._resolvers if self._resolvers is not None else resolvers()

    def _fetcher(self) -> doh.Fetch:
        """The HTTPS client for every request this prover sends: the one it was given, or doh.https as it is now."""
        return self._fetch if self._fetch is not None else doh.https

    def _fetcher_at(self) -> doh.FetchAt:
        """The HTTPS client that dials one address for a served file: the one it was given, or doh.https_at as it is now."""
        return self._fetch_at if self._fetch_at is not None else doh.https_at

    def _token(self, scope: dict[str, Any]) -> str:
        token = (scope.get("authorization") or {}).get("token")
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise AuthorizationError("the scope has no authorization token; add the one knight authorize token prints under authorization.token and sign the scope again")
        return token

    def _ask_every(self, validators: dict[str, doh.Validator], read: Callable[[str, doh.Validator], Any], answers: dict[str, Any] | None = None) -> dict[str, Any]:
        """Each resolver's answer through `read(url, validator)`, asked one after another in config order.

        A resolver that fails gets `error: <why>` as its answer, a Failed that keeps whether Knight could not ask
        (doh.DnsTransportError). A stop or the budget before a request ends the loop
        where it is: the resolvers not yet asked get no answer, and `answers`, when the caller passes it, keeps what
        was gathered.
        """
        answers = {} if answers is None else answers
        for url, validator in validators.items():
            try:
                answers[url] = read(url, validator)
            except doh.DnsError as exc:
                answers[url] = Failed(exc)
        return answers

    def _agreeing_txt(self, name: str, validators: dict[str, doh.Validator]) -> doh.Answer:
        """The TXT answer at `name`, which every resolver must give the same way.

        A failure that is not transport refuses, and so do answers that disagree. When every failure is transport,
        ProofUnknown carries the answer the other resolvers agree on, or None when no resolver answered.
        """
        qname = dns.name.from_text(name)
        answers: dict[str, doh.Answer | str] = self._ask_every(validators, lambda url, validator: validator.txt(qname))
        errors = {u: a for u, a in answers.items() if isinstance(a, str)}
        if errors and not all(isinstance(a, Failed) and a.transport for a in errors.values()):
            raise AuthorizationError(f"{name}: " + "; ".join(f"{u} gave {a}" for u, a in errors.items()))
        given = {u: a for u, a in answers.items() if not isinstance(a, str)}

        def shown(a: doh.Answer) -> str:
            # A chain signed with SHA-1 is weaker, so resolvers that differ about it disagree as about the DNSSEC result.
            # The zone writes the strings, so an answer is named by their count, length and hash (txt_shown).
            return f"{a.dnssec}{' with SHA-1' if a.legacy else ''}, {txt_shown(a.strings)}" if a.found else "no record"

        if len({shown(a) for a in given.values()}) > 1:
            raise AuthorizationError(f"resolvers disagree about {name}: " + "; ".join(f"{u} says {shown(a)}" for u, a in given.items()))
        if errors:
            raise ProofUnknown(f"{name}: " + "; ".join(f"{u} gave {a}" for u, a in errors.items()), next(iter(given.values()), None))
        return next(iter(given.values()))

    def _validators(self, now: datetime, lookups: list[dict[str, Any]], before: Callable[[], None] | None = None, follow_aliases: bool = False) -> dict[str, doh.Validator]:
        """One validator per configured resolver; `before` runs ahead of every request, and `follow_aliases` is for address lookups only.

        The certificate bundle every request trusts is checked against its pin first, as the anchors are, so a changed
        one refuses before any query as Knight's own fault (PinnedFileError) and never reaches the request worker,
        where it would read as one resolver's failure.
        """
        pinned(trust.CA_BUNDLE)
        # The resolvers Knight ships, read once here beside the bundle's pin, so a changed resolvers.toml refuses as
        # Knight's own fault before any request; a query to one of them goes through doh.https_resolver (TLS 1.3).
        chosen = frozenset(shipped_resolvers())
        if self._anchors is not None:
            anchors = self._anchors
        else:
            # Pinned: a same-user process that swapped the KSK digest would choose which zone keys read as validated.
            anchors = doh.load_anchors(data_dir() / "root-anchors.xml", now, data=pinned("root-anchors.xml"))
        out = {}
        for url in self._resolver_list():
            out[url] = doh.Validator(self._asker(url, lookups, before, url in chosen), anchors, now.timestamp(), follow_aliases=follow_aliases)
        return out

    def _asker(self, url: str, lookups: list[dict[str, Any]], before: Callable[[], None] | None = None,
               shipped: bool = False) -> Callable[[dns.name.Name, dns.rdatatype.RdataType], Any]:
        def asker(name: dns.name.Name, rdtype: dns.rdatatype.RdataType) -> Any:
            if before is not None:
                # A stop or the budget raises here, before the request leaves, so what was sent is all that is recorded.
                before()
            # In a lookup an alias hop and every name above it that the caller did not ask about is the zone's choice,
            # so the record names it by its length and SHA-256 (doh._shown); a name Knight asked about stays as text.
            entry = {"via": url, "name": doh._shown(name), "type": dns.rdatatype.to_text(rdtype)}
            try:
                fetch = self._fetch if self._fetch is not None else doh.https_resolver if shipped else doh.https
                msg = doh.ask(fetch, url, name, rdtype)
            except doh.DnsError as exc:
                lookups.append({**entry, "result": f"error: {exc}"})
                raise
            lookups.append({**entry, "result": dns.rcode.to_text(msg.rcode())})
            return msg

        return asker

    def _owner_record(self, scope: dict[str, Any], token: str, domains: list[str], now: datetime, validators: dict[str, doh.Validator], where: str) -> tuple[str, str, doh.Answer, str | None]:
        """(domain, record name, answer, expiry) for the first of `domains` whose owner's record answers, most specific first.

        A record there that does not match this scope refuses, and so does finding none, named with `where`.
        """
        expect = summary_sha256(scope)
        tried = []
        # The first name some resolver could not be asked about: a refusal still stands, a pass waits for it.
        unknown: ProofUnknown | None = None
        for domain in domains:
            name = record_name(token, domain)
            tried.append(name)
            try:
                answer = self._agreeing_txt(name, validators)
            except ProofUnknown as exc:
                if exc.answer is None:
                    raise
                unknown, answer = unknown or exc, exc.answer
            if not answer.found:
                continue
            expires, why = match_record(answer.strings, expect, now)
            if why:
                raise AuthorizationError(f"the record at {name} does not authorize this scope: {why}")
            if unknown is not None:
                raise unknown
            return domain, name, answer, expires
        raise AuthorizationError(f"no owner's record {where}" + ", ".join(tried) + "; the owner publishes the record knight authorize record prints")

    def _dns(self, scope: dict[str, Any], entry: str, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, Any]:
        token = self._token(scope)
        validators = self._validators(now, lookups)
        domain, name, answer, expires = self._owner_record(scope, token, candidates(entry), now, validators, "at ")
        result = {"verified": True, "method": "dns", "name": name, "resolvers": self._resolver_list(), "dnssec": answer.dnssec,
                  "strength": _record_strength(answer, "validated"), "expires": expires}
        result["cosignature"] = self._cosignature(scope, token, domain, now, lookups, validators)
        return result

    def _reverse_zone(self, scope: dict[str, Any], entry: str, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, Any]:
        """The owner's record in the reverse DNS zone of a public address or range (decision 0014, OQ2).

        Read as the forward record is: every resolver must agree, DNSSEC validated from the root where the zone is
        signed and recorded unsigned where it is not, and an alias on the way refuses (doh.Validator.txt), so an RFC
        2317 classless delegation never proves anything. The proof is bound to the address: whoever holds the reverse
        zone holds every address in it, whichever host a call names.
        """
        names = reverse_names(entry)
        if not names:
            widest = REVERSE_PARENT[ipaddress.ip_network(_canonical(entry), strict=False).version]
            raise AuthorizationError(f"{entry} is wider than /{widest}, the widest range one reverse DNS zone record proves; list the client's blocks one by one")
        token = self._token(scope)
        validators = self._validators(now, lookups)
        _, name, answer, expires = self._owner_record(scope, token, names, now, validators, "in the reverse DNS zone at ")
        # Tied to the address only where the zone is validated without SHA-1; an unsigned reverse zone is as weak as
        # an unsigned forward one (decision 0030).
        return {"verified": True, "method": "reverse_zone", "bound": "address", "name": name, "resolvers": self._resolver_list(), "dnssec": answer.dnssec,
                "strength": _record_strength(answer, "address_bound"), "expires": expires}

    def _address_reverse(self, scope: dict[str, Any], entry: str, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, Any]:
        return self._reverse_zone(scope, entry.removeprefix(ADDRESS_KEY), now, lookups)

    def _record_or_file(self, scope: dict[str, Any], entry: str, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, Any]:
        """A host listed under well_known: its owner's DNS record when one holds, else the file on the host.

        Listing a host there makes its file count, and Knight dials the address it resolves to for the file served from
        it (_public_address); it never caps the name's proof at the file's strength, so a record in a validated zone
        still opens every class. When no record holds, the file decides, unknown included, and its refusal names both.
        When the resolvers could not be asked, the record may still hold, so the proof is unknown and the file is not
        fetched: a weaker or refused file never stands in for it, and a proof that held keeps its last holding answer
        until decision 0014's bound.
        """
        try:
            return self._dns(scope, entry, now, lookups)
        except (PinnedFileError, ProofUnknown):
            raise
        except (AuthorizationError, doh.DnsError) as exc:
            record = str(exc)
        try:
            return self._well_known_file(scope, entry, now, lookups)
        except ProofUnknown as exc:
            raise ProofUnknown(f"{exc}. {RECORD_CHECKED}{record}") from exc
        except DecoyAnswer as exc:
            # A decoy answer stays one, so the call still stops its lane on it.
            raise DecoyAnswer(f"{exc}. {RECORD_CHECKED}{record}") from exc
        except AuthorizationError as exc:
            raise AuthorizationError(f"{exc}. {RECORD_CHECKED}{record}") from exc

    def _well_known_file(self, scope: dict[str, Any], entry: str, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, Any]:
        host = _canonical(entry)
        url = f"https://{host}{WELL_KNOWN_PATH}"
        address = self.screened_address(scope, host)
        expires = self._owner_file(scope, url, lambda: self._fetcher_at()(address, host, WELL_KNOWN_PATH, {"accept": "text/plain"}), now, lookups,
                                   {"address": address})
        # One vantage point and no DNSSEC: weaker than the DNS record, and the record says so.
        return {"verified": True, "method": "well_known", "name": url, "resolvers": [], "dnssec": "not_applicable", "strength": "well_known", "expires": expires}

    def screened_address(self, scope: dict[str, Any], name: str) -> str:
        """The address Knight dials for a file of the host's own (the owner's file under well_known, its security.txt):
        the one its resolvers agree on for the name, with every answer of both families and every alias held to the
        screen a call's target meets (screen), this machine's own networks among them, so a name that points at an
        address the scope excludes or flags as a decoy, or at one on the never-connect list, is never dialled.
        Before it the file was fetched by name through this machine's own lookup. A lookup that only
        Knight's side failed is unknown (ProofUnknown); any other refusal is the target's (AuthorizationError)."""
        found = self.target_address(name)
        why, decoy = screen(found, scope, lambda: host_networks())
        if why is None and found.address is None:
            why = found.reason or f"{name!r} has no address to screen"
        if why is not None:
            said = f"Knight fetches a file of {name} only from an address its resolvers agree on and the scope's lists allow: {why}"
            if decoy:
                # Never an early end at a decoy: the call still stops its lane on this proof.
                raise DecoyAnswer(said)
            if found.failure_class == failure.INFRA_TRANSIENT:
                raise ProofUnknown(said)
            raise AuthorizationError(said)
        return found.address

    def decoy_reason(self, scope: dict[str, Any], target: str) -> str | None:
        """Why the call stops its lane, as the run loop's screen stops one at a decoy: the owner's proof attach gave an entry
        `target` falls under was refused since the entry's name points at a flagged decoy (DecoyAnswer); or None."""
        proofs = (scope.get("authorization") or {}).get("domain_proofs") or {}
        for entry in self.entries_for(scope, target):
            proof = proofs.get(_canonical(entry))
            if isinstance(proof, dict) and proof.get("decoy") is True:
                return str(proof.get("reason"))
        return None

    def security_txt(self, scope: dict[str, Any], host: str, now: datetime) -> dict[str, Any]:
        """security_txt for a host the scope names, fetched from its screened address (screened_address), or not fetched."""
        name = _canonical(host)
        try:
            address = self.screened_address(scope, name)
        except AuthorizationError:
            # The host's own proof names the screen's reason; this entry keeps Knight's fixed words.
            return {"url": f"https://{name}{SECURITY_TXT_PATH}", "found": False, "reason": SECURITY_TXT_UNSCREENED}
        at = self._fetcher_at()
        return security_txt(lambda url, body, headers: at(address, name, SECURITY_TXT_PATH, headers), name, now)

    def _served(self, scope: dict[str, Any], entry: str, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, Any]:
        """The scope's file fetched from one address for one host listed under well_known (OQ2): bound to that host.

        Knight dials the address and names the host in TLS and the Host header, so the server at the address must
        hold a certificate valid for the host and serve the owner's record. It opens web calls that name the host on
        the port it was served on, 443.
        """
        address, _, host = entry.removeprefix(ADDRESS_KEY).partition(SERVED_SEPARATOR)
        if host not in {_canonical(h) for h in self._well_known(scope)}:
            raise AuthorizationError(f"{host} is not listed under authorization.well_known, so Knight fetches no file for it from {address}")
        url = f"https://{host}{WELL_KNOWN_PATH}"
        expires = self._owner_file(scope, f"{url} from {address}", lambda: self._fetcher_at()(address, host, WELL_KNOWN_PATH, {"accept": "text/plain"}),
                                   now, lookups, {"name": url, "address": address})
        # The port it was served on is the only one it opens: another port on a shared address is someone else's service.
        return {"verified": True, "method": "served", "bound": "host", "host": host, "port": doh.HTTPS_PORT, "name": f"{url} from {address}", "resolvers": [],
                "dnssec": "not_applicable", "strength": "address_bound", "expires": expires}

    def _owner_file(self, scope: dict[str, Any], shown: str, get: Callable[[], tuple[int, dict[str, str], bytes]], now: datetime,
                    lookups: list[dict[str, Any]], lookup: dict[str, Any]) -> str:
        """The expiry of the scope's record in the file `get` fetches, which refusals name as `shown`.

        A host or address that cannot be reached and a request deadline are unknown (ProofUnknown); any other failure,
        a status other than 200, a file over FILE_LIMIT or a record that does not match refuses.
        """
        lookup = {"via": "https", "name": shown, **lookup}
        # A changed bundle is Knight's own fault, never the owner's refusal, so it is refused before the request.
        pinned(trust.CA_BUNDLE)
        try:
            status, _, body = get()
        except doh.DnsError as exc:
            lookups.append({**lookup, "result": f"error: {exc}"})
            if isinstance(exc, doh.DnsTransportError):
                raise ProofUnknown(str(exc)) from exc
            raise AuthorizationError(str(exc)) from exc
        lookups.append({**lookup, "result": f"HTTP {status}"})
        if status != 200:
            raise AuthorizationError(f"{shown} answered HTTP {status}")
        if len(body) > FILE_LIMIT:
            raise AuthorizationError(f"{shown} is larger than {FILE_LIMIT} bytes")
        expires, why = match_record(body.decode("utf-8", "replace").splitlines(), summary_sha256(scope), now)
        if why:
            raise AuthorizationError(f"{shown} does not authorize this scope: {why}")
        return expires

    def _attested(self, scope: dict[str, Any], entry: str, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, Any]:
        """A scope entry that is an address or range: its reverse zone record when public, else the operator's attestation.

        A public entry is proven by its reverse zone record (OQ2). When that refuses, an attestation of the entry is
        still looked up over RDAP for supporting evidence, and the refusal names both; an RDAP outage then changes
        nothing, since the registry never decides. When Knight could not ask the resolvers, the proof is unknown.
        """
        net = ipaddress.ip_network(_canonical(entry), strict=False)
        refused = ""
        if not _attest_only(net) and not _translated(net):
            try:
                return self._reverse_zone(scope, entry, now, lookups)
            except (ProofUnknown, PinnedFileError):
                raise
            except (AuthorizationError, doh.DnsError) as exc:
                refused = str(exc)
        found = [a for a in (scope.get("authorization") or {}).get("attested") or [] if isinstance(a, dict) and isinstance(a.get("range"), str) and _canonical(a["range"]) == _canonical(entry)]
        if not found:
            if refused:
                raise AuthorizationError(refused)
            raise AuthorizationError(f"{entry} is an address with no DNS record to check; letter mode needs an attestation for it under authorization.attested")
        try:
            return self._attestation(entry, net, found[0], lookups, refused)
        except AuthorizationError as exc:
            if not refused:
                raise
            # A registry that cannot be reached is no reason to wait: the reverse zone, which decides, said no.
            raise AuthorizationError(f"{exc}. {REVERSE_CHECKED}{refused}", outside=exc.outside) from exc

    def _attestation(self, entry: str, net: ipaddress.IPv4Network | ipaddress.IPv6Network, att: dict[str, Any], lookups: list[dict[str, Any]], refused: str) -> dict[str, Any]:
        """The operator's attestation of `entry`: alone for an attest-only range, and supporting evidence for a public one."""
        widest = ATTEST_MIN_PREFIX_V4 if net.version == 4 else ATTEST_MIN_PREFIX_V6
        if net.prefixlen < widest:
            raise AuthorizationError(f"{entry} is wider than /{widest}, the widest range letter mode accepts for IPv{net.version}; attest the client's blocks one by one")
        if _translated(net):
            raise AuthorizationError(f"{entry} carries or translates other addresses (IPv4-mapped, 6to4, Teredo or NAT64); attest the range of the host behind it")
        base = {"verified": False, "method": "attested", "resolvers": [], "dnssec": "not_applicable", "attested_owner": att.get("owner"), "cloud_account": att.get("cloud_account")}
        if _attest_only(net):
            # No registry holds private, loopback, link-local or carrier shared addresses, so the attestation is all there is.
            return {**base, "attested": True, "strength": "attested_private", "registry": "none: a private, loopback, link-local or carrier shared range"}
        owner = rdap_owner(self._fetcher(), str(net.network_address), lookups)
        blocks = _blocks_shown(owner["blocks"])
        if not any(net.version == block.version and net.subnet_of(block) for block in owner["blocks"]):
            raise AuthorizationError(f"{entry} reaches outside the registry block RDAP gives for it ({', '.join(blocks) if isinstance(blocks, list) else blocks})",
                                     outside={"blocks": blocks} if isinstance(blocks, list) else None)
        # The network's name and its registrant's, never handles or contacts, which are boilerplate or someone else.
        names = [n for n in (owner.get("name"), *owner.get("entities", [])) if n]
        # The registry wrote these names, so they are compared here and named after this only by their length and
        # SHA-256, which is enough to show a mismatch; a reason quoting them reached the chain and both report tiers.
        # Past REGISTRANTS_SHOWN the registrant names are one line, here and in the supporting record.
        people = [e for e in owner.get("entities", []) if e]
        listed = _listed(([f"a network name of {_registry_text(owner['name'])}"] if owner.get("name") else [])
                         + ([f"a registrant name of {_registry_text(e)}" for e in people] if len(people) <= REGISTRANTS_SHOWN
                            else [_counted(people, "registrant names")]))
        if not owner_matches(str(att.get("owner", "")), names):
            # A site on a hosting platform shows here: the registry names the platform, never its customer.
            platform = "; if that is a platform the client's host runs on, testing it needs that platform's permission. Otherwise give" if names else "; give"
            raise AuthorizationError(f"the attestation for {entry} names {att.get('owner')!r}, but RDAP lists {listed or 'no owner'}{platform} the registered owner's whole name, or whole words of it beyond generic ones such as Inc or Net, at least {OWNER_MIN_LENGTH} characters")
        # The registry agrees with the operator, and that still proves nothing about a public range: anyone can name
        # a provider's block and its owner. It is kept as supporting evidence, each field the registry wrote as its hash;
        # the address needs its own proof.
        rdap = {"url": owner["url"], **{k: None if owner.get(k) is None else _registry_text(owner[k]) for k in ("handle", "name")},
                "entities": [_registry_text(e) for e in people] if len(people) <= REGISTRANTS_SHOWN else [_counted(people, "registrant names")]}
        supporting = {"name": owner["url"], "rdap": rdap, "registry_blocks": blocks}
        return {**base, "attested": False, "supporting": supporting,
                "reason": f"{entry} is a public range: RDAP lists {listed} as its owner, which supports the attestation and proves nothing alone; {PUBLIC_PROOF}, a record in its reverse DNS zone or the scope's record served from it"
                          + (f". {REVERSE_CHECKED}{refused}" if refused else "")}

    def _cosignature(self, scope: dict[str, Any], token: str, domain: str, now: datetime, lookups: list[dict[str, Any]], validators: dict[str, doh.Validator]) -> dict[str, Any]:
        """Verify the client's OpenSSH signature over the summary, if one sits next to the scope. Recorded, never required.

        Nothing here can fail the DNS proof it sits in: any error becomes a failed co-signature.
        """
        try:
            return self._cosign(scope, token, domain, validators)
        except Exception as exc:  # noqa: BLE001 - optional evidence must never turn a verified proof into a failure
            return {"status": "failed", "reason": f"the co-signature check raised {doh._failure(exc)}"}

    def _cosign(self, scope: dict[str, Any], token: str, domain: str, validators: dict[str, doh.Validator]) -> dict[str, Any]:
        if self.scope_path is None:
            return {"status": "absent"}
        sig = self.scope_path.with_name(self.scope_path.name + COSIGN_SUFFIX)
        if not sig.exists():
            return {"status": "absent"}
        name = key_name(token, domain)
        try:
            answer = self._agreeing_txt(name, validators)
        except AuthorizationError as exc:
            return {"status": "failed", "reason": str(exc)}
        if not answer.found:
            return {"status": "failed", "reason": f"no client key at {name}"}
        _, refused = cosign_keys(answer.strings)
        extra = {"refused_keys": refused} if refused else {}
        why = ssh_verify(answer.strings, sig, summary_bytes(scope))
        if why:
            return {"status": "failed", "key_name": name, "reason": why, **extra}
        return {"status": "verified", "key_name": name, "dnssec": answer.dnssec, **extra}


def cosign_keys(keys: list[str]) -> tuple[list[str], list[str]]:
    """The published client keys Knight will pass to ssh-keygen, and why each other one was refused.

    Each key is parsed first. Ed25519 (plain or security key) and ECDSA P-256 are accepted; RSA only with
    at least 2048 bits and the exponent 65537, the passkey verifier's floor, because OpenSSH itself accepts
    RSA down to 1024 bits. Only the key type and its base64 body go on; a comment after them is dropped.
    Past REFUSED_KEYS_SHOWN refused keys, one line gives their count, their length and one SHA-256.
    """
    usable, refused = [], []
    # The strings refused so far: each goes on as it is read and comes off once its key is taken.
    dropped: list[str] = []
    for text in keys:
        dropped.append(text.strip())
        m = re.match(r"(\S+) ([A-Za-z0-9+/=]+)(?=\s|$)", text.strip())
        if m is None:
            # The zone writes the record, so what does not parse is named by its hash, never quoted.
            refused.append(f"a string of {hashed(text.strip())} is not an OpenSSH public key")
            continue
        kind, line = m.group(1), m.group(0)
        if kind not in COSIGN_KEY_TYPES:
            refused.append(f"a key type of {hashed(kind)} is not accepted; use {', '.join(COSIGN_KEY_TYPES)}")
            continue
        try:
            key = serialization.load_ssh_public_key(line.encode("ascii"))
        except (ValueError, UnsupportedAlgorithm) as exc:
            # The parser's error is about the zone's bytes, so it is named by its type and hash (doh._failure).
            refused.append(f"the {kind} key does not parse: {doh._failure(exc)}")
            continue
        if isinstance(key, rsa.RSAPublicKey):
            if key.key_size < COSIGN_RSA_MIN_BITS:
                refused.append(f"the ssh-rsa key has {key.key_size} bits; at least {COSIGN_RSA_MIN_BITS} are required")
                continue
            e = key.public_numbers().e
            if e != 65537:
                # The zone picks the exponent, and digits can spell a text, so it is named by its length and hash too.
                digest = hashlib.sha256(e.to_bytes((e.bit_length() + 7) // 8, "big")).hexdigest()
                refused.append(f"the ssh-rsa key's exponent is {e.bit_length()} bits with SHA-256 {digest}; only 65537 is accepted")
                continue
        usable.append(line)
        dropped.pop()
    return usable, refused if len(refused) <= REFUSED_KEYS_SHOWN else [_counted(dropped, "refused keys")]


# What ssh-keygen says of a signature it refuses, in the words of its own source (OpenSSH sshsig.c and ssherr.c). The
# client wrote the signature file, and ssh-keygen quotes a part of it, line breaks and all, so only its first line is read,
# which always starts in its own words. A reason gives one of these when that line starts with it, and never the line.
COSIGN_SAID = (
    ("Signature verification failed: ", ("incorrect signature", "invalid format", "key type does not match")),
    ("Couldn't verify signature: ", ("namespace does not match", "hash algorithm mismatch", "invalid format", "unsupported RSA signature algorithm")),
    ("Couldn't parse signature: ", ("missing header", "missing footer")),
    ("sshsig_check_hashalg: ", ("unsupported hash algorithm",)),
)


# Where Knight looks for ssh-keygen, in this order: the system's own, then Homebrew's on Apple silicon and on Intel Macs.
# Its exit code alone says whether a client signed, so PATH is never searched: a program put earlier on PATH cannot answer.
SSH_KEYGEN_PATHS = ("/usr/bin/ssh-keygen", "/opt/homebrew/bin/ssh-keygen", "/usr/local/bin/ssh-keygen")
# All it gets of an environment: it reads a file the client wrote, and has no use for the operator's own.
SSH_KEYGEN_ENV = {"LC_ALL": "C", "PATH": os.defpath}


def ssh_keygen_path() -> str | None:
    """The first of SSH_KEYGEN_PATHS that is an executable regular file, or None."""
    return next((path for path in SSH_KEYGEN_PATHS if os.path.isfile(path) and os.access(path, os.X_OK)), None)


def ssh_keygen_missing() -> str:
    """Why no signature of a client can be checked when `ssh_keygen_path` finds nothing."""
    return f"ssh-keygen is not at any of {', '.join(SSH_KEYGEN_PATHS)}"


def ssh_verify(keys: list[str], sig: Path, message: bytes) -> str | None:
    """None if `ssh-keygen -Y verify` accepts the signature under one of the acceptable `keys`, or why it does not."""
    ssh_keygen = ssh_keygen_path()
    if ssh_keygen is None:
        return ssh_keygen_missing()
    usable, refused = cosign_keys(keys)
    if not usable:
        return "the client key record holds no acceptable OpenSSH public key" + (f": {'; '.join(refused)}" if refused else "")
    with tempfile.TemporaryDirectory() as tmp:
        allowed = Path(tmp) / "allowed_signers"
        allowed.write_text("".join(f'client namespaces="{COSIGN_NAMESPACE}" {k}\n' for k in usable), encoding="ascii")
        proc = subprocess.run(
            [ssh_keygen, "-Y", "verify", "-f", str(allowed), "-I", "client", "-n", COSIGN_NAMESPACE, "-s", str(sig)],
            input=message, capture_output=True, timeout=30, check=False, env=SSH_KEYGEN_ENV,
        )
    if proc.returncode == 0:
        return None
    first = proc.stderr.split(b"\n", 1)[0]
    said = next((words for start, known in COSIGN_SAID for words in known if first.startswith((start + words).encode("ascii"))),
                f"its exit status is {proc.returncode}, and Knight does not know its words")
    return f"ssh-keygen refused the signature: {said}"


# --- target names off the lab (decision 0023) ------------------------------------


class _Stopped(Exception):
    """A halt, a run stop or a lane stop came before a lookup request; never one resolver's failure."""


class _OverBudget(Exception):
    """A lookup reached RESOLVE_SECONDS before a request; never one resolver's failure."""


class Failed(str):
    """One resolver's failed answer, `error: <why>`, with `transport` true when Knight could not ask it."""

    transport: bool

    def __new__(cls, exc: doh.DnsError) -> Failed:
        out = super().__new__(cls, f"error: {exc}")
        out.transport = isinstance(exc, doh.DnsTransportError)
        return out


@dataclass
class Family:
    """What every resolver's answers say about one address family of a target name.

    `status` is picked, not_found, no_agreement, dnssec_disagree or carried from the agreement; never, own_network or
    needs_scope from the screen; or not_asked when a stop or the budget came before every resolver answered that
    type. `connected` is true only for the family the call connects over, once it has a pick; the other family is
    agreed, screened and recorded all the same.
    """

    agreed: list[str] = field(default_factory=list)  # in every resolver's answer, by value
    seen: list[str] = field(default_factory=list)    # in any resolver's answer, by value
    pick: str | None = None
    dnssec: str | None = None
    status: str = "not_asked"
    why: str | None = None
    connected: bool = False

    def shown(self) -> dict[str, Any]:
        """The family as the run record keeps it; every address any resolver returned is in the record's answers."""
        out: dict[str, Any] = {"agreed": self.agreed, "pick": self.pick, "dnssec": self.dnssec, "status": self.status, "connected": self.connected}
        if self.why is not None:
            out["why"] = self.why
        return out


@dataclass
class TargetAddress:
    """What looking up one target name off the lab came to.

    `address` is the one the call connects to, or None when the lookup refused and `reason` says why. `record` is
    the run record's `resolve` field less `network`; it is None exactly when no request left the harness. `family` is
    the family the call connects over, 4 or 6, and `address` is of that family. `embedded` holds the IPv4 addresses
    every AAAA answer carries, exactly or possibly, and `aliases` every CNAME target any resolver led to.
    `family_untested` marks a family 4 call on a name with only an IPv6 pick, which the run credential does not count. `failure_class` is `infra_transient` when only
    Knight's side failed: every resolver failure was transport, the lookup ran past its budget, or the screen could
    not read Knight's own networks; otherwise None, and the run decides the class. `answered` says every resolver answered both
    types, with no stop, budget or error ending the lookup: a refusal then is the agreement's, and the screen still
    reads every answer.
    """

    address: str | None
    reason: str | None
    record: dict[str, Any] | None
    family: int = 4
    families: dict[int, Family] = field(default_factory=dict)
    embedded: dict[str, list[str]] = field(default_factory=lambda: {"exact": [], "possible": []})
    aliases: list[str] = field(default_factory=list)
    family_untested: bool = False
    failure_class: str | None = None
    name: str = ""
    answered: bool = False


@dataclass(frozen=True)
class OwnNetwork:
    """One of Knight's own networks: a Docker network of its own (`docker`), any other network the call's daemon holds
    (`daemon`), one of this machine's addresses (`address`), or a prefix this machine is on (`prefix`). The first three
    refuse whatever the scope says; a scope target entry inside a prefix that covers the answer opens it, since that
    names the operator's network on purpose.
    """

    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    kind: str
    name: str = ""  # the Docker network's name


# What _name_kind says of a name whose top-level domain the bundled list leaves out; name_problem names the domain.
_UNLISTED_TLD = "ends in a top-level domain the bundled Public Suffix List does not list; update config/authorization/public_suffix_list.dat or test it by its address"


def name_problem(name: str) -> str | None:
    """Why `name` is never sent to a resolver, or None: names only this machine, the lab or no public zone answers, and
    text that is no host name. Raises AuthorizationError when the bundled suffix list cannot be read (suffixes)."""
    kind = _name_kind(name)
    if kind is None:
        return None
    if kind == _UNLISTED_TLD:
        tld = name.lower().rstrip(".").rsplit(".", 1)[1]
        return f"{name!r} ends in {tld!r}, a top-level domain the bundled Public Suffix List does not list; update config/authorization/public_suffix_list.dat or test it by its address"
    return f"{name!r} {kind}"


def _name_kind(name: str) -> str | None:
    """name_problem's reason with no word of `name` in it, for an alias a zone chose: the alias hop check."""
    low = name.lower().rstrip(".")
    if ":" in low or "%" in low:
        # Python reads any text after '%' as an IPv6 zone, so a CNAME target such as fe80::1%x.example.test would be an
        # address to every check that parses one and a name in a listed domain to the rest.
        return "is not a host name: it holds ':' or '%', which only an IPv6 address or its zone holds"
    if low == "localhost" or low.endswith(".localhost"):
        return "names this machine; off the lab the tool's loopback is the guard's own empty namespace, so there is nothing to test"
    for suffix in SPECIAL_USE:
        if low == suffix or low.endswith("." + suffix):
            if suffix == "lab.test":
                return "is a lab name; lab names resolve only on the lab network"
            return f"is a special-use name ({suffix}) that public DNS does not answer"
    if "." not in low:
        return "is a single-label name, which public DNS does not answer; test it by its address"
    tld = low.rsplit(".", 1)[1]
    psl = suffixes()
    # The bundled list carries onion and arpa, so SPECIAL_USE comes first and this rule adds only what the list leaves out.
    if tld not in OPEN_TLDS and tld not in psl.rules and tld not in psl.wildcards:
        return _UNLISTED_TLD
    return None


def agree(target: str, answers: dict[str, dict[str, doh.Addresses] | str], family: int) -> Family:
    """One family's verdict over every resolver's answers, checked in this order.

    A resolver with no answer of the family's type makes it not_asked. When every resolver says not found, it is
    not_found; when some found it and some did not, or no address is in every answer, no_agreement; when the DNSSEC
    verdicts differ, dnssec_disagree. Otherwise the pick is the lowest address in every answer, compared as numbers
    within the family, with the shared verdict; but an IPv6 family any of whose agreed addresses carries an IPv4
    address exactly is carried, with no pick, since Knight never connects to such an address as IPv6.
    """
    kind = FAMILY_TYPES[family]
    got: dict[str, doh.Addresses] = {}
    for url, a in answers.items():
        if isinstance(a, str) or kind not in a:
            return Family(status="not_asked", why=f"{url} gave no {kind} answer")
        got[url] = a[kind]
    seen = sorted({x for a in got.values() for x in a.addresses}, key=ipaddress.ip_address)
    if not got or not any(a.found for a in got.values()):
        return Family(seen=seen, status="not_found", why=f"{target!r} has no IPv{family} address ({kind} record) in public DNS")
    common = set.intersection(*(set(a.addresses) for a in got.values())) if all(a.found for a in got.values()) else set()
    if not common:
        said = "; ".join((f"{u} says {a.dnssec} {a.addresses}" if a.found else f"{u} says no address") for u, a in got.items())
        return Family(seen=seen, status="no_agreement", why=f"resolvers share no IPv{family} address for {target!r}: {said}; scope one address to test it")
    agreed = sorted(common, key=ipaddress.ip_address)
    if len({a.dnssec for a in got.values()}) != 1:
        said = "; ".join(f"{u} says {a.dnssec}" for u, a in got.items())
        return Family(agreed, seen, status="dnssec_disagree", why=f"resolvers disagree about whether {target!r} is signed: {said}")
    dnssec = next(iter(got.values())).dnssec
    for address in agreed:
        carried = addresses.embedded_ipv4(address).exact
        if carried:
            return Family(agreed, seen, None, dnssec, "carried", f"{address} carries the IPv4 address {carried[0]}, so Knight never connects to it as an IPv6 address")
    return Family(agreed, seen, agreed[0], dnssec, "picked")


def _families(target: str, answers: dict[str, dict[str, doh.Addresses] | str], urls: list[str]) -> dict[int, Family]:
    """Both families' verdicts; a family some resolver never answered reads not_asked."""
    return {family: agree(target, {u: answers.get(u, {}) for u in urls}, family) if urls else Family(status="not_asked") for family in FAMILY_TYPES}


def _embedded(answers: dict[str, dict[str, doh.Addresses] | str]) -> dict[str, list[str]]:
    """Every IPv4 address any resolver's AAAA answer carries, exactly or possibly."""
    exact: set[str] = set()
    possible: set[str] = set()
    for a in answers.values():
        if isinstance(a, dict) and "AAAA" in a:
            for address in a["AAAA"].addresses:
                carried = addresses.embedded_ipv4(address)
                exact.update(carried.exact)
                possible.update(carried.possible)
    return {"exact": sorted(exact, key=ipaddress.ip_address), "possible": sorted(possible - exact, key=ipaddress.ip_address)}


def _aliases(answers: dict[str, dict[str, doh.Addresses] | str]) -> list[str]:
    """Every CNAME target any resolver led to, in either type's chain."""
    return sorted({hop["name"].rstrip(".") for a in answers.values() if isinstance(a, dict) for got in a.values() for hop in got.chain[1:]})


def _answer_shown(answer: dict[str, doh.Addresses] | str) -> dict[str, Any]:
    if isinstance(answer, str):
        return {"error": answer.removeprefix("error: ")}
    return {kind: {"found": a.found, "addresses": a.addresses, "dnssec": a.dnssec, "chain": _chain_shown(a.chain)} for kind, a in answer.items()}


def _chain_shown(chain: list[dict[str, str]]) -> list[dict[str, str]]:
    """A lookup's chain as the record keeps it: the asked name as Knight spelled it, then each alias the zone chose by
    the length and SHA-256 of its canonical wire form (doh._named), never its text. The screen reads the chain itself."""
    return [hop if i == 0 else {**hop, "name": doh._named(dns.name.from_text(hop["name"]))} for i, hop in enumerate(chain)]


def _pick(target: str, found: TargetAddress) -> str | None:
    """Set the address the call connects to from the agreed families, or say why there is none.

    A family 6 call connects to its IPv6 pick, and with none the reason names what the IPv6 family read; the IPv4
    family is recorded either way. A family 4 call connects to its IPv4 pick.
    """
    four, six = found.families[4], found.families[6]
    if found.family == 6:
        if six.pick is None:
            return f"{target!r} has no IPv6 address to connect to; its IPv6 family reads {six.status}: {six.why}"
        six.connected = True
        found.address = six.pick
        return None
    if six.status == "picked":
        six.why = UNTESTED_V6
    if four.pick is not None:
        four.connected = True
        found.address = four.pick
        return None
    if four.status != "not_found":
        return four.why
    if six.status == "not_found":
        return f"{target!r} has no address (A or AAAA record) in public DNS; a name only a private resolver knows is tested by its address"
    if six.pick is not None:
        found.family_untested = True
        return f"{target!r} has only IPv6 addresses (AAAA) in public DNS ({six.pick}); {UNTESTED_V6}, so its IPv6 family is recorded untested; name address family 6 to test it"
    return f"{target!r} has no IPv4 address (A record) in public DNS, and its IPv6 family reads {six.status}: {six.why}"


def screen(found: TargetAddress, scope: dict[str, Any], own: Callable[[], list[OwnNetwork]]) -> tuple[str | None, bool]:
    """(why the call is refused, whether its lane stops), or (None, False).

    Run before the claim; it only takes calls away. A lookup that a stop, the budget or a resolver error ended keeps its
    own reason, since its answers are partial. A lookup every resolver answered is screened whether or not the call's
    family has a pick: without one, the steps that refuse in either family still refuse, the other family is still
    recorded, and otherwise the agreement's reason stands. A refusal of the screen's own is the target's doing, so it
    clears `family_untested` and the run credential counts it. In this order, over both families:

    1. Decoys. Every address any resolver returned and every IPv4 address an AAAA answer carries exactly is matched
       against `flagged_decoys` (with `resolved`) the way the gate matches (plan._matches), and every alias by its
       spelling, as the gate matches a name. An IPv4 address an AAAA answer only may carry is matched against single
       addresses alone, since read against a range a guessed position would refuse by chance. A match stops the lane.
    2. Exclusions, matched the same way.
    3. Addresses no target off the lab can be (mac_ranges.never_kind): an agreed one refuses in the call's family and is
       recorded as `never` in the other, and an IPv4 address an AAAA answer carries exactly refuses.
    4. Knight's own networks (`own`, normally own_networks): an agreed address equal to one of this machine's own
       refuses in either family; one inside a Knight Docker network, or inside a prefix this machine is on with no
       scope target entry inside the prefix covering it, refuses in the call's family and is recorded as
       `own_network` in the other. Networks that cannot be read refuse the call as `infra_transient`.
    5. Private and special-use answers: an agreed address in a row of the gate's special_ranges needs a scope target
       entry that lies inside that row and covers it; refused in the call's family, recorded as `needs_scope` in the
       other.
    """
    name = found.name
    if found.address is None and not found.answered:
        return found.reason or f"{name!r} has no address to screen", False

    def refused(why: str, stop: bool = False) -> tuple[str, bool]:
        # The screen's own refusal, never the untested one of a name with only an IPv6 pick, which goes uncounted.
        found.family_untested = False
        found.failure_class = None
        return why, stop

    call, other = found.family, 6 if found.family == 4 else 4
    families = {f: found.families.get(f) or Family() for f in (call, other)}
    seen = families[call].seen + families[other].seen
    sixes = families[6].seen
    resolved = scope.get("resolved") if isinstance(scope.get("resolved"), dict) else {}
    for key, stop, tail in TRIPWIRES:
        hit = _tripwire(seen, sixes, found.aliases, _entries(scope, key), resolved)
        if hit:
            return refused(f"{name!r} resolves to or through {hit}, {tail}", stop)
    # With no pick in the call's family nothing there is connected to, and the agreement's reason refuses the call.
    connecting = families[call].agreed if found.address is not None else []
    for address in connecting:
        kind = mac_ranges.never_kind(address)
        if kind:
            _mark(found, call, "never", f"{address} is {kind}, which no target off the lab can be")
            return refused(f"{name!r} resolves to {address}, {kind}, which no target off the lab can be; Knight does not connect to it")
    for aaaa in sixes:
        for v4 in addresses.embedded_ipv4(aaaa).exact:
            kind = mac_ranges.never_kind(v4)
            if kind:
                return refused(f"{name!r} resolves to {aaaa}, which carries {v4}, {kind}, which no target off the lab can be; Knight does not connect to it")
    for address in families[other].agreed:
        kind = mac_ranges.never_kind(address)
        if kind:
            _mark(found, other, "never", f"{address} is {kind}, which no target off the lab can be")
    agreed = [(call, a) for a in connecting] + [(other, a) for a in families[other].agreed]
    if not agreed:
        # No agreed address in either family, so there are no networks to ask about.
        return found.reason, False
    scoped = _scope_networks(scope)
    try:
        nets = own()
    except (AuthorizationError, daemons.DaemonError) as exc:
        # Knight's own errors name what this machine or Docker said.
        own_error: str | None = str(exc)
    except Exception as exc:  # noqa: BLE001 - fail closed: without them an answer inside the operator's network reads as public
        # Any other is named by its type and hash.
        own_error = f"reading them raised {doh._failure(exc)}"
    else:
        own_error = None
    if own_error is not None:
        why, _ = refused(f"cannot check {name!r} against Knight's own networks: {own_error}")
        # Docker and this machine failed to answer, which no target steers, so the run credential never counts it.
        found.failure_class = failure.INFRA_TRANSIENT
        return why, False
    for f, address in agreed:
        net = _inside_own(ipaddress.ip_address(address), nets, scoped)
        if net is None:
            continue
        where = _where(net)
        _mark(found, f, "own_network", f"{address} is {where}")
        if net.kind == "address" or f == call:
            tail = "add an IP address or range inside it to the scope's targets to test it" if net.kind == "prefix" else "Knight does not connect to it"
            return refused(f"{name!r} resolves to {address}, {where}; {tail}")
    for f, address in agreed:
        ip = ipaddress.ip_address(address)
        row = addresses.special_row(ip)
        if row is None or any(s.version == row.version and s.subnet_of(row) and ip in s for s in scoped):
            continue
        why = f"{address} is a private or special-use address in {row}, and no IP address or range inside it under the scope's targets covers it"
        _mark(found, f, "needs_scope", why)
        if f == call:
            return refused(f"{name!r} resolves to {address}, a private or special-use address in {row}, and no IP address or range inside it under the scope's targets covers it; add one to the targets to test it")
    # None for a call with an address; otherwise the agreement's reason.
    return found.reason, False


def carried_tripwire(address: str, scope: dict[str, Any]) -> tuple[str | None, bool]:
    """(why, whether the lane stops) when an IPv6 address given as a target carries, or may carry, an IPv4 address the
    scope flags as a decoy or excludes; (None, False) otherwise.

    The gate folds only the IPv6 forms it lists, so an IPv4 address carried another way (ISATAP, a NAT64 prefix of a
    network's own) meets the scope here, matched as the screen matches an AAAA answer, before the claim.
    """
    resolved = scope.get("resolved") if isinstance(scope.get("resolved"), dict) else {}
    for key, stop, tail in TRIPWIRES:
        hit = _tripwire([], [address], [], _entries(scope, key), resolved)
        if hit:
            return f"{address!r} reaches {hit}, {tail}", stop
    return None, False


def _mark(found: TargetAddress, family: int, status: str, why: str) -> None:
    """Record a screen verdict on a family the agreement picked from; the first verdict stands."""
    fam = found.families.get(family)
    if fam is None or fam.status != "picked":
        return
    fam.status, fam.why, fam.connected = status, why, False
    if found.record is not None:
        found.record["families"][str(family)] = fam.shown()


def _where(net: OwnNetwork) -> str:
    if net.kind == "address":
        return "an address of this machine"
    if net.kind == "docker":
        return f"inside Knight's own {net.name} network"
    if net.kind == "daemon":
        return f"inside {net.network}, a network of the Docker daemon the call runs on, whose gateway is the Docker host itself"
    return f"inside {net.network}, a network this machine is on"


def _entries(scope: dict[str, Any], key: str) -> list[str]:
    found = scope.get(key)
    return [e for e in found if isinstance(e, str) and e.isascii()] if isinstance(found, list) else []


def _held_back(scope: dict[str, Any], ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str | None:
    """Why Knight does not dial a public address for its served file, matched as the screen matches, or None."""
    resolved = scope.get("resolved") if isinstance(scope.get("resolved"), dict) else {}
    sixes = [str(ip)] if ip.version == 6 else []
    for key, why in (("flagged_decoys", "flags it as a decoy"), ("excluded", "excludes it")):
        if _tripwire([str(ip)], sixes, [], _entries(scope, key), resolved):
            return f"The scope {why}, so Knight does not dial it for the served file"
    return None


def _tripwire(seen: list[str], sixes: list[str], aliases: list[str], entries: list[str], resolved: dict[str, Any]) -> str | None:
    """The first answer, carried IPv4 address or alias a scope entry names, as a refusal shows it, or None."""
    from knight import plan  # plan imports run, which imports this module

    for x in seen:
        if plan._matches(addresses.canonical(x), entries, resolved):
            return x
    spelled = {plan._gate_canonical(e) for e in entries}
    for alias in aliases:
        # An alias is a name, so it matches an entry by spelling alone, as the gate matches a name. Read as an address,
        # one spelled like a zoned IPv6 address raised out of the screen, and against a range only an address can match.
        # It is named in the gate's spelling of the entry it equals, so the zone chooses none of its letters' case.
        spelling = alias.lower().rstrip(".")
        if spelling in spelled:
            return spelling
    for aaaa in sixes:
        carried = addresses.embedded_ipv4(aaaa)
        for v4 in carried.exact:
            if plan._matches(v4, entries, resolved):
                return f"{v4} (carried in {aaaa})"
        for v4 in carried.possible:
            if _names_one(ipaddress.ip_address(v4), entries, resolved):
                return f"{v4} (which {aaaa} may carry)"
    return None


def _names_one(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, entries: list[str], resolved: dict[str, Any]) -> bool:
    """Whether an entry, or an address the scope records for an entry, names exactly this one address."""
    from knight import plan

    singles = list(entries)
    for recorded, addrs in resolved.items():
        if isinstance(recorded, str) and isinstance(addrs, list) and any(plan._gate_canonical(recorded) == plan._gate_canonical(e) for e in entries):
            singles += [a for a in addrs if isinstance(a, str) and a.isascii()]
    return any(_single(e) == ip for e in singles)


def _single(entry: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The one address an entry names: an IP address or a range of one address; None for anything else."""
    from knight import plan

    text = _canonical(entry)
    try:
        if "/" in text:
            net = plan._network(text)
            return net.network_address if net is not None and net.num_addresses == 1 else None
        return ipaddress.ip_address(addresses.canonical(text))
    except (ValueError, addresses.AddressError):
        return None


def _scope_networks(scope: dict[str, Any]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The IP addresses and ranges under the scope's targets, an IPv4-mapped range read as IPv4 as the gate reads it."""
    from knight import plan

    out = []
    for entry in _entries(scope, "targets"):
        text = _canonical(entry)
        try:
            net = plan._network(text) if "/" in text else ipaddress.ip_network(addresses.canonical(text))
        except (ValueError, addresses.AddressError):
            continue
        if net is not None:
            out.append(net)
    return out


def _inside_own(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, nets: list[OwnNetwork], scoped: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> OwnNetwork | None:
    """The own network an answer sits in that refuses it, this machine's own address first; None when none does."""
    holding = [n for n in nets if n.network.version == ip.version and ip in n.network]
    for kind in ("address", "docker", "daemon"):
        for n in holding:
            if n.kind == kind:
                return n
    for n in holding:
        if n.kind == "prefix" and not any(s.version == ip.version and s.subnet_of(n.network) and ip in s for s in scoped):
            return n
    return None


def own_networks(daemon: daemons.Daemon) -> list[OwnNetwork]:
    """Knight's own networks for a call on `daemon`: the subnets of knight-egress and knight-lab there, then every other
    subnet of every network that daemon names (`daemon`), then this machine's own addresses and the prefixes it is on
    (host_networks). Nothing for knight-re, which carries no egress. knight-egress is made to exist before it is read,
    since Docker picks its subnet only when it is created.

    The daemon's other networks are read too: on a Mac the lanes daemon is a Linux
    VM, whose docker0 and other bridges no interface of the Mac shows, and a packet from knight-egress to another
    bridge's gateway reaches the VM's own services and every port a container there publishes. A macvlan or ipvlan
    network is left out (container.SHARED_DRIVERS): its subnet is the client's real network, which the scope judges.

    Raises daemons.DaemonError when the daemon cannot name its networks, names more than container.MAX_NETWORKS, or did
    not create knight-egress, and AuthorizationError when this machine's addresses cannot be read; the screen refuses
    the call on either.
    """
    if daemon.on_knight_re:
        return []
    box = container.backend(daemon)
    found = [OwnNetwork(n, "docker", guard.EGRESS_NETWORK) for n in box.egress_subnets()]
    found += [OwnNetwork(n, "docker", lab.NETWORK) for n in box.lab_subnets()]
    for net in box.daemon_networks():
        if not any(n.network == net for n in found):
            found.append(OwnNetwork(net, "daemon"))
    return found + host_networks()


def host_networks() -> list[OwnNetwork]:
    """This machine's own addresses and the prefixes it is on, read from its interfaces with no packet sent.

    On macOS from ifconfig and `netstat -rn -f inet6`, on Linux from `ip -o addr show scope global` and
    `ip -6 route show proto kernel`. Loopback and link-local addresses are left to the never-reach lists, which refuse
    them already. Each IPv6 prefix from /57 to /64 is widened to its /56: a router hands out sibling /64s from one
    delegated prefix, and Docker NATs container IPv6 through the host by default, so a target learns that prefix from
    Knight's own source address.
    """
    system = platform.system()
    if system == "Darwin":
        found = _ifconfig(_local("ifconfig")) + _netstat_prefixes(_local("netstat", "-rn", "-f", "inet6"))
    elif system == "Linux":
        found = _ip_addresses(_local("ip", "-o", "addr", "show", "scope", "global")) + _ip_prefixes(_local("ip", "-6", "route", "show", "proto", "kernel"))
    else:
        raise AuthorizationError(f"cannot read this machine's own addresses on {system}; Knight reads them on macOS and Linux")
    out: list[OwnNetwork] = []
    for item in found:
        if item.kind == "prefix" and item.network.version == 6 and 56 < item.network.prefixlen <= 64:
            item = OwnNetwork(item.network.supernet(new_prefix=56), "prefix")
        if item not in out:
            out.append(item)
    return out


def host_ipv6_route() -> str | None:
    """The interface this machine's IPv6 default route leaves by, or None when it has none, read with no packet sent.

    On macOS from `route -n get -inet6 default`, which exits 1 with "not in table" when there is no such route, and on
    Linux from `ip -6 route show default`, where every line that starts with `default` is a route, and a line that
    starts with a type that sends nothing (`unreachable`, `blackhole`, `prohibit` or `throw`) is none. The
    interface is the route line's `dev`, or the first `nexthop ... dev` on the indented lines under a multipath route;
    a route held by a nexthop object that names no device reads as `nhid N`, and one that names neither as `default`.
    Raises AuthorizationError when the routing table cannot be read, so the path judge refuses rather than reading a
    failed read as an answer.
    """
    system = platform.system()
    if system == "Darwin":
        try:
            shown = _local("route", "-n", "get", "-inet6", "default")
        except AuthorizationError as exc:
            if str(exc).endswith("not in table"):
                return None
            raise
        found = re.search(r"^\s*interface: (\S+)\s*$", shown, re.M)
        return found.group(1) if found else None
    if system == "Linux":
        lines = _local("ip", "-6", "route", "show", "default").splitlines()
        for at, line in enumerate(lines):
            if not re.match(r"default(\s|$)", line):
                continue
            found = re.search(r"\bdev (\S+)", line)
            if found:
                return found.group(1)
            for nexthop in itertools.takewhile(lambda follow: follow[:1].isspace(), lines[at + 1:]):
                found = re.match(r"\s+nexthop\b.*\bdev (\S+)", nexthop)
                if found:
                    return found.group(1)
            held = re.search(r"\bnhid (\d+)", line)
            return f"nhid {held.group(1)}" if held else "default"
        return None
    raise AuthorizationError(f"cannot read this machine's IPv6 default route on {system}; Knight reads it on macOS and Linux")


def _local(*argv: str) -> str:
    """What one of this machine's read-only interface commands prints; AuthorizationError when it cannot be read."""
    shown = " ".join(argv)
    path = shutil.which(argv[0], path=HOST_PATH)
    if path is None:
        raise AuthorizationError(f"cannot read this machine's own addresses: {argv[0]} is not in {HOST_PATH}")
    try:
        proc = subprocess.run([path, *argv[1:]], capture_output=True, encoding="utf-8", errors="replace", timeout=HOST_SECONDS, check=False, env={"PATH": HOST_PATH, "LC_ALL": "C"})
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise AuthorizationError(f"cannot read this machine's own addresses: {shown}: {exc}") from exc
    if proc.returncode != 0:
        raise AuthorizationError(f"cannot read this machine's own addresses: {shown} exited with {proc.returncode}: {proc.stderr.strip()[:200]}")
    return proc.stdout


IFCONFIG_V4 = re.compile(r"^\s*inet (\d+\.\d+\.\d+\.\d+)(?: --> \S+)? netmask 0x([0-9a-fA-F]{8})\b", re.M)
IFCONFIG_V6 = re.compile(r"^\s*inet6 ([0-9a-fA-F:.]+)(?:%\S+)? prefixlen (\d+)\b", re.M)
IP_ADDRESS = re.compile(r"\binet6? ([0-9a-fA-F:.]+)(?:/(\d+))?")


def _interface(address: str, prefix: str | None) -> list[OwnNetwork]:
    """An interface address as one of this machine's own, and the prefix it sits on when that holds more than itself."""
    try:
        iface = ipaddress.ip_interface(address if prefix is None else f"{address}/{prefix}")
    except ValueError:
        return []
    if iface.ip.is_loopback or iface.ip.is_link_local:
        return []
    out = [OwnNetwork(ipaddress.ip_network(iface.ip), "address")]
    if iface.network.num_addresses > 1:
        out.append(OwnNetwork(iface.network, "prefix"))
    return out


def _prefix(text: str) -> list[OwnNetwork]:
    """An on-link prefix, its zone left out; nothing for a loopback, link-local or multicast one."""
    address, _, length = text.partition("/")
    try:
        net = ipaddress.ip_network(f"{address.split('%')[0]}/{length}", strict=False)
    except ValueError:
        return []
    return [] if net.is_loopback or net.is_link_local or net.is_multicast else [OwnNetwork(net, "prefix")]


def _ifconfig(text: str) -> list[OwnNetwork]:
    out = []
    for m in IFCONFIG_V4.finditer(text):
        out += _interface(m.group(1), str(ipaddress.IPv4Address(int(m.group(2), 16))))
    for m in IFCONFIG_V6.finditer(text):
        out += _interface(m.group(1), m.group(2))
    return out


def _netstat_prefixes(text: str) -> list[OwnNetwork]:
    # On-link routes name an interface as their gateway (link#6); every other line is a host route or a gateway.
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and "/" in parts[0] and parts[1].startswith("link#"):
            out += _prefix(parts[0])
    return out


def _ip_addresses(text: str) -> list[OwnNetwork]:
    out = []
    for m in IP_ADDRESS.finditer(text):
        out += _interface(m.group(1), m.group(2))
    return out


def _ip_prefixes(text: str) -> list[OwnNetwork]:
    out = []
    for line in text.splitlines():
        first = line.split(maxsplit=1)[0] if line.strip() else ""
        if "/" in first:
            out += _prefix(first)
    return out


# --- RDAP and security.txt ------------------------------------------------------


def _attest_only(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return any(net.version == block.version and net.subnet_of(block) for block in ATTEST_ONLY)


def _translated(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    # TRANSLATED holds ::/96, which overlaps `::` and `::1`; the gate's own carve-out (::/127) keeps a loopback
    # attestation and address readable, since neither carries another address.
    return net.version == 6 and not net.subnet_of(addresses.CARVE_OUT) and any(net.overlaps(block) for block in TRANSLATED)


def _words(text: str) -> list[str]:
    return re.findall(r"[^\W_]+", text.casefold())


def owner_matches(owner: str, names: list[str]) -> bool:
    """The attested owner's words, once generic words are set aside, appear as a run in a registry name's words.

    `names` are the network's name and its registrant's. Generic words such as Inc, LLC, Net or Hosting
    never match on their own, and the owner must name at least three characters of something else.
    """
    wanted = _words(owner)
    meaningful = [w for w in wanted if w not in OWNER_STOPWORDS]
    if len("".join(meaningful)) < OWNER_MIN_LENGTH:
        return False
    for name in names:
        # The whole name matches this way too: its kept words are the owner's.
        kept = [w for w in _words(name) if w not in OWNER_STOPWORDS]
        if any(kept[i : i + len(meaningful)] == meaningful for i in range(len(kept) - len(meaningful) + 1)):
            return True
    return False


def _blocks(doc: dict[str, Any]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The address blocks an RDAP network object covers: its start and end addresses, and its cidr0 prefixes."""
    blocks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    try:
        start, end = ipaddress.ip_address(doc["startAddress"]), ipaddress.ip_address(doc["endAddress"])
        blocks += ipaddress.summarize_address_range(start, end)
    except (KeyError, TypeError, ValueError):
        pass
    for cidr in doc.get("cidr0_cidrs") or []:
        try:
            prefix = cidr.get("v4prefix") or cidr.get("v6prefix")
            net = ipaddress.ip_network(f"{prefix}/{int(cidr['length'])}")
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
        # ipaddress keeps an IPv6 zone id, any text after a %, and prints it back as it was written. No registry block
        # has one, so an entry that holds one is dropped, as one that does not parse is.
        if getattr(net.network_address, "scope_id", None) is None:
            blocks.append(net)
    return blocks


def _blocks_shown(blocks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> list[str] | str:
    """The registry's blocks in canonical form, sorted, each once; past REGISTRY_BLOCKS_SHOWN, their count and the
    SHA-256 of that list joined by ", ", which still tells one registry answer from another."""
    canonical = [str(b) for b in sorted(set(blocks), key=lambda b: (b.version, b))]
    if not canonical:
        return "no address range"
    if len(canonical) <= REGISTRY_BLOCKS_SHOWN:
        return canonical
    return f"{len(canonical)} address blocks with SHA-256 {hashlib.sha256(', '.join(canonical).encode('utf-8')).hexdigest()}"


def _rdap_base(address: str) -> str:
    ip = ipaddress.ip_address(address)
    bootstrap = json.loads(pinned(f"rdap-ipv{ip.version}.json"))
    best: tuple[int, str] | None = None
    for prefixes, urls in bootstrap["services"]:
        https_urls = [u for u in urls if u.startswith("https://")]
        for prefix in prefixes:
            net = ipaddress.ip_network(prefix)
            if https_urls and ip in net and (best is None or net.prefixlen > best[0]):
                best = (net.prefixlen, https_urls[0])
    if best is None:
        raise AuthorizationError(f"the bundled RDAP bootstrap lists no registry for {address}")
    return best[1] if best[1].endswith("/") else best[1] + "/"


def _registries() -> set[str]:
    bases = set()
    for version in (4, 6):
        for _, urls in json.loads(pinned(f"rdap-ipv{version}.json"))["services"]:
            bases.update(u if u.endswith("/") else u + "/" for u in urls if u.startswith("https://"))
    return bases


def _registry_text(value: Any) -> str:
    """A field a registry wrote, of any JSON shape, as the chain may name it: its length and SHA-256 (hashed), never the
    value. One that is not text says so, so the number 123 and the text "123" never read alike."""
    if isinstance(value, str):
        return hashed(value)
    return f"JSON that is not text, {hashed(json.dumps(value, ensure_ascii=False, sort_keys=True))}"


def _redirect_shown(location: str) -> str:
    """A registry's redirect as the chain may name it: the bundled registry base it starts with, and the hash of the rest.

    The base is Knight's own, from the pinned bootstrap; the registry wrote the rest, so it is never quoted.
    """
    base = max((b for b in _registries() if location.startswith(b)), key=len)
    return f"{base} with a path of {hashed(location[len(base):])}"


def _listed(items: list[str]) -> str:
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}" if items else ""


def rdap_owner(fetch: doh.Fetch, address: str, lookups: list[dict[str, Any]]) -> dict[str, Any]:
    """The registered owner of an address from its regional registry, following one redirect to another registry.

    The `url` it gives, and every lookup and refusal it writes, names a redirect only as `_redirect_shown` does. The
    handle and names are the registry's own text: the caller compares them and records them only as `_registry_text`.
    """
    url = f"{_rdap_base(address)}ip/{address}"
    shown = url
    for _ in range(2):
        try:
            status, headers, body = fetch(url, None, {"accept": "application/rdap+json"})
        except doh.DnsError as exc:
            # A fetch error names the address it asked, which after a redirect is the registry's.
            why = str(exc) if shown == url else f"the RDAP lookup at {shown} failed: {doh._failure(exc)}"
            lookups.append({"via": "https", "name": shown, "result": f"error: {why}"})
            if isinstance(exc, doh.DnsTransportError):
                # The registry could not be reached; an HTTP answer from it, an error status included, still refuses.
                raise ProofUnknown(why) from exc
            raise AuthorizationError(why) from exc
        lookups.append({"via": "https", "name": shown, "result": f"HTTP {status}"})
        location = headers.get("location", "")
        if status in (301, 302, 303, 307, 308) and any(location.startswith(b) for b in _registries()):
            url, shown = location, _redirect_shown(location)
            continue
        break
    if status != 200:
        raise AuthorizationError(f"RDAP lookup {shown} answered HTTP {status}")
    try:
        doc = json.loads(body)
    except ValueError as exc:
        raise AuthorizationError(f"RDAP lookup {shown} did not return JSON") from exc
    entities = []
    for ent in doc.get("entities") or []:
        if not isinstance(ent, dict) or "registrant" not in (ent.get("roles") or []):
            continue
        for item in (ent.get("vcardArray") or [None, []])[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn" and isinstance(item[3], str):
                entities.append(item[3])
    return {"url": shown, "handle": doc.get("handle"), "name": doc.get("name"), "entities": entities, "blocks": _blocks(doc)}


def _contacts_shown(contacts: list[str]) -> list[str]:
    """The host's contacts as the contact check records them: each by its length and SHA-256, and past CONTACTS_SHOWN
    one line with their count, their length and the SHA-256 of them all as a JSON list."""
    if len(contacts) <= CONTACTS_SHOWN:
        return [hashed(c) for c in contacts]
    return [_counted(contacts, "contacts")]


def security_txt(fetch: doh.Fetch, host: str, now: datetime) -> dict[str, Any]:
    """The host's /.well-known/security.txt (RFC 9116): its contacts and whether it is current. A missing file is recorded as a result.

    The host writes the contacts, the Expires value and the content type, and the result goes into the contact_check
    entry and to the terminal, so each is given by its length and SHA-256, never as text. The operator reads the file
    itself at the recorded URL, and can tell a value they read there from another by its hash.
    """
    url = f"https://{_canonical(host)}{SECURITY_TXT_PATH}"
    try:
        status, headers, body = fetch(url, None, {"accept": "text/plain"})
    except doh.DnsError as exc:
        return {"url": url, "found": False, "reason": str(exc)}
    if status != 200:
        return {"url": url, "found": False, "reason": f"HTTP {status}"}
    kind = headers.get("content-type", "")
    if not kind.split(";")[0].strip().lower() == "text/plain":
        served = f"a content type of {hashed(kind)}" if kind else "no content type"
        return {"url": url, "found": False, "reason": f"served as {served}; RFC 9116 requires text/plain"}
    contacts, expires = [], None
    for line in body.decode("utf-8", "surrogateescape").splitlines():
        field, _, value = line.partition(":")
        if field.strip().lower() == "contact" and value.strip():
            contacts.append(value.strip())
        elif field.strip().lower() == "expires" and value.strip():
            expires = value.strip()
    current = False
    if expires:
        try:
            when = datetime.fromisoformat(expires.replace("Z", "+00:00"))
            # RFC 9116 asks for a time zone; a date without one is invalid, never current.
            current = when.tzinfo is not None and when > now
        except ValueError:
            current = False
    return {"url": url, "found": True, "contacts": _contacts_shown(contacts), "expires": hashed(expires) if expires else None, "current": current}


def confirmation(scope: dict[str, Any]) -> str:
    """The message the operator sends through the owner's published contact. Knight never sends it."""
    window = scope.get("window") or {}
    targets = ", ".join(str(t) for t in scope.get("targets") or [])
    return (
        f"Please confirm that you authorized security testing of {targets} "
        f"from {window.get('start')} to {window.get('end')} under engagement {scope.get('engagement')}. "
        f"The authorization record we were given has reference {summary_sha256(scope)[:16]}. "
        "If you did not authorize this, reply and delete the record, and no testing will start."
    )

