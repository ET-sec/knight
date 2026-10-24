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
  Knight asks every resolver in `config/knight.toml` (at least two) over
  HTTPS, validates DNSSEC itself (doh.py), and every resolver must give the
  same answer.
- **A file on one host.** For a host listed under `authorization.well_known`,
  the same value at `https://<host>/.well-known/knight-authorization.txt`,
  over HTTPS with a valid certificate. It covers that host only.
- **An attestation, for an address.** An IP address or range has no DNS
  record to check. The scope must carry the operator's attestation naming
  the registered owner, Knight looks the range up over RDAP, and the
  attested range must sit inside the registry's block and name that owner.
  A result is marked `attested`, a statement by a person that the registry
  agrees with; `verified` stays for proofs Knight checks itself.

A name proves nothing about the address it points to, so in `letter` mode
every address a hostname resolves to must also sit in an attested range
(`authorization.address_proofs`), or the gate refuses the call.

The harness writes each result into the verified scope as
`authorization.domain_proofs.<entry>`, after discarding any value the file
held, and the gate refuses a `letter` mode target without one that holds.
`internal` mode records a proof when the scope carries a token and never
requires one. `self_owned` mode is unchanged.

Each run checks a target before its first call and keeps the answer for
`recheck_minutes` (five by default, set in knight.toml), or until the
record's own expiry if that comes first. The run credential of a
`knight run --calls` batch renews every minute and checks again any answer
that is due, so a record that disappears, stops matching or expires stops
the run within about recheck_minutes plus one minute; a single call is its
own run and always checks afresh. Every lookup goes into the audit chain.

The client may also co-sign the authorization summary with OpenSSH
(`ssh-keygen -Y sign -n knight-scope`) and publish the public key at
`_<token>._knight-key.<domain>`. Knight verifies and records the signature;
it is never required.

Acronyms: Domain Name System (DNS), DNS Security Extensions (DNSSEC),
Hypertext Transfer Protocol Secure (HTTPS), Registration Data Access
Protocol (RDAP), Secure Hash Algorithm 256 (SHA-256), Coordinated Universal
Time (UTC), Internet Protocol (IP), text record (TXT).
"""

from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import json
import re
import secrets
import shutil
import subprocess
import tempfile
import threading
import tomllib
import urllib.parse
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import dns.name
import dns.rcode
import dns.rdatatype

from knight import addresses, audit, doh
from knight.gate import repo_root

# How long a run reuses an owner's answer before asking again, unless knight.toml sets recheck_minutes.
# Five minutes matches the common 300 second TXT time to live: resolvers cache to it, so asking sooner learns nothing.
DEFAULT_RECHECK_MINUTES = 5
RECHECK_MINUTES_MIN = 1
RECHECK_MINUTES_MAX = 60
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
SUMMARY_FIELDS = ("engagement", "targets", "excluded", "flagged_decoys", "resolved", "window")
# The widest range an attestation may cover in letter mode, as a prefix length.
ATTEST_MIN_PREFIX_V4 = 16
ATTEST_MIN_PREFIX_V6 = 48
# The shortest owner name an attestation may give; it must match a whole name or whole words in the registry record.
OWNER_MIN_LENGTH = 3
# Words that say nothing about who owns a range; an attested owner must name more than these.
OWNER_STOPWORDS = frozenset(
    "inc llc ltd corp co company net network networks technologies services communications cloud hosting limited gmbh sa ag bv plc group holdings".split()
)
# The only ranges an attestation may cover on the operator's word alone: no registry holds their owners,
# and none of them is routed on the internet. 100.64.0.0/10 is carrier shared space (RFC 6598).
ATTEST_ONLY = tuple(
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "::1/128", "fe80::/10", "fc00::/7")
)
# Ranges that carry or translate another address, so their owner says nothing about the host behind them: the
# gate's own list (NAT64, the local NAT64 prefix, 6to4, Teredo, IPv4-compatible) and IPv4-mapped. Letter mode refuses
# them as ranges and as addresses, but for `::` and `::1`, which carry nothing (_translated).
TRANSLATED = (*addresses.CARRYING, addresses.MAPPED)


class AuthorizationError(Exception):
    """The owner's proof cannot be checked, or no longer holds."""


def data_dir() -> Path:
    return repo_root() / "config" / "authorization"


def new_token() -> str:
    """A random DNS label for one engagement: 26 lower-case letters and digits, 128 bits."""
    return base64.b32encode(secrets.token_bytes(16)).decode("ascii").rstrip("=").lower()


def summary(scope: dict[str, Any]) -> dict[str, Any]:
    """The part of the scope the owner agrees to. Operator settings such as autonomy and rate limits are left out."""
    auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
    body = {f: scope.get(f) for f in SUMMARY_FIELDS}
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
    global _SUFFIXES
    with _SUFFIX_LOCK:
        if _SUFFIXES is None:
            _SUFFIXES = Suffixes((data_dir() / "public_suffix_list.dat").read_text(encoding="utf-8"))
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
    """How long an owner's answer is reused within a run: `[authorization] recheck_minutes` in knight.toml, a whole number from 1 to 60."""
    path, section = _config(path)
    value = section.get("recheck_minutes", DEFAULT_RECHECK_MINUTES)
    if type(value) is not int or not RECHECK_MINUTES_MIN <= value <= RECHECK_MINUTES_MAX:
        raise AuthorizationError(f"{path} [authorization] recheck_minutes must be a whole number from {RECHECK_MINUTES_MIN} to {RECHECK_MINUTES_MAX}, not {value!r}")
    return value


def resolvers(path: Path | None = None) -> list[str]:
    """The DNS over HTTPS resolvers from `[authorization]` in knight.toml: at least two, each HTTPS, on different hosts."""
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
    return found


# --- the checks -----------------------------------------------------------------


def _parse_stamp(text: str) -> datetime:
    return datetime.strptime(text, STAMP).replace(tzinfo=UTC)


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


def holds(proof: dict[str, Any]) -> bool:
    """A proof the gate accepts: verified by Knight, or attested by a person and agreed by the registry."""
    return proof.get("verified") is True or proof.get("attested") is True


def _expired(proof: dict[str, Any], now: datetime) -> bool:
    expires = proof.get("expires")
    return isinstance(expires, str) and _parse_stamp(expires) <= now


class Prover:
    """Checks and remembers owner proofs for one run.

    An owner's answer older than `recheck_after` is checked again. `fetch` defaults to None, so doh.https is read when
    each request is made, never when the prover was built: a test or a wrapper that replaces it reaches a default
    prover too.
    """

    def __init__(
        self,
        scope_path: Path | None = None,
        fetch: doh.Fetch | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        resolver_urls: list[str] | None = None,
        anchors: list[Any] | None = None,
        recheck: int | None = None,
    ) -> None:
        self.scope_path = scope_path
        # Read once, when the run starts; a broken setting stops the run before any call.
        self.recheck_after = timedelta(minutes=recheck if recheck is not None else recheck_minutes())
        self._anchors = anchors
        self._fetch = fetch
        self._now = now
        self._resolvers = resolver_urls
        self._lock = threading.Lock()
        # Called with the reason when a proof stops holding; the dispatcher points it at the run credential.
        self.on_revoke: Callable[[str], None] | None = None
        # (summary hash, entry) -> (checked at, proof)
        self._cache: dict[tuple[str, str], tuple[datetime, dict[str, Any]]] = {}

    # --- what needs a proof

    @staticmethod
    def required(scope: dict[str, Any]) -> bool:
        auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
        return auth.get("mode") == "letter"

    @staticmethod
    def wanted(scope: dict[str, Any]) -> bool:
        """Letter mode always; internal mode only when the scope carries a token."""
        auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
        return auth.get("mode") == "letter" or (auth.get("mode") == "internal" and isinstance(auth.get("token"), str))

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

    def attach(self, scope: dict[str, Any], target: Any) -> dict[str, Any]:
        """The scope with `authorization.domain_proofs` for each entry the target falls under. Never raises."""
        out = copy.deepcopy(scope)
        auth = out.get("authorization")
        if not isinstance(auth, dict):
            return out
        # Only the harness writes these; a value from the file is never trusted.
        auth.pop("domain_proofs", None)
        auth.pop("address_proofs", None)
        if not self.wanted(scope):
            return out
        proofs = {}
        for entry in self.entries_for(scope, target):
            proofs[_canonical(entry)] = self.proof(scope, entry)
        auth["domain_proofs"] = proofs
        return out

    def attach_address(self, scope: dict[str, Any], address: str) -> dict[str, Any]:
        """The scope with `authorization.address_proofs` for the address a call will reach. Never raises.

        A name's owner can point it at any address, so in letter mode the address must also sit in a range
        the operator attested and the registry agrees with; otherwise the gate refuses the call.
        """
        out = copy.deepcopy(scope)
        auth = out.get("authorization")
        if not isinstance(auth, dict):
            return out
        auth.pop("address_proofs", None)
        if not self.required(scope):
            return out
        auth["address_proofs"] = {_canonical(address): self.address_proof(scope, address)}
        return out

    def address_proof(self, scope: dict[str, Any], address: str) -> dict[str, Any]:
        try:
            ip = ipaddress.ip_address(_canonical(address))
        except ValueError:
            return {"attested": False, "reason": f"{address!r} is not an IP address"}
        if _translated(ipaddress.ip_network(ip)):
            return {"attested": False, "reason": f"the address {ip} carries or translates another address (IPv4-mapped, 6to4, Teredo or NAT64), so no range owner speaks for the host behind it"}
        ranges = []
        for att in (scope.get("authorization") or {}).get("attested") or []:
            try:
                if isinstance(att, dict) and isinstance(att.get("range"), str) and ip in ipaddress.ip_network(_canonical(att["range"]), strict=False):
                    ranges.append(att["range"])
            except ValueError:
                continue
        if not ranges:
            return {"attested": False, "reason": f"the address {ip} is in no attested range; attest the range that hosts it under authorization.attested (for a cloud host, the provider as owner and the client's account)"}
        reasons = []
        for entry in ranges:
            proof = self.proof(scope, entry)
            # A range that stands on the operator's word covers only an address inside the attest-only list.
            if holds(proof) and (proof.get("rdap") or _attest_only(ipaddress.ip_network(ip))):
                return {"attested": True, "range": entry}
            reasons.append(f"{entry}: {proof.get('reason') or 'covers this address only with a registry record'}")
        # The address sits in attested ranges whose own proof does not hold (a registry outage, an owner mismatch):
        # every address in them fails alike, so the gate reports it as the run's problem, never the target's.
        return {"attested": False, "range_failed": True, "reason": "; ".join(reasons)}

    def proof(self, scope: dict[str, Any], entry: str, fresh: bool = False) -> dict[str, Any]:
        """The proof for one scope entry, from this run's memory if checked within `recheck_after`.

        A failed answer is remembered too, so a batch of calls to a target whose owner has not agreed
        asks the resolvers once for the whole batch; each refused call still revokes the run credential
        at its next renewal, and the next run checks afresh.
        """
        key = (summary_sha256(scope), _canonical(entry))
        now = self._now()
        with self._lock:
            cached = self._cache.get(key)
        if not fresh and cached and now - cached[0] < self.recheck_after and not _expired(cached[1], now):
            return cached[1]
        result = self.check(scope, entry)
        with self._lock:
            # Compared with what is stored now, under the lock: of several workers that noticed at once, one revokes.
            current = self._cache.get(key)
            revoke = current is not None and holds(current[1]) and not holds(result)
            self._cache[key] = (now, result)
        if revoke:
            # Whatever noticed first, a call or the credential's check, the run stops here.
            engagement = str(scope.get("engagement", ""))
            why = f"the owner's proof for {entry} no longer holds: {result.get('reason')}"
            if self.on_revoke is not None:
                # No new calls start: the run credential every worker checks is revoked first.
                self.on_revoke(why)
            killed = audit.stop_containers(engagement)
            # Every daemon the kill did not reach is named, so nothing reads as stopped that was never reached.
            audit.append(engagement, "authorization_revoked", {"entry": entry, "reason": result.get("reason"), "containers_killed": list(killed), "kill_error": "; ".join(getattr(killed, "errors", [])) or None})
        return result

    def recheck(self, scope: dict[str, Any]) -> dict[str, Any]:
        """For the run credential: check again every proof older than `recheck_after`. A proof that stopped holding stops the run."""
        sha = summary_sha256(scope)
        now = self._now()
        with self._lock:
            due = [(k, v) for k, v in self._cache.items() if k[0] == sha and (now - v[0] >= self.recheck_after or _expired(v[1], now))]
        for (_, entry), (_, before) in due:
            after = self.proof(scope, entry, fresh=True)
            if holds(before) and not holds(after):
                raise AuthorizationError(f"the owner's proof for {entry} no longer holds: {after.get('reason')}")
        return scope

    def check(self, scope: dict[str, Any], entry: str) -> dict[str, Any]:
        """Check one entry now and record the result, with every lookup, in the audit chain."""
        lookups: list[dict[str, Any]] = []
        now = self._now()
        if is_address(entry):
            method, how = "attested", self._attested
        elif _canonical(entry) in {_canonical(h) for h in self._well_known(scope)}:
            method, how = "well_known", self._well_known_file
        else:
            method, how = "dns", self._dns
        try:
            result = how(scope, entry, now, lookups)
        except (AuthorizationError, doh.DnsError) as exc:
            result = {"verified": False, "method": method, "reason": str(exc)}
        except Exception as exc:  # noqa: BLE001 - fail closed: any other failure is a failed proof, with its reason
            result = {"verified": False, "method": method, "reason": f"{type(exc).__name__}: {exc}"}
        result["checked_at"] = now.strftime(STAMP)
        audit.append(str(scope.get("engagement", "")), "authorization_check", {"entry": entry, **result, "lookups": lookups})
        return result

    @staticmethod
    def _well_known(scope: dict[str, Any]) -> list[str]:
        hosts = (scope.get("authorization") or {}).get("well_known") or []
        return [h for h in hosts if isinstance(h, str)]

    def _resolver_list(self) -> list[str]:
        return self._resolvers if self._resolvers is not None else resolvers()

    def _fetcher(self) -> doh.Fetch:
        """The HTTPS client for every request this prover sends: the one it was given, or doh.https as it is now."""
        return self._fetch if self._fetch is not None else doh.https

    def _token(self, scope: dict[str, Any]) -> str:
        token = (scope.get("authorization") or {}).get("token")
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise AuthorizationError("the scope has no authorization token; add the one knight authorize token prints under authorization.token and sign the scope again")
        return token

    def _agreeing_txt(self, name: str, validators: dict[str, doh.Validator]) -> doh.Answer:
        """The TXT answer at `name`, which every resolver must give the same way."""
        answers: dict[str, doh.Answer | str] = {}
        qname = dns.name.from_text(name)
        for url in self._resolver_list():
            try:
                answers[url] = validators[url].txt(qname)
            except doh.DnsError as exc:
                answers[url] = f"error: {exc}"
        errors = {u: a for u, a in answers.items() if isinstance(a, str)}
        if errors:
            raise AuthorizationError(f"{name}: " + "; ".join(f"{u} gave {a}" for u, a in errors.items()))

        def shown(a: doh.Answer) -> str:
            return f"{a.dnssec} {a.strings}" if a.found else "no record"

        if len({shown(a) for a in answers.values()}) != 1:  # type: ignore[arg-type]
            raise AuthorizationError(f"resolvers disagree about {name}: " + "; ".join(f"{u} says {shown(a)}" for u, a in answers.items()))  # type: ignore[arg-type]
        return next(iter(answers.values()))  # type: ignore[return-value]

    def _validators(self, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, doh.Validator]:
        anchors = self._anchors if self._anchors is not None else doh.load_anchors(data_dir() / "root-anchors.xml", now)
        out = {}
        for url in self._resolver_list():
            out[url] = doh.Validator(self._asker(url, lookups), anchors, now.timestamp())
        return out

    def _asker(self, url: str, lookups: list[dict[str, Any]]) -> Callable[[dns.name.Name, dns.rdatatype.RdataType], Any]:
        def asker(name: dns.name.Name, rdtype: dns.rdatatype.RdataType) -> Any:
            entry = {"via": url, "name": name.to_text(), "type": dns.rdatatype.to_text(rdtype)}
            try:
                msg = doh.ask(self._fetcher(), url, name, rdtype)
            except doh.DnsError as exc:
                lookups.append({**entry, "result": f"error: {exc}"})
                raise
            lookups.append({**entry, "result": dns.rcode.to_text(msg.rcode())})
            return msg

        return asker

    def _dns(self, scope: dict[str, Any], entry: str, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, Any]:
        token = self._token(scope)
        expect = summary_sha256(scope)
        validators = self._validators(now, lookups)
        tried = []
        for domain in candidates(entry):
            name = record_name(token, domain)
            tried.append(name)
            answer = self._agreeing_txt(name, validators)
            if not answer.found:
                continue
            expires, why = match_record(answer.strings, expect, now)
            if why:
                raise AuthorizationError(f"the record at {name} does not authorize this scope: {why}")
            result = {"verified": True, "method": "dns", "name": name, "resolvers": self._resolver_list(), "dnssec": answer.dnssec, "expires": expires}
            result["cosignature"] = self._cosignature(scope, token, domain, now, lookups, validators)
            return result
        raise AuthorizationError("no owner's record at " + ", ".join(tried) + "; the owner publishes the record knight authorize record prints")

    def _well_known_file(self, scope: dict[str, Any], entry: str, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, Any]:
        url = f"https://{_canonical(entry)}/.well-known/knight-authorization.txt"
        try:
            status, _, body = self._fetcher()(url, None, {"accept": "text/plain"})
        except doh.DnsError as exc:
            lookups.append({"via": "https", "name": url, "result": f"error: {exc}"})
            raise AuthorizationError(str(exc)) from exc
        lookups.append({"via": "https", "name": url, "result": f"HTTP {status}"})
        if status != 200:
            raise AuthorizationError(f"{url} answered HTTP {status}")
        if len(body) > FILE_LIMIT:
            raise AuthorizationError(f"{url} is larger than {FILE_LIMIT} bytes")
        expires, why = match_record(body.decode("utf-8", "replace").splitlines(), summary_sha256(scope), now)
        if why:
            raise AuthorizationError(f"{url} does not authorize this scope: {why}")
        # One vantage point and no DNSSEC: weaker than the DNS record, and the record says so.
        return {"verified": True, "method": "well_known", "name": url, "resolvers": [], "dnssec": "not_applicable", "expires": expires}

    def _attested(self, scope: dict[str, Any], entry: str, now: datetime, lookups: list[dict[str, Any]]) -> dict[str, Any]:
        found = [a for a in (scope.get("authorization") or {}).get("attested") or [] if isinstance(a, dict) and isinstance(a.get("range"), str) and _canonical(a["range"]) == _canonical(entry)]
        if not found:
            raise AuthorizationError(f"{entry} is an address with no DNS record to check; letter mode needs an attestation for it under authorization.attested")
        att = found[0]
        net = ipaddress.ip_network(_canonical(entry), strict=False)
        widest = ATTEST_MIN_PREFIX_V4 if net.version == 4 else ATTEST_MIN_PREFIX_V6
        if net.prefixlen < widest:
            raise AuthorizationError(f"{entry} is wider than /{widest}, the widest range letter mode accepts for IPv{net.version}; attest the client's blocks one by one")
        if _translated(net):
            raise AuthorizationError(f"{entry} carries or translates other addresses (IPv4-mapped, 6to4, Teredo or NAT64); attest the range of the host behind it")
        base = {"verified": False, "method": "attested", "resolvers": [], "dnssec": "not_applicable", "attested_owner": att.get("owner"), "cloud_account": att.get("cloud_account")}
        if _attest_only(net):
            # No registry holds private, loopback, link-local or carrier shared addresses, so the attestation is all there is.
            return {**base, "attested": True, "registry": "none: a private, loopback, link-local or carrier shared range"}
        owner = rdap_owner(self._fetcher(), str(net.network_address), lookups)
        if not any(net.version == block.version and net.subnet_of(block) for block in owner["blocks"]):
            shown = ", ".join(str(b) for b in owner["blocks"]) or "no address range"
            raise AuthorizationError(f"{entry} reaches outside the registry block RDAP gives for it ({shown})")
        # The network's name and its registrant's, never handles or contacts, which are boilerplate or someone else.
        names = [n for n in (owner.get("name"), *owner.get("entities", [])) if n]
        if not owner_matches(str(att.get("owner", "")), names):
            raise AuthorizationError(f"the attestation for {entry} names {att.get('owner')!r}, but RDAP lists {', '.join(names) or 'no owner'}; give the registered owner's whole name, or whole words of it beyond generic ones such as Inc or Net, at least {OWNER_MIN_LENGTH} characters")
        return {**base, "attested": True, "name": owner.get("url"), "rdap": {k: v for k, v in owner.items() if k != "blocks"}, "registry_blocks": [str(b) for b in owner["blocks"]]}

    def _cosignature(self, scope: dict[str, Any], token: str, domain: str, now: datetime, lookups: list[dict[str, Any]], validators: dict[str, doh.Validator]) -> dict[str, Any]:
        """Verify the client's OpenSSH signature over the summary, if one sits next to the scope. Recorded, never required.

        Nothing here can fail the DNS proof it sits in: any error becomes a failed co-signature.
        """
        try:
            return self._cosign(scope, token, domain, validators)
        except Exception as exc:  # noqa: BLE001 - optional evidence must never turn a verified proof into a failure
            return {"status": "failed", "reason": f"{type(exc).__name__}: {exc}"}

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
    """
    usable, refused = [], []
    for text in keys:
        m = re.match(r"(\S+) ([A-Za-z0-9+/=]+)(?=\s|$)", text.strip())
        if m is None:
            refused.append(f"{text.strip()[:40]!r} is not an OpenSSH public key")
            continue
        kind, line = m.group(1), m.group(0)
        if kind not in COSIGN_KEY_TYPES:
            refused.append(f"key type {kind[:40]} is not accepted; use {', '.join(COSIGN_KEY_TYPES)}")
            continue
        try:
            key = serialization.load_ssh_public_key(line.encode("ascii"))
        except (ValueError, UnsupportedAlgorithm) as exc:
            refused.append(f"the {kind} key does not parse: {exc}")
            continue
        if isinstance(key, rsa.RSAPublicKey):
            if key.key_size < COSIGN_RSA_MIN_BITS:
                refused.append(f"the ssh-rsa key has {key.key_size} bits; at least {COSIGN_RSA_MIN_BITS} are required")
                continue
            if key.public_numbers().e != 65537:
                refused.append(f"the ssh-rsa key's exponent is {key.public_numbers().e}; only 65537 is accepted")
                continue
        usable.append(line)
    return usable, refused


def ssh_verify(keys: list[str], sig: Path, message: bytes) -> str | None:
    """None if `ssh-keygen -Y verify` accepts the signature under one of the acceptable `keys`, or why it does not."""
    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen is None:
        return "ssh-keygen is not on PATH"
    usable, refused = cosign_keys(keys)
    if not usable:
        return "the client key record holds no acceptable OpenSSH public key" + (f": {'; '.join(refused)}" if refused else "")
    with tempfile.TemporaryDirectory() as tmp:
        allowed = Path(tmp) / "allowed_signers"
        allowed.write_text("".join(f'client namespaces="{COSIGN_NAMESPACE}" {k}\n' for k in usable), encoding="ascii")
        proc = subprocess.run(
            [ssh_keygen, "-Y", "verify", "-f", str(allowed), "-I", "client", "-n", COSIGN_NAMESPACE, "-s", str(sig)],
            input=message, capture_output=True, timeout=30, check=False,
        )
    return None if proc.returncode == 0 else f"ssh-keygen refused the signature: {proc.stderr.decode('utf-8', 'replace').strip() or proc.returncode}"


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
            blocks.append(ipaddress.ip_network(f"{prefix}/{int(cidr['length'])}"))
        except (AttributeError, KeyError, TypeError, ValueError):
            continue
    return blocks


def _rdap_base(address: str) -> str:
    ip = ipaddress.ip_address(address)
    bootstrap = json.loads((data_dir() / f"rdap-ipv{ip.version}.json").read_text(encoding="utf-8"))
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
        for _, urls in json.loads((data_dir() / f"rdap-ipv{version}.json").read_text(encoding="utf-8"))["services"]:
            bases.update(u if u.endswith("/") else u + "/" for u in urls if u.startswith("https://"))
    return bases


def rdap_owner(fetch: doh.Fetch, address: str, lookups: list[dict[str, Any]]) -> dict[str, Any]:
    """The registered owner of an address from its regional registry, following one redirect to another registry."""
    url = f"{_rdap_base(address)}ip/{address}"
    for _ in range(2):
        try:
            status, headers, body = fetch(url, None, {"accept": "application/rdap+json"})
        except doh.DnsError as exc:
            lookups.append({"via": "https", "name": url, "result": f"error: {exc}"})
            raise AuthorizationError(str(exc)) from exc
        lookups.append({"via": "https", "name": url, "result": f"HTTP {status}"})
        location = headers.get("location", "")
        if status in (301, 302, 303, 307, 308) and any(location.startswith(b) for b in _registries()):
            url = location
            continue
        break
    if status != 200:
        raise AuthorizationError(f"RDAP lookup {url} answered HTTP {status}")
    try:
        doc = json.loads(body)
    except ValueError as exc:
        raise AuthorizationError(f"RDAP lookup {url} did not return JSON") from exc
    entities = []
    for ent in doc.get("entities") or []:
        if not isinstance(ent, dict) or "registrant" not in (ent.get("roles") or []):
            continue
        for item in (ent.get("vcardArray") or [None, []])[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn" and isinstance(item[3], str):
                entities.append(item[3])
    return {"url": url, "handle": doc.get("handle"), "name": doc.get("name"), "entities": entities, "blocks": _blocks(doc)}


def security_txt(fetch: doh.Fetch, host: str, now: datetime) -> dict[str, Any]:
    """The host's /.well-known/security.txt (RFC 9116): its contacts and whether it is current. A missing file is recorded as a result."""
    url = f"https://{_canonical(host)}/.well-known/security.txt"
    try:
        status, headers, body = fetch(url, None, {"accept": "text/plain"})
    except doh.DnsError as exc:
        return {"url": url, "found": False, "reason": str(exc)}
    if status != 200:
        return {"url": url, "found": False, "reason": f"HTTP {status}"}
    kind = headers.get("content-type", "")
    if not kind.split(";")[0].strip().lower() == "text/plain":
        return {"url": url, "found": False, "reason": f"served as {kind or 'no content type'}; RFC 9116 requires text/plain"}
    contacts, expires = [], None
    for line in body.decode("utf-8", "replace").splitlines():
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
    return {"url": url, "found": True, "contacts": contacts, "expires": expires, "current": current}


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
