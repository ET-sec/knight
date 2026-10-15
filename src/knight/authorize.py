"""Proof from the target's owner that they agreed to this engagement (decision 0014).

The operator signs the scope, but a signature only says who wrote it. In
`letter` mode Knight also needs the owner of each target to say yes, in a
way only the owner can:

- **A DNS record.** The owner publishes a TXT record at
  `_<token>._knight-authorization.<domain>`, where the token is a random
  label in the scope, holding `v=knight1; scope=<hash>; expires=<UTC>`. The
  hash is the SHA-256 of the authorization summary: the engagement, token,
  targets, exclusions, window, mode and letter hash. A record at a parent
  domain covers a listed subdomain, up to the registrable domain from the
  bundled Public Suffix List, never a domain the scope does not list.
  Knight asks every resolver in `config/knight.toml` (at least two) over
  HTTPS, validates DNSSEC itself (doh.py), and every resolver must give the
  same answer.
- **A file on one host.** For a host listed under `authorization.well_known`,
  the same value at `https://<host>/.well-known/knight-authorization.txt`,
  over HTTPS with a valid certificate. It covers that host only.
- **An attestation, for a bare address.** An IP address or range has no DNS
  record to check. Knight looks up its registered owner over RDAP and the
  scope must carry the operator's attestation naming that owner. Reports
  call these attested, never proven.

The harness writes each result into the verified scope as
`authorization.domain_proofs.<entry>`, after discarding any value the file
held, and the gate refuses a `letter` mode target without a verified one.
`internal` mode records a proof when the scope carries a token and never
requires one. `self_owned` mode is unchanged.

Answers are checked at the start of every run and reused for up to an hour;
a long run checks again every hour, and a record that disappears, stops
matching or expires stops the run. Every lookup goes into the audit chain.

The client may also co-sign the authorization summary with OpenSSH
(`ssh-keygen -Y sign -n knight-scope`) and publish the public key at
`_<token>._knight-key.<domain>`. Knight verifies and records the signature;
it is never required.

Acronyms: Domain Name System (DNS), DNS Security Extensions (DNSSEC),
Hypertext Transfer Protocol Secure (HTTPS), Registration Data Access
Protocol (RDAP), Secure Hash Algorithm 256 (SHA-256), Coordinated Universal
Time (UTC), Internet Protocol (IP).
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
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import dns.name
import dns.rcode
import dns.rdatatype

from knight import audit, doh
from knight.gate import repo_root

RECHECK_MINUTES = 60
MIN_RESOLVERS = 2
FILE_LIMIT = 4096
STAMP = "%Y-%m-%dT%H:%M:%SZ"
TOKEN = re.compile(r"[a-z0-9]{16,63}")
RECORD = re.compile(r"v=knight1; scope=([0-9a-f]{64}); expires=(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z)")
COSIGN_NAMESPACE = "knight-scope"
COSIGN_SUFFIX = ".cosig"
SUMMARY_FIELDS = ("engagement", "targets", "excluded", "window")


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


def resolvers(path: Path | None = None) -> list[str]:
    """The DNS over HTTPS resolvers from `[authorization]` in knight.toml: at least two, each HTTPS, no repeats."""
    path = path or repo_root() / "config" / "knight.toml"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise AuthorizationError(f"cannot read {path}: {exc}") from exc
    found = (doc.get("authorization") or {}).get("resolvers")
    if not isinstance(found, list) or not all(isinstance(r, str) and r.startswith("https://") for r in found):
        raise AuthorizationError(f"{path} [authorization] resolvers must be a list of https:// addresses")
    if len(set(found)) != len(found) or len(found) < MIN_RESOLVERS:
        raise AuthorizationError(f"{path} [authorization] needs at least {MIN_RESOLVERS} different resolvers, found {len(set(found))}")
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


class Prover:
    """Checks and remembers owner proofs for one run. Answers older than an hour are checked again."""

    def __init__(
        self,
        scope_path: Path | None = None,
        fetch: doh.Fetch = doh.https,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        resolver_urls: list[str] | None = None,
        anchors: list[Any] | None = None,
    ) -> None:
        self.scope_path = scope_path
        self._anchors = anchors
        self._fetch = fetch
        self._now = now
        self._resolvers = resolver_urls
        self._lock = threading.Lock()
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
        if not self.wanted(scope):
            return out
        proofs = {}
        for entry in self.entries_for(scope, target):
            proofs[_canonical(entry)] = self.proof(scope, entry)
        auth["domain_proofs"] = proofs
        return out

    def proof(self, scope: dict[str, Any], entry: str, fresh: bool = False) -> dict[str, Any]:
        """The proof for one scope entry, from this run's memory if under an hour old.

        A failed answer is remembered too, so a batch of calls to a target whose owner has not agreed
        asks the resolvers once, not once per call; each refused call still revokes the run credential
        at its next renewal, and the next run checks afresh.
        """
        key = (summary_sha256(scope), _canonical(entry))
        now = self._now()
        with self._lock:
            cached = self._cache.get(key)
        if not fresh and cached and now - cached[0] < timedelta(minutes=RECHECK_MINUTES):
            return cached[1]
        result = self.check(scope, entry)
        with self._lock:
            self._cache[key] = (now, result)
        return result

    def recheck(self, scope: dict[str, Any]) -> dict[str, Any]:
        """For the run credential: check every proof older than an hour again. A proof that stopped holding stops the run."""
        sha = summary_sha256(scope)
        now = self._now()
        with self._lock:
            due = [(k, v) for k, v in self._cache.items() if k[0] == sha and now - v[0] >= timedelta(minutes=RECHECK_MINUTES)]
        for (_, entry), (_, before) in due:
            after = self.proof(scope, entry, fresh=True)
            if before["verified"] and not after["verified"]:
                engagement = str(scope.get("engagement", ""))
                killed = audit.stop_containers(engagement)
                audit.append(engagement, "authorization_revoked", {"entry": entry, "reason": after.get("reason"), "containers_killed": killed})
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
                msg = doh.ask(self._fetch, url, name, rdtype)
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
            status, _, body = self._fetch(url, None, {"accept": "text/plain"})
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
        owner = rdap_owner(self._fetch, str(ipaddress.ip_network(_canonical(entry), strict=False).network_address), lookups)
        names = [n for n in (owner.get("name"), owner.get("handle"), *owner.get("entities", [])) if n]
        if not any(str(att.get("owner", "")).lower() in n.lower() for n in names):
            raise AuthorizationError(f"the attestation for {entry} names {att.get('owner')!r}, but RDAP lists {', '.join(names) or 'no owner'}")
        return {"verified": True, "method": "attested", "name": owner.get("url"), "resolvers": [], "dnssec": "not_applicable", "rdap": owner, "attested_owner": att.get("owner"), "cloud_account": att.get("cloud_account")}

    def _cosignature(self, scope: dict[str, Any], token: str, domain: str, now: datetime, lookups: list[dict[str, Any]], validators: dict[str, doh.Validator]) -> dict[str, Any]:
        """Verify the client's OpenSSH signature over the summary, if one sits next to the scope. Recorded, never required."""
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
        why = ssh_verify(answer.strings, sig, summary_bytes(scope))
        if why:
            return {"status": "failed", "key_name": name, "reason": why}
        return {"status": "verified", "key_name": name, "dnssec": answer.dnssec}


def ssh_verify(keys: list[str], sig: Path, message: bytes) -> str | None:
    """None if `ssh-keygen -Y verify` accepts the signature under one of `keys`, or why it does not."""
    ssh_keygen = shutil.which("ssh-keygen")
    if ssh_keygen is None:
        return "ssh-keygen is not on PATH"
    # The key type and its base64 body only; a comment after them is dropped, never passed to ssh-keygen.
    usable = [m.group(0) for k in keys if (m := re.match(r"(ssh-ed25519|ecdsa-sha2-nistp256|ssh-rsa|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/=]+(?=\s|$)", k.strip()))]
    if not usable:
        return "the client key record holds no OpenSSH public key"
    with tempfile.TemporaryDirectory() as tmp:
        allowed = Path(tmp) / "allowed_signers"
        allowed.write_text("".join(f'client namespaces="{COSIGN_NAMESPACE}" {k}\n' for k in usable), encoding="ascii")
        proc = subprocess.run(
            [ssh_keygen, "-Y", "verify", "-f", str(allowed), "-I", "client", "-n", COSIGN_NAMESPACE, "-s", str(sig)],
            input=message, capture_output=True, timeout=30, check=False,
        )
    return None if proc.returncode == 0 else f"ssh-keygen refused the signature: {proc.stderr.decode('utf-8', 'replace').strip() or proc.returncode}"


# --- RDAP and security.txt ------------------------------------------------------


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
        if not isinstance(ent, dict) or not set(ent.get("roles") or []) & {"registrant", "administrative"}:
            continue
        for item in (ent.get("vcardArray") or [None, []])[1]:
            if isinstance(item, list) and len(item) >= 4 and item[0] == "fn" and isinstance(item[3], str):
                entities.append(item[3])
    return {"url": url, "handle": doc.get("handle"), "name": doc.get("name"), "entities": entities}


def security_txt(fetch: doh.Fetch, host: str, now: datetime) -> dict[str, Any]:
    """The host's /.well-known/security.txt (RFC 9116): its contacts and whether it is current. A missing file is a result, not an error."""
    url = f"https://{_canonical(host)}/.well-known/security.txt"
    try:
        status, _, body = fetch(url, None, {"accept": "text/plain"})
    except doh.DnsError as exc:
        return {"url": url, "found": False, "reason": str(exc)}
    if status != 200:
        return {"url": url, "found": False, "reason": f"HTTP {status}"}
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
            current = datetime.fromisoformat(expires.replace("Z", "+00:00")) > now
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
