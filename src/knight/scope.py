"""Signing and verifying the scope file.

The scope is the one document that says what Knight may touch, so it is
signed by the operator with an ed25519 key. The signature covers a canonical
JSON encoding of the scope, so the YAML can be reformatted without breaking
it but any change to a value does.

The policy gate never checks signatures itself. It refuses any scope whose
`authorization.signature_verified` is not true, and only this module sets
that flag, after the signature checks out. A value for the flag written in
the file is always discarded first, so a hand-edited scope cannot claim it.

Once the scope lists passkey approvers, or its engagement has them pinned,
it also needs a passkey assertion over the same canonical bytes, kept in
`<scope>.passkey.json` beside the signature (decision 0013). Verify checks
both, so a forger needs the key file and the person at the authenticator.

Once the root-owned anchor is installed (anchor.py), only an operator key it
pins signs or verifies, here and everywhere else that loads the key.

The owner's proofs under `authorization.domain_proofs` and
`authorization.address_proofs` are treated the same way: the harness writes
them (authorize.py), and the signature never covers them.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from knight import addresses, anchor, naming, passkey

SIGNATURE_SUFFIX = ".sig"
PASSKEY_SUFFIX = ".passkey.json"
# Asks an authenticator to sign: the document's canonical bytes, the credentials allowed, a summary to show.
PasskeySigner = Callable[[bytes, list[dict[str, Any]], str], dict[str, Any]]


class ScopeError(Exception):
    """The scope file is missing, malformed or fails its signature check."""


class Unrecorded(ScopeError):
    """A read only verify passed every check, and the scope still needs a write that only a verify which writes makes:
    its engagement's passkey pin, the note that it starts without one, or the passkey settings in force."""


# The foreground command whose verify writes what a read only verify finds missing.
RECORDS = "knight scope verify"


def load(path: Path) -> dict[str, Any]:
    """Read a scope file and return the mapping under its top-level `scope` key."""
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ScopeError(f"cannot read scope {path}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("scope"), dict):
        raise ScopeError(f"{path} has no top-level `scope` mapping")
    return doc["scope"]


# Fields only the harness writes: the signature check, the owner's proofs, the administrator's internal ranges, the
# phone callback state read from the audit chain (authorize.py, callback.py) and the proofs of the artifacts a call
# reads, which no code writes yet.
HARNESS_FIELDS = ("signature_verified", "domain_proofs", "address_proofs", "admin_ranges", "authority_check", "artifact_proofs")


def unverified(scope: dict[str, Any]) -> dict[str, Any]:
    """Return a copy of the scope with any claimed verification removed."""
    clean = copy.deepcopy(scope)
    auth = clean.get("authorization")
    if isinstance(auth, dict):
        for field in HARNESS_FIELDS:
            auth.pop(field, None)
    return clean


def canonical_bytes(scope: dict[str, Any]) -> bytes:
    """The exact bytes a signature covers."""
    try:
        return json.dumps(
            unverified(scope), sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
    except TypeError as exc:
        # YAML turns an unquoted timestamp into a date object, which has no
        # single canonical text form, so it cannot be signed.
        raise ScopeError(f"scope holds a value that is not plain text, a number or a list ({exc}); quote timestamps") from exc


def generate_key(private_path: Path, public_path: Path) -> None:
    """Write a new ed25519 key pair. The private key file is readable by its owner only."""
    key = Ed25519PrivateKey.generate()
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    private_path.touch(mode=0o600, exist_ok=False)
    private_path.write_bytes(private_pem)
    public_path.write_bytes(public_pem)


# Every operator key Knight signs or verifies with is loaded by one of the two functions below, and each refuses a
# key the root-owned anchor does not pin (anchor.check_key; tests/test_anchor.py holds the rest of src/knight to that).


def _private_key(path: Path) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ScopeError(f"{path} is not an ed25519 private key")
    anchor.check_key(key.public_key())
    return key


def _public_key(path: Path) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise ScopeError(f"{path} is not an ed25519 public key")
    anchor.check_key(key)
    return key


def signature_path(scope_path: Path) -> Path:
    return scope_path.with_name(scope_path.name + SIGNATURE_SUFFIX)


def passkey_path(scope_path: Path) -> Path:
    return scope_path.with_name(scope_path.name + PASSKEY_SUFFIX)


def _techniques(scope: dict[str, Any]) -> str:
    """The lane/class pairs the client allows, as the signer should read them: letter mode refuses every call without them."""
    if "techniques" not in scope:
        return "not listed"
    value = scope["techniques"]
    return (", ".join(str(x) for x in value) or "none") if isinstance(value, list) else repr(value)


def _recheck(scope: dict[str, Any]) -> str:
    """The recheck interval the scope signs, or the default when it signs none."""
    auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
    if "recheck_minutes" not in auth:
        # authorize.DEFAULT_RECHECK_MINUTES; scope.py does not import authorize, which pulls in the network code.
        return "5 minutes by default"
    return f"{auth['recheck_minutes']} minutes"


def _environments(value: Any) -> str:
    """The environment rows as the signer should read them: the staging targets, then the production ones, in the order written.

    A row with any other environment value gets a group of its own under that value, and a row that is not a mapping
    is left out, so a malformed field shows instead of raising; the schema refuses both before a scope is signed.
    """
    if not isinstance(value, list):
        return repr(value)
    groups: dict[str, list[str]] = {"staging": [], "production": []}
    for row in value:
        if isinstance(row, dict):
            word = row.get("environment")
            key = word if isinstance(word, str) and word in ("staging", "production") else repr(word)
            groups.setdefault(key, []).append(str(row.get("target")))
    return "; ".join(f"{word}: {', '.join(targets) or 'none'}" for word, targets in groups.items())


def summary(scope: dict[str, Any], pin: dict[str, Any] | None = None) -> str:
    """What a person sees before touching an authenticator for a scope: what it covers and every field that grants authority.

    With the engagement's pin, the approvers the scope adds and removes are
    named with a credential ID prefix, so a passkey slipped in under a
    familiar name shows.
    """
    window = scope.get("window") if isinstance(scope.get("window"), dict) else {}
    autonomy = scope.get("autonomy") if isinstance(scope.get("autonomy"), dict) else {}
    names = ", ".join(f"{a.get('name')} ({str(a.get('credential_id'))[:12]})" for a in passkey.approvers(scope)) or "none"
    standing = scope.get("standing_approvals") or []
    parts = [
        f"scope for engagement {scope.get('engagement')}, operator {scope.get('operator')}",
        f"targets {', '.join(str(x) for x in scope.get('targets') or [])}",
        f"window {window.get('start')} to {window.get('end')}",
        f"approvers {names}",
        f"approval signers {', '.join(sorted(passkey.approval_signers(scope)))}",
        f"require attestation {'yes' if scope.get('require_attestation') else 'no'}",
        f"autonomy {autonomy.get('level', 'ask')}, never-auto lifted: {', '.join(autonomy.get('allow_never_auto') or []) or 'none'}",
        f"standing approvals {len(standing)}"
        + (": " + ", ".join(f"{a.get('lane')}/{a.get('tool')}{'/' + a['profile'] if a.get('profile') else ''} on {a.get('target')} exec {str(a.get('exec_sha256') or 'none')[:12]} until {a.get('expires') or 'none'}" for a in standing if isinstance(a, dict)) if standing else ""),
        f"capture {', '.join(str(x) for x in scope.get('capture') or []) or 'none'}",
        f"techniques {_techniques(scope)}",
        f"recheck {_recheck(scope)}",
    ]
    # The address families, only when the scope names one, so the signer sees that IPv6 is on. Absent reads [4].
    if "address_families" in scope or "resolved_families" in scope:

        def families(field: str) -> str:
            if field not in scope:
                return "4 by default"
            value = scope[field]
            return ", ".join(str(x) for x in value) if isinstance(value, list) else str(value)

        parts.append(f"address families {families('address_families')}, resolved families {families('resolved_families')}")
    # Which targets are marked staging and which production, only when the scope marks any. A target with no row is production.
    if "environments" in scope:
        parts.append(f"environments {_environments(scope['environments'])}")
    # The authority the scope claims, and how the target's owner is to prove it (decision 0014).
    auth = scope.get("authorization") if isinstance(scope.get("authorization"), dict) else {}
    proof = f"authorization {auth.get('mode') or 'none'}"
    if auth.get("token"):
        proof += f", owner's record token {auth.get('token')}"
    if auth.get("well_known"):
        proof += f", file proof for {', '.join(str(h) for h in auth['well_known'])}"
    attested = [a for a in auth.get("attested") or [] if isinstance(a, dict)]
    if attested:
        proof += ", attested " + ", ".join(f"{a.get('range')} ({a.get('owner')}{', account ' + str(a['cloud_account']) if a.get('cloud_account') else ''})" for a in attested)
    parts.append(proof)
    added, removed = passkey.approver_diff(passkey.approvers(scope), pin)
    if added or removed:
        parts.append(f"APPROVER CHANGE: adds {', '.join(added) or 'none'}; removes {', '.join(removed) or 'none'}")
    parts.extend(passkey.key_changes(passkey.approvers(scope), pin))
    return "; ".join(parts)


def _count(n: int) -> str:
    if n == 1:
        return "1 address"
    # A network holds a power of two; past 2^32 the digits stop being readable.
    return f"{n:,} addresses" if n <= 2**32 else f"2^{n.bit_length() - 1} addresses"


def _special(net: addresses.Network) -> bool:
    """Whether a range lies wholly inside the gate's special_ranges, which addresses.NON_GLOBAL_V4 and V6 copy.

    The rows are merged first, so a range spanning two adjacent rows counts.
    For IPv6, everything outside global unicast, 2000::/3, is reserved and so
    special too, as addresses.special_row reads it.
    """
    if net.version == 6 and not net.overlaps(addresses.UNICAST_V6):
        return True
    rows = addresses.NON_GLOBAL_V4 if net.version == 4 else addresses.NON_GLOBAL_V6
    return any(net.subnet_of(row) for row in ipaddress.collapse_addresses(rows))  # type: ignore[arg-type]


def target_lines(scope: dict[str, Any]) -> list[str]:
    """One line per address or range under `targets`, for a person signing with the key file alone (GA-236).

    Each line gives the address count, `public` or `private`, `wider than /16`
    for IPv4 or `wider than /48` for IPv6, and the never-connect rows it sits
    in or holds. Private means wholly inside special-purpose space that is not
    globally routable (`_special`); a range that holds any global address is
    public. An IPv4-mapped range at /96 or narrower is read as the IPv4 network
    it maps, as the gate reads it, and its line says so. A hostname gets no
    line, and targets that are not a list get none. Nothing here touches the
    network or a registry.
    """
    targets = scope.get("targets")
    lines: list[str] = []
    for entry in targets if isinstance(targets, list) else []:
        if not isinstance(entry, str):
            continue
        try:
            net = ipaddress.ip_network(addresses.canonical(entry.lower().rstrip(".")), strict=False)
        except (ValueError, addresses.AddressError):
            continue
        flags = []
        if isinstance(net, ipaddress.IPv6Network) and net.subnet_of(addresses.MAPPED) and net.network_address.ipv4_mapped is not None:
            net = ipaddress.IPv4Network((net.network_address.ipv4_mapped, net.prefixlen - 96))
            flags.append(f"read as {net}")
        flags += [_count(net.num_addresses), "private" if _special(net) else "public"]
        widest = 16 if net.version == 4 else 48
        if net.prefixlen < widest:
            flags.append(f"wider than /{widest}")
        rows = addresses.NEVER_V4 if net.version == 4 else addresses.NEVER_V6
        kinds = list(dict.fromkeys(kind for row, kind in rows if net.overlaps(row)))
        if net.num_addresses == 1 and kinds:
            flags.append(f"on the never-connect list ({addresses.never_kind(net.network_address)})")
        elif kinds:
            inside = any(net.subnet_of(row) for row, _ in rows)  # type: ignore[arg-type]
            flags.append(("on the never-connect list" if inside else "holds addresses on the never-connect list") + f" ({', '.join(kinds)})")
        lines.append(f"target {entry}: {', '.join(flags)}")
    return lines


def sign(scope_path: Path, private_key_path: Path, passkey_signer: PasskeySigner | None = None, change_approvers: bool = False) -> Path:
    """Sign the scope and write the detached signature next to it, with a passkey assertion when it needs one.

    A scope whose engagement has pinned approvers is signed by one of them,
    and the pin then records this scope as the latest. A change to the
    approver list also needs `change_approvers`, the operator saying so on
    purpose; the pin then moves to the new list, or is dropped when the list
    is empty.

    A scope with two ai_endpoints entries for one host, or an entry whose
    target names no one host (ai_endpoint_problem), is refused before
    anything is signed, asked or written, as verify refuses it.
    """
    doc = load(scope_path)
    document = canonical_bytes(doc)
    # After canonical_bytes, which refuses a value that is not plain JSON, so the reason's ids are plain JSON too.
    duplicate = ai_endpoint_problem(doc) or mcp_server_problem(doc)
    if duplicate is not None:
        raise ScopeError(f"{scope_path}: {duplicate}")
    signature = _private_key(private_key_path).sign(document)
    listed = passkey.approvers(doc)
    engagement = str(doc.get("engagement"))
    try:
        pin = passkey.pinned(engagement)
        assertion = None
        replaced = passkey.key_changes(listed, pin)
        if replaced:
            raise ScopeError(f"{scope_path}: {'; '.join(replaced)}; an authenticator never changes the key behind a credential ID, so this is refused")
        if pin is not None and passkey.pinned_form(listed) != pin["approvers"] and not change_approvers:
            added, removed = passkey.approver_diff(listed, pin)
            raise ScopeError(
                f"{scope_path} changes the pinned approvers (adds {', '.join(added) or 'none'}; removes {', '.join(removed) or 'none'}); "
                "if you mean it, sign again with --change-approvers"
            )
        if listed or pin is not None:
            if passkey_signer is None:
                raise ScopeError(f"{scope_path} needs a passkey signature from {'a pinned' if pin is not None else 'a listed'} approver")
            signers = passkey.scope_signers(listed, pin)
            if not signers:
                raise ScopeError(f"{scope_path}: no pinned passkey stays on the new approver list, so none can sign the change; keep one, sign, then remove it in a second change")
            # On a change, only a passkey that is pinned and stays on the list may sign it.
            assertion = passkey_signer(document, signers, summary(doc, pin))
            passkey.check_scope(unverified(doc), document, assertion, moving=True)
    except passkey.PasskeyError as exc:
        raise ScopeError(str(exc)) from exc
    out = signature_path(scope_path)
    out.write_text(base64.b64encode(signature).decode("ascii") + "\n", encoding="ascii")
    extra = passkey_path(scope_path)
    if assertion is None:
        extra.unlink(missing_ok=True)
    else:
        extra.write_text(json.dumps(assertion, indent=2) + "\n", encoding="utf-8")
        passkey.write_pin(engagement, listed, hashlib.sha256(document).hexdigest())
    return out


# A host name as the gate's `hostname` rule reads one: ASCII letters, digits and hyphens in labels of 1 to 63 characters
# joined by dots, no label starting or ending with a hyphen.
_HOST_NAME = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*")


def _endpoint_host(target: str) -> str | None:
    """The one host an ai_endpoints target names, as naming.canonical_target spells it, or None when it names none.

    None for a target that function refuses (a name that is not ASCII, an IPv6 address with a zone) and for one it reads
    as a name that is no host name: two trailing dots, brackets, a slash, an underscore, or a last label of digits
    alone, which an address reader may take as an address (192.0.2.010 as 192.0.2.8)."""
    try:
        host = naming.canonical_target(target)
    except naming.GraphError:
        return None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST_NAME.fullmatch(host) or host.rsplit(".", 1)[-1].isdigit():
            return None
    return host


def ai_endpoint_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's ai_endpoints entries are refused, or None when they are not: an entry whose target names no one
    host scope matching can read (_endpoint_host), or two entries for one host.

    verify refuses such a scope, and sign and knight scope sign (cli._sign_checked) refuse to sign it, so no caller
    signs what verify would refuse. sign runs no schema check, so a list or an entry the schema refuses can reach this
    function: an entry that is not a mapping or whose target is not text is passed over, and verify refuses it at the
    schema check, which runs first there.
    """
    # One host has one model endpoint. Scope matching reads a target as naming.canonical_target
    # spells it: a name in lower case with one trailing dot removed, and an IP address in canonical form, an IPv4-mapped
    # IPv6 address as its IPv4 address and IPv6 compressed. So two ai_endpoints entries for one host, however each is
    # spelled, are refused, and so is an entry whose target that reading cannot fold into one host, since two spellings
    # of its host could not be told apart. Each reason quotes ids alone, escaped by json.dumps, and never a target.
    hosts: dict[str, Any] = {}
    entries = scope.get("ai_endpoints")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("target"), str):
            continue
        host = _endpoint_host(entry["target"])
        if host is None:
            return (f"ai_endpoints entry {json.dumps(entry.get('id'))} has a target scope matching cannot read as one "
                    "host: a host name of ASCII letters, digits and hyphens in labels of 1 to 63 characters joined by "
                    "dots, with one trailing dot at most and a last label that is not all digits, or an IP address with "
                    "no zone; write the target so and sign the scope again")
        if host in hosts:
            return (f"ai_endpoints entries {json.dumps(hosts[host])} and {json.dumps(entry.get('id'))} name one target as scope "
                    "matching reads a target: a name in lower case with one trailing dot removed, and an IP address in "
                    "canonical form, an IPv4-mapped IPv6 address as its IPv4 address and IPv6 compressed; one host has one "
                    "model endpoint, so list one entry per target and sign the scope again")
        hosts[host] = entry.get("id")
    return None


def mcp_server_problem(scope: dict[str, Any]) -> str | None:
    """Why a scope's mcp_servers entries are refused, or None when they are not: an entry whose target names no one host
    scope matching can read (_endpoint_host), or two entries for one port of one host.

    verify and sign refuse such a scope, as they refuse what ai_endpoint_problem names. An entry that is not a mapping,
    or whose target is not text or whose port is not a whole number, is passed over: sign runs no schema check, and
    verify refuses it at the schema check, which runs first there.
    """
    # One port of one host has one Model Context Protocol (MCP) server. Two entries whose targets fold to one host, as
    # _endpoint_host folds them, on one port would each be picked by a call spelled its way, so they are refused, and so
    # is an entry whose target that reading cannot fold. Each reason quotes ids alone, escaped by json.dumps.
    seen: dict[tuple[str, int], Any] = {}
    entries = scope.get("mcp_servers")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or not isinstance(entry.get("target"), str) or type(entry.get("port")) is not int:
            continue
        host = _endpoint_host(entry["target"])
        if host is None:
            return (f"mcp_servers entry {json.dumps(entry.get('id'))} has a target scope matching cannot read as one "
                    "host: a host name of ASCII letters, digits and hyphens in labels of 1 to 63 characters joined by "
                    "dots, with one trailing dot at most and a last label that is not all digits, or an IP address with "
                    "no zone; write the target so and sign the scope again")
        key = (host, entry["port"])
        if key in seen:
            return (f"mcp_servers entries {json.dumps(seen[key])} and {json.dumps(entry.get('id'))} name one target and "
                    "port as scope matching reads a target: a name in lower case with one trailing dot removed, and an IP "
                    "address in canonical form, an IPv4-mapped IPv6 address as its IPv4 address and IPv6 compressed; one "
                    "port of one host has one MCP server, so list one entry per target and port and sign the scope again")
        seen[key] = entry.get("id")
    return None


def verify(scope_path: Path, public_key_path: Path, read_only: bool = False) -> dict[str, Any]:
    """Return the scope with `signature_verified: true` if, and only if, its signature is valid.

    With `read_only`, as knightd verifies, every check runs as before and in the same order, and the three writes of
    the passkey half (`passkey.note_fresh`, `passkey.write_pin`, `passkey.record_policy`) are skipped. When one of
    them would have written, it raises Unrecorded once every check has passed, naming what is missing and RECORDS.
    """
    scope = load(scope_path)
    sig_file = signature_path(scope_path)
    try:
        signature = base64.b64decode(sig_file.read_text(encoding="ascii").strip(), validate=True)
    except (OSError, ValueError) as exc:
        raise ScopeError(f"no readable signature at {sig_file}: {exc}") from exc
    try:
        _public_key(public_key_path).verify(signature, canonical_bytes(scope))
    except InvalidSignature as exc:
        raise ScopeError(f"signature on {scope_path} does not match its contents") from exc
    # A correct signature over a malformed scope is still refused: the schema
    # catches a misspelled field the gate would otherwise just not read.
    from knight.schema import check_scope

    problems = check_scope({"scope": unverified(scope)})
    if problems:
        shown = "; ".join(problems[:5]) + (f"; and {len(problems) - 5} more" if len(problems) > 5 else "")
        raise ScopeError(f"{scope_path} does not match the scope schema: {shown}")
    duplicate = ai_endpoint_problem(scope) or mcp_server_problem(scope)
    if duplicate is not None:
        raise ScopeError(f"{scope_path}: {duplicate}")
    verified = unverified(scope)
    auth = verified.get("authorization")
    if not isinstance(auth, dict):
        raise ScopeError(f"{scope_path} has no authorization block")
    _check_passkey(scope_path, verified, read_only, public_key_path)
    auth["signature_verified"] = True
    return verified


def _check_passkey(scope_path: Path, scope: dict[str, Any], read_only: bool = False, public_key_path: Path | None = None) -> None:
    """The passkey half of verify. A scope with no approvers and no pin passes untouched. With `read_only`, each write
    is replaced by the read that decides whether it would write, in the same place."""
    extra = passkey_path(scope_path)
    assertion = None
    if extra.exists():
        try:
            assertion = json.loads(extra.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
            raise ScopeError(f"cannot read passkey signature {extra}: {exc}") from exc
    # Imported here: audit imports approval, which imports this module.
    from knight import audit

    missing: list[str] = []
    try:
        engagement = str(scope.get("engagement"))
        current = passkey.settings()
        pins = passkey.read_pins()
        pin = pins.get(passkey.pin_key(engagement))
        document = canonical_bytes(scope)
        checked = passkey.check_scope(scope, document, assertion, current)
        if pin is None:
            others = sorted(p["engagement"] for k, p in pins.items() if k != passkey.pin_key(engagement))
            if others and not read_only:
                passkey.note_fresh(engagement, others)
            elif others and not passkey.fresh_noted(engagement):
                missing.append("the note that it starts without the passkey pin other engagements here have")
            if checked is not None and not read_only:
                # Trust on first use: the first verified approvers are the ones a later change must get past.
                passkey.write_pin(engagement, passkey.approvers(scope), hashlib.sha256(document).hexdigest())
            elif checked is not None:
                missing.append("the pin of its passkey approvers")
        force = checked is not None or pin is not None
        if not read_only:
            passkey.record_policy(engagement, current, force=force)
        elif passkey.policy_record(engagement, current, force=force) is not None:
            missing.append("the passkey settings in force")
    except (passkey.PasskeyError, audit.AuditError) as exc:
        raise ScopeError(f"{scope_path}: {exc}") from exc
    except UnicodeDecodeError as exc:
        # The policy record reads the engagement's audit chain; a byte that is not UTF-8 there is a chain that does not verify.
        raise ScopeError(f"{scope_path}: the audit chain does not verify: it holds bytes that are not UTF-8 text: {exc}") from exc
    if missing:
        raise Unrecorded(f"{scope_path}: engagement {engagement} has not recorded {'; '.join(missing)}, and a read only "
                         f"verify writes nothing; run {RECORDS} {scope_path} --pub {public_key_path or '<public key>'} "
                         "once to record it")


def add_approver(scope_path: Path, entry: dict[str, Any]) -> str:
    """Add one approver to the scope file and return the file's old text, so a failed signing can put it back.

    With no `approvers` key yet, the entry is appended as text, which keeps
    the file's comments. Otherwise the file is written out again, which drops
    them; the caller says so.
    """
    old = scope_path.read_text(encoding="utf-8")
    current = load(scope_path)
    listed = current.get("approvers")
    if listed is not None and not isinstance(listed, list):
        raise ScopeError(f"{scope_path}: approvers is not a list")
    if any(isinstance(a, dict) and a.get("credential_id") == entry["credential_id"] for a in listed or []):
        raise ScopeError("this passkey is already a listed approver")
    if listed is None:
        lines = old.splitlines()
        if "scope:" not in lines:
            raise ScopeError(f"{scope_path} does not open its scope with a plain `scope:` line; add the approver by hand")
        # Indent like the scope's first field, so the appended block lands inside the scope mapping.
        fields = [ln for ln in lines[lines.index("scope:") + 1 :] if ln.strip() and not ln.lstrip().startswith("#")]
        indent = fields[0][: len(fields[0]) - len(fields[0].lstrip())] if fields else "  "
        block = yaml.safe_dump({"approvers": [entry]}, sort_keys=False, default_flow_style=False)
        text = old.rstrip("\n") + "\n" + "".join(f"{indent}{ln}\n" for ln in block.splitlines())
    else:
        doc = yaml.safe_load(old)
        doc["scope"]["approvers"] = [*listed, entry]
        text = yaml.safe_dump(doc, sort_keys=False, default_flow_style=False)
    scope_path.write_text(text, encoding="utf-8")
    try:
        landed = load(scope_path).get("approvers", [])[-1:] == [entry]
    except ScopeError:
        landed = False
    if not landed:
        scope_path.write_text(old, encoding="utf-8")
        raise ScopeError(f"{scope_path} could not take the approver as text; add it by hand")
    return old
