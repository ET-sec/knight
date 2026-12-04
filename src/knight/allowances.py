"""The allowance register: every place Knight still accepts a classical-only algorithm, written down so it can close.

The rule: nothing that works today is switched off. Instead each place that still accepts an
algorithm with no post-quantum half is a row here, with an id, the file and symbols, what it accepts in closed words
(ACCEPTS), why it cannot close yet, and what closes it. The first rows are the inventory of the post-quantum floor
plan (section 1, tiers 1 to 3); the inventory rows that accept nothing classical are in NOT_ALLOWANCES with the
reason, so the inventory is whole.

A site asks `is_open(id)` (or `require(id)`) before it accepts the classical form. Both fail closed for an id the
register does not hold, so removing a row closes that door at every site that asks for it.
"""

from __future__ import annotations

import types
from collections.abc import Callable, Mapping
from dataclasses import dataclass

# What a row accepts, in closed words. A row's `accepts` holds these words only (tests/test_allowances.py).
# Read only (types.MappingProxyType), as NOT_ALLOWANCES and the table by id, so an item write raises. What this protects:
# an item written into or deleted from these tables, and (for the table by id) a rebinding of the module name, since
# is_open and require hold the table in a closure made once (_lookups) and take the id alone. It does not stop code in
# this process that edits a closure cell or replaces the functions themselves.
ACCEPTS: Mapping[str, str] = types.MappingProxyType({
    "ed25519": "an Ed25519 signature or key alone",
    "ecdsa-p256": "an ECDSA P-256 signature or key",
    "ecdsa-p384": "an ECDSA P-384 signature or key",
    "rsa": "an RSA signature or key",
    "ed448": "an Ed448 signature",
    "x25519-alone": "an X25519 key exchange with no ML-KEM half",
    "tls-1.2": "a TLS 1.2 handshake",
    "classical-tls-group": "a TLS key exchange group with no post-quantum half",
    "classical-ssh": "SSH host and user keys of classical types, chosen outside Knight's files",
    "upstream-signature": "a signature whose algorithm an upstream project chooses",
    "classical-certificate": "an X.509 certificate chain signed with RSA or elliptic curve keys that authenticates a link",
})

# What closes a tier 3 row: never a refusal, since the far end chooses (rule 2).
_TARGET_CHOOSES = "the far end chooses, so no refusal closes it"
_OFFER_AND_RECORD = "not closed by refusal: P10 offers the hybrid group first and P11 records what was agreed"


class AllowanceClosed(Exception):
    """A site asked for an allowance the register does not hold: the door is closed."""


@dataclass(frozen=True)
class Allowance:
    id: str
    where: tuple[tuple[str, str], ...]  # (file, symbol) pairs, the file relative to the repository root
    accepts: tuple[str, ...]
    why_open: str
    closes_with: str


def _row(ident: str, where: tuple[tuple[str, str], ...], accepts: tuple[str, ...], why_open: str, closes_with: str) -> Allowance:
    return Allowance(ident, where, accepts, why_open, closes_with)


def _in(file: str, *symbols: str) -> tuple[tuple[str, str], ...]:
    return tuple((file, symbol) for symbol in symbols)


_OPERATOR_SIGNATURE_WHY = "every operator signature is Ed25519 alone until the signer pair reaches this site"
_SITES_MOVE = "P6: the site signs and verifies through knight.signer, a pair document, both halves"

ROWS: tuple[Allowance, ...] = (
    # Tier 1: Knight's own secrets and proofs.
    _row("t1-01-evidence-suite-2", _in("src/knight/evidence.py", "X25519", "SUITE_NAMES", "_KEMS", "Writer", "seal", "_read_header", "open_"),
         ("x25519-alone",),
         "Writer and seal write suite 2 when asked, and open_ opens a suite 2 object in any engagement",
         "P3 writes hybrid only; P2 and P3 open suite 2 only where the engagement's chain named it"),
    _row("t1-02-keystore-suite", _in("src/knight/keystore.py", "create", "_keys", "WriterCard", "_decode_card", "_anchor", "_writer_card", "USES"),
         ("x25519-alone",),
         "create takes any suite in evidence.SUITE_NAMES, and tests make suite 2 engagements with it",
         "P3: create refuses any suite but hybrid; P2 moves a stored suite 2 engagement to suite 1"),
    _row("t1-03-records-follow-card", _in("src/knight/records.py", "_seal", "store_stream", "stage_stream"),
         ("x25519-alone",),
         "every sealed write follows the card's suite, so a suite 2 card seals classical only",
         "P2 rewrites the card with suite 1; P3 refuses a suite 2 card for writing"),
    _row("t1-05-operator-key", _in("src/knight/scope.py", "generate_key", "_private_key", "_public_key", "sign", "verify"),
         ("ed25519",),
         _OPERATOR_SIGNATURE_WHY + "; the scope's detached signature is one base64 Ed25519 signature",
         "P4 (knight.signer) and P6: keygen writes both halves, the loaders return the pair"),
    _row("t1-06-anchor-pin", _in("src/knight/anchor.py", "fingerprint", "check_key", "fingerprint_file"),
         ("ed25519",),
         "the root-owned anchor pins Ed25519 public key fingerprints, and the maintainer installs a new anchor",
         "P5: the anchor pins a fingerprint over both public keys of the pair"),
    _row("t1-07-approval", _in("src/knight/approval.py", "sign", "verify"), ("ed25519",), _OPERATOR_SIGNATURE_WHY, _SITES_MOVE),
    _row("t1-08-batch", _in("src/knight/batch.py", "sign", "expand"), ("ed25519",), _OPERATOR_SIGNATURE_WHY, _SITES_MOVE),
    _row("t1-09-audit-statements", _in("src/knight/audit.py", "resume", "acknowledge", "repair", "release_hold", "_acknowledges", "_release_through"),
         ("ed25519",), _OPERATOR_SIGNATURE_WHY + "; chain entries store it as hexadecimal",
         _SITES_MOVE + "; the readers that verify stored statements again move with the writers; entries written "
         "before the pair read as classical history (Q3)"),
    _row("t1-10-callback", _in("src/knight/callback.py", "record", "_said"), ("ed25519",), _OPERATOR_SIGNATURE_WHY, _SITES_MOVE),
    _row("t1-11-close", _in("src/knight/close.py", "close"), ("ed25519",), _OPERATOR_SIGNATURE_WHY, _SITES_MOVE),
    _row("t1-12-reject", _in("src/knight/findings.py", "reject"), ("ed25519",), _OPERATOR_SIGNATURE_WHY, _SITES_MOVE),
    _row("t1-13-report", _in("src/knight/report.py", "sign", "_rejections", "_signatures", "_signer_holds"),
         ("ed25519",), _OPERATOR_SIGNATURE_WHY + "; the report reads every signed entry again",
         _SITES_MOVE + "; P7: _signer_holds hashes the signature document"),
    _row("t1-14-continue", _in("src/knight/cli.py", "_signed_continue", "_sign_checked") + _in("src/knight/control.py", "Control.check_signed"),
         ("ed25519",), _OPERATOR_SIGNATURE_WHY + "; the continue statement crosses the control socket, and the scope "
         "re-sign check verifies the new signature", _SITES_MOVE),
    _row("t1-15-plan-recorded-scope", _in("src/knight/plan.py", "check"), ("ed25519",), _OPERATOR_SIGNATURE_WHY, _SITES_MOVE),
    _row("t1-16-passkey-algorithms", _in("src/knight/passkey.py", "ALGORITHMS", "cose_key", "_check_signature", "verify_registration"),
         ("ecdsa-p256", "rsa", "ed25519", "classical-certificate"),
         "no authenticator makes a post-quantum passkey; ES256, RS256 and EdDSA are what they sign with, and their "
         "attestation certificates chain to classical roots",
         "a post-quantum COSE algorithm in the authenticators; until then a passkey counts only after the pair verifies"),
    _row("t1-17-authenticator-request", _in("src/knight/authenticator.py", "creation_options"),
         ("ecdsa-p256", "ed25519", "rsa"),
         "Knight asks an authenticator for the algorithms authenticators make",
         "as t1-16-passkey-algorithms"),
    _row("t1-18-client-cosign", _in("src/knight/authorize.py", "COSIGN_KEY_TYPES", "COSIGN_RSA_MIN_BITS", "cosign_keys", "ssh_verify"),
         ("ed25519", "ecdsa-p256", "rsa"),
         "the client signs with ssh-keygen; OpenSSH has no post-quantum key type",
         "P8 records the key class and refuses ssh-rsa if Q4 says so; a post-quantum OpenSSH key type for the rest"),
    _row("t1-19-ci-readable-keys", _in("src/knight/ci.py", "readable_keys", "_private_key", "RAW_ED25519_BYTES"),
         ("ed25519",),
         "it knows a raw 32-byte key only as Ed25519, so a raw ML-DSA seed beside the scope is not found",
         "P5: a raw 32-byte ML-DSA seed whose public key is pinned is found too"),
    _row("t1-20-doctor-signing-key", _in("src/knight/doctor.py", "signing_key"), ("ed25519",),
         "the check reads the signing key as Ed25519 alone",
         "P5: the check reads both halves of the pair"),
    _row("t1-21-upstream-signatures", _in("src/knight/supply.py", "verify_openpgp", "GOSUMDB"),
         ("upstream-signature", "ed25519"),
         "the upstream chooses the algorithm; Knight cannot add a post-quantum half to another project's signature",
         "never closed by Knight: the hash pins stay the floor, and a signature counts as a second factor only"),
    _row("t1-22-bundle", _in("src/knight/bundle.py", "sign") + _in("checker/knight_check.py", "ed25519_verify"), ("ed25519",),
         _OPERATOR_SIGNATURE_WHY, _SITES_MOVE),
    _row("t1-23-signer-format-1", _in("src/knight/signer.py", "verify_classical"), ("ed25519",),
         "every site signs format 1 (Ed25519 alone) until P6, so verify_classical takes it for a key not pinned as a "
         "pair; format 1 binds no kind, since it signs the bare bytes",
         "P6 moves every site to the pair; then format 1 reads only as history before the pair entry (Q3)"),
    # Tier 2: links where Knight is both ends.
    _row("t2-01-egress-tool-side", _in("egress/serve.py", "server_context") + _in("src/knight/egress.py", "Authority.make", "Authority._sign"),
         ("classical-tls-group", "ecdsa-p256", "classical-certificate"),
         "each catalog tool's own TLS client talks to the proxy, at TLS 1.3 alone since queue row 4; which groups each "
         "one offers is not yet measured",
         "P9 measures each tool's group, then requires the hybrid group; the ECDSA leaf stays until the tools' clients "
         "take an ML-DSA certificate"),
    _row("t2-06-lima-ssh", _in("vm/knight-re.yaml", "ssh") + _in("vm/knight-net.yaml", "ssh"), ("classical-ssh",),
         "Lima's SSH forwarder chooses its keys, and these files are confinement controls (AGENTS.md, Never run)",
         "the owner's change to the Lima files, and hybrid key exchange first where both ends support it"),
    # Tier 3: links to others. The far end chooses; Knight offers the hybrid first and records what was agreed.
    _row("t3-01-egress-upstream", _in("egress/serve.py", "upstream_context"), ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES, _OFFER_AND_RECORD),
    _row("t3-02-replay", _in("replay/replay.py", "tls_context"), ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES + " on the direct path to a target; the path through Knight's egress proxy needs TLS 1.3 "
         "(queue row 7)", _OFFER_AND_RECORD),
    _row("t3-03-agent-probe", _in("agent-probe/probe.py", "tls_context"), ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES, _OFFER_AND_RECORD),
    _row("t3-04-zap", _in("zap/baseline.py", "tls_context"), ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES + "; ZAP's own Java client in zap-active is not Knight's code", _OFFER_AND_RECORD),
    _row("t3-05-lab-target", _in("src/knight/lab.py", "make_pair") + _in("lab/lure/server.py", "tls_context"),
         ("tls-1.2", "classical-tls-group", "ecdsa-p256", "classical-certificate"),
         "the bundled lab plays a target, with a P-256 self-signed leaf",
         "queue row 4 sets TLS 1.3 by default and keeps one named old listener for tests of what Knight records"),
    _row("t3-06-broker-source", _in("broker/serve.py", "tls_context"), ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES + " (an OSINT source API)", _OFFER_AND_RECORD),
    _row("t3-07-osint-fetch", _in("osint/fetch.py", "main"), ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES + " (an OSINT source)", _OFFER_AND_RECORD),
    # t3-08 split: the hosts Knight chooses get TLS 1.3; the three far ends it
    # does not choose keep TLS 1.2 or later, each its own row.
    _row("t3-08-chosen-hosts", _in("src/knight/trust.py", "chosen_context")
         + _in("src/knight/doh.py", "https_resolver", "_Tracked", "ask") + _in("src/knight/supply.py", "_opener"),
         ("classical-tls-group", "classical-certificate"),
         "the DNS over HTTPS resolvers Knight ships and the release hosts its trust rows pin, at TLS 1.3 alone "
         "(trust.chosen_context, doh.https_resolver); their certificates and offered groups are theirs",
         "P10 offers the hybrid group first and records what was agreed"),
    _row("t3-08-rdap", _in("src/knight/doh.py", "https") + _in("src/knight/authorize.py", "rdap_owner"),
         ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES + " (the RDAP servers of registry operators worldwide; their TLS 1.3 support is not "
         "probed)", _OFFER_AND_RECORD),
    _row("t3-08-owner-server", _in("src/knight/doh.py", "https_at")
         + _in("src/knight/authorize.py", "Prover._served", "Prover._well_known_file", "security_txt"),
         ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES + " (the owner's own server, for the well-known file and security.txt; refusing its version "
         "would refuse a proof that works today)",
         _OFFER_AND_RECORD + "; the version agreed is recorded beside the proof"),
    _row("t3-08-dead-mans-switch", _in("src/knight/deadman.py", "https_sender"),
         ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES + " (the address the operator configures, any host)", _OFFER_AND_RECORD),
    _row("t3-09-dnssec", _in("src/knight/doh.py", "_SUPPORTED", "_SHA1"), ("rsa", "ecdsa-p256", "ecdsa-p384", "ed25519", "ed448"),
         "the owner's zone chooses its DNSSEC algorithms, and DNSSEC has no post-quantum algorithm in use",
         "a post-quantum DNSSEC algorithm in the zone; P11 records the class"),
    _row("t3-10-model-provider", _in("src/knight/providers.py", "send"), ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES + " (the hosted model)", _OFFER_AND_RECORD),
    _row("t3-11-opa-download", _in("src/knight/opa.py", "_fetch"), ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES + " (the release host); the SHA-256 pin is the floor", _OFFER_AND_RECORD),
    _row("t3-12-imagescan-fetch", _in("src/knight/imagescan.py", "_download"), ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES, _OFFER_AND_RECORD),
    _row("t3-13-repository-scripts", _in("scripts/check_images_arch.py", "http_fetch") + _in("scripts/guard_checks.py", "Api"),
         ("tls-1.2", "classical-tls-group", "classical-certificate"),
         _TARGET_CHOOSES + "; repository scripts, not the harness", _OFFER_AND_RECORD),
)

# The inventory rows that accept nothing classical-only, so they are no allowance, with the reason.
NOT_ALLOWANCES: Mapping[str, str] = types.MappingProxyType({
    "t1-04": "keystore FileCustody, passphrase custody and ARGON2ID are symmetric only",
    "t2-02": "the broker's tool side is plain HTTP inside the call's network namespace; no public key cryptography",
    "t2-03": "the model relay is HTTP on 127.0.0.1 and frames over a pipe; no public key cryptography",
    "t2-04": "the callback listener is plain HTTP, and its far end is a target",
    "t2-05": "the knightd control socket is a Unix socket checked by peer credentials; its statement is t1-14",
    "t2-07": "team transport is design only",
})

_BY_ID: Mapping[str, Allowance] = types.MappingProxyType({row.id: row for row in ROWS})


def _lookups(held: Mapping[str, Allowance]) -> tuple[Callable[[object], bool], Callable[[object], Allowance]]:
    """is_open and require over `held`, each taking the id alone. The module binds them once, over the real table, so
    neither a rebinding of allowances._BY_ID nor a table a caller hands in reaches what they read."""

    def is_open(allowance_id: object) -> bool:
        """Whether the register still holds this allowance. An id it does not hold is closed."""
        return isinstance(allowance_id, str) and allowance_id in held

    def require(allowance_id: object) -> Allowance:
        """The allowance, for a site about to accept the classical form; AllowanceClosed when the register does not
        hold it."""
        if not isinstance(allowance_id, str) or allowance_id not in held:
            shown = allowance_id if isinstance(allowance_id, str) and len(allowance_id) <= 64 else f"a {type(allowance_id).__name__}"
            raise AllowanceClosed(f"no open allowance {shown}: the classical form is refused here")
        return held[allowance_id]

    return is_open, require


is_open, require = _lookups(_BY_ID)


def table() -> str:
    """The register as text, one row per allowance."""
    lines = []
    for row in ROWS:
        where = "; ".join(f"{file} {symbol}" for file, symbol in row.where)
        lines.append(f"{row.id}\n  where: {where}\n  accepts: {', '.join(row.accepts)}\n"
                     f"  open because: {row.why_open}\n  closes with: {row.closes_with}")
    return "\n".join(lines)
