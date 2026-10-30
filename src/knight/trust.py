"""The release data the owner's proof trusts, pinned by SHA-256, and the one TLS context its HTTPS requests use.

Knight reads seven files from `config/authorization/` when it checks an owner's proof or looks a name off the lab
up: Mozilla's root certificates, the resolvers it ships, the DNS root trust anchors, the three RDAP bootstrap files and
the Public Suffix List. They sit in a tree the operator can write, so a same-user process could swap a root anchor and
choose which zone keys read as validated, or add a certificate authority and answer for any resolver. `verified`
returns a file's bytes only when their SHA-256 is the one in `PINNED`, read once, so what is parsed is what was
checked. `scripts/check_repo.py` fails when `PINNED` and `sources.toml` disagree.

`context` builds the TLS context for every request the owner's proof sends (`doh.https`): TLS 1.2 or later, a
certificate checked against the pinned bundle alone, and the host name checked. It never loads the default trust
store, so the `SSL_CERT_FILE` and `SSL_CERT_DIR` environment variables change nothing (07 NET-03, threat T-102).

The pins stop an edit to the data, not to Knight's code: whoever can change this file can change both. Step 3B moves
the pins to a root-owned file.

Acronyms: Secure Hash Algorithm 256 (SHA-256), Transport Layer Security (TLS), Domain Name System (DNS), Registration
Data Access Protocol (RDAP), Privacy-Enhanced Mail (PEM).
"""

from __future__ import annotations

import hashlib
import re
import ssl
from pathlib import Path

from knight.gate import repo_root

# File name in config/authorization -> SHA-256 of its bytes. Each value equals the file's `sha256` in sources.toml.
PINNED: dict[str, str] = {
    "cacert.pem": "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe",
    "resolvers.toml": "4b963416dc241a3272562da9d59b9f001f3da6b3f6cc98c906eb341a398de180",
    "root-anchors.xml": "3ccaab38830025ee0a0f6c1f25769427544f81ea2865aa860468f3ef5278b908",
    "rdap-ipv4.json": "f6ad30d1ebbd16fed6121e1eb54ae7db86edbf5e425345a040aa7893b0447d78",
    "rdap-ipv6.json": "3292eb71787b903f7a6798ff31f7f2239fb61ce346be142a3719ffa26deaf080",
    "rdap-dns.json": "e3419eb0b28dcc3a68dd3bb0e64429cb0d376c3883ca4c42317aea65fc0ab471",
    "public_suffix_list.dat": "ba7d836c0ea57a8bcf9f1fcb868066a7554bed029b441ecc6204ad8494a32612",
}
CA_BUNDLE = "cacert.pem"
# One certificate in the bundle; the lines between certificates are comments, some of them not ASCII.
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----")


class TrustError(Exception):
    """A pinned file cannot be read or differs from its pin, or a TLS context cannot be built from it."""


def folder() -> Path:
    """Where the pinned files ship: config/authorization under the gate's root."""
    return repo_root() / "config" / "authorization"


def verified(name: str, where: Path | None = None) -> bytes:
    """The bytes of pinned file `name` in `where` (default `folder()`), read once and checked against `PINNED`."""
    expected = PINNED.get(name)
    path = (where if where is not None else folder()) / name
    if expected is None:
        raise TrustError(f"{path} is not a file Knight pins")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise TrustError(f"cannot read {str(path)!r}: {exc}") from exc
    got = hashlib.sha256(data).hexdigest()
    if got != expected:
        raise TrustError(f"{path} differs from the release Knight pins (SHA-256 {got[:12]}, pinned {expected[:12]} in "
                         "src/knight/trust.py); restore the file Knight shipped")
    return data


def context(cafile: Path | None = None) -> ssl.SSLContext:
    """A client TLS context that trusts the pinned bundle alone, or `cafile` when a test names its own authority."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    if cafile is not None:
        ctx.load_verify_locations(cafile=str(cafile))
        return ctx
    certificates = PEM.findall(verified(CA_BUNDLE))
    if not certificates:
        raise TrustError(f"{folder() / CA_BUNDLE} holds no certificate")
    try:
        ctx.load_verify_locations(cadata=b"\n".join(certificates).decode("ascii"))
    except (ssl.SSLError, ValueError) as exc:
        raise TrustError(f"{folder() / CA_BUNDLE} does not load: {exc}") from exc
    return ctx
