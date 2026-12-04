"""The release data the owner's proof trusts, pinned by SHA-256, and the one TLS context its HTTPS requests use.

Knight reads seven files from `config/authorization/` when it checks an owner's proof or looks a name off the lab
up: Mozilla's root certificates, the resolvers it ships, the DNS root trust anchors, the three RDAP bootstrap files and
the Public Suffix List. They sit in a tree the operator can write, so a same-user process could swap a root anchor and
choose which zone keys read as validated, or add a certificate authority and answer for any resolver. `verified`
returns a file's bytes only when their SHA-256 is the one in `PINNED`, read once, so what is parsed is what was
checked. It reads as the admission checks read a batch file: no link followed, no wait on a FIFO, a regular file
only, and at most `MAX_BYTES`, so a FIFO or a device in a pinned file's place is refused at once. `scripts/check_repo.py`
fails when `PINNED` and `sources.toml` disagree.

`context` builds the TLS context for the owner's proof's requests to far ends Knight does not choose (`doh.https`,
`doh.https_at`): TLS 1.2 or later, a certificate checked against the pinned bundle alone, and the host name checked. It never loads the default trust
store, so the `SSL_CERT_FILE` and `SSL_CERT_DIR` environment variables change nothing (07 NET-03, threat T-102).
`chosen_context` is the same with TLS 1.3 alone, for the hosts Knight itself chooses: the resolvers it ships
(`resolver_urls`, sent through `doh.https_resolver`) and the release hosts its trust rows pin (supply.py). The far ends Knight does not choose (the
Registration Data Access Protocol (RDAP) servers, the owner's own server for the well-known file, the dead man's switch
address) keep `context`, so a proof that works today is not refused for its version (post-quantum floor).

The pins stop an edit to the data, not to Knight's code: whoever can change this file can change both. Step 3B moves
the pins to a root-owned file.

Acronyms: Secure Hash Algorithm 256 (SHA-256), Transport Layer Security (TLS), Domain Name System (DNS), Registration
Data Access Protocol (RDAP), Privacy-Enhanced Mail (PEM).
"""

from __future__ import annotations

import hashlib
import os
import re
import ssl
import stat
import tomllib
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
RESOLVERS = "resolvers.toml"
# The largest pinned file, the Public Suffix List, is about 330 KB; a file over the cap is refused unread past it.
MAX_BYTES = 4 * 1024 * 1024
# As admission.OPEN_FLAGS: never through a symlink, never waiting on a FIFO, never taking a terminal.
OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY | os.O_CLOEXEC
# One certificate in the bundle; the lines between certificates are comments, some of them not ASCII.
PEM = re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----")


class TrustError(Exception):
    """A pinned file cannot be read or differs from its pin, or a TLS context cannot be built from it."""


def folder() -> Path:
    """Where the pinned files ship: config/authorization under the gate's root."""
    return repo_root() / "config" / "authorization"


def verified(name: str, where: Path | None = None) -> bytes:
    """The bytes of pinned file `name` in `where` (default `folder()`), read once and checked against `PINNED`: a
    regular file opened with no link followed and no wait on a FIFO, of at most MAX_BYTES."""
    expected = PINNED.get(name)
    path = (where if where is not None else folder()) / name
    if expected is None:
        raise TrustError(f"{path} is not a file Knight pins")
    data = _read(path)
    got = hashlib.sha256(data).hexdigest()
    if got != expected:
        raise TrustError(f"{path} differs from the release Knight pins (SHA-256 {got[:12]}, pinned {expected[:12]} in "
                         "src/knight/trust.py); restore the file Knight shipped")
    return data


def _read(path: Path) -> bytes:
    """The bytes of the pinned file at `path`, or TrustError naming the path: a regular file of at most MAX_BYTES,
    opened with OPEN_FLAGS, so a FIFO or a device is refused at once and a link in the file's place is refused.
    O_NOFOLLOW guards the last name only: a linked parent folder is still followed, and the SHA-256 pin `verified`
    checks on these bytes stays the control on what is read."""
    try:
        fd = os.open(path, OPEN_FLAGS)
    except OSError as exc:
        raise TrustError(f"cannot read {str(path)!r}: {exc}") from exc
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise TrustError(f"cannot read {str(path)!r}: it is not a regular file")
        chunks: list[bytes] = []
        size = 0
        while chunk := os.read(fd, MAX_BYTES + 1 - size):
            chunks.append(chunk)
            size += len(chunk)
            if size > MAX_BYTES:
                raise TrustError(f"cannot read {str(path)!r}: it is larger than {MAX_BYTES} bytes")
    except OSError as exc:
        raise TrustError(f"cannot read {str(path)!r}: {exc}") from exc
    finally:
        os.close(fd)
    return b"".join(chunks)


def resolver_urls(where: Path | None = None) -> tuple[str, ...]:
    """The resolver URLs in the pinned resolvers.toml (in `where`, or folder()), in the file's order: the DNS over
    HTTPS hosts Knight chooses, which get TLS 1.3. The one parser of that file (authorize.shipped_resolvers reads
    through it); authorize.Prover reads it once, before any request, and no request reads it."""
    path = (where or folder()) / RESOLVERS
    try:
        doc = tomllib.loads(verified(RESOLVERS, where).decode("utf-8"))
        urls = tuple(entry["url"] for entry in doc["resolver"])
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, KeyError, TypeError) as exc:
        raise TrustError(f"cannot read {str(path)!r}: {exc!r}") from exc
    if not all(isinstance(url, str) for url in urls):
        raise TrustError(f"{path} names a resolver that is not a URL")
    return urls


def chosen_context(cafile: Path | None = None) -> ssl.SSLContext:
    """`context` with TLS 1.3 alone, for a host Knight chooses: a resolver it ships or a release host a trust row pins."""
    return _context(cafile, ssl.TLSVersion.TLSv1_3)


def context(cafile: Path | None = None) -> ssl.SSLContext:
    """A client TLS context that trusts the pinned bundle alone, or `cafile` when a test names its own authority."""
    return _context(cafile, ssl.TLSVersion.TLSv1_2)


def _context(cafile: Path | None, minimum: ssl.TLSVersion) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    try:
        ctx.minimum_version = minimum
    except ValueError as exc:
        # A runtime whose TLS library lacks the version cannot require it: Knight's own fault, never the far end's.
        shown = "TLS 1.3" if minimum == ssl.TLSVersion.TLSv1_3 else "TLS 1.2"
        raise TrustError(f"this Python's TLS library cannot require {shown}: {exc}") from exc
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
