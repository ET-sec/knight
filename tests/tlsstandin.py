"""A test certificate authority and a TLS stand-in server, for the https clients of the tools that carry a secret.

`Authority` makes a fresh P-256 authority in a folder and writes its certificate there as a bundle, `bundle`, which a
client under test loads in place of the image's pinned one. It signs leaves for names or IP addresses, valid now or
expired, and makes self-signed leaves no authority signed. Each leaf comes back as a server context.

`TLSStandIn` serves one context on 127.0.0.1: each connection is handshaken first, and only a connection whose
handshake completed is read. `handshakes` counts the handshakes that completed, `refused` those that did not, and
`requests` holds each request read after a handshake, so a test that expects a client to stop at the certificate holds
`requests` empty: the stand-in read no request byte.

`PlainHTTP` is a plain HTTP server that answers any bytes with 400 and closes, as a server that speaks no TLS answers
a handshake on its port; `read` keeps what it was sent.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
import socketserver
import ssl
import threading
from pathlib import Path
from typing import Any, Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.x509.oid import NameOID

Answer = Callable[[Any, bytes], "bytes | None"]


def _name(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _alt(names: tuple[str, ...]) -> x509.SubjectAlternativeName:
    entries: list[x509.GeneralName] = []
    for name in names:
        try:
            entries.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            entries.append(x509.DNSName(name))
    return x509.SubjectAlternativeName(entries)


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_pem(key: Any) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


class Authority:
    """A fresh test authority whose certificate is written to `bundle` in `folder`."""

    def __init__(self, folder: Path, label: str = "Knight test authority") -> None:
        self.folder = folder
        self._key = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.timezone.utc)
        self.cert = (
            x509.CertificateBuilder().subject_name(_name(label)).issuer_name(_name(label))
            .public_key(self._key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5)).not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                         data_encipherment=False, key_agreement=False, key_cert_sign=True,
                                         crl_sign=True, encipher_only=False, decipher_only=False), critical=True)
            .sign(self._key, hashes.SHA256())
        )
        self.bundle = folder / f"{label.replace(' ', '-')}.pem"
        self.bundle.write_bytes(_pem(self.cert))
        self._count = 0

    def leaf(self, *names: str, expired: bool = False, self_signed: bool = False, key_type: str = "ecdsa",
             tls12: bool = False, ciphers: str | None = None) -> tuple[ssl.SSLContext, bytes]:
        """A server context holding a leaf for `names`, signed by this authority (or by itself), valid now or expired a
        day ago, its key a P-256 one (key_type ecdsa), a Rivest Shamir Adleman (RSA) 2048 one (rsa) or a Module-Lattice
        Digital Signature Algorithm (ML-DSA) 65 one (mldsa), the context speaking TLS
        1.2 at most when `tls12`, and TLS 1.2 at most with only the suites `ciphers` names when it is given; and the
        leaf's DER bytes, whose SHA-256 a client records."""
        made: Any = {"ecdsa": lambda: ec.generate_private_key(ec.SECP256R1()),
                     "rsa": lambda: rsa.generate_private_key(65537, 2048),
                     "mldsa": mldsa.MLDSA65PrivateKey.generate}[key_type]
        key = made()
        now = dt.datetime.now(dt.timezone.utc)
        start, end = (now - dt.timedelta(days=10), now - dt.timedelta(days=1)) if expired else (
            now - dt.timedelta(minutes=5), now + dt.timedelta(days=1))
        builder = (
            x509.CertificateBuilder().subject_name(_name(names[0]))
            .issuer_name(_name(names[0]) if self_signed else self.cert.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(start).not_valid_after(end)
            .add_extension(_alt(names), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        )
        signer = key if self_signed else self._key
        cert = builder.sign(signer, None if key_type == "mldsa" and self_signed else hashes.SHA256())
        self._count += 1
        chain = self.folder / f"leaf-{self._count}.pem"
        chain.write_bytes(_pem(cert) + _key_pem(key))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(chain)
        if tls12 or ciphers is not None:
            context.maximum_version = ssl.TLSVersion.TLSv1_2
        if ciphers is not None:
            context.set_ciphers(ciphers)
        return context, cert.public_bytes(serialization.Encoding.DER)


class TLSStandIn:
    """A server on 127.0.0.1 that handshakes `context` on each connection and reads a request only after it.

    `answer(message, raw)` gives the reply bytes for one request: `message` its JSON body, or None, and `raw` the
    request read. An exception it raises is kept in `errors`."""

    def __init__(self, context: ssl.SSLContext, answer: Answer) -> None:
        self.requests: list[bytes] = []
        self.errors: list[BaseException] = []
        self.handshakes = 0
        self.refused = 0
        self.versions: list[str | None] = []
        self._lock = threading.Lock()
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.settimeout(5)
                try:
                    conn = context.wrap_socket(self.request, server_side=True)
                except (ssl.SSLError, OSError):
                    with outer._lock:
                        outer.refused += 1
                    return
                with outer._lock:
                    outer.handshakes += 1
                    outer.versions.append(conn.version())
                try:
                    reader = conn.makefile("rb")
                    raw = b""
                    while (line := reader.readline(65537)) not in (b"", b"\r\n", b"\n"):
                        raw += line
                    raw += line
                    length = re.search(rb"(?im)^content-length:\s*(\d+)\s*$", raw)
                    body = reader.read(int(length.group(1))) if length else b""
                    if raw or body:
                        with outer._lock:
                            outer.requests.append(raw + body)
                    try:
                        message = json.loads(body)
                    except ValueError:
                        message = None
                    try:
                        reply = answer(message, raw + body)
                    except Exception as exc:
                        outer.errors.append(exc)
                        return
                    if reply is not None:
                        conn.sendall(reply)
                except OSError:
                    pass
                finally:
                    conn.close()

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def settled(self, connections: int, seconds: float = 5.0) -> bool:
        """Whether `connections` handshakes have ended, either way, within `seconds`: a client that gave up on the
        certificate can return before the stand-in's side of the handshake does."""
        deadline = threading.Event()
        for _ in range(int(seconds / 0.02)):
            with self._lock:
                if self.handshakes + self.refused >= connections:
                    return True
            deadline.wait(0.02)
        return False

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class PlainHTTP:
    """A plain HTTP server on 127.0.0.1 that answers whatever it is sent with 400, as an HTTP server answers a TLS
    handshake, and keeps every byte it read."""

    def __init__(self) -> None:
        self.read: list[bytes] = []
        outer = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.settimeout(5)
                try:
                    outer.read.append(self.request.recv(65536))
                    self.request.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except OSError:
                    pass

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def bio_handshake(client: ssl.SSLContext, server_pem: bytes, name: str, server: ssl.SSLContext | None = None,
                  agreed: list[str] | None = None) -> int | None:
    """One TLS handshake in memory between `client` and a server under `server_pem` (a leaf, then its key), or under
    `server` when given, the client asking for `name`: None when it completes, else the client's verify code. A
    completed handshake's suite name goes into `agreed` when given. An error that is not a failed check of the
    certificate is raised."""
    import tempfile

    if server is None:
        with tempfile.TemporaryDirectory() as folder:
            pair = Path(folder) / "pair.pem"
            pair.write_bytes(server_pem)
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(pair)
    c_in, c_out, s_in, s_out = ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO(), ssl.MemoryBIO()
    tls_client = client.wrap_bio(c_in, c_out, server_hostname=name)
    tls_server = server.wrap_bio(s_in, s_out, server_side=True)
    for _ in range(10):
        try:
            tls_client.do_handshake()
            if agreed is not None:
                agreed.append(tls_client.cipher()[0])
            return None
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLCertVerificationError as exc:
            return exc.verify_code
        s_in.write(c_out.read())
        try:
            tls_server.do_handshake()
        except ssl.SSLWantReadError:
            pass
        except ssl.SSLError:
            pass
        c_in.write(s_out.read())
    raise AssertionError("the handshake did not settle")


class LabBundle:
    """The file a lab call's tool reads in its pinned bundle's place, built as lab.bundle()
    builds it (the pinned bundle, then a lab authority made as `knight lab up --https` makes one), in `folder`, and two
    leaves that authority signed: `inside` for a lab name and `outside` for a name its name constraint does not permit."""

    INSIDE = "ledgerline.lab.test"
    OUTSIDE = "ledgerline.example.com"

    def __init__(self, folder: Path) -> None:
        from knight import lab, trust

        now = dt.datetime.now(dt.timezone.utc)
        authority, key = lab._name_constrained_authority(now)
        start, end = now - dt.timedelta(minutes=5), now + dt.timedelta(days=1)
        self.inside = lab._leaf(self.INSIDE, authority, key, start, end)
        self.outside = lab._leaf(self.OUTSIDE, authority, key, start, end)
        pinned = trust.verified(trust.CA_BUNDLE)
        self.bundle = folder / "lab-bundle.pem"
        self.bundle.write_bytes(pinned + (b"" if pinned.endswith(b"\n") else b"\n") + _pem(authority))
        self.leaves = folder / "lab-leaves"
        self.leaves.mkdir()
        (self.leaves / "inside.pem").write_bytes(self.inside.split(b"-----BEGIN PRIVATE")[0])
        (self.leaves / "outside.pem").write_bytes(self.outside.split(b"-----BEGIN PRIVATE")[0])

    def verdicts(self, make: Callable[[], ssl.SSLContext]) -> tuple[int | None, int | None]:
        """The client verify code of a handshake on a context `make` builds, for the inside leaf and the outside one:
        (None, 47) when the bundle is trusted and its name constraint holds (47, a name outside the permitted subtree)."""
        return bio_handshake(make(), self.inside, self.INSIDE), bio_handshake(make(), self.outside, self.OUTSIDE)


# Each client sums its handshakes outside the shared TLS facts block, so
# each is held here to the same summary of several handshakes: the lowest version, the sorted groups, at most eight
# sorted leaves with the whole count, and at most eight keys sorted by type then size, which parse reads as one run.
SEVERAL = {
    "versions": {"tls1.3", "tls1.2"},
    "groups": {"x25519mlkem768", "x25519"},
    "leaves": {f"{n:064x}" for n in range(9)},
    "keys": {("rsa", 2048), ("ecdsa", 256), ("ecdsa", 384), ("ed25519", 256), ("mldsa", 44), ("mldsa", 65),
             ("mldsa", 87), ("rsa", 4096), ("other", None)},
    "suites": {"modern", "legacy"},
}


def summary_holds(facts: dict[str, Any]) -> None:
    """Assert `facts`, a client's summary of SEVERAL, is the one every client gives and parse reads."""
    from knight import parse

    assert facts["tls_version"] == "tls1.2" and facts["tls_groups"] == ["x25519", "x25519mlkem768"]
    assert facts["peer_cert_sha256s"] == sorted(SEVERAL["leaves"])[:8] and facts["peer_cert_count"] == 9
    assert facts["peer_keys"] == [{"type": t, "size": s} for t, s in [
        ("ecdsa", 256), ("ecdsa", 384), ("ed25519", 256), ("mldsa", 44), ("mldsa", 65), ("mldsa", 87), ("other", None),
        ("rsa", 2048)]]
    assert facts["tls_suite"] == "legacy" and list(facts)[-1] == "tls_suite"
    parse.tls_run_facts({key: facts[key] for key in parse.TLS_RUN_KEYS}, "summary:")


# Far ends a client must reach, each with the suite word its record gives. The first two speak only a
# legacy TLS 1.2 suite (static key exchange; a SHA-1 message check), which Python's own list leaves out, so before the
# client offered them its handshake failed. The last two agree a modern TLS 1.2 suite and a TLS 1.3 one.
SUITES = [({"ciphers": "AES256-SHA", "key_type": "rsa"}, "legacy"),
          ({"ciphers": "ECDHE-RSA-AES128-SHA", "key_type": "rsa"}, "legacy"),
          ({"ciphers": "ECDHE-RSA-AES128-GCM-SHA256", "key_type": "rsa"}, "modern"),
          ({}, "modern")]
# Parts of a suite name no client may offer: RC4, the Data Encryption Standard (DES) single or triple, no encryption,
# export grade, MD5, and no authentication.
WEAK = ("RC4", "DES", "NULL", "EXP", "MD5", "anon", "ADH", "AECDH")


def ciphers_hold(context: ssl.SSLContext) -> None:
    """Assert a client's TLS context offers the two legacy suites SUITES needs and no weak one, and still checks the
    certificate and its name."""
    names = [suite["name"] for suite in context.get_ciphers()]
    assert {"AES256-SHA", "ECDHE-RSA-AES128-SHA"} <= set(names)
    assert [name for name in names if any(part in name for part in WEAK)] == []
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    # In TLS 1.2 every forward-secret authenticated-encryption suite comes before any SHA-1 suite, and
    # static RSA key exchange comes last, so a far end that honours the client's order agrees a modern suite whenever it
    # offers one. Failed before: the elliptic curve suites with SHA-1 came ahead of the finite field ones with Galois counter mode.
    # get_ciphers names each suite's lowest protocol (a SHA-1 suite reads SSLv3 or TLSv1), so TLS 1.3's are left out by name.
    twelve = [suite for suite in context.get_ciphers() if not suite["name"].startswith("TLS_")]
    secret = [i for i, suite in enumerate(twelve) if suite["kea"] in ("kx-ecdhe", "kx-dhe") and suite["aead"]]
    sha1 = [i for i, suite in enumerate(twelve) if suite["name"].endswith("-SHA")]
    static = [i for i, suite in enumerate(twelve) if suite["kea"] == "kx-rsa"]
    assert secret and sha1 and static and max(secret) < min(sha1), [suite["name"] for suite in twelve]
    assert static == list(range(len(twelve) - len(static), len(twelve))), [suite["name"] for suite in twelve]
