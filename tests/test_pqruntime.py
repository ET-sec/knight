"""What each runtime that speaks Knight's own TLS links can offer, set and read of the key exchange group: the ground
for the hybrid links.

Knight's own links come to require the hybrid group X25519MLKEM768 only where a runtime can offer it, set it and read
back that it was agreed. This module pins those facts for each runtime, as tests/test_pqfloor.py pins the library:
- the harness's Python, here, always;
- each image whose Python speaks Knight's TLS (the egress proxy, replay, the lab responder and the others), run with no
  network when KNIGHT_TLS_RUNTIME_IMAGES names their built tags;
- ZAP's Java client, when KNIGHT_ZAP_IMAGE names its built tag.

What a client offers is read from the ClientHello it sends, captured raw on loopback and parsed here, so no OpenSSL
command line is needed and a runtime's own words are never trusted for it.
"""

import json
import os
import socket
import ssl
import sys
import threading
from pathlib import Path

import livelab
import pytest

# The named groups' code points, from the TLS Supported Groups registry the Internet Assigned Numbers Authority keeps.
X25519MLKEM768 = 0x11EC
HYBRID = frozenset({0x11EB, 0x11EC, 0x11ED})  # SecP256r1MLKEM768, X25519MLKEM768, SecP384r1MLKEM1024
PQ_ALONE = frozenset({0x0200, 0x0201, 0x0202})  # MLKEM512, MLKEM768, MLKEM1024
NAMES = {0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024", 0x001D: "x25519",
         0x001E: "x448", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x0100: "ffdhe2048",
         0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192", 0x0200: "MLKEM512",
         0x0201: "MLKEM768", 0x0202: "MLKEM1024"}


def offered(record: bytes) -> tuple[list[int], list[int]]:
    """(supported_groups, the groups of the key_share entries) of one TLS record holding a ClientHello."""
    assert record[0] == 22, "not a handshake record"
    body = record[5:5 + int.from_bytes(record[3:5], "big")]
    assert body[0] == 1, "not a ClientHello"
    at = 4 + 2 + 32
    at += 1 + body[at]  # session id
    at += 2 + int.from_bytes(body[at:at + 2], "big")  # cipher suites
    at += 1 + body[at]  # compression methods
    end = at + 2 + int.from_bytes(body[at:at + 2], "big")
    at += 2
    groups: list[int] = []
    shares: list[int] = []
    while at < end:
        kind, size = int.from_bytes(body[at:at + 2], "big"), int.from_bytes(body[at + 2:at + 4], "big")
        data = body[at + 4:at + 4 + size]
        at += 4 + size
        if kind == 10:
            groups = [int.from_bytes(data[i:i + 2], "big") for i in range(2, 2 + int.from_bytes(data[:2], "big"), 2)]
        elif kind == 51:
            j, stop = 2, 2 + int.from_bytes(data[:2], "big")
            while j < stop:
                shares.append(int.from_bytes(data[j:j + 2], "big"))
                j += 4 + int.from_bytes(data[j + 2:j + 4], "big")
    return groups, shares


def _read_record(conn: socket.socket) -> bytes:
    data = b""
    while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
    return data


def harness_hello() -> bytes:
    """The ClientHello this Python sends with its default client context, captured on loopback."""
    listener = socket.create_server(("127.0.0.1", 0))
    got: list[bytes] = []

    def capture():
        conn, _ = listener.accept()
        with conn:
            got.append(_read_record(conn))

    thread = threading.Thread(target=capture, daemon=True)
    thread.start()
    try:
        with socket.create_connection(listener.getsockname(), 10) as raw:
            try:
                ssl.create_default_context().wrap_socket(raw, server_hostname="localhost")
            except (ssl.SSLError, OSError):
                pass
    finally:
        thread.join(10)
        listener.close()
    return got[0]


def test_the_parser_reads_a_known_client_hello():
    # A ClientHello built by hand: supported_groups X25519MLKEM768 then x25519, key shares for both.
    groups = (4).to_bytes(2, "big") + (0x11EC).to_bytes(2, "big") + (0x001D).to_bytes(2, "big")
    shares = b"".join(g.to_bytes(2, "big") + n.to_bytes(2, "big") + bytes(n) for g, n in ((0x11EC, 1216), (0x001D, 32)))
    extensions = ((10).to_bytes(2, "big") + len(groups).to_bytes(2, "big") + groups
                  + (51).to_bytes(2, "big") + (len(shares) + 2).to_bytes(2, "big") + len(shares).to_bytes(2, "big") + shares)
    body = (b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
            + len(extensions).to_bytes(2, "big") + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    assert offered(b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake) == ([0x11EC, 0x001D], [0x11EC, 0x001D])


def test_the_harness_python_offers_the_hybrid_exactly_when_its_openssl_has_it_and_can_neither_set_nor_read_it(capsys):
    # The harness's own links (the resolvers, the release fetch, RDAP, the dead man's switch) speak through this
    # Python's ssl. Python 3.12 has no SSLContext.set_groups and no SSLSocket.group: it cannot require a group or read
    # back the one agreed. It offers the hybrid group when the OpenSSL it links is 3.5 or later (the one uv's 3.12
    # bundles is), and not on an older OpenSSL (a runner's system OpenSSL 3.0, for one).
    groups, shares = offered(harness_hello())
    with capsys.disabled():
        print(f"\nharness: Python {sys.version.split()[0]}, {ssl.OPENSSL_VERSION}; offers "
              f"{[NAMES.get(g, hex(g)) for g in groups]}, key shares {[NAMES.get(g, hex(g)) for g in shares]}")
    if sys.version_info < (3, 13):
        assert not hasattr(ssl.SSLContext, "set_groups") and not hasattr(ssl.SSLSocket, "group")
    has_hybrid = ssl.OPENSSL_VERSION_INFO >= (3, 5, 0)
    assert (X25519MLKEM768 in groups) is has_hybrid
    assert (shares[:1] == [X25519MLKEM768]) is has_hybrid
    assert not set(groups) & PQ_ALONE, "a post-quantum group alone is never offered by default"


# --- the images' Python, run with no network ---------------------------------------------------------------------

IMAGES = os.environ.get("KNIGHT_TLS_RUNTIME_IMAGES", "").split()
images = pytest.mark.skipif(not IMAGES, reason="KNIGHT_TLS_RUNTIME_IMAGES names no built image to read")

# Run in the image by its own Python: capture the default client's ClientHello; then, where the runtime can set
# groups, a server that requires X25519MLKEM768 alone, met once by the default client (agreed and read back) and
# once by a client that offers x25519 alone (refused).
PROBE = r'''
import json, socket, ssl, sys, threading
out = {"python": sys.version.split()[0], "openssl": ssl.OPENSSL_VERSION,
       "set_groups": hasattr(ssl.SSLContext, "set_groups"), "group": hasattr(ssl.SSLSocket, "group")}
def record(conn):
    data = b""
    while len(data) < 5 or len(data) < 5 + int.from_bytes(data[3:5], "big"):
        chunk = conn.recv(65536)
        if not chunk:
            break
        data += chunk
    return data
listener = socket.create_server(("127.0.0.1", 0)); got = []
def capture():
    conn, _ = listener.accept(); got.append(record(conn)); conn.close()
t = threading.Thread(target=capture); t.start()
raw = socket.create_connection(listener.getsockname(), 10)
try:
    ssl.create_default_context().wrap_socket(raw, server_hostname="localhost")
except (ssl.SSLError, OSError):
    pass
t.join(10); raw.close(); listener.close()
out["hello"] = got[0].hex()
if out["set_groups"]:
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain("/probe/leaf.pem", "/probe/leaf.key")
    # Python 3.15's set_groups takes OpenSSL's colon-separated group list as one string.
    server.set_groups("X25519MLKEM768")
    out["server_groups"] = server.get_groups()
    def serve(listener, results):
        conn, _ = listener.accept()
        try:
            with server.wrap_socket(conn, server_side=True) as tls:
                results.append(tls.group()); tls.recv(1)
        except (ssl.SSLError, OSError) as exc:
            results.append(type(exc).__name__)
    for name, groups in (("default", None), ("x25519_only", "X25519")):
        listener = socket.create_server(("127.0.0.1", 0)); results = []
        t = threading.Thread(target=serve, args=(listener, results)); t.start()
        client = ssl.create_default_context(cafile="/probe/leaf.pem")
        if groups:
            client.set_groups(groups)
        try:
            with client.wrap_socket(socket.create_connection(listener.getsockname(), 10), server_hostname="localhost") as tls:
                out[name] = {"client": tls.group(), "version": tls.version()}; tls.sendall(b"x")
        except (ssl.SSLError, OSError) as exc:
            out[name] = {"client": type(exc).__name__}
        t.join(10); listener.close(); out[name]["server"] = results[0] if results else None
print(json.dumps(out))
'''


def _leaf(folder: Path) -> None:
    import datetime

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(5)
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    (folder / "leaf.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "leaf.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()))
    (folder / "probe.py").write_text(PROBE, encoding="utf-8")
    folder.chmod(0o755)
    for path in folder.iterdir():
        path.chmod(0o644)


def _python_of(tag: str) -> str:
    for candidate in ("/usr/local/bin/python", "/usr/bin/python3"):
        done = livelab.docker("run", "--rm", "--network", "none", "--entrypoint", candidate, tag, "-c", "pass", timeout=120)
        if done.returncode == 0:
            return candidate
    pytest.fail(f"{tag} has no Python at /usr/local/bin/python or /usr/bin/python3")


@images
@pytest.mark.parametrize("tag", IMAGES)
def test_each_image_python_offers_sets_and_reads_the_hybrid_as_its_version_allows(tmp_path, real_lanes, tag, capsys):
    # In a Python 3.15 image (OpenSSL 3.5): the default client offers X25519MLKEM768 with its key share first;
    # set_groups and SSLSocket.group exist; a server that sets X25519MLKEM768 alone agrees it with the default client,
    # both ends read it back, and refuses a client that offers x25519 alone. In a Python 3.12 image: neither exists.
    folder = tmp_path / "probe"
    folder.mkdir()
    _leaf(folder)
    done = livelab.docker("run", "--rm", "--network", "none", "--user", "65534:65534", "-v", f"{folder}:/probe:ro",
                          "--entrypoint", _python_of(tag), tag, "-I", "-B", "/probe/probe.py", timeout=300)
    assert done.returncode == 0, done.stderr[-2000:]
    found = json.loads(done.stdout.strip().splitlines()[-1])
    groups, shares = offered(bytes.fromhex(found.pop("hello")))
    with capsys.disabled():
        print(f"\n{tag}: {json.dumps(found)}; offers {[NAMES.get(g, hex(g)) for g in groups]}, "
              f"key shares {[NAMES.get(g, hex(g)) for g in shares]}")
    version = tuple(int(x) for x in found["python"].split(".")[:2])
    assert found["set_groups"] is found["group"] is (version >= (3, 15)), found
    if found["openssl"].startswith(("OpenSSL 3.5", "OpenSSL 3.6", "OpenSSL 4")):
        assert X25519MLKEM768 in groups and shares[0] == X25519MLKEM768
    assert not set(groups) & PQ_ALONE
    if found["set_groups"]:
        # get_groups lists every group the linked OpenSSL supports, not the ones set on the context: what a context
        # accepts shows only in a handshake, as the two below.
        assert "X25519MLKEM768" in found["server_groups"] and len(found["server_groups"]) > 1, found
        assert found["default"] == {"client": "X25519MLKEM768", "version": "TLSv1.3", "server": "X25519MLKEM768"}, found
        assert found["x25519_only"]["client"] in ("SSLError", "SSLEOFError", "ConnectionResetError"), found
        assert found["x25519_only"]["server"] in ("SSLError", "SSLEOFError", "ConnectionResetError"), found


# --- ZAP's Java client ---------------------------------------------------------------------------------------------

ZAP = os.environ.get("KNIGHT_ZAP_IMAGE", "")
zap = pytest.mark.skipif(not ZAP, reason="KNIGHT_ZAP_IMAGE names no built ZAP image to read")

# A one-file Java program the image's JDK runs from source: it listens on loopback, connects to itself with the JDK's
# default TLS client, and prints the ClientHello it received as hex.
JAVA_PROBE = r'''
import java.io.*;
import java.net.*;
import javax.net.ssl.*;
public class Probe {
    public static void main(String[] args) throws Exception {
        ServerSocket listener = new ServerSocket(0, 1, InetAddress.getLoopbackAddress());
        Thread client = new Thread(() -> {
            try {
                SSLSocket s = (SSLSocket) SSLContext.getDefault().getSocketFactory().createSocket(
                    InetAddress.getLoopbackAddress(), listener.getLocalPort());
                s.startHandshake();
            } catch (Exception e) { }
        });
        client.start();
        Socket conn = listener.accept();
        InputStream in = conn.getInputStream();
        byte[] head = in.readNBytes(5);
        int size = ((head[3] & 0xff) << 8) | (head[4] & 0xff);
        byte[] body = in.readNBytes(size);
        StringBuilder out = new StringBuilder();
        for (byte b : head) out.append(String.format("%02x", b));
        for (byte b : body) out.append(String.format("%02x", b));
        System.out.println(System.getProperty("java.version") + " " + out);
        conn.close();
        client.join(10000);
        System.exit(0);
    }
}
'''


@zap
def test_zaps_java_client_offers_no_hybrid_group(tmp_path, real_lanes, capsys):
    # ZAP's client is the JDK's (17 in the image): it offers classical groups only, so the egress proxy cannot
    # require the hybrid group of ZAP's link (the hybrid plan's Q4: it keeps working, named in its allowance row).
    folder = tmp_path / "java"
    folder.mkdir(mode=0o755)
    (folder / "Probe.java").write_text(JAVA_PROBE, encoding="utf-8")
    (folder / "Probe.java").chmod(0o644)
    done = livelab.docker("run", "--rm", "--network", "none", "--user", "65534:65534", "-v", f"{folder}:/probe:ro",
                          "-e", "JAVA_TOOL_OPTIONS=-Xshare:off", "--entrypoint", "/usr/bin/java", ZAP, "/probe/Probe.java",
                          timeout=300)
    assert done.returncode == 0, done.stderr[-2000:]
    java, hello = done.stdout.strip().splitlines()[-1].split()
    groups, shares = offered(bytes.fromhex(hello))
    with capsys.disabled():
        print(f"\n{ZAP}: Java {java}; offers {[NAMES.get(g, hex(g)) for g in groups]}, "
              f"key shares {[NAMES.get(g, hex(g)) for g in shares]}")
    assert groups and not set(groups) & (HYBRID | PQ_ALONE)
    assert 0x001D in groups
