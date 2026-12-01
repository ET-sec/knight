"""The per-call signing authority of Knight's egress proxy, `src/knight/egress.py`.

One call that runs the egress proxy gets one authority of its own, made in the harness's memory: a certificate
authority (CA) with path length 0 whose name constraints permit the call's one target name and nothing else, valid
until the call's guard gives up. It signs exactly one leaf, for that name, and is zeroed right after, before the proxy
or the tool starts; its key is never written. Each test here failed before this commit: `knight.egress` did not exist.

The handshakes run in process over a socket pair with Python's `ssl`, which verifies through OpenSSL, both ends
non-blocking and pumped in turn in this thread, so no test waits on a clock or a thread. The forged leaves the name
constraint tests need are signed with the authority's own key, which the test keeps through a wrapper on
`egress._new_key`, the one place the module makes a key.
"""

from __future__ import annotations

import copy
import ipaddress
import os
import pickle
import socket
import ssl
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from knight import egress, paths

ENGAGEMENT = "agent-5e1f0c2a9b7d"
CALL = "0123456789abcdef0123456789abcdef"
NAME = "tls.lab.test"
# A name the scope could also hold, and one outside it: neither is the call's one name.
SIBLING = "juice.lab.test"
OUTSIDE = "www.example.com"
ADDRESS = "192.0.2.10"


def _until(minutes: int = 10) -> datetime:
    return (datetime.now(UTC) + timedelta(minutes=minutes)).replace(microsecond=0)


@pytest.fixture
def keys(monkeypatch: pytest.MonkeyPatch) -> list[ec.EllipticCurvePrivateKey]:
    """Every key egress makes, in order: the authority's first, then its leaf's."""
    made: list[ec.EllipticCurvePrivateKey] = []
    real = egress._new_key

    def kept() -> ec.EllipticCurvePrivateKey:
        key = real()
        made.append(key)
        return key

    monkeypatch.setattr(egress, "_new_key", kept)
    return made


def _key_forms(key: ec.EllipticCurvePrivateKey) -> list[bytes]:
    """The forms the authority's key could be found in: raw scalar, its hexadecimal, DER and PEM in two encodings."""
    raw = key.private_numbers().private_value.to_bytes(32, "big")
    forms = [raw, raw.hex().encode()]
    for encoding in (serialization.Encoding.DER, serialization.Encoding.PEM):
        for form in (serialization.PrivateFormat.PKCS8, serialization.PrivateFormat.TraditionalOpenSSL):
            forms.append(key.private_bytes(encoding, form, serialization.NoEncryption()))
    return forms


def _forge(authority_key: ec.EllipticCurvePrivateKey, authority: x509.Certificate,
           names: list[x509.GeneralName]) -> tuple[bytes, bytes]:
    """A leaf for `names` signed with the authority's own key outside egress.leaf, as a key thief would sign one."""
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "forged")]))
        .issuer_name(authority.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=5))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False, key_encipherment=False,
                                     data_encipherment=False, key_agreement=False, key_cert_sign=False,
                                     crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(authority_key.public_key()), critical=False)
        .sign(authority_key, hashes.SHA256())
    )
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), pem


def _handshake(tmp_path: Path, trust: bytes, chain: bytes, key: bytes, server_hostname: str) -> str | None:
    """One TLS handshake over a socket pair: a server holding `chain` and `key`, a client trusting `trust` alone and
    asking for `server_hostname`. None when the client accepted the server, else the client's verify message."""
    folder = tmp_path / f"hs-{len(list(tmp_path.iterdir()))}"
    folder.mkdir()
    (folder / "chain.pem").write_bytes(chain)
    (folder / "key.pem").write_bytes(key)
    server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    server_ctx.load_cert_chain(folder / "chain.pem", folder / "key.pem")
    client_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    client_ctx.verify_flags |= ssl.VERIFY_X509_STRICT
    client_ctx.load_verify_locations(cadata=trust.decode())
    a, b = socket.socketpair()
    a.setblocking(False)
    b.setblocking(False)
    client = client_ctx.wrap_socket(a, server_hostname=server_hostname, do_handshake_on_connect=False)
    server = server_ctx.wrap_socket(b, server_side=True, do_handshake_on_connect=False)
    done = {"client": False, "server": False}
    try:
        for _ in range(200):
            for side, sock in (("client", client), ("server", server)):
                if done[side]:
                    continue
                try:
                    sock.do_handshake()
                    done[side] = True
                except (ssl.SSLWantReadError, ssl.SSLWantWriteError):
                    pass
                except ssl.SSLCertVerificationError as exc:
                    if side == "client":
                        return exc.verify_message
                    raise
                except ssl.SSLError:
                    if side == "server" and not done["client"]:
                        continue  # the server sees the client's alert; the client's own error is the answer
                    raise
            if all(done.values()):
                return None
        raise AssertionError("the handshake neither finished nor failed")
    finally:
        client.close()
        server.close()


def test_the_authority_is_a_ca_with_path_length_zero_and_the_calls_one_name_as_its_only_name() -> None:
    authority = egress.Authority.make(ENGAGEMENT, CALL, NAME, _until())
    try:
        cert = x509.load_pem_x509_certificate(authority.certificate)
        basic = cert.extensions.get_extension_for_class(x509.BasicConstraints)
        assert basic.critical and basic.value.ca is True and basic.value.path_length == 0
        usage = cert.extensions.get_extension_for_class(x509.KeyUsage)
        assert usage.critical and usage.value.key_cert_sign and not usage.value.digital_signature
        constraints = cert.extensions.get_extension_for_class(x509.NameConstraints)
        assert constraints.critical
        assert constraints.value.permitted_subtrees == [x509.DNSName(NAME)]
        # A subdomain and every address are excluded, so OpenSSL accepts the one name alone.
        assert set(constraints.value.excluded_subtrees or []) == {
            x509.DNSName("." + NAME), x509.IPAddress(ipaddress.ip_network("0.0.0.0/0")),
            x509.IPAddress(ipaddress.ip_network("::/0"))}
        assert cert.not_valid_after_utc == authority.not_after
        assert isinstance(cert.public_key(), ec.EllipticCurvePublicKey)
        assert cert.public_key().curve.name == "secp256r1"
        subject = cert.subject.rfc4514_string()
        assert CALL in subject and ENGAGEMENT in subject
        facts = authority.made()
        assert facts == {"certificate_sha256": authority.certificate_sha256,
                         "constraint_sha256": facts["constraint_sha256"],
                         "not_after": authority.not_after.strftime("%Y-%m-%dT%H:%M:%SZ"), "curve": "P-256"}
        assert len(facts["constraint_sha256"]) == 64
    finally:
        authority.destroy()
    # An address target is the one address the constraints permit, and no name.
    by_address = egress.Authority.make(ENGAGEMENT, CALL, ADDRESS, _until())
    try:
        cert = x509.load_pem_x509_certificate(by_address.certificate)
        constraints = cert.extensions.get_extension_for_class(x509.NameConstraints).value
        assert constraints.permitted_subtrees == [x509.IPAddress(ipaddress.ip_network(ADDRESS + "/32"))]
        assert constraints.excluded_subtrees == [x509.DNSName("")]
    finally:
        by_address.destroy()


@pytest.mark.parametrize("bad", ["", "TLS.lab.test", "tls", "*.lab.test", "tls.lab.test.", "127.0.0.1", "0.0.0.0",
                                 "::ffff:192.0.2.1", "192.0.2.010", 7])
def test_a_name_that_is_neither_a_host_name_nor_a_plain_address_is_refused(bad: object) -> None:
    with pytest.raises(egress.EgressError, match="is neither a host name nor an address"):
        egress.Authority.make(ENGAGEMENT, CALL, bad, _until())  # type: ignore[arg-type]


@pytest.mark.parametrize(("engagement", "call"), [("", CALL), ("a/b", CALL), (ENGAGEMENT, "abc"),
                                                  (ENGAGEMENT, CALL.upper())])
def test_an_engagement_or_call_id_of_the_wrong_shape_is_refused(engagement: str, call: str) -> None:
    with pytest.raises(egress.EgressError, match="engagement id|call id"):
        egress.Authority.make(engagement, call, NAME, _until())


def test_a_leaf_for_another_name_is_refused(tmp_path: Path, keys: list[ec.EllipticCurvePrivateKey]) -> None:
    # At make: the authority signs no leaf for a name in the scope that is not the call's, nor one outside it.
    for other in (SIBLING, OUTSIDE, "a." + NAME, ADDRESS):
        authority = egress.Authority.make(ENGAGEMENT, CALL, NAME, _until())
        with pytest.raises(egress.EgressError, match="signs a leaf for the call's one name only"):
            authority.leaf(other, authority.not_after)
        # A refused leaf spends the authority all the same.
        with pytest.raises(egress.EgressError):
            authority.leaf(NAME, authority.not_after)
        authority.destroy()
    # Under OpenSSL: a leaf signed with the authority's key outside egress.leaf, for any other name, does not verify.
    keys.clear()
    authority = egress.Authority.make(ENGAGEMENT, CALL, NAME, _until())
    ca_key = keys[0]
    ca = x509.load_pem_x509_certificate(authority.certificate)
    authority.destroy()
    for other, names in ((SIBLING, [x509.DNSName(SIBLING)]), (OUTSIDE, [x509.DNSName(OUTSIDE)]),
                         ("a." + NAME, [x509.DNSName("a." + NAME)]),
                         (ADDRESS, [x509.IPAddress(ipaddress.ip_address(ADDRESS))])):
        chain, key = _forge(ca_key, ca, names)
        refused = _handshake(tmp_path, authority.certificate, chain, key, other)
        assert refused is not None and "violation" in refused.lower(), refused
    # The control: the same forgery for the call's own name verifies, so the refusals above are the constraints'.
    chain, key = _forge(ca_key, ca, [x509.DNSName(NAME)])
    assert _handshake(tmp_path, authority.certificate, chain, key, NAME) is None
    # An address authority: a forged leaf for another address, or for any name, does not verify.
    keys.clear()
    by_address = egress.Authority.make(ENGAGEMENT, CALL, ADDRESS, _until())
    ca_key = keys[0]
    ca = x509.load_pem_x509_certificate(by_address.certificate)
    by_address.destroy()
    for other, names in (("192.0.2.11", [x509.IPAddress(ipaddress.ip_address("192.0.2.11"))]),
                         (NAME, [x509.DNSName(NAME)])):
        chain, key = _forge(ca_key, ca, names)
        refused = _handshake(tmp_path, by_address.certificate, chain, key, other)
        assert refused is not None and "violation" in refused.lower(), refused
    chain, key = _forge(ca_key, ca, [x509.IPAddress(ipaddress.ip_address(ADDRESS))])
    assert _handshake(tmp_path, by_address.certificate, chain, key, ADDRESS) is None


def test_a_leaf_outlasting_the_authority_is_refused() -> None:
    authority = egress.Authority.make(ENGAGEMENT, CALL, NAME, _until())
    try:
        with pytest.raises(egress.EgressError, match="outlast"):
            authority.leaf(NAME, authority.not_after + timedelta(seconds=1))
    finally:
        authority.destroy()
    # The authority itself must end in the future, on an aware time.
    with pytest.raises(egress.EgressError, match="in the future"):
        egress.Authority.make(ENGAGEMENT, CALL, NAME, datetime.now(UTC) - timedelta(seconds=1))
    with pytest.raises(egress.EgressError, match="time zone"):
        egress.Authority.make(ENGAGEMENT, CALL, NAME, datetime.now() + timedelta(minutes=5))  # noqa: DTZ005


def test_the_authority_key_is_gone_before_the_tool_starts() -> None:
    issued = egress.issue(ENGAGEMENT, CALL, NAME, _until())
    authority = issued.authority
    # The issuing function returned: the key buffer is all zero, and nothing can sign with it again.
    assert authority.zeroed and len(authority._key) == 32 and not any(authority._key)
    with pytest.raises(egress.EgressError, match="destroyed"):
        authority._sign(x509.CertificateBuilder())
    with pytest.raises(egress.EgressError, match="destroyed"):
        authority.leaf(NAME, authority.not_after)
    assert authority.ended() == {"leaves": 1, "zeroed": True}
    leaf = x509.load_pem_x509_certificate(issued.leaf.certificate)
    assert leaf.issuer == x509.load_pem_x509_certificate(authority.certificate).subject
    assert issued.leaf.name == NAME and leaf.not_valid_after_utc == authority.not_after
    issued.leaf.zero()


def test_core_dumps_are_off_before_the_authoritys_key_is_made(monkeypatch: pytest.MonkeyPatch) -> None:
    order: list[str] = []
    real = egress._new_key
    monkeypatch.setattr(egress.keystore, "_no_core", lambda: order.append("no core"))
    monkeypatch.setattr(egress, "_new_key", lambda: order.append("key") or real())
    authority = egress.Authority.make(ENGAGEMENT, CALL, NAME, _until())
    authority.destroy()
    assert order == ["no core", "key"]


def test_the_issuing_function_destroys_the_authority_when_the_leaf_fails(
        monkeypatch: pytest.MonkeyPatch) -> None:
    made: list[egress.Authority] = []
    real = egress.Authority.make

    def kept(*args: object, **kwargs: object) -> egress.Authority:
        authority = real(*args, **kwargs)  # type: ignore[arg-type]
        made.append(authority)
        return authority

    def broken(self: egress.Authority, name: str, not_after: datetime) -> egress.Leaf:
        raise egress.EgressError("the leaf could not be signed")

    monkeypatch.setattr(egress.Authority, "make", kept)
    monkeypatch.setattr(egress.Authority, "leaf", broken)
    with pytest.raises(egress.EgressError, match="could not be signed"):
        egress.issue(ENGAGEMENT, CALL, NAME, _until())
    assert len(made) == 1 and made[0].zeroed and not any(made[0]._key)


def test_a_second_leaf_from_one_authority_is_refused() -> None:
    authority = egress.Authority.make(ENGAGEMENT, CALL, NAME, _until())
    try:
        first = authority.leaf(NAME, authority.not_after)
        first.zero()
        with pytest.raises(egress.EgressError, match="one leaf"):
            authority.leaf(NAME, authority.not_after)
        with pytest.raises(egress.EgressError, match="one leaf"):
            authority.leaf(SIBLING, authority.not_after)
        assert authority.ended()["leaves"] == 1
    finally:
        authority.destroy()


def test_a_leaf_verifies_for_its_name_and_not_for_another_name_under_openssl(tmp_path: Path) -> None:
    for name in (NAME, ADDRESS):
        issued = egress.issue(ENGAGEMENT, CALL, name, _until())
        key = bytes(issued.leaf.key)
        trust = issued.authority.certificate
        assert _handshake(tmp_path, trust, issued.leaf.certificate, key, name) is None
        # The control that can fail: the same leaf, asked for another name, is refused by the client.
        other = SIBLING if name == NAME else "192.0.2.11"
        refused = _handshake(tmp_path, trust, issued.leaf.certificate, key, other)
        assert refused is not None and "mismatch" in refused.lower(), refused
        issued.leaf.zero()


def test_a_leaf_from_another_authority_does_not_verify(tmp_path: Path) -> None:
    ours = egress.issue(ENGAGEMENT, CALL, NAME, _until())
    theirs = egress.issue(ENGAGEMENT, "f" * 32, NAME, _until())
    refused = _handshake(tmp_path, ours.authority.certificate, theirs.leaf.certificate, bytes(theirs.leaf.key), NAME)
    assert refused is not None and "issuer" in refused.lower(), refused
    # The control: each leaf verifies under its own authority.
    assert _handshake(tmp_path, theirs.authority.certificate, theirs.leaf.certificate, bytes(theirs.leaf.key),
                      NAME) is None
    ours.leaf.zero()
    theirs.leaf.zero()


def test_the_key_is_in_no_repr_no_pickle_no_copy_and_no_environment(
        keys: list[ec.EllipticCurvePrivateKey]) -> None:
    authority = egress.Authority.make(ENGAGEMENT, CALL, NAME, _until())
    forms = _key_forms(keys[0])
    try:
        for shown in (repr(authority), str(authority)):
            assert authority.certificate_sha256[:16] in shown
            assert not any(form.decode("latin-1") in shown for form in forms)
        for attempt in (pickle.dumps, copy.copy, copy.deepcopy):
            with pytest.raises(TypeError, match="never pickled or copied"):
                attempt(authority)
        assert not hasattr(authority, "__dict__")
        leaf = authority.leaf(NAME, authority.not_after)
        leaf_forms = _key_forms(keys[1])
        for shown in (repr(leaf), str(leaf)):
            assert "withheld" in shown and not any(form.decode("latin-1") in shown for form in leaf_forms)
        for attempt in (pickle.dumps, copy.copy, copy.deepcopy):
            with pytest.raises(TypeError, match="never pickled or copied"):
                attempt(leaf)
        environment = "\0".join(f"{k}={v}" for k, v in os.environ.items()).encode("utf-8", "surrogateescape")
        assert not any(form in environment for form in forms + leaf_forms)
        leaf.zero()
        assert not any(leaf.key)
    finally:
        authority.destroy()


def _snapshot(roots: list[Path]) -> dict[Path, tuple[int, int]]:
    seen: dict[Path, tuple[int, int]] = {}
    for root in roots:
        for folder, _, files in os.walk(root):
            for name in files:
                path = Path(folder) / name
                try:
                    st = path.lstat()
                except FileNotFoundError:
                    continue
                seen[path] = (st.st_mtime_ns, st.st_size)
    return seen


def test_making_an_authority_writes_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                            keys: list[ec.EllipticCurvePrivateKey]) -> None:
    temp = tmp_path / "temp-root"
    temp.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(temp))
    home = paths.home()
    (home / "runs" / ENGAGEMENT).mkdir(parents=True, exist_ok=True)
    real_temp = Path(os.environ.get("TMPDIR") or "/tmp")
    top = set(real_temp.iterdir()) if real_temp.is_dir() else set()
    roots = [home, temp]
    before = _snapshot(roots)
    opened: list[str] = []
    real_open = os.open

    def watched(path: object, flags: int, *args: object, **kwargs: object) -> int:
        if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT):
            opened.append(str(path))
        return real_open(path, flags, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "open", watched)
    issued = egress.issue(ENGAGEMENT, CALL, NAME, _until())
    monkeypatch.setattr(os, "open", real_open)
    forms = _key_forms(keys[0])
    assert opened == []
    after = _snapshot(roots)
    changed = [path for path, stamp in after.items() if before.get(path) != stamp]
    changed += [path for path in (set(real_temp.iterdir()) - top) if path.is_file()] if real_temp.is_dir() else []
    for path in changed:
        try:
            data = path.read_bytes()
        except OSError:
            continue
        assert not any(form in data for form in forms), path
    issued.leaf.zero()


def test_destroy_zeroes_the_buffer_and_every_later_call_raises() -> None:
    authority = egress.Authority.make(ENGAGEMENT, CALL, NAME, _until())
    buffer = authority._key
    assert any(buffer) and not authority.zeroed
    assert authority.ended() == {"leaves": 0, "zeroed": False}
    authority.destroy()
    assert buffer is authority._key and len(buffer) == 32 and not any(buffer) and authority.zeroed
    for later in (lambda: authority.leaf(NAME, authority.not_after),
                  lambda: authority._sign(x509.CertificateBuilder())):
        with pytest.raises(egress.EgressError, match="destroyed"):
            later()
    # Twice is harmless, and what it reports stays true.
    authority.destroy()
    assert not any(buffer) and authority.ended() == {"leaves": 0, "zeroed": True}
    assert "destroyed" in repr(authority)
