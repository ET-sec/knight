"""The closed words for what a TLS link agreed: its version, its key exchange group's class and the class of the far
end's certificate key.

Each test marked as failing before R1 did so because knight.tlsfacts did not exist: nothing in Knight named what a
far end agreed.
"""

import datetime
import socket
import ssl
import threading

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, mldsa, rsa
from cryptography.x509.oid import NameOID
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from knight import tlsfacts

FUZZ = settings(max_examples=400, derandomize=True, database=None, deadline=None,
                suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large])


def _certificate(key, name: str = "far.example.test") -> bytes:
    """A self-signed leaf for `key`, as DER. Ed25519, Ed448 and module lattice digital signature algorithm (ML-DSA)
    keys sign with no hash."""
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
               .serial_number(7).not_valid_before(now - datetime.timedelta(days=1))
               .not_valid_after(now + datetime.timedelta(days=1))
               .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False))
    prehashed = isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey, dsa.DSAPrivateKey))
    return builder.sign(key, hashes.SHA256() if prehashed else None).public_bytes(serialization.Encoding.DER)


# One P-256 leaf the splicing test cuts into, made once.
SPLICED = _certificate(ec.generate_private_key(ec.SECP256R1()))


@pytest.fixture(scope="module")
def leaves():
    return {
        "rsa": _certificate(rsa.generate_private_key(public_exponent=65537, key_size=2048)),
        "ecdsa": _certificate(ec.generate_private_key(ec.SECP256R1())),
        "eddsa": _certificate(ed25519.Ed25519PrivateKey.generate()),
        "eddsa448": _certificate(ed448.Ed448PrivateKey.generate()),
        "ml_dsa": _certificate(mldsa.MLDSA65PrivateKey.generate()),
        "other": _certificate(dsa.generate_private_key(key_size=2048)),
    }


def test_the_word_sets_are_exactly_these():
    # Failing before R1. A new word is a change to this test, made on purpose.
    assert tlsfacts.VERSIONS == ("tls1.3", "tls1.2", "other", "none", "unknown")
    assert tlsfacts.GROUP_CLASSES == ("hybrid", "classical", "pq_alone", "other", "unknown")
    assert tlsfacts.KEY_CLASSES == ("rsa", "ecdsa", "eddsa", "ml_dsa", "other", "unknown")
    assert set(tlsfacts.GROUPS.values()) <= {"hybrid", "classical", "pq_alone"}
    assert set(tlsfacts.KEY_ALGORITHMS.values()) <= {"rsa", "ecdsa", "eddsa", "ml_dsa"}


@pytest.mark.parametrize("said, word", [("TLSv1.3", "tls1.3"), ("TLSv1.2", "tls1.2"), ("TLSv1.1", "other"),
                                        ("TLSv1", "other"), ("SSLv3", "other"), (None, "unknown"), ("", "other"),
                                        (b"TLSv1.3", "unknown"), (3, "unknown"), ("x" * 10**6, "other")])
def test_a_version_is_a_closed_word(said, word):
    assert tlsfacts.version_word(said) == word


@pytest.mark.parametrize("name, word", [
    ("X25519MLKEM768", "hybrid"), ("x25519mlkem768", "hybrid"), ("SecP256r1MLKEM768", "hybrid"),
    ("SecP384r1MLKEM1024", "hybrid"), ("x25519", "classical"), ("X448", "classical"), ("secp256r1", "classical"),
    ("prime256v1", "classical"), ("P-256", "classical"), ("secp384r1", "classical"), ("secp521r1", "classical"),
    ("ffdhe2048", "classical"), ("MLKEM768", "pq_alone"), ("MLKEM1024", "pq_alone"),
    ("X25519Kyber768Draft00", "other"), ("", "other"), ("x25519 ", "other"), ("\x1b[2J", "other"),
    ("x" * 10**6, "other"), (None, "unknown"), (b"x25519", "unknown"), (25519, "unknown")])
def test_a_group_is_a_closed_class_and_an_unknown_name_is_other(name, word):
    # The far end's group name never becomes a word of its own: a name not in Knight's table is `other`, and a group
    # the runtime could not read is `unknown`, never a class that reads as fine.
    assert tlsfacts.group_class(name) == word


def test_a_certificate_key_is_classed_from_its_der(leaves):
    for name, der in leaves.items():
        assert tlsfacts.key_class(der) == ("eddsa" if name == "eddsa448" else name), name


@pytest.mark.parametrize("der", [None, b"", b"\x30", b"\x30\x00", b"\x30\x80\x00\x00", b"\x30\x84\xff\xff\xff\xff",
                                 b"\x31\x03\x02\x01\x00", "not bytes", 7])
def test_bytes_that_are_no_certificate_are_unknown(der):
    assert tlsfacts.key_class(der) == "unknown"


def test_every_prefix_and_every_single_byte_change_of_a_leaf_gives_a_word_and_never_raises(leaves):
    # The reader parses bytes the far end chooses. Bounded, a word for anything, never an exception.
    for der in leaves.values():
        for end in range(len(der)):
            assert tlsfacts.key_class(der[:end]) in tlsfacts.KEY_CLASSES
        for at in range(0, len(der), 3):
            for flip in (0x01, 0x80, 0xFF):
                changed = der[:at] + bytes([der[at] ^ flip]) + der[at + 1:]
                assert tlsfacts.key_class(changed) in tlsfacts.KEY_CLASSES


@FUZZ
@given(st.binary(max_size=4096))
def test_any_bytes_give_a_word_and_never_raise(data):
    assert tlsfacts.key_class(data) in tlsfacts.KEY_CLASSES


@FUZZ
@given(st.binary(min_size=1, max_size=64), st.integers(min_value=0, max_value=600))
def test_a_leaf_with_any_bytes_spliced_in_gives_a_word(data, at):
    assert tlsfacts.key_class(SPLICED[:at] + data + SPLICED[at:]) in tlsfacts.KEY_CLASSES


def test_a_certificate_too_large_to_read_is_unknown_without_reading_it(leaves):
    assert tlsfacts.key_class(leaves["ecdsa"] + b"\x00" * tlsfacts.MAX_DER) == "unknown"
    assert tlsfacts.key_class(b"\x30\x83\x01\x00\x00" + b"\x00" * 65536) == "unknown"


def test_the_algorithm_must_be_the_subject_key_not_the_signature_algorithm(leaves):
    # A leaf for an Ed25519 key, signed by a Rivest-Shamir-Adleman key: the class is the subject's key, read
    # from the subjectPublicKeyInfo, never the signature algorithm field before it.
    issuer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = ed25519.Ed25519PrivateKey.generate()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "far.example.test")])
    now = datetime.datetime.now(datetime.UTC)
    der = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(subject.public_key())
           .serial_number(9).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
           .sign(issuer, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
    assert tlsfacts.key_class(der) == "eddsa"


class Stand:
    """A socket stand-in that says what a handshake agreed, or raises where an unconnected socket would."""

    def __init__(self, version=None, group=None, der=None, raises=False):
        self._version, self._group, self._der, self._raises = version, group, der, raises

    def version(self):
        if self._raises:
            raise ValueError("not connected")
        return self._version

    def group(self):
        if self._raises:
            raise OSError("not connected")
        return self._group

    def getpeercert(self, binary_form=False):
        if self._raises:
            raise ValueError("not connected")
        assert binary_form is True
        return self._der


def test_facts_from_a_socket_give_the_record(leaves):
    # Failing before R1. The record: version, group class, key class, and the group's name only when the table holds it.
    assert tlsfacts.facts(Stand("TLSv1.2", "x25519", leaves["rsa"])) == {
        "version": "tls1.2", "group": "classical", "key": "rsa", "group_name": "x25519"}
    assert tlsfacts.facts(Stand("TLSv1.3", "X25519MLKEM768", leaves["ml_dsa"])) == {
        "version": "tls1.3", "group": "hybrid", "key": "ml_dsa", "group_name": "X25519MLKEM768"}
    assert tlsfacts.facts(Stand("TLSv1.3", "\x1b[2Jevil", leaves["ecdsa"])) == {
        "version": "tls1.3", "group": "other", "key": "ecdsa"}
    assert tlsfacts.facts(Stand(raises=True)) == {"version": "unknown", "group": "unknown", "key": "unknown"}
    assert tlsfacts.facts(object()) == {"version": "unknown", "group": "unknown", "key": "unknown"}
    assert tlsfacts.facts(None) == tlsfacts.NOT_TLS == {"version": "none", "group": "unknown", "key": "unknown"}


def test_the_table_names_its_group_in_one_spelling():
    # The name kept is the table's own spelling, so a far end's casing never reaches a record.
    assert tlsfacts.facts(Stand("TLSv1.3", "x25519MLKEM768", None))["group_name"] == "X25519MLKEM768"
    assert tlsfacts.facts(Stand("TLSv1.3", "PRIME256V1", None))["group_name"] == "secp256r1"


@pytest.mark.parametrize("record, ok", [
    ({"version": "tls1.3", "group": "hybrid", "key": "ecdsa"}, True),
    ({"version": "tls1.3", "group": "hybrid", "key": "ecdsa", "group_name": "X25519MLKEM768"}, True),
    ({"version": "tls1.2", "group": "classical", "key": "rsa", "group_name": "X25519MLKEM768"}, False),
    ({"version": "tls1.3", "group": "hybrid", "key": "ecdsa", "group_name": "x25519mlkem768"}, False),
    ({"version": "tls1.4", "group": "hybrid", "key": "ecdsa"}, False),
    ({"version": "tls1.3", "group": "fine", "key": "ecdsa"}, False),
    ({"version": "tls1.3", "group": "hybrid", "key": "dsa"}, False),
    ({"version": "tls1.3", "group": "hybrid"}, False),
    ({"version": "tls1.3", "group": "hybrid", "key": "ecdsa", "extra": 1}, False),
    ({"version": ["tls1.3"], "group": "hybrid", "key": "ecdsa"}, False),
    (["tls1.3", "hybrid", "ecdsa"], False),
    (None, False),
])
def test_a_record_holds_the_closed_words_alone(record, ok):
    # R2 and R4 refuse a record outside the words (an event from the proxy, an entry read back from the chain).
    assert tlsfacts.valid(record) is ok


def test_every_record_facts_gives_is_valid(leaves):
    for stand in (Stand("TLSv1.2", "x25519", leaves["rsa"]), Stand("TLSv1.3", "SecP384r1MLKEM1024", leaves["eddsa"]),
                  Stand("TLSv1.1", "ffdhe2048", b"junk"), Stand(raises=True), None):
        assert tlsfacts.valid(tlsfacts.facts(stand))


def test_a_real_handshake_gives_its_version_and_key_and_says_unknown_for_a_group_this_python_cannot_read(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    der = _certificate(key)
    (tmp_path / "leaf.pem").write_bytes(x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM))
    (tmp_path / "leaf.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                          serialization.NoEncryption()))
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(tmp_path / "leaf.pem", tmp_path / "leaf.key")
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        conn, _ = listener.accept()
        with server.wrap_socket(conn, server_side=True) as tls:
            tls.recv(1)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    client = ssl.create_default_context(cadata=x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM).decode())
    try:
        with client.wrap_socket(socket.create_connection(listener.getsockname()), server_hostname="far.example.test") as tls:
            got = tlsfacts.facts(tls)
            tls.sendall(b"x")
    finally:
        thread.join(10)
        listener.close()
    assert got["version"] == "tls1.3" and got["key"] == "ecdsa"
    if not hasattr(ssl.SSLSocket, "group"):
        # Python 3.12, the harness's: its ssl module reads no agreed group, so the record says `unknown` (Q1).
        assert got["group"] == "unknown" and "group_name" not in got
    else:
        assert got["group"] in tlsfacts.GROUP_CLASSES[:4]


# --- survivors of the mutation run on c15501f6/15477b8c, each answered by a test --------------------------------


@pytest.mark.parametrize("data, at, end", [
    (b"\x30", 0, 1),                          # too short for a tag and a length
    (b"\x30\x00", -1, 2),                     # a start before the bytes
    (b"\x30\x00", 0, 3),                      # an end past the bytes
    (b"\x1f\x01\x00", 0, 3),                  # a high tag number
    (b"\x30\x80\x00\x00", 0, 4),              # an indefinite length
    (b"\x30\x84\x00\x00\x00\x00", 0, 6),      # a length of four bytes
    (b"\x30\x82\x00", 0, 3),                  # a length whose bytes run past the end
    (b"\x30\x05\x00", 0, 3),                  # a value longer than the bytes left
])
def test_an_element_that_does_not_fit_is_refused(data, at, end):
    assert tlsfacts._element(data, at, end) is None


def test_an_element_that_fits_is_read():
    assert tlsfacts._element(b"\x30\x02\x05\x00", 0, 4) == (0x30, 2, 4)
    assert tlsfacts._element(b"\x04\x81\x01\xaa", 0, 4) == (0x04, 3, 4)
    assert tlsfacts._element(b"\x04\x82\x00\x01\xaa", 0, 5) == (0x04, 4, 5)


def _tbs_elements(der):
    """The (tag offset) of each element of a leaf's to-be-signed part."""
    certificate = tlsfacts._element(der, 0, len(der))
    signed = tlsfacts._element(der, certificate[1], certificate[2])
    out, at = [], signed[1]
    while at < signed[2]:
        found = tlsfacts._element(der, at, signed[2])
        out.append(at)
        at = found[2]
    return out


def test_a_leaf_whose_structure_breaks_is_unknown_never_a_class(leaves):
    der = leaves["ecdsa"]
    assert tlsfacts.key_class(der) == "ecdsa"
    # The outer sequence's tag changed: no certificate.
    assert tlsfacts.key_class(b"\x31" + der[1:]) == "unknown"
    offsets = _tbs_elements(der)
    # The serial number's tag changed from an integer to a sequence: the elements are no certificate's, though six
    # of them still lead to the subject key.
    serial = offsets[1]
    assert der[serial] == 0x02
    assert tlsfacts.key_class(der[:serial] + b"\x30" + der[serial + 1:]) == "unknown"
    # The extensions' tag changed to a high tag number: an element the reader cannot walk.
    extensions = offsets[-1]
    assert der[extensions] == 0xA3
    assert tlsfacts.key_class(der[:extensions] + b"\xbf" + der[extensions + 1:]) == "unknown"
    # An empty to-be-signed part, and one holding only a version.
    assert tlsfacts.key_class(b"\x30\x02\x30\x00") == "unknown"
    assert tlsfacts.key_class(b"\x30\x07\x30\x05\xa0\x03\x02\x01\x02") == "unknown"


def test_every_annotation_resolves():
    # A survivor: an import used only in annotations could go, unseen at run time.
    import typing

    typing.get_type_hints(tlsfacts)
    for function in (tlsfacts.version_word, tlsfacts.group_class, tlsfacts.key_class, tlsfacts.facts, tlsfacts.valid,
                     tlsfacts._element, tlsfacts._inside, tlsfacts._ask, tlsfacts._group_name):
        typing.get_type_hints(function)


# --- A record for any object, never an exception ------------------------------------------------------


class _Raises:
    """A socket stand-in whose every method raises `error`."""

    def __init__(self, error):
        self._error = error

    def version(self):
        raise self._error

    def group(self):
        raise self._error

    def getpeercert(self, binary_form=False):
        raise self._error


class _LookupRaises:
    """An object whose attribute lookup itself raises something other than AttributeError."""

    def __getattr__(self, name):
        raise RuntimeError(f"no {name} here")


class _OddText(str):
    """Text whose hash and equality raise, as a method of a strange object might return."""

    def __hash__(self):
        raise RuntimeError("no hash")

    def __eq__(self, other):
        raise RuntimeError("no equality")


class _OddBytes(bytes):
    def __len__(self):
        raise RuntimeError("no length")


class _Odd:
    def version(self):
        return _OddText("TLSv1.3")

    def group(self):
        return _OddText("x25519")

    def getpeercert(self, binary_form=False):
        return _OddBytes(b"\x30\x00")


UNKNOWN = {"version": "unknown", "group": "unknown", "key": "unknown"}


@pytest.mark.parametrize("error", [TypeError("bad call"), RuntimeError("broken"), KeyError("x"), ZeroDivisionError(),
                                   RecursionError(), ValueError("not connected"), OSError("closed")])
def test_a_method_that_raises_anything_gives_unknown_never_an_exception(error):
    # Failing before the fix for every error but ValueError and OSError: _ask caught those two alone.
    assert tlsfacts.facts(_Raises(error)) == UNKNOWN


def test_an_object_whose_lookup_raises_gives_a_record():
    assert tlsfacts.facts(_LookupRaises()) == UNKNOWN


def test_answers_of_a_strange_type_are_unknown_and_never_raise():
    # A str or bytes subclass is not the ssl module's answer: it reads unknown, and its own methods are never called.
    assert tlsfacts.facts(_Odd()) == UNKNOWN
    assert tlsfacts.version_word(_OddText("TLSv1.3")) == "unknown"
    assert tlsfacts.group_class(_OddText("x25519")) == "unknown"
    assert tlsfacts.key_class(_OddBytes(b"\x30\x00")) == "unknown"


def test_ask_says_what_it_does_in_its_docstring():
    assert "any exception" in tlsfacts._ask.__doc__
