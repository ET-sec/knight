"""Passkey verification (decision 0013), against real signatures from a software authenticator."""

import hashlib
import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

import conftest
from knight import passkey
from softauth import SoftAuthenticator, cbor, certificate, client_data

# The edition rules are tested here from settings files, and team and enterprise refuse to start until they have code (MODE-01).
pytestmark = pytest.mark.usefixtures("unbuilt_editions_allowed")

DOC = b'{"engagement":"lab-001"}'


# --- CBOR --------------------------------------------------------------------


@pytest.mark.parametrize("value", [0, 23, 24, 255, 256, 65536, 2**32, -1, -25, -257, b"", b"\x00" * 30, "", "knïght", [], [1, [2, [3]]], {1: 2, "a": b"b"}, True, False, None])
def test_cbor_round_trip(value):
    assert passkey.cbor_loads(cbor(value)) == value


@pytest.mark.parametrize(
    "raw, why",
    [
        (b"\x5f\x41a\xff", "indefinite"),
        (b"\x1c", "reserved"),
        (b"\x01\x02", "trailing"),
        (b"\x81" * 10 + b"\x01", "too deep"),
        (b"\xa2\x01\x01\x01\x02", "repeats key"),
        (b"\x62\xff\xfe", "not UTF-8"),
        (b"\xf9\x10\x00", "major type 7"),
        (b"\xc1\x01", "major type 6"),
        (b"", "ends early"),
        (b"\x19\x01", "ends early"),
        (b"\x45ab", "ends early"),
        (b"\x85\x01", "ends early"),
        (b"\x82\x01", "ends early"),
        (b"\xa5\x01", "ends early"),
        (b"\xa1\x01", "ends early"),
        (b"\xa1\x41a\x01", "not a number or text"),
    ],
)
def test_cbor_refuses(raw, why):
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.cbor_loads(raw)


def test_cbor_refuses_oversized_input():
    with pytest.raises(passkey.PasskeyError, match="larger"):
        passkey.cbor_loads(b"\x00" * (passkey.MAX_CBOR + 1))


def test_cbor_fuzz_never_raises_anything_but_passkey_error():
    rng = __import__("random").Random(1)
    for _ in range(3000):
        raw = bytes(rng.randrange(256) for _ in range(rng.randrange(1, 24)))
        try:
            passkey.cbor_loads(raw)
        except passkey.PasskeyError:
            pass


# --- COSE --------------------------------------------------------------------


@pytest.mark.parametrize("alg", [passkey.ES256, passkey.RS256, passkey.EDDSA, passkey.ED25519_ALG])
def test_cose_keys_parse(alg):
    assert passkey.cose_key(SoftAuthenticator(alg).cose())[0] == alg


@pytest.mark.parametrize(
    "key, why",
    [
        ([1, 2], "not a COSE key"),
        ({1: 2, 3: -35}, "not ES256"),
        ({1: 2, 3: True}, "not ES256"),
        ({1: 3, 3: -7, -1: 1, -2: b"x" * 32, -3: b"y" * 32}, "uncompressed P-256"),
        ({1: 2, 3: -7, -1: 2, -2: b"x" * 32, -3: b"y" * 32}, "uncompressed P-256"),
        ({1: 2, 3: -7, -1: 1, -2: b"x" * 31, -3: b"y" * 32}, "uncompressed P-256"),
        ({1: 2, 3: -7, -1: 1, -2: b"\x01" * 32, -3: b"\x01" * 32}, "not valid"),
        ({1: 3, 3: -257, -1: b"\x01" * 128, -2: b"\x01\x00\x01"}, "2048 bits"),
        ({1: 3, 3: -257, -1: "n", -2: b"\x01"}, "2048 bits"),
        ({1: 1, 3: -8, -1: 7, -2: b"x" * 32}, "Ed25519"),
        ({1: 1, 3: -19, -1: 6, -2: b"x" * 31}, "Ed25519"),
    ],
)
def test_cose_keys_refused(key, why):
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.cose_key(cbor(key))


# --- assertions --------------------------------------------------------------


@pytest.mark.parametrize("alg", [passkey.ES256, passkey.RS256, passkey.EDDSA])
def test_assertion_verifies_for_each_algorithm(alg):
    auth = SoftAuthenticator(alg)
    approver = auth.approver()
    got = passkey.verify_assertion(auth.assertion(DOC), DOC, [approver])
    assert got.credential_id == approver["credential_id"] and got.name == "laptop" and got.synced is False and got.counter == 1
    assert len(got.signature_sha256) == 64


def test_synced_passkey_is_reported_from_the_backup_flag():
    auth = SoftAuthenticator(backup=True)
    approver = auth.approver()
    assert approver["synced"] is True
    assert passkey.verify_assertion(auth.assertion(DOC), DOC, [approver]).synced is True


def test_eddsa_numbers_count_as_one():
    auth = SoftAuthenticator(passkey.EDDSA)
    approver = {**auth.approver(), "alg": passkey.ED25519_ALG}
    passkey.verify_assertion(auth.assertion(DOC), DOC, [approver])


def test_listed_algorithm_must_match_the_key():
    auth = SoftAuthenticator()
    with pytest.raises(passkey.PasskeyError, match="lists algorithm"):
        passkey.verify_assertion(auth.assertion(DOC), DOC, [{**auth.approver(), "alg": passkey.RS256}])


def _tamper(assertion, field, value):
    return {**assertion, field: value}


@pytest.fixture
def pair():
    auth = SoftAuthenticator()
    return auth, auth.approver()


def test_assertion_needs_exactly_its_fields(pair):
    auth, approver = pair
    a = auth.assertion(DOC)
    for bad in ({k: v for k, v in a.items() if k != "signature"}, {**a, "extra": "x"}, "text"):
        with pytest.raises(passkey.PasskeyError, match="exactly"):
            passkey.verify_assertion(bad, DOC, [approver])


def test_unlisted_credential_is_refused(pair):
    auth, approver = pair
    other = SoftAuthenticator()
    with pytest.raises(passkey.PasskeyError, match="not a listed approver"):
        passkey.verify_assertion(other.assertion(DOC), DOC, [approver, "junk"])


@pytest.mark.parametrize("field", ["authenticator_data", "client_data_json", "signature"])
def test_fields_must_be_base64url(pair, field):
    auth, approver = pair
    for bad in ("a+b/", "a", 5):
        with pytest.raises(passkey.PasskeyError, match="base64url"):
            passkey.verify_assertion(_tamper(auth.assertion(DOC), field, bad), DOC, [approver])


def test_approver_key_must_be_base64url(pair):
    auth, approver = pair
    with pytest.raises(passkey.PasskeyError, match="approver public key"):
        passkey.verify_assertion(auth.assertion(DOC), DOC, [{**approver, "public_key": None}])


def test_signature_over_another_document_fails(pair):
    auth, approver = pair
    a = auth.assertion(DOC)
    with pytest.raises(passkey.PasskeyError, match="challenge"):
        passkey.verify_assertion(a, DOC + b" ", [approver])


def test_a_changed_signature_fails(pair):
    auth, approver = pair
    a = auth.assertion(DOC)
    sig = passkey.unb64url(a["signature"], "s")
    with pytest.raises(passkey.PasskeyError, match="does not match"):
        passkey.verify_assertion(_tamper(a, "signature", passkey.b64url(sig[:-1] + bytes([sig[-1] ^ 1]))), DOC, [approver])


def test_a_changed_authenticator_data_fails(pair):
    auth, approver = pair
    a = auth.assertion(DOC)
    raw = bytearray(passkey.unb64url(a["authenticator_data"], "a"))
    raw[-1] ^= 1
    with pytest.raises(passkey.PasskeyError, match="does not match"):
        passkey.verify_assertion(_tamper(a, "authenticator_data", passkey.b64url(bytes(raw))), DOC, [approver])


def _resigned(auth, auth_data: bytes, client: bytes) -> dict:
    return {
        "credential_id": passkey.b64url(auth.credential_id),
        "authenticator_data": passkey.b64url(auth_data),
        "client_data_json": passkey.b64url(client),
        "signature": passkey.b64url(auth.raw_sign(auth_data + hashlib.sha256(client).digest())),
    }


@pytest.mark.parametrize(
    "client, why",
    [
        (b"\xff", "not JSON"),
        (b"[1]", "not a JSON object"),
        (b"{" * 100000, "not JSON"),
    ],
)
def test_client_data_must_be_a_json_object(pair, client, why):
    auth, approver = pair
    a = _resigned(auth, auth.auth_data(auth.flags()), client)
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.verify_assertion(a, DOC, [approver])


def test_create_type_is_refused_for_an_assertion(pair):
    auth, approver = pair
    with pytest.raises(passkey.PasskeyError, match="expected webauthn.get"):
        passkey.verify_assertion(auth.assertion(DOC, kind="webauthn.create"), DOC, [approver])


@pytest.mark.parametrize("origin", ["https://localhost", "http://localhost.evil.test", "http://127.0.0.1:8000", "http://localhost:0", "http://localhost:65536", "http://localhost:99999", "http://localhost:", None])
def test_origin_must_be_http_localhost(pair, origin):
    auth, approver = pair
    with pytest.raises(passkey.PasskeyError, match="origin"):
        passkey.verify_assertion(auth.assertion(DOC, origin=origin), DOC, [approver])


@pytest.mark.parametrize("origin", ["http://localhost", "http://localhost:1", "http://localhost:65535"])
def test_localhost_origins_pass(pair, origin):
    auth, approver = pair
    passkey.verify_assertion(auth.assertion(DOC, origin=origin), DOC, [approver])


def test_cross_origin_frame_is_refused(pair):
    auth, approver = pair
    with pytest.raises(passkey.PasskeyError, match="cross-origin"):
        passkey.verify_assertion(auth.assertion(DOC, extra={"crossOrigin": True}), DOC, [approver])
    passkey.verify_assertion(auth.assertion(DOC, extra={"crossOrigin": False}), DOC, [approver])


def test_relying_party_must_match(pair):
    auth, approver = pair
    with pytest.raises(passkey.PasskeyError, match="another relying party"):
        passkey.verify_assertion(auth.assertion(DOC, rp_id="evil.test"), DOC, [approver])


@pytest.mark.parametrize("up, uv, why", [(False, True, "user presence"), (True, False, "user verification")])
def test_presence_and_verification_are_required(pair, up, uv, why):
    auth, approver = pair
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.verify_assertion(auth.assertion(DOC, up=up, uv=uv), DOC, [approver])


# --- authenticator data ----------------------------------------------------------


def test_auth_data_shapes():
    auth = SoftAuthenticator()
    with pytest.raises(passkey.PasskeyError, match="shorter than 37"):
        passkey.auth_data(b"x" * 36)
    with pytest.raises(passkey.PasskeyError, match="attested credential data ends early"):
        passkey.auth_data(auth.auth_data(passkey.AT, attested=b"x" * 10))
    with pytest.raises(passkey.PasskeyError, match="credential ID is empty"):
        passkey.auth_data(auth.auth_data(passkey.AT, attested=bytes(16) + b"\x00\x00"))
    with pytest.raises(passkey.PasskeyError, match="credential ID is empty or ends early"):
        passkey.auth_data(auth.auth_data(passkey.AT, attested=bytes(16) + b"\x00\x09abc"))
    with pytest.raises(passkey.PasskeyError, match="trailing"):
        passkey.auth_data(auth.auth_data(0) + b"x")
    with_ext = passkey.auth_data(auth.auth_data(passkey.AT | passkey.ED, attested=auth.attested() + cbor({"credProtect": 2})))
    assert with_ext.credential_id == auth.credential_id and with_ext.public_key == auth.cose()
    assert passkey.auth_data(auth.auth_data(0, counter=7)).counter == 7


def test_assertion_options_name_the_challenge_and_credentials(pair):
    _, approver = pair
    o = passkey.assertion_options(DOC, [approver])
    assert o["challenge"] == passkey.b64url(hashlib.sha256(DOC).digest())
    assert o["allowCredentials"] == [approver["credential_id"]] and o["rpId"] == "localhost" and o["userVerification"] == "required"


# --- registration ----------------------------------------------------------------


def test_registration_gives_a_scope_entry():
    auth = SoftAuthenticator(aaguid=bytes.fromhex("cb69481e8ff7403993ec0a2729a154a8"))
    challenge = os.urandom(32)
    entry = passkey.verify_registration(auth.register(challenge), challenge, "yubikey", roots=[])
    assert entry["name"] == "yubikey" and entry["alg"] == passkey.ES256 and entry["rp_id"] == "localhost"
    assert entry["aaguid"] == "cb69481e-8ff7-4039-93ec-0a2729a154a8" and entry["synced"] is False
    assert entry["attestation"] == {"format": "none", "chain_verified": False}
    assert passkey.unb64url(entry["credential_id"], "c") == auth.credential_id


@pytest.mark.parametrize(
    "kwargs, why",
    [
        ({"kind": "webauthn.get"}, "expected webauthn.create"),
        ({"origin": "https://evil.test"}, "origin"),
        ({"uv": False}, "user verification"),
    ],
)
def test_registration_refusals(kwargs, why):
    challenge = os.urandom(32)
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.verify_registration(SoftAuthenticator().register(challenge, **kwargs), challenge, "x", roots=[])


def test_registration_for_another_challenge_is_refused():
    with pytest.raises(passkey.PasskeyError, match="challenge"):
        passkey.verify_registration(SoftAuthenticator().register(b"a" * 32), b"b" * 32, "x", roots=[])


def test_registration_shape_refusals():
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    reg = auth.register(challenge)
    with pytest.raises(passkey.PasskeyError, match="exactly"):
        passkey.verify_registration({**reg, "x": 1}, challenge, "x", roots=[])
    with pytest.raises(passkey.PasskeyError, match="no authenticator data"):
        passkey.verify_registration({**reg, "attestation_object": passkey.b64url(cbor({"fmt": "none"}))}, challenge, "x", roots=[])
    bare = auth.auth_data(auth.flags())
    with pytest.raises(passkey.PasskeyError, match="carries no credential"):
        passkey.verify_registration({**reg, "attestation_object": passkey.b64url(cbor({"fmt": "none", "attStmt": {}, "authData": bare}))}, challenge, "x", roots=[])


def test_packed_self_attestation_is_checked():
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    entry = passkey.verify_registration(auth.register(challenge, fmt="packed-self"), challenge, "x", roots=[])
    assert entry["attestation"] == {"format": "packed", "self": True, "chain_verified": False}
    with pytest.raises(passkey.PasskeyError, match="does not match"):
        passkey.verify_registration(auth.register(challenge, fmt="packed", stmt={"alg": passkey.ES256, "sig": b"\x30\x00"}), challenge, "x", roots=[])
    with pytest.raises(passkey.PasskeyError, match="self attestation algorithm"):
        passkey.verify_registration(auth.register(challenge, fmt="packed", stmt={"alg": passkey.RS256, "sig": b"x"}), challenge, "x", roots=[])


@pytest.mark.parametrize("stmt, why", [({"sig": b"x"}, "no algorithm"), ({"alg": -7}, "no algorithm"), ({"alg": -36, "sig": b"x"}, "not ES256")])
def test_packed_statement_shape(stmt, why):
    challenge = os.urandom(32)
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.verify_registration(SoftAuthenticator().register(challenge, fmt="packed", stmt=stmt), challenge, "x", roots=[])


def _packed_x5c(auth, challenge, chain_keys, aaguid=None, sign_key=None):
    """A packed registration signed by a leaf certificate under a root (and an optional intermediate)."""
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = certificate("Test Root", root_key, ca=True)
    issuer = ("Test Root", root_key)
    chain = []
    if chain_keys == 2:
        mid_key = ec.generate_private_key(ec.SECP256R1())
        mid = certificate("Test Intermediate", mid_key, issuer=issuer, ca=True)
        issuer = ("Test Intermediate", mid_key)
        chain = [mid]
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = certificate("Test Leaf", leaf_key, issuer=issuer, aaguid=aaguid if aaguid is not None else auth.aaguid)
    auth_data = auth.auth_data(auth.flags(attested=True), attested=auth.attested())
    client = client_data("webauthn.create", challenge)
    sig = auth.raw_sign(auth_data + hashlib.sha256(client).digest(), key=sign_key or leaf_key, alg=passkey.ES256)
    x5c = [c.public_bytes(serialization.Encoding.DER) for c in [leaf, *chain]]
    reg = {"attestation_object": passkey.b64url(cbor({"fmt": "packed", "attStmt": {"alg": passkey.ES256, "sig": sig, "x5c": x5c}, "authData": auth_data})), "client_data_json": passkey.b64url(client)}
    return reg, root


@pytest.mark.parametrize("depth", [1, 2])
def test_packed_certificate_chain_to_an_installed_root(depth):
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    reg, root = _packed_x5c(auth, challenge, depth)
    entry = passkey.verify_registration(reg, challenge, "x", roots=[root])
    assert entry["attestation"]["chain_verified"] is True and entry["attestation"]["self"] is False
    assert passkey.verify_registration(reg, challenge, "x", roots=[])["attestation"]["chain_verified"] is False
    other = certificate("Other Root", ec.generate_private_key(ec.SECP256R1()), ca=True)
    assert passkey.verify_registration(reg, challenge, "x", roots=[other])["attestation"]["chain_verified"] is False


def test_a_root_listed_in_the_chain_itself_counts():
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = certificate("Self Leaf", key, aaguid=auth.aaguid)
    auth_data = auth.auth_data(auth.flags(attested=True), attested=auth.attested())
    client = client_data("webauthn.create", challenge)
    sig = auth.raw_sign(auth_data + hashlib.sha256(client).digest(), key=key, alg=passkey.ES256)
    reg = {"attestation_object": passkey.b64url(cbor({"fmt": "packed", "attStmt": {"alg": -7, "sig": sig, "x5c": [leaf.public_bytes(serialization.Encoding.DER)]}, "authData": auth_data})), "client_data_json": passkey.b64url(client)}
    assert passkey.verify_registration(reg, challenge, "x", roots=[leaf])["attestation"]["chain_verified"] is True


def test_a_broken_chain_does_not_verify():
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    reg, root = _packed_x5c(auth, challenge, 2)
    att = passkey.cbor_loads(passkey.unb64url(reg["attestation_object"], "a"))
    stranger = certificate("Stranger", ec.generate_private_key(ec.SECP256R1()), ca=True).public_bytes(serialization.Encoding.DER)
    att["attStmt"]["x5c"][1] = stranger
    reg = {**reg, "attestation_object": passkey.b64url(cbor(att))}
    assert passkey.verify_registration(reg, challenge, "x", roots=[root])["attestation"]["chain_verified"] is False


def test_attestation_certificate_naming_another_model_is_refused():
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    reg, root = _packed_x5c(auth, challenge, 1, aaguid=b"\xee" * 16)
    with pytest.raises(passkey.PasskeyError, match="another authenticator model"):
        passkey.verify_registration(reg, challenge, "x", roots=[root])


def test_attestation_signed_by_another_key_is_refused():
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    reg, root = _packed_x5c(auth, challenge, 1, sign_key=ec.generate_private_key(ec.SECP256R1()))
    with pytest.raises(passkey.PasskeyError, match="does not match"):
        passkey.verify_registration(reg, challenge, "x", roots=[root])


def test_leaf_with_no_model_extension_is_accepted():
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = certificate("Plain Leaf", key)
    auth_data = auth.auth_data(auth.flags(attested=True), attested=auth.attested())
    client = client_data("webauthn.create", challenge)
    sig = auth.raw_sign(auth_data + hashlib.sha256(client).digest(), key=key, alg=passkey.ES256)
    reg = {"attestation_object": passkey.b64url(cbor({"fmt": "packed", "attStmt": {"alg": -7, "sig": sig, "x5c": [leaf.public_bytes(serialization.Encoding.DER)]}, "authData": auth_data})), "client_data_json": passkey.b64url(client)}
    assert passkey.verify_registration(reg, challenge, "x", roots=[])["attestation"]["format"] == "packed"


@pytest.mark.parametrize("x5c, why", [([], "malformed"), ("x", "malformed"), ([b"not der"], "not DER")])
def test_malformed_certificate_chains(x5c, why):
    challenge = os.urandom(32)
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.verify_registration(SoftAuthenticator().register(challenge, fmt="packed", stmt={"alg": -7, "sig": b"x", "x5c": x5c}), challenge, "x", roots=[])


@pytest.mark.parametrize("fmt", ["tpm", "apple", "fido-u2f", "android-key"])
def test_other_attestation_formats_are_recorded_not_trusted(fmt):
    challenge = os.urandom(32)
    entry = passkey.verify_registration(SoftAuthenticator().register(challenge, fmt=fmt, stmt={"x": 1}), challenge, "x", roots=[])
    assert entry["attestation"] == {"format": fmt, "chain_verified": False}


def test_attestation_roots_come_from_knight_home(tmp_path, monkeypatch):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path))
    assert passkey.attestation_roots() == []
    folder = tmp_path / "attestation-roots"
    folder.mkdir()
    root = certificate("Vendor Root", ec.generate_private_key(ec.SECP256R1()), ca=True)
    (folder / "vendor.pem").write_bytes(root.public_bytes(serialization.Encoding.PEM))
    assert passkey.attestation_roots() == [root]
    challenge = os.urandom(32)
    assert passkey.verify_registration(SoftAuthenticator().register(challenge), challenge, "x")["name"] == "x"
    (folder / "bad.pem").write_text("nope")
    with pytest.raises(passkey.PasskeyError, match="not a PEM"):
        passkey.attestation_roots()


# --- settings and scope policy -------------------------------------------------


def _toml(tmp_path, monkeypatch, text):
    monkeypatch.setenv("KNIGHT_HOME", str(tmp_path))
    (tmp_path / "knight.toml").write_text(text)


def test_settings_default_to_solo_with_nothing_required():
    assert passkey.settings() == passkey.Settings()


@pytest.mark.parametrize(
    "text, want",
    [
        ('mode = "team"\n', passkey.Settings("team")),
        ('mode = "team"\n[passkeys]\nrequired = true\ndevice_bound = true\n', passkey.Settings("team", required=True, device_bound=True)),
        ('mode = "enterprise"\n', passkey.Settings("enterprise", required=True, device_bound=True)),
        ("", passkey.Settings()),
    ],
)
def test_settings_read_the_mode(tmp_path, monkeypatch, text, want):
    _toml(tmp_path, monkeypatch, text)
    assert passkey.settings() == want


@pytest.mark.parametrize(
    "text, why",
    [
        ("mode = ", "cannot read"),
        ('mode = "big"\n', "is not solo"),
        ("[passkeys]\nrequired = 1\n", "true or false"),
        ("[passkeys]\nsomething = true\n", "true or false"),
        ("passkeys = 3\n", "true or false"),
        ("[passkeys]\nallow_synced = true\n", "only the administrator's file"),
        ('mode = "enterprise"\n[passkeys]\nallow_key_file = true\n', "only the administrator's file"),
        ("[passkeys]\napprovers = []\n", "true or false"),
    ],
)
def test_settings_refusals(tmp_path, monkeypatch, text, why):
    _toml(tmp_path, monkeypatch, text)
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.settings()


def test_settings_summary():
    assert passkey.Settings("team", True).summary() == {
        "mode": "team", "required": True, "device_bound": False, "allow_synced": False, "allow_key_file": False, "from_admin_file": False, "admin_approvers": [],
    }


def test_approval_signers_default():
    assert passkey.approval_signers({}) == {"pair"}
    assert passkey.approval_signers({"approvers": [{"x": 1}]}) == {"webauthn"}
    assert passkey.approval_signers({"approvers": [{}], "approval_signers": ["webauthn", "pair"]}) == {"webauthn", "pair"}
    assert passkey.approvers({"approvers": "x"}) == []


@pytest.fixture
def approver():
    return SoftAuthenticator().approver()


def test_scope_problems(approver):
    ok = {"approvers": [approver]}
    s = passkey.Settings
    assert passkey.scope_problems(ok, s()) == []
    assert passkey.scope_problems({}, s()) == []
    assert "must include webauthn" in passkey.scope_problems({**ok, "approval_signers": ["pair"]}, s())[0]
    assert "lists no approvers" in passkey.scope_problems({"approval_signers": ["webauthn"]}, s())[0]
    assert "requires a passkey" in passkey.scope_problems({}, s("team", required=True))[0]
    assert "does not accept key file" in passkey.scope_problems({**ok, "approval_signers": ["webauthn", "pair"]}, s("enterprise", True, True))[0]
    assert passkey.scope_problems({**ok, "approval_signers": ["webauthn", "pair"]}, s("enterprise", True, True, allow_key_file=True)) == []
    synced = {**approver, "synced": True}
    assert "device-bound passkeys only" in passkey.scope_problems({"approvers": [synced]}, s("enterprise", True, True))[0]
    assert passkey.scope_problems({"approvers": [synced]}, s()) == []
    assert "attestation chained" in passkey.scope_problems({**ok, "require_attestation": True}, s())[0]
    chained = {**approver, "attestation": {"format": "packed", "chain_verified": True}}
    assert passkey.scope_problems({"approvers": [chained], "require_attestation": True}, s()) == []
    assert "listed twice" in passkey.scope_problems({"approvers": [approver, approver]}, s())[0]


# --- the pin and the scope check -------------------------------------------------


def test_pin_write_read_and_drop(approver):
    assert passkey.read_pins() == {} and passkey.pinned("e1") is None
    passkey.write_pin("e1", [approver], "ab" * 32)
    pinned = passkey.pinned("e1")
    assert pinned == {"engagement": "e1", "approvers": [{k: approver[k] for k in ("name", "credential_id", "public_key", "alg", "rp_id", "synced")}], "scope_sha256": "ab" * 32}
    # Case does not make a second engagement.
    assert passkey.pinned("E1") == pinned
    assert oct(passkey.pin_path().stat().st_mode & 0o777) == "0o600"
    passkey.write_pin("e1", [])
    assert passkey.pinned("e1") is None


@pytest.mark.parametrize("text, why", [("{", "cannot read"), ("[1]", "not a pin file"), ('{"e": 1}', "not a pin file"), ('{"e": []}', "not a pin file"), ('{"e": {"engagement": "e", "approvers": 1, "scope_sha256": ""}}', "not a pin file")])
def test_a_broken_pin_file_is_never_guessed_around(text, why):
    passkey.pin_path().parent.mkdir(parents=True, exist_ok=True)
    passkey.pin_path().write_text(text)
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.pinned("e1")


def _scope(approvers):
    return {"engagement": "e1", **({"approvers": approvers} if approvers is not None else {})}


def test_check_scope_without_approvers_or_pin_is_a_no_op():
    assert passkey.check_scope(_scope(None), DOC, None, passkey.Settings()) is None


def test_check_scope_needs_the_assertion(approver):
    with pytest.raises(passkey.PasskeyError, match="carries no passkey signature"):
        passkey.check_scope(_scope([approver]), DOC, None, passkey.Settings())


def test_check_scope_reports_policy_problems(approver):
    with pytest.raises(passkey.PasskeyError, match="requires a passkey"):
        passkey.check_scope(_scope(None), DOC, None, passkey.Settings("team", required=True))


def test_check_scope_against_the_pin():
    owner = SoftAuthenticator()
    mine = owner.approver("owner")
    thief = SoftAuthenticator()
    theirs = thief.approver("thief")
    assert passkey.check_scope(_scope([mine]), DOC, owner.assertion(DOC), passkey.Settings()).name == "owner"
    passkey.write_pin("e1", [mine], hashlib.sha256(DOC).hexdigest())
    assert passkey.check_scope(_scope([mine]), DOC, owner.assertion(DOC), passkey.Settings()).name == "owner"
    # A copied key file signs a scope listing the thief's own passkey: the pin refuses it.
    with pytest.raises(passkey.PasskeyError, match="not a listed approver"):
        passkey.check_scope(_scope([mine, theirs]), DOC, thief.assertion(DOC), passkey.Settings())
    # The owner's own passkey still cannot slip a change past verify.
    with pytest.raises(passkey.PasskeyError, match="differ from the ones pinned"):
        passkey.check_scope(_scope([mine, theirs]), DOC, owner.assertion(DOC), passkey.Settings())
    # Signing with a pinned approver is how a change is made.
    assert passkey.check_scope(_scope([mine, theirs]), DOC, owner.assertion(DOC), passkey.Settings(), moving=True).name == "owner"
    # Dropping every approver still needs the pinned passkey.
    with pytest.raises(passkey.PasskeyError, match="carries no passkey"):
        passkey.check_scope(_scope([]), DOC, None, passkey.Settings())
    assert passkey.check_scope(_scope([]), DOC, owner.assertion(DOC), passkey.Settings(), moving=True) is not None


# --- approvals and batches -------------------------------------------------------


def test_check_document_with_the_key_file_alone(approver):
    doc = {"signature": "abc"}
    assert passkey.check_document(doc, DOC, None)["kind"] == "pair"
    with pytest.raises(passkey.PasskeyError, match="needs a passkey signature"):
        passkey.check_document(doc, DOC, {"approvers": [approver]})
    got = passkey.check_document(doc, DOC, {"approvers": [approver], "approval_signers": ["webauthn", "pair"]})
    assert got == {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": "abc"})}


def test_check_document_with_a_passkey():
    auth = SoftAuthenticator()
    approver = auth.approver()
    doc = {"signature": "abc", "passkey": auth.assertion(DOC)}
    got = passkey.check_document(doc, DOC, {"approvers": [approver]})
    assert got["kind"] == "webauthn" and got["credential_id"] == approver["credential_id"] and got["synced"] is False
    assert got["signature_sha256"] == passkey.digest_json({"pair": "abc", "passkey": doc["passkey"]})
    with pytest.raises(passkey.PasskeyError, match="does not take passkey"):
        passkey.check_document(doc, DOC, {})


# --- The signer words (P7, question Q4 A) ----------------------------------------------------
# Failing before W3: approval_signers took ed25519 as the key file's word and knew no pair, and check_document recorded
# the key file as ed25519, its digest keyed by that word.

ED25519_REFUSED = "approval_signers names ed25519, the Ed25519 key alone; the key file signs with the signer pair now: name pair"


def test_a_scope_naming_ed25519_in_approval_signers_is_refused_naming_pair(approver):
    for named in (["webauthn", "ed25519"], ["ed25519"], ["webauthn", "ed25519", "pair"]):
        assert ED25519_REFUSED in passkey.scope_problems({"approvers": [approver], "approval_signers": named}, passkey.Settings()), named
    assert passkey.scope_problems({"approvers": [approver], "approval_signers": ["webauthn", "pair"]}, passkey.Settings()) == []


def test_pair_lets_the_key_file_alone_approve_as_ed25519_did(approver):
    doc = {"signature": {"format": 2, "ed25519": "e", "mldsa65": "m"}}
    assert passkey.approval_signers({}) == {"pair"}
    assert passkey.approval_signers({"approvers": [approver]}) == {"webauthn"}
    for policy in ({}, {"approval_signers": ["pair"]}, {"approvers": [approver], "approval_signers": ["webauthn", "pair"]}):
        assert passkey.check_document(doc, DOC, policy) == {"kind": "pair", "signature_sha256": passkey.digest_json({"pair": doc["signature"]})}, policy
    # The old word no longer lets the key file alone approve, should a scope naming it reach this far.
    with pytest.raises(passkey.PasskeyError, match="needs a passkey signature"):
        passkey.check_document(doc, DOC, {"approvers": [approver], "approval_signers": ["webauthn", "ed25519"]})
    s = passkey.Settings
    both = {"approvers": [approver], "approval_signers": ["webauthn", "pair"]}
    assert "remove pair from approval_signers" in passkey.scope_problems(both, s("enterprise", True, True))[0]
    assert passkey.scope_problems(both, s("enterprise", True, True, allow_key_file=True)) == []


def test_the_digest_covers_the_whole_pair_document():
    from knight import signer

    pair = signer.generate()
    first, second = (signer.sign("approval", DOC, pair) for _ in range(2))
    # Ed25519 signs the same bytes the same way and the module lattice digital signature algorithm (ML-DSA) half signs at
    # random, so only the ML-DSA half differs.
    assert first["ed25519"] == second["ed25519"] and first["mldsa65"] != second["mldsa65"]
    alone = [passkey.check_document({"signature": d}, DOC, None)["signature_sha256"] for d in (first, second)]
    assert alone[0] != alone[1] and alone == [passkey.digest_json({"pair": d}) for d in (first, second)]
    auth = SoftAuthenticator()
    approver, assertion = auth.approver(), auth.assertion(DOC)
    both = [passkey.check_document({"signature": d, "passkey": assertion}, DOC, {"approvers": [approver]})["signature_sha256"] for d in (first, second)]
    assert both[0] != both[1] and both == [passkey.digest_json({"pair": d, "passkey": assertion}) for d in (first, second)]


def test_counter_warnings():
    auth = SoftAuthenticator()
    signer = {"kind": "webauthn", "credential_id": "c1", "name": "key", "counter": 5}
    assert passkey.note_counter({"kind": "ed25519"}) is None
    assert passkey.note_counter(signer) is None
    assert passkey.note_counter({**signer, "counter": 6}) is None
    assert "did not increase from 6" in passkey.note_counter({**signer, "counter": 6})
    assert "did not increase from 6" in passkey.note_counter({**signer, "counter": 2})
    # Synced passkeys always say zero; that is no warning.
    assert passkey.note_counter({**signer, "credential_id": "c2", "counter": 0}) is None
    assert passkey.note_counter({**signer, "credential_id": "c2", "counter": 0}) is None
    path = passkey.home() / "passkey-counters.json"
    assert json.loads(path.read_text())["c1"] == 6
    # A counter file that cannot be read is named and left as it is. Failed before its change: each of
    # these read as no counters, so the warning was None and the file was replaced by this one credential's counter.
    unreadable = "the passkey counter file could not be read, so this signature's counter was not compared or stored"
    for bad in (b"{", b"[]", b'"c1"', b"\xff\xfe", b"[" * 100_000):
        path.write_bytes(bad)
        assert passkey.note_counter(signer) == unreadable, bad[:8]
        assert path.read_bytes() == bad, bad[:8]
    # A missing file is the one that reads as no counters.
    path.unlink()
    assert passkey.note_counter(signer) is None
    assert json.loads(path.read_text()) == {"c1": 5}
    assert auth.counter == 0


def test_two_writers_of_the_counter_file_keep_both_counters_and_neither_raises(monkeypatch):
    # Writer A stops after it read the counters and before its file takes the name, and writer B,
    # another credential's signature in another thread, runs then. Failed before its change: both wrote one fixed
    # `.tmp` name, so B unlinked A's and A's os.replace raised FileNotFoundError, or A replaced the name with the file B
    # had just emptied. Now one lock holds each read to its replace, and each writer's temporary file is its own.
    import threading
    import time

    path = passkey.home() / "passkey-counters.json"
    real_dump, real_dumps = json.dump, json.dumps
    started: list[threading.Thread] = []
    errors: list[str] = []

    def held(*args, **kwargs):
        if threading.current_thread() is threading.main_thread() and not started:
            b = threading.Thread(target=second, name="B")
            started.append(b)
            b.start()
            time.sleep(0.5)  # B runs as far as it can while A sits between its read and its replace
        return (real_dump if len(args) == 2 else real_dumps)(*args, **kwargs)

    def second():
        try:
            passkey.note_counter({"kind": "webauthn", "credential_id": "B", "name": "b", "counter": 7})
        except BaseException as exc:  # noqa: BLE001 - the test records what B raised
            errors.append(repr(exc))

    with monkeypatch.context() as m:
        m.setattr(json, "dump", held)
        m.setattr(json, "dumps", held)
        passkey.note_counter({"kind": "webauthn", "credential_id": "A", "name": "a", "counter": 5})
        started[0].join(10)
    assert errors == []
    assert json.loads(path.read_text(encoding="utf-8")) == {"A": 5, "B": 7}
    assert [p.name for p in path.parent.iterdir() if p.name.startswith(".passkey-counters") or p.name.endswith(".tmp")] == []


def test_a_counter_file_lock_another_writer_holds_ends_in_a_lock_timeout_within_its_bound(monkeypatch):
    # Another writer holds the counter folder's lock and does not let it go. Failed before its change:
    # note_counter waited on the lock with no bound, so the signed write that stores the counter, under the chain's
    # lock in a run's commit, waited as long as that writer held it. Now it waits COUNTER_LOCK_SECONDS, then raises
    # audit.LockTimeout, infra_transient, and the counter file is as it was.
    import fcntl
    import threading
    import time

    from knight import audit, failure

    signer = {"kind": "webauthn", "credential_id": "c1", "name": "key", "counter": 5}
    assert passkey.note_counter(signer) is None
    path = passkey.home() / "passkey-counters.json"
    before = path.read_bytes()
    bound = getattr(passkey, "COUNTER_LOCK_SECONDS", None)
    monkeypatch.setattr(passkey, "COUNTER_LOCK_SECONDS", 0.2, raising=False)
    outcome: list[BaseException | None] = []

    def second() -> None:
        try:
            passkey.note_counter({**signer, "counter": 9})
            outcome.append(None)
        except BaseException as exc:  # noqa: BLE001 - the test records what the writer raised
            outcome.append(exc)

    writer = threading.Thread(target=second, name="second writer")
    holder = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        began = time.monotonic()
        writer.start()
        writer.join(5)
        waited = time.monotonic() - began
        assert not writer.is_alive(), "note_counter still waits on the lock after 5 seconds"
    finally:
        os.close(holder)
        writer.join(10)
    assert waited < 5
    (raised,) = outcome
    assert isinstance(raised, audit.LockTimeout), raised
    assert failure.of_error(raised, failure.POLICY) == failure.INFRA_TRANSIENT
    assert "the passkey counter file was still locked by another writer after 0.2 seconds" in str(raised)
    assert path.read_bytes() == before
    assert bound == 5



# --- the verifier ------------------------------------------------------


def _assertion_with_flags(auth, document, flags):
    auth.counter += 1
    raw = auth.auth_data(flags)
    client = client_data("webauthn.get", passkey.challenge_for(document))
    return _resigned(auth, raw, client)


def test_backup_state_without_backup_eligible_is_refused(pair):
    auth, approver = pair
    with pytest.raises(passkey.PasskeyError, match="BS set, BE clear"):
        passkey.verify_assertion(_assertion_with_flags(auth, DOC, passkey.UP | passkey.UV | passkey.BS), DOC, [approver])
    challenge = os.urandom(32)
    raw = auth.auth_data(passkey.UP | passkey.UV | passkey.AT | passkey.BS, attested=auth.attested())
    client = client_data("webauthn.create", challenge)
    reg = {"attestation_object": passkey.b64url(cbor({"fmt": "none", "attStmt": {}, "authData": raw})), "client_data_json": passkey.b64url(client)}
    with pytest.raises(passkey.PasskeyError, match="BS set, BE clear"):
        passkey.verify_registration(reg, challenge, "x", roots=[])


def test_the_backup_flag_must_match_the_recorded_sync_state(pair):
    auth, approver = pair
    # Registered device-bound, now says it can sync.
    with pytest.raises(passkey.PasskeyError, match="recorded as device-bound"):
        passkey.verify_assertion(_assertion_with_flags(auth, DOC, passkey.UP | passkey.UV | passkey.BE), DOC, [approver])
    synced = SoftAuthenticator(backup=True)
    entry = {**synced.approver(), "synced": False}
    # A scope that calls a synced passkey device-bound is caught by the authenticator's own flag.
    with pytest.raises(passkey.PasskeyError, match="recorded as device-bound"):
        passkey.verify_assertion(synced.assertion(DOC), DOC, [entry])
    with pytest.raises(passkey.PasskeyError, match="device-bound passkeys only"):
        passkey.verify_assertion(synced.assertion(DOC), DOC, [synced.approver()], device_bound=True)


@pytest.mark.parametrize("value", [0, 0.0, None, "false", []])
def test_cross_origin_must_be_absent_or_exactly_false(pair, value):
    auth, approver = pair
    with pytest.raises(passkey.PasskeyError, match="cross-origin"):
        passkey.verify_assertion(auth.assertion(DOC, extra={"crossOrigin": value}), DOC, [approver])


def test_rsa_keys_are_checked_by_bits_and_exponent():
    from cryptography.hazmat.primitives.asymmetric import rsa

    small = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key().public_numbers().n
    big = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_numbers().n
    for n, e, why in (
        (small.to_bytes(256, "big"), b"\x01\x00\x01", "2048 bits"),
        (b"\x00" + big.to_bytes(256, "big"), b"\x01\x00\x01", "2048 bits"),
        (big.to_bytes(256, "big"), b"\x03", "65537"),
        (big.to_bytes(256, "big"), b"\x01", "65537"),
        (big.to_bytes(256, "big"), b"\x00\x01\x00\x01", "65537"),
    ):
        with pytest.raises(passkey.PasskeyError, match=why):
            passkey.cose_key(cbor({1: 3, 3: -257, -1: n, -2: e}))
    assert passkey.cose_key(cbor({1: 3, 3: -257, -1: big.to_bytes(256, "big"), -2: b"\x01\x00\x01"}))[1].key_size == 2048


def _torsion_ok(y: int) -> bool:
    """Recompute that y is the y-coordinate of an Ed25519 point of order dividing 8."""
    p = passkey.P25519
    d = (-121665 * pow(121666, -1, p)) % p
    y %= p
    x2 = (y * y - 1) * pow(d * y * y + 1, -1, p) % p
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p:
        x = x * pow(2, (p - 1) // 4, p) % p
    if (x * x - x2) % p:
        return False

    def add(a, b):
        (x1, y1), (x2_, y2) = a, b
        t = d * x1 * x2_ * y1 * y2 % p
        return ((x1 * y2 + x2_ * y1) * pow(1 + t, -1, p) % p, (y1 * y2 + x1 * x2_) * pow(1 - t, -1, p) % p)

    point = (x, y)
    for _ in range(3):
        point = add(point, point)
    return point == (0, 1)


def test_the_small_order_list_is_exactly_the_eight_torsion_points():
    canonical = {y for y in passkey.SMALL_ORDER_Y if y < passkey.P25519}
    assert len(canonical) == 5 and all(_torsion_ok(y) for y in canonical)
    # The two order-8 pairs plus y = 0, 1 and -1 cover all eight points; p and p + 1 are non-canonical spellings of 0 and 1.
    assert {y % passkey.P25519 for y in passkey.SMALL_ORDER_Y} == canonical


@pytest.mark.parametrize("y", sorted(passkey.SMALL_ORDER_Y))
@pytest.mark.parametrize("sign", [0, 1])
def test_small_order_eddsa_keys_are_refused(y, sign):
    raw = (y | (sign << 255)).to_bytes(32, "little")
    with pytest.raises(passkey.PasskeyError, match="small-order"):
        passkey.cose_key(cbor({1: 1, 3: -8, -1: 6, -2: raw}))


def test_the_identity_key_cannot_register_or_forge():
    ident = bytes([1]) + bytes(31)
    cred = os.urandom(16)
    challenge = os.urandom(32)
    rp = hashlib.sha256(b"localhost").digest()
    raw = rp + bytes([passkey.UP | passkey.UV | passkey.AT]) + bytes(4) + bytes(16) + len(cred).to_bytes(2, "big") + cred + cbor({1: 1, 3: -8, -1: 6, -2: ident})
    reg = {"attestation_object": passkey.b64url(cbor({"fmt": "none", "attStmt": {}, "authData": raw})), "client_data_json": passkey.b64url(client_data("webauthn.create", challenge))}
    with pytest.raises(passkey.PasskeyError, match="small-order"):
        passkey.verify_registration(reg, challenge, "x", roots=[])
    entry = {"name": "x", "credential_id": passkey.b64url(cred), "public_key": passkey.b64url(cbor({1: 1, 3: -8, -1: 6, -2: ident})), "alg": -8, "rp_id": "localhost", "synced": False}
    a2 = rp + bytes([passkey.UP | passkey.UV]) + (7).to_bytes(4, "big")
    c2 = client_data("webauthn.get", passkey.challenge_for(DOC))
    forged = {"credential_id": entry["credential_id"], "authenticator_data": passkey.b64url(a2), "client_data_json": passkey.b64url(c2), "signature": passkey.b64url(ident + bytes(32))}
    with pytest.raises(passkey.PasskeyError, match="small-order"):
        passkey.verify_assertion(forged, DOC, [entry])


def _leaf_reg(auth, challenge, leaf, leaf_key, alg=passkey.ES256, chain=(), sig=None):
    raw = auth.auth_data(auth.flags(attested=True), attested=auth.attested())
    client = client_data("webauthn.create", challenge)
    signed = raw + hashlib.sha256(client).digest()
    if sig is None:
        sig = auth.raw_sign(signed, key=leaf_key, alg=alg)
    x5c = [c.public_bytes(serialization.Encoding.DER) for c in (leaf, *chain)]
    return {"attestation_object": passkey.b64url(cbor({"fmt": "packed", "attStmt": {"alg": alg, "sig": sig, "x5c": x5c}, "authData": raw})), "client_data_json": passkey.b64url(client)}


@pytest.fixture
def vendor():
    key = ec.generate_private_key(ec.SECP256R1())
    return key, certificate("Vendor Root", key, ca=True)


def test_an_issuer_that_is_not_a_certificate_authority_breaks_the_chain(vendor):
    root_key, root = vendor
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    batch_key = ec.generate_private_key(ec.SECP256R1())
    batch = certificate("Batch", batch_key, issuer=("Vendor Root", root_key), aaguid=auth.aaguid)
    forged_key = ec.generate_private_key(ec.SECP256R1())
    forged = certificate("Forged", forged_key, issuer=("Batch", batch_key), aaguid=auth.aaguid)
    assert passkey.verify_registration(_leaf_reg(auth, challenge, forged, forged_key, chain=[batch]), challenge, "x", roots=[root])["attestation"]["chain_verified"] is False
    no_sign_key = ec.generate_private_key(ec.SECP256R1())
    no_sign = certificate("No keyCertSign", no_sign_key, issuer=("Vendor Root", root_key), ca=True, key_usage=False)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = certificate("Leaf", leaf_key, issuer=("No keyCertSign", no_sign_key), aaguid=auth.aaguid)
    assert passkey.verify_registration(_leaf_reg(auth, challenge, leaf, leaf_key, chain=[no_sign]), challenge, "x", roots=[root])["attestation"]["chain_verified"] is False
    signs_key = ec.generate_private_key(ec.SECP256R1())
    signs = certificate("Signs", signs_key, issuer=("Vendor Root", root_key), ca=True, key_usage=True)
    leaf2 = certificate("Leaf2", leaf_key, issuer=("Signs", signs_key), aaguid=auth.aaguid)
    assert passkey.verify_registration(_leaf_reg(auth, challenge, leaf2, leaf_key, chain=[signs]), challenge, "x", roots=[root])["attestation"]["chain_verified"] is True
    plain_key = ec.generate_private_key(ec.SECP256R1())
    plain = certificate("Plain", plain_key, issuer=("Vendor Root", root_key), basic=False)
    leaf3 = certificate("Leaf3", leaf_key, issuer=("Plain", plain_key), aaguid=auth.aaguid)
    assert passkey.verify_registration(_leaf_reg(auth, challenge, leaf3, leaf_key, chain=[plain]), challenge, "x", roots=[root])["attestation"]["chain_verified"] is False


def test_validity_windows_are_checked(vendor):
    root_key, root = vendor
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    expired = certificate("Old", leaf_key, issuer=("Vendor Root", root_key), aaguid=auth.aaguid, days=(-4000, -3000))
    with pytest.raises(passkey.PasskeyError, match="validity window"):
        passkey.verify_registration(_leaf_reg(auth, challenge, expired, leaf_key), challenge, "x", roots=[root])
    mid_key = ec.generate_private_key(ec.SECP256R1())
    old_mid = certificate("Old Mid", mid_key, issuer=("Vendor Root", root_key), ca=True, days=(-4000, -3000))
    leaf = certificate("Leaf", leaf_key, issuer=("Old Mid", mid_key), aaguid=auth.aaguid)
    assert passkey.verify_registration(_leaf_reg(auth, challenge, leaf, leaf_key, chain=[old_mid]), challenge, "x", roots=[root])["attestation"]["chain_verified"] is False
    old_root_key = ec.generate_private_key(ec.SECP256R1())
    old_root = certificate("Old Root", old_root_key, ca=True, days=(-4000, -3000))
    leaf4 = certificate("Leaf4", leaf_key, issuer=("Old Root", old_root_key), aaguid=auth.aaguid)
    assert passkey.verify_registration(_leaf_reg(auth, challenge, leaf4, leaf_key), challenge, "x", roots=[old_root])["attestation"]["chain_verified"] is False


@pytest.mark.parametrize(
    "kwargs, why",
    [
        ({"ou": None}, "OU is not Authenticator Attestation"),
        ({"ou": "Something Else"}, "OU is not Authenticator Attestation"),
        ({"ca": True, "ou": "Authenticator Attestation"}, "is a certificate authority"),
        ({"basic": False}, "no basic constraints"),
        ({"critical_aaguid": True}, "marks the model critical"),
    ],
)
def test_leaf_rules(vendor, kwargs, why):
    root_key, _ = vendor
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = certificate("Leaf", leaf_key, issuer=("Vendor Root", root_key), aaguid=auth.aaguid, **kwargs)
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.verify_registration(_leaf_reg(auth, challenge, leaf, leaf_key), challenge, "x", roots=[])


def test_leaf_must_be_version_3(vendor, monkeypatch):
    from cryptography import x509

    root_key, _ = vendor
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf = certificate("Leaf", leaf_key, issuer=("Vendor Root", root_key), aaguid=auth.aaguid)
    reg = _leaf_reg(auth, challenge, leaf, leaf_key)
    real = x509.load_der_x509_certificate

    class V1:
        def __init__(self, cert):
            self._cert = cert

        def __getattr__(self, name):
            return x509.Version.v1 if name == "version" else getattr(self._cert, name)

    monkeypatch.setattr(passkey.x509, "load_der_x509_certificate", lambda data: V1(real(data)))
    with pytest.raises(passkey.PasskeyError, match="not version 3"):
        passkey.verify_registration(reg, challenge, "x", roots=[])


def test_aaguid_extension_must_be_exactly_an_octet_string(vendor):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    import datetime

    root_key, root = vendor
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    junk = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "j"), x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation")]))
        .issuer_name(root.subject).public_key(key.public_key()).serial_number(2)
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.UnrecognizedExtension(passkey.AAGUID_OID, b"JUNKJUNK" + auth.aaguid), critical=False)
        .sign(root_key, hashes.SHA256())
    )
    with pytest.raises(passkey.PasskeyError, match="another authenticator model"):
        passkey.verify_registration(_leaf_reg(auth, challenge, junk, key), challenge, "x", roots=[root])


def test_leaf_key_must_fit_the_algorithm(vendor):
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

    root_key, root = vendor
    auth = SoftAuthenticator()
    challenge = os.urandom(32)
    rk = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rleaf = certificate("rsa leaf", rk, issuer=("Vendor Root", root_key), aaguid=auth.aaguid)
    with pytest.raises(passkey.PasskeyError, match="does not fit algorithm -7"):
        passkey.verify_registration(_leaf_reg(auth, challenge, rleaf, rk, sig=b"\x30\x06\x02\x01\x01\x02\x01\x01"), challenge, "x", roots=[root])
    ek = ed25519.Ed25519PrivateKey.generate()
    eleaf = certificate("ed leaf", ek, issuer=("Vendor Root", root_key), aaguid=auth.aaguid)
    with pytest.raises(passkey.PasskeyError, match="does not fit algorithm -257"):
        passkey.verify_registration(_leaf_reg(auth, challenge, eleaf, ek, alg=passkey.RS256, sig=bytes(64)), challenge, "x", roots=[root])
    p384 = ec.generate_private_key(ec.SECP384R1())
    pleaf = certificate("p384 leaf", p384, issuer=("Vendor Root", root_key), aaguid=auth.aaguid)
    with pytest.raises(passkey.PasskeyError, match="does not fit algorithm -7"):
        passkey.verify_registration(_leaf_reg(auth, challenge, pleaf, p384, sig=b"\x30\x06\x02\x01\x01\x02\x01\x01"), challenge, "x", roots=[root])
    # A matching key verifies; each algorithm has its check.
    assert passkey.verify_registration(_leaf_reg(auth, challenge, eleaf, ek, alg=passkey.EDDSA), challenge, "x", roots=[root])["attestation"]["chain_verified"] is True
    rleaf_ok = certificate("rsa leaf 2", rk, issuer=("Vendor Root", root_key), aaguid=auth.aaguid)
    assert passkey.verify_registration(_leaf_reg(auth, challenge, rleaf_ok, rk, alg=passkey.RS256), challenge, "x", roots=[root])["attestation"]["chain_verified"] is True


def test_a_type_error_in_signature_checking_is_a_refusal():
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
    with pytest.raises(passkey.PasskeyError, match="does not match"):
        passkey._check_signature(passkey.ES256, key, b"sig", b"data")


@pytest.mark.parametrize("key_alg, stmt_alg", [(passkey.EDDSA, passkey.ED25519_ALG), (passkey.ED25519_ALG, passkey.EDDSA)])
def test_self_attestation_treats_the_two_eddsa_numbers_as_one(key_alg, stmt_alg):
    auth = SoftAuthenticator(alg=key_alg)
    challenge = os.urandom(32)
    raw = auth.auth_data(auth.flags(attested=True), attested=auth.attested())
    client = client_data("webauthn.create", challenge)
    sig = auth.key.sign(raw + hashlib.sha256(client).digest())
    reg = {"attestation_object": passkey.b64url(cbor({"fmt": "packed", "attStmt": {"alg": stmt_alg, "sig": sig}, "authData": raw})), "client_data_json": passkey.b64url(client)}
    assert passkey.verify_registration(reg, challenge, "x", roots=[])["attestation"]["self"] is True


def test_cbor_true_is_not_one(pair):
    auth, _ = pair
    pub = auth.key.public_key().public_numbers()
    x, y = pub.x.to_bytes(32, "big"), pub.y.to_bytes(32, "big")
    with pytest.raises(passkey.PasskeyError, match="not a number or text"):
        passkey.cose_key(bytes([0xA5, 0xF5, 0x02]) + cbor(3) + cbor(-7) + cbor(-1) + cbor(1) + cbor(-2) + cbor(x) + cbor(-3) + cbor(y))
    with pytest.raises(passkey.PasskeyError, match="uncompressed P-256"):
        passkey.cose_key(cbor({1: 2, 3: -7, -1: True, -2: x, -3: y}))
    with pytest.raises(passkey.PasskeyError, match="Ed25519"):
        passkey.cose_key(cbor({1: True, 3: -8, -1: 6, -2: b"\x05" * 32}))


@pytest.mark.parametrize("raw", [b"\x18\x01", b"\x19\x00\x10", b"\x1a\x00\x00\x01\x00", b"\x1b\x00\x00\x00\x00\x00\x01\x00\x00", b"\x38\x01", b"\x58\x01a"])
def test_cbor_refuses_longer_heads_than_needed(raw):
    with pytest.raises(passkey.PasskeyError, match="longer head"):
        passkey.cbor_loads(raw)


# --- settings, the pin and policy ---------------------------------------------


@pytest.fixture
def admin(tmp_path, monkeypatch):
    """An administrator's file this test may write, standing in for a root-owned one."""
    folder = tmp_path / "etc-knight"
    folder.mkdir(mode=0o755)
    path = folder / "knight.toml"
    monkeypatch.setattr(passkey, "admin_path", lambda: path)
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())
    return path


def test_the_administrators_enterprise_mode_cannot_be_downgraded(admin, tmp_path, monkeypatch):
    admin.write_text('mode = "enterprise"\n[passkeys]\nallow_synced = true\napprovers = ["abc"]\n')
    (tmp_path / "home").mkdir()
    _toml(tmp_path / "home", monkeypatch, 'mode = "solo"\n')
    got = passkey.settings()
    assert got.mode == "enterprise" and got.admin and got.allow_synced and not got.device_bound and got.approvers == ("abc",)
    admin.write_text('mode = "enterprise"\n')
    assert passkey.settings() == passkey.Settings("enterprise", required=True, device_bound=True, admin=True)


def test_a_solo_or_team_administrator_file_sets_a_floor(admin, tmp_path, monkeypatch):
    admin.write_text('mode = "team"\n[passkeys]\nrequired = true\n')
    (tmp_path / "home").mkdir()
    _toml(tmp_path / "home", monkeypatch, 'mode = "enterprise"\n[passkeys]\ndevice_bound = true\n')
    assert passkey.settings() == passkey.Settings("team", required=True, device_bound=True, admin=True)
    admin.write_text('mode = "team"\n[passkeys]\nallow_synced = true\n')
    with pytest.raises(passkey.PasskeyError, match="belong to the enterprise design, which is not built; solo has no setting that relaxes"):
        passkey.settings()
    # The administrator who follows older docs and puts the flag in a solo file is told solo cannot relax, not to set enterprise.
    admin.write_text('mode = "solo"\n[passkeys]\nallow_key_file = true\n')
    with pytest.raises(passkey.PasskeyError, match="solo has no setting that relaxes"):
        passkey.settings()


@pytest.mark.parametrize("text, why", [("[passkeys]\napprovers = [1]\n", "list of credential IDs"), ("[passkeys]\napprovers = \"x\"\n", "list of credential IDs")])
def test_administrator_approver_list_shape(admin, text, why):
    admin.write_text(text)
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.settings()


def test_an_administrator_file_anyone_can_write_is_refused(tmp_path, monkeypatch):
    folder = tmp_path / "etc-knight"
    folder.mkdir()
    path = folder / "knight.toml"
    path.write_text('mode = "solo"\n')
    monkeypatch.setattr(passkey, "admin_path", lambda: path)
    with pytest.raises(passkey.PasskeyError, match="not owned by root"):
        passkey.settings()
    monkeypatch.setattr(passkey, "ROOT_UID", os.getuid())
    path.chmod(0o666)
    with pytest.raises(passkey.PasskeyError, match="writable by its group or by everyone"):
        passkey.settings()
    path.chmod(0o644)
    folder.chmod(0o777)
    with pytest.raises(passkey.PasskeyError, match="writable by its group or by everyone"):
        passkey.settings()
    folder.chmod(0o755)
    assert passkey.settings().admin is True


def test_the_admin_path_default():
    assert str(conftest.REAL_ADMIN_PATH()) == "/etc/knight/knight.toml"


def test_no_test_reads_the_administrators_file():
    # tests/conftest.py points the administrator's file into the test's private home, where none exists, so no test
    # checks for or reads this machine's /etc/knight/knight.toml.
    assert passkey.admin_path() == Path(os.environ["KNIGHT_HOME"]) / "admin" / "knight.toml"
    assert not passkey.admin_path().exists()


def test_scope_problems_for_admin_approvers_and_duplicate_names(approver):
    assert "administrator's approver list" in passkey.scope_problems({"approvers": [approver]}, passkey.Settings("enterprise", True, True, approvers=("other",)))[0]
    assert passkey.scope_problems({"approvers": [approver]}, passkey.Settings("enterprise", True, True, approvers=(approver["credential_id"],))) == []
    twin = {**SoftAuthenticator().approver(), "name": approver["name"].upper()}
    assert "share a name" in passkey.scope_problems({"approvers": [approver, twin]}, passkey.Settings())[0]


def test_check_scope_refuses_a_rolled_back_scope():
    owner = SoftAuthenticator()
    mine = owner.approver("owner")
    passkey.write_pin("e1", [mine], hashlib.sha256(b"newer").hexdigest())
    with pytest.raises(passkey.PasskeyError, match="not the latest scope"):
        passkey.check_scope(_scope([mine]), DOC, owner.assertion(DOC), passkey.Settings())


def test_check_scope_refuses_a_case_twin():
    owner = SoftAuthenticator()
    mine = owner.approver("owner")
    passkey.write_pin("e1", [mine], hashlib.sha256(DOC).hexdigest())
    with pytest.raises(passkey.PasskeyError, match="differs only by case"):
        passkey.check_scope({"engagement": "E1", "approvers": [mine]}, DOC, owner.assertion(DOC), passkey.Settings())


def test_check_scope_and_document_hold_the_administrators_list():
    owner = SoftAuthenticator()
    mine = owner.approver("owner")
    allowed = passkey.Settings("enterprise", True, True, approvers=(mine["credential_id"],))
    assert passkey.check_scope(_scope([mine]), DOC, owner.assertion(DOC), allowed) is not None
    # The scope's own list passes the check only when the signing passkey is on the administrator's list too.
    other = SoftAuthenticator()
    theirs = other.approver("other")
    narrow = passkey.Settings("enterprise", True, True, approvers=(mine["credential_id"], theirs["credential_id"]))
    passkey.write_pin("e1", [mine, theirs], hashlib.sha256(DOC).hexdigest())
    only_mine = passkey.Settings("enterprise", True, True, approvers=(mine["credential_id"],))
    with pytest.raises(passkey.PasskeyError, match="'other' is not on the administrator's approver list"):
        passkey.check_scope(_scope([mine, theirs]), DOC, other.assertion(DOC), only_mine)
    # A pinned passkey that leaves the list cannot sign its own removal; one that stays must.
    with pytest.raises(passkey.PasskeyError, match="not a listed approver"):
        passkey.check_scope(_scope([mine]), DOC, other.assertion(DOC), only_mine, moving=True)
    assert passkey.check_scope(_scope([mine]), DOC, owner.assertion(DOC), only_mine, moving=True).name == "owner"
    assert passkey.check_scope(_scope([mine, theirs]), DOC, other.assertion(DOC), narrow) is not None


def test_check_document_refuses_a_passkey_off_the_administrators_list(admin, tmp_path):
    auth = SoftAuthenticator()
    approver = auth.approver()
    admin.write_text('mode = "enterprise"\n[passkeys]\napprovers = ["someone-else"]\n')
    doc = {"signature": "abc", "passkey": auth.assertion(DOC)}
    with pytest.raises(passkey.PasskeyError, match="administrator's approver list"):
        passkey.check_document(doc, DOC, {"approvers": [approver]})
    synced = SoftAuthenticator(backup=True)
    admin.write_text('mode = "enterprise"\n')
    with pytest.raises(passkey.PasskeyError, match="device-bound passkeys only"):
        passkey.check_document({"signature": "abc", "passkey": synced.assertion(DOC)}, DOC, {"approvers": [synced.approver()]})


def test_policy_is_recorded_and_every_change_is_recorded_again():
    from knight import audit

    passkey.record_policy("e9", passkey.Settings())
    assert audit.read_text("e9") is None
    passkey.record_policy("e9", passkey.Settings(), force=True)
    passkey.record_policy("e9", passkey.Settings(), force=True)
    passkey.record_policy("e9", passkey.Settings("enterprise", True, True))
    passkey.record_policy("e9", passkey.Settings("enterprise", True, True))
    passkey.record_policy("e9", passkey.Settings(), force=True)
    kinds = [(e["kind"], e["data"]["settings"]["mode"]) for e in audit.read("e9")]
    assert kinds == [("passkey_policy", "solo"), ("passkey_policy_changed", "enterprise"), ("passkey_policy_changed", "solo")]
    entries = audit.read("e9")
    assert entries[1]["data"]["previous"] == entries[0]["data"]["sha256"]
    # Each says that answers carry their signer policy from here on, beside the settings, whose hash is the settings' alone.
    assert all(set(e["data"]) == {"settings", "sha256", "previous", "answers_carry_policy"} and e["data"]["answers_carry_policy"] is True for e in entries)
    assert all(e["data"]["sha256"] == passkey.digest_json(e["data"]["settings"]) for e in entries)


def test_approver_diff_names_what_changes():
    a, b, c = (SoftAuthenticator().approver(n) for n in ("a", "b", "c"))
    pin = {"engagement": "e", "approvers": passkey.pinned_form([a, b]), "scope_sha256": ""}
    added, removed = passkey.approver_diff([a, c], pin)
    assert added == [f"c ({c['credential_id'][:12]})"] and removed == [f"b ({b['credential_id'][:12]})"]
    assert passkey.approver_diff([a], None) == ([], [])
    # For the text a person reads before signing, in quotes.
    assert passkey.approver_diff([a, c], pin, show=passkey.shown) == ([f"'c' ({c['credential_id'][:12]!r})"], [f"'b' ({b['credential_id'][:12]!r})"])


# --- And more -------------------------------------------------------------------------


def _x5c_reg(auth, x5c, sign_key, challenge):
    raw = auth.auth_data(auth.flags(attested=True), attested=auth.attested())
    client = client_data("webauthn.create", challenge)
    sig = sign_key.sign(raw + hashlib.sha256(client).digest(), ec.ECDSA(__import__("cryptography.hazmat.primitives.hashes", fromlist=["SHA256"]).SHA256()))
    return {"attestation_object": passkey.b64url(cbor({"fmt": "packed", "attStmt": {"alg": -7, "sig": sig, "x5c": x5c}, "authData": raw})), "client_data_json": passkey.b64url(client)}


def _malformed_leaves():
    """Certificates that load but break when a later part is read."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    import datetime

    lk = ec.generate_private_key(ec.SECP256R1())
    leaf = certificate("leaf", lk).public_bytes(serialization.Encoding.DER)
    o4 = passkey.AAGUID_OID
    o5 = x509.ObjectIdentifier(o4.dotted_string[:-1] + "5")
    now = datetime.datetime.now(datetime.UTC)
    dup = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "l"), x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Authenticator Attestation")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "l")])).public_key(lk.public_key()).serial_number(1)
        .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.UnrecognizedExtension(o4, b"\x04\x10" + bytes(range(16))), critical=False)
        .add_extension(x509.UnrecognizedExtension(o5, b"\x04\x10" + bytes(range(16))), critical=False)
        .sign(lk, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    )
    pat5 = bytes.fromhex("060b2b0601040182e51c010105")
    return lk, {
        "unknown key algorithm": leaf.replace(bytes.fromhex("06072a8648ce3d0201"), bytes.fromhex("06072a8648ce3d0209")),
        "unknown curve": leaf.replace(bytes.fromhex("06082a8648ce3d030107"), bytes.fromhex("06082a8648ce3d030108")),
        "duplicate extension": dup.replace(pat5, bytes.fromhex("060b2b0601040182e51c010104")),
        "malformed basic constraints": leaf.replace(bytes.fromhex("0603551d130101ff04023000"), bytes.fromhex("0603551d130101ff04020500")),
        "version 2": leaf.replace(bytes.fromhex("a003020102"), bytes.fromhex("a003020101"), 1),
    }


@pytest.mark.parametrize("label", ["unknown key algorithm", "unknown curve", "duplicate extension", "malformed basic constraints", "version 2"])
def test_a_malformed_attestation_certificate_is_a_refusal(label):
    lk, leaves = _malformed_leaves()
    challenge = os.urandom(32)
    try:
        passkey.verify_registration(_x5c_reg(SoftAuthenticator(), [leaves[label]], lk, challenge), challenge, "x", roots=[])
    except passkey.PasskeyError:
        return
    pytest.fail(f"{label} was accepted")


def test_a_malformed_issuer_extension_is_a_refusal():
    lk = ec.generate_private_key(ec.SECP256R1())
    ck = ec.generate_private_key(ec.SECP256R1())
    ca = certificate("ca", ck, ca=True).public_bytes(serialization.Encoding.DER)
    leaf = certificate("leaf2", lk, issuer=("ca", ck)).public_bytes(serialization.Encoding.DER)
    bad = ca.replace(bytes.fromhex("0603551d130101ff040530030101ff"), bytes.fromhex("0603551d130101ff040505030101ff"))
    assert bad != ca
    challenge = os.urandom(32)
    with pytest.raises(passkey.PasskeyError):
        passkey.verify_registration(_x5c_reg(SoftAuthenticator(), [leaf, bad], lk, challenge), challenge, "x", roots=[])


def _pathlen_chain(root_len, mid_len):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    import datetime

    def make(subject, key, issuer_name, issuer_key, ca, pathlen=None, ou=None):
        now = datetime.datetime.now(datetime.UTC)
        names = [x509.NameAttribute(NameOID.COMMON_NAME, subject)] + ([x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou)] if ou else [])
        return (
            x509.CertificateBuilder().subject_name(x509.Name(names)).issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=pathlen), critical=True).sign(issuer_key, hashes.SHA256())
        )

    rk, ik, lk = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    root = make("root", rk, "root", rk, True, pathlen=root_len)
    mid = make("mid", ik, "root", rk, True, pathlen=mid_len)
    leaf = make("leaf", lk, "mid", ik, False, ou="Authenticator Attestation")
    der = lambda c: c.public_bytes(serialization.Encoding.DER)  # noqa: E731
    return lk, root, [der(leaf), der(mid)]


@pytest.mark.parametrize("root_len, mid_len, want", [(0, None, False), (1, None, True), (None, 0, True), (None, None, True)])
def test_path_length_constraints_are_held(root_len, mid_len, want):
    lk, root, x5c = _pathlen_chain(root_len, mid_len)
    challenge = os.urandom(32)
    assert passkey.verify_registration(_x5c_reg(SoftAuthenticator(), x5c, lk, challenge), challenge, "x", roots=[root])["attestation"]["chain_verified"] is want
    # The root sent inside x5c is held to the same rule.
    from cryptography import x509

    with_root = x5c + [root.public_bytes(serialization.Encoding.DER)]
    assert passkey.verify_registration(_x5c_reg(SoftAuthenticator(), with_root, lk, challenge), challenge, "x", roots=[root])["attestation"]["chain_verified"] is want
    assert isinstance(root, x509.Certificate)


def test_a_key_swap_under_a_kept_credential_id_is_refused():
    owner = SoftAuthenticator()
    mine = owner.approver("laptop")
    evil = SoftAuthenticator()
    evil.credential_id = owner.credential_id
    swapped = {**mine, "public_key": passkey.b64url(evil.cose())}
    pin = {"engagement": "e1", "approvers": passkey.pinned_form([mine]), "scope_sha256": hashlib.sha256(DOC).hexdigest()}
    assert passkey.key_changes([swapped], pin) == [f"REPLACES KEY of 'laptop' ({mine['credential_id'][:12]!r})"]
    assert passkey.key_changes([{**mine, "name": "renamed"}], pin) == []
    assert passkey.key_changes([swapped], None) == []
    passkey.write_pin("e1", [mine], pin["scope_sha256"])
    with pytest.raises(passkey.PasskeyError, match="REPLACES KEY of 'laptop'"):
        passkey.check_scope(_scope([swapped]), DOC, owner.assertion(DOC), passkey.Settings(), moving=True)


def test_only_a_passkey_that_stays_may_sign_a_change():
    a, b = SoftAuthenticator(), SoftAuthenticator()
    ea, eb = a.approver("a"), b.approver("b")
    pin = {"engagement": "e1", "approvers": passkey.pinned_form([ea, eb]), "scope_sha256": ""}
    assert [x["name"] for x in passkey.scope_signers([eb], pin)] == ["b"]
    assert sorted(x["name"] for x in passkey.scope_signers([], pin)) == ["a", "b"]
    assert passkey.scope_signers([SoftAuthenticator().approver("c")], pin) == []
    assert passkey.scope_signers([ea], None) == [ea]
    passkey.write_pin("e1", [ea, eb], "")
    with pytest.raises(passkey.PasskeyError, match="not a listed approver"):
        passkey.check_scope(_scope([eb]), DOC, a.assertion(DOC), passkey.Settings(), moving=True)
    with pytest.raises(passkey.PasskeyError, match="no pinned passkey stays"):
        passkey.check_scope(_scope([SoftAuthenticator().approver("c")]), DOC, a.assertion(DOC), passkey.Settings(), moving=True)


def test_a_record_back_to_defaults_is_still_written():
    from knight import audit

    passkey.record_policy("e8", passkey.Settings("enterprise", True, True))
    passkey.record_policy("e8", passkey.Settings())
    assert [e["kind"] for e in audit.read("e8")] == ["passkey_policy", "passkey_policy_changed"]
    audit.append("e7", "note", {})
    passkey.record_policy("e7", passkey.Settings())
    assert [e["kind"] for e in audit.read("e7")] == ["note"]


def test_pin_moves_and_drops_are_recorded():
    from knight import audit

    a, b = SoftAuthenticator().approver("a"), SoftAuthenticator().approver("b")
    passkey.write_pin("e6", [a], "1")
    passkey.write_pin("e6", [a], "2")
    passkey.write_pin("e6", [a, b], "3")
    passkey.write_pin("e6", [], "")
    kinds = [(e["kind"], e["data"]) for e in audit.read("e6")]
    assert [k for k, _ in kinds] == ["passkey_pin_moved", "passkey_pin_dropped"]
    assert kinds[0][1]["added"] == [f"b ({b['credential_id'][:12]})"] and kinds[0][1]["removed"] == []
    assert sorted(kinds[1][1]["removed"]) == sorted([a["credential_id"], b["credential_id"]])


def test_the_chain_counts_the_other_pinned_engagements_and_the_terminal_alone_names_them(capsys):
    # A bundle hands the chain to the client, who read there the id of every other pinned engagement.
    from knight import audit

    for other in ("pin-blue", "pin-red"):
        passkey.write_pin(other, [SoftAuthenticator().approver("a")], "1")
    capsys.readouterr()
    passkey.write_pin("e9", [SoftAuthenticator().approver("b")], "1")
    # The note comes first, then the first pin itself, which the chain holds from its start.
    noted, pinned = audit.read("e9")
    assert (noted["kind"], noted["data"]) == ("passkey_fresh_engagement", {"pinned_elsewhere_count": 2})
    assert (pinned["kind"], pinned["data"]["first"]) == ("passkey_pin_moved", True)
    assert b"pin-" not in Path(audit.chain_path("e9")).read_bytes()
    assert "without the passkey pin that pin-blue, pin-red on this machine have" in capsys.readouterr().err


def test_a_new_pin_beside_others_is_noted_once(capsys):
    from knight import audit

    passkey.write_pin("e1", [SoftAuthenticator().approver("a")], "1")
    passkey.write_pin("e2", [SoftAuthenticator().approver("b")], "1")
    passkey.note_fresh("e2", ["e1"])
    # The note is written once, then the first pin itself, which the chain now holds from its start.
    noted, moved = audit.read("e2")
    assert (noted["kind"], moved["kind"], moved["data"]["first"]) == ("passkey_fresh_engagement", "passkey_pin_moved", True)
    assert capsys.readouterr().err.count("engagement e2 starts without the passkey pin that e1") == 1
