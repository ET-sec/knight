"""Passkey verification (decision 0013), against real signatures from a software authenticator."""

import hashlib
import json
import os

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from knight import passkey
from softauth import SoftAuthenticator, cbor, certificate, client_data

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
        (b"\xf9\x00\x00", "major type 7"),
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
        ('mode = "enterprise"\n[passkeys]\nallow_synced = true\nallow_key_file = true\n', passkey.Settings("enterprise", required=True, device_bound=False, allow_synced=True, allow_key_file=True)),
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
        ("[passkeys]\nallow_synced = true\n", "enterprise mode only"),
    ],
)
def test_settings_refusals(tmp_path, monkeypatch, text, why):
    _toml(tmp_path, monkeypatch, text)
    with pytest.raises(passkey.PasskeyError, match=why):
        passkey.settings()


def test_settings_summary():
    assert passkey.Settings("team", True).summary() == {"mode": "team", "required": True, "device_bound": False, "allow_synced": False, "allow_key_file": False}


def test_approval_signers_default():
    assert passkey.approval_signers({}) == {"ed25519"}
    assert passkey.approval_signers({"approvers": [{"x": 1}]}) == {"webauthn"}
    assert passkey.approval_signers({"approvers": [{}], "approval_signers": ["webauthn", "ed25519"]}) == {"webauthn", "ed25519"}
    assert passkey.approvers({"approvers": "x"}) == []


@pytest.fixture
def approver():
    return SoftAuthenticator().approver()


def test_scope_problems(approver):
    ok = {"approvers": [approver]}
    s = passkey.Settings
    assert passkey.scope_problems(ok, s()) == []
    assert passkey.scope_problems({}, s()) == []
    assert "must include webauthn" in passkey.scope_problems({**ok, "approval_signers": ["ed25519"]}, s())[0]
    assert "lists no approvers" in passkey.scope_problems({"approval_signers": ["webauthn"]}, s())[0]
    assert "requires a passkey" in passkey.scope_problems({}, s("team", required=True))[0]
    assert "does not accept key file" in passkey.scope_problems({**ok, "approval_signers": ["webauthn", "ed25519"]}, s("enterprise", True, True))[0]
    assert passkey.scope_problems({**ok, "approval_signers": ["webauthn", "ed25519"]}, s("enterprise", True, True, allow_key_file=True)) == []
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
    passkey.write_pin("e1", [approver])
    pinned = passkey.pinned("e1")
    assert pinned == [{k: approver[k] for k in ("name", "credential_id", "public_key", "alg", "rp_id")}]
    assert oct(passkey.pin_path().stat().st_mode & 0o777) == "0o600"
    passkey.write_pin("e1", [])
    assert passkey.pinned("e1") is None


@pytest.mark.parametrize("text, why", [("{", "cannot read"), ("[1]", "not a pin file"), ('{"e": 1}', "not a pin file")])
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
    passkey.write_pin("e1", [mine])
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
    assert passkey.check_document(doc, DOC, None)["kind"] == "ed25519"
    with pytest.raises(passkey.PasskeyError, match="needs a passkey signature"):
        passkey.check_document(doc, DOC, {"approvers": [approver]})
    got = passkey.check_document(doc, DOC, {"approvers": [approver], "approval_signers": ["webauthn", "ed25519"]})
    assert got == {"kind": "ed25519", "signature_sha256": passkey.digest_json({"ed25519": "abc"})}


def test_check_document_with_a_passkey():
    auth = SoftAuthenticator()
    approver = auth.approver()
    doc = {"signature": "abc", "passkey": auth.assertion(DOC)}
    got = passkey.check_document(doc, DOC, {"approvers": [approver]})
    assert got["kind"] == "webauthn" and got["credential_id"] == approver["credential_id"] and got["synced"] is False
    assert got["signature_sha256"] == passkey.digest_json({"ed25519": "abc", "passkey": doc["passkey"]})
    with pytest.raises(passkey.PasskeyError, match="does not take passkey"):
        passkey.check_document(doc, DOC, {})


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
    path.write_text("{")
    assert passkey.note_counter(signer) is None
    path.write_text("[]")
    assert passkey.note_counter(signer) is None
    assert auth.counter == 0
