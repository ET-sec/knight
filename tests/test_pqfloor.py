"""The library facts Knight's post-quantum floor rests on, read from the locked cryptography build: the module lattice
digital signature algorithm (ML-DSA) and the module lattice key encapsulation mechanism (ML-KEM).

Later work (the signer pair, the sealing floor) assumes these hold. If the locked build changes and one of them
stops holding, this module fails first, with the bundled OpenSSL version text in its output.
"""

import cryptography
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends.openssl.backend import backend
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
import pytest

SEED = bytes(range(32))


# The locked build (requirements-dev.txt), read from it on 2026-12-03. A new lock moves these on purpose.
CRYPTOGRAPHY_VERSION = "50.0.2"
OPENSSL_TEXT = "OpenSSL 4.0.3 29 Sep 2026"
OPENSSL_NUMBER = 0x40000030


def test_the_bundled_openssl_is_named(capsys):
    # It failed before its fix: the version was printed, never asserted.
    text = backend.openssl_version_text()
    with capsys.disabled():
        print(f"\nbundled OpenSSL: {text} ({backend.openssl_version_number():#x})")
    assert cryptography.__version__ == CRYPTOGRAPHY_VERSION
    assert text == OPENSSL_TEXT
    assert backend.openssl_version_number() == OPENSSL_NUMBER


def test_the_locked_build_supports_ml_dsa_and_ml_kem():
    assert backend.mldsa_supported(), backend.openssl_version_text()
    assert backend.mlkem_supported(), backend.openssl_version_text()


def test_ml_dsa_65_keys_from_a_seed_sign_and_verify_with_a_context():
    key = mldsa.MLDSA65PrivateKey.from_seed_bytes(SEED)
    again = mldsa.MLDSA65PrivateKey.from_seed_bytes(SEED)
    public = key.public_key()
    assert public.public_bytes_raw() == again.public_key().public_bytes_raw()
    assert len(public.public_bytes_raw()) == 1952
    assert key.private_bytes_raw() == SEED
    signature = key.sign(b"canonical bytes", context=b"knight/scope/2")
    public.verify(signature, b"canonical bytes", context=b"knight/scope/2")
    with pytest.raises(InvalidSignature):
        public.verify(signature, b"canonical bytes", context=b"knight/approval/2")
    with pytest.raises(InvalidSignature):
        public.verify(signature, b"canonical bytes")
    with pytest.raises(InvalidSignature):
        public.verify(signature, b"canonical byteS", context=b"knight/scope/2")
    assert len(signature) == 3309
    # A context is at most 255 bytes.
    key.sign(b"x", context=b"k" * 255)
    with pytest.raises(ValueError):
        key.sign(b"x", context=b"k" * 256)


def test_the_three_ml_dsa_sizes_are_distinct_classes():
    # The signer's isinstance checks hold only if ML-DSA-44 and ML-DSA-87 keys are not
    # ML-DSA-65 keys.
    small, large = mldsa.MLDSA44PrivateKey.generate(), mldsa.MLDSA87PrivateKey.generate()
    for key in (small, large):
        assert not isinstance(key, mldsa.MLDSA65PrivateKey)
        assert not isinstance(key.public_key(), mldsa.MLDSA65PublicKey)
    assert len(small.public_key().public_bytes_raw()) == 1312 and len(large.public_key().public_bytes_raw()) == 2592


def test_the_ml_dsa_65_private_key_is_written_as_its_seed_alone():
    # PKCS8 holds the 32-byte seed alone (the [0] choice), not the expanded key. A sequence
    # of version 0, the algorithm id-ml-dsa-65 (its object identifier, 608648016503040312 in DER), and an octet string
    # holding [0] and the seed.
    der = mldsa.MLDSA65PrivateKey.from_seed_bytes(SEED).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    assert der == (
        bytes.fromhex("3034" "020100" "300b" "0609" "608648016503040312" "0422" "8020") + SEED
    )


def test_ml_dsa_65_keys_load_back_from_pem():
    key = mldsa.MLDSA65PrivateKey.from_seed_bytes(SEED)
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    loaded = serialization.load_pem_private_key(private_pem, password=None)
    loaded_public = serialization.load_pem_public_key(public_pem)
    assert isinstance(loaded, mldsa.MLDSA65PrivateKey)
    assert isinstance(loaded_public, mldsa.MLDSA65PublicKey)
    assert loaded.private_bytes_raw() == SEED
    loaded_public.verify(loaded.sign(b"x", context=b"k"), b"x", context=b"k")


def test_ml_kem_768_encapsulates_and_decapsulates():
    key = mlkem.MLKEM768PrivateKey.generate()
    shared, ciphertext = key.public_key().encapsulate()
    assert key.decapsulate(ciphertext) == shared
