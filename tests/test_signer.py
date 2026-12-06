"""The signer pair: an Ed25519 key and a module lattice digital signature algorithm (ML-DSA) key, ML-DSA-65, that sign
one document together, and both must verify.

Each test marked as failing before the signer existed did so because knight.signer did not exist: Knight signed with
Ed25519 alone, and a bare Ed25519 signature (format 1 here) was the only form. Each test marked as failing before
its fix did so against an older signer.py.
"""

import base64
import dataclasses
import hashlib
import json
import typing

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA44PrivateKey,
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
    MLDSA87PrivateKey,
)

from knight import allowances, passkey, signer

DATA = b'{"engagement":"eng-1","targets":["10.0.0.5"]}'


@pytest.fixture(scope="module")
def pair():
    return signer.generate()


@pytest.fixture(scope="module")
def other():
    return signer.generate()


def _flip(text: str) -> str:
    """The same base64 signature with one byte of the signature changed."""
    raw = bytearray(base64.b64decode(text))
    raw[len(raw) // 2] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


def test_a_pair_document_verifies(pair):
    document = signer.sign("scope", DATA, pair)
    assert sorted(document) == ["ed25519", "format", "mldsa65"]
    assert document["format"] == 2
    signer.verify("scope", DATA, document, pair.public())


def test_a_pair_document_with_its_ml_dsa_half_removed_is_refused(pair):
    # Failing before the signer existed.
    document = signer.sign("scope", DATA, pair)
    del document["mldsa65"]
    with pytest.raises(signer.SignerError, match="mldsa65"):
        signer.verify("scope", DATA, document, pair.public())
    document["mldsa65"] = ""
    with pytest.raises(signer.SignerError):
        signer.verify("scope", DATA, document, pair.public())


def test_a_pair_document_with_its_ed25519_half_removed_is_refused(pair):
    # Failing before the signer existed. An ML-DSA half alone is refused always, whatever format it claims.
    document = signer.sign("scope", DATA, pair)
    del document["ed25519"]
    with pytest.raises(signer.SignerError, match="ed25519"):
        signer.verify("scope", DATA, document, pair.public())
    for claimed in (1, 2):
        with pytest.raises(signer.SignerError):
            signer.verify("scope", DATA, {**document, "format": claimed}, pair.public())
        with pytest.raises(signer.SignerError):
            signer.verify_classical("scope", DATA, {**document, "format": claimed}, pair.public().ed25519)


def test_a_signature_of_one_kind_does_not_verify_as_another(pair):
    # Failing before the signer existed. Each half is bound to its kind on its own, so neither the whole document nor
    # a document spliced from one kind's half and another kind's half verifies.
    scope_document = signer.sign("scope", DATA, pair)
    approval_document = signer.sign("approval", DATA, pair)
    signer.verify("approval", DATA, approval_document, pair.public())
    with pytest.raises(signer.SignerError):
        signer.verify("approval", DATA, scope_document, pair.public())
    with pytest.raises(signer.SignerError):
        signer.verify("scope", DATA, approval_document, pair.public())
    for half in ("ed25519", "mldsa65"):
        spliced = {**scope_document, half: approval_document[half]}
        with pytest.raises(signer.SignerError, match=half):
            signer.verify("scope", DATA, spliced, pair.public())


def test_an_unknown_kind_is_refused_to_sign_and_to_verify(pair):
    document = signer.sign("scope", DATA, pair)
    for kind in ("scopes", "", "scope/2", "knight/scope/2", "Scope"):
        with pytest.raises(signer.SignerError, match="kind"):
            signer.sign(kind, DATA, pair)
        with pytest.raises(signer.SignerError, match="kind"):
            signer.verify(kind, DATA, document, pair.public())


def test_a_format_1_signature_is_refused_for_a_key_pinned_as_a_pair(pair):
    # Failing before the signer existed: format 1 was the only form, and it verified for the key.
    bare = pair.ed25519.sign(DATA)
    document = {"format": 1, "ed25519": base64.b64encode(bare).decode("ascii")}
    signer.verify_classical("scope", DATA, document, pair.public().ed25519)
    with pytest.raises(signer.SignerError, match="format"):
        signer.verify("scope", DATA, document, pair.public())
    # Nor does the pair document's own Ed25519 half pass as format 1 for the pair.
    labelled = {"format": 1, "ed25519": signer.sign("scope", DATA, pair)["ed25519"]}
    with pytest.raises(signer.SignerError, match="format"):
        signer.verify("scope", DATA, labelled, pair.public())


def test_a_pair_document_is_refused_by_verify_classical(pair):
    # The ML-DSA half cannot be checked without its key, so the document does not verify.
    document = signer.sign("scope", DATA, pair)
    with pytest.raises(signer.SignerError, match="format"):
        signer.verify_classical("scope", DATA, document, pair.public().ed25519)


def test_verify_takes_a_pair_alone_and_never_picks_the_classical_branch_from_the_key(pair):
    # Failing before the read's M2: verify took a bare Ed25519 key and switched to Ed25519 alone for it.
    bare = {"format": 1, "ed25519": base64.b64encode(pair.ed25519.sign(DATA)).decode("ascii")}
    for key in (pair.public().ed25519, pair.public().mldsa65, pair, None, b"key"):
        with pytest.raises(signer.SignerError, match="pair"):
            signer.verify("scope", DATA, bare, key)
        with pytest.raises(signer.SignerError, match="pair"):
            signer.verify("scope", DATA, signer.sign("scope", DATA, pair), key)


def test_verify_classical_takes_an_ed25519_key_alone(pair):
    # Failing before the read's M2 (no verify_classical). A key that is neither kind is refused, a pair included.
    bare = {"format": 1, "ed25519": base64.b64encode(pair.ed25519.sign(DATA)).decode("ascii")}
    for key in (pair.public(), pair.public().mldsa65, pair.ed25519, None, b"key"):
        with pytest.raises(signer.SignerError, match="Ed25519 public key"):
            signer.verify_classical("scope", DATA, bare, key)


def test_verify_classical_is_refused_once_its_allowance_row_is_gone(pair, monkeypatch):
    # Failing before the read's M1: format 1 still verified with its register row removed.
    bare = {"format": 1, "ed25519": base64.b64encode(pair.ed25519.sign(DATA)).decode("ascii")}
    assert signer.CLASSICAL_ALLOWANCE == "t1-23-signer-format-1"
    signer.verify_classical("scope", DATA, bare, pair.public().ed25519)
    # The door is closed by naming an id the register lacks: rebinding the register's table opens or closes nothing
    # (tests/test_allowances.py).
    monkeypatch.setattr(signer, "CLASSICAL_ALLOWANCE", "t1-23-closed")
    with pytest.raises(signer.SignerError, match="t1-23-closed"):
        signer.verify_classical("scope", DATA, bare, pair.public().ed25519)


def test_format_1_binds_no_kind_and_says_so(pair):
    # A format 1 signature is over the bare bytes, as Knight signs today, so it verifies as any kind.
    # The docstring and the register row say so; only format 2 binds the kind, and its label is built from FORMAT_PAIR.
    bare = {"format": 1, "ed25519": base64.b64encode(pair.ed25519.sign(DATA)).decode("ascii")}
    for kind in ("scope", "approval"):
        signer.verify_classical(kind, DATA, bare, pair.public().ed25519)
    assert "binds no kind" in signer.verify_classical.__doc__
    assert "binds no kind" in allowances.require(signer.CLASSICAL_ALLOWANCE).why_open
    assert signer.label("scope") == f"knight/scope/{signer.FORMAT_PAIR}".encode()


def test_a_format_true_is_refused_by_verify_classical(pair):
    # The read's missing test: bool is an int in Python, and True == 1, so only `type(...) is int` refuses it.
    bare = {"format": True, "ed25519": base64.b64encode(pair.ed25519.sign(DATA)).decode("ascii")}
    with pytest.raises(signer.SignerError, match="format"):
        signer.verify_classical("scope", DATA, bare, pair.public().ed25519)


def test_data_that_is_not_bytes_is_refused_by_sign_and_both_verifies(pair):
    # It failed before its fix: a str raised TypeError, not SignerError.
    document = signer.sign("scope", DATA, pair)
    bare = {"format": 1, "ed25519": base64.b64encode(pair.ed25519.sign(DATA)).decode("ascii")}
    for data in (DATA.decode(), bytearray(DATA), memoryview(DATA), None):
        with pytest.raises(signer.SignerError, match="bytes"):
            signer.sign("scope", data, pair)
        with pytest.raises(signer.SignerError, match="bytes"):
            signer.verify("scope", data, document, pair.public())
        with pytest.raises(signer.SignerError, match="bytes"):
            signer.verify_classical("scope", data, bare, pair.public().ed25519)


def test_a_half_of_the_wrong_text_length_is_refused_before_it_is_decoded(pair, monkeypatch):
    # It failed before its fix: the whole text was decoded first, of any size. The length check is its own: with
    # the library's verify made to pass, a wrong length still refuses.
    assert signer.TEXT_LENGTHS == {"ed25519": 88, "mldsa65": 4412}
    document = signer.sign("scope", DATA, pair)

    real = base64.b64decode

    for half in ("ed25519", "mldsa65"):
        for text in (document[half] + "AAAA", document[half][:-4], "A" * 10**6):

            def no_decode(given, *args, text=text, **kwargs):
                assert given != text, "the wrong length text was decoded"
                return real(given, *args, **kwargs)

            with monkeypatch.context() as m:
                m.setattr(signer.base64, "b64decode", no_decode)
                with pytest.raises(signer.SignerError, match=half):
                    signer.verify("scope", DATA, {**document, half: text}, pair.public())


def test_the_length_check_stands_without_the_librarys(pair, monkeypatch):
    # The read: the library's own refusal named the half too, so a test could pass without the length check. Here
    # both libraries' verifies are made to pass whatever they are given, and the decoded length alone refuses: a text
    # of the right length whose bytes are one too many or one too few.
    document = signer.sign("scope", DATA, pair)
    monkeypatch.setattr(signer, "_ed25519_verify", lambda key, signature, message: None)
    monkeypatch.setattr(signer, "_mldsa65_verify", lambda key, signature, message, context: None)
    signer.verify("scope", DATA, {**document, "ed25519": _flip(document["ed25519"])}, pair.public())
    for half, size in (("ed25519", 66), ("mldsa65", 3308)):
        text = base64.b64encode(b"\x01" * size).decode("ascii")
        assert len(text) == signer.TEXT_LENGTHS[half]
        with pytest.raises(signer.SignerError, match=half):
            signer.verify("scope", DATA, {**document, half: text}, pair.public())


def test_the_refusal_text_carries_no_field_name_and_a_cut_format(pair):
    # It failed before its fix: unknown field names and the format's repr went into the message whole.
    document = signer.sign("scope", DATA, pair)
    hostile = "\x1b[2J" + "x" * 5000
    with pytest.raises(signer.SignerError) as refused:
        signer.verify("scope", DATA, {**document, hostile: 1, "other": 2}, pair.public())
    assert "\x1b" not in str(refused.value) and "other" not in str(refused.value) and "2 fields" in str(refused.value)
    with pytest.raises(signer.SignerError) as refused:
        signer.verify("scope", DATA, {**document, "format": hostile}, pair.public())
    assert "\x1b[" not in str(refused.value) and len(str(refused.value)) < 200


def test_a_small_order_ed25519_key_is_refused_by_the_signer():
    # It failed before its fix: the signer took any Ed25519 public key. A key at a point of small order lets one
    # constant signature verify over many messages, so the signer refuses it itself (passkey.small_order). Every
    # encoding: the seven y values with the sign bit clear and set, the non-canonical p and p + 1 included (Row 6).
    ml = MLDSA65PrivateKey.generate().public_key()
    tried = 0
    for y in sorted(passkey.SMALL_ORDER_Y):
        for sign_bit in (0, 1):
            weak = Ed25519PublicKey.from_public_bytes((y | sign_bit << 255).to_bytes(32, "little"))
            tried += 1
            with pytest.raises(signer.SignerError, match="small order"):
                signer.PublicPair(weak, ml)
            with pytest.raises(signer.SignerError, match="small order"):
                signer.verify_classical("scope", DATA, {"format": 1, "ed25519": "A" * 86 + "=="}, weak)
    # The library loads every one of them, so without the signer's own check they would pass as keys.
    assert tried == 14
    p = passkey.P25519
    assert p in passkey.SMALL_ORDER_Y and p + 1 in passkey.SMALL_ORDER_Y


def test_each_key_type_check_holds_alone():
    # Failing before the read's missing tests: no test offered a wrong key in one slot alone, nor an ML-DSA-44 or
    # ML-DSA-87 key in the ML-DSA-65 slot (the three ML-DSA classes are distinct).
    ed = Ed25519PrivateKey.generate()
    ml = MLDSA65PrivateKey.generate()
    other_sizes = (MLDSA44PrivateKey.generate(), MLDSA87PrivateKey.generate())
    for wrong in other_sizes:
        assert not isinstance(wrong, MLDSA65PrivateKey) and not isinstance(wrong.public_key(), MLDSA65PublicKey)
        with pytest.raises(signer.SignerError):
            signer.PrivatePair(ed, wrong)  # type: ignore[arg-type]
        with pytest.raises(signer.SignerError):
            signer.PublicPair(ed.public_key(), wrong.public_key())  # type: ignore[arg-type]
    with pytest.raises(signer.SignerError):
        signer.PrivatePair(ml, ml)  # type: ignore[arg-type]
    with pytest.raises(signer.SignerError):
        signer.PrivatePair(ed, ed)  # type: ignore[arg-type]
    with pytest.raises(signer.SignerError):
        signer.PublicPair(ml.public_key(), ml.public_key())  # type: ignore[arg-type]
    with pytest.raises(signer.SignerError):
        signer.PublicPair(ed.public_key(), ed.public_key())  # type: ignore[arg-type]
    with pytest.raises(signer.SignerError):
        signer.PublicPair(ed, ml)  # type: ignore[arg-type]


def test_none_and_an_empty_context_are_the_same_in_the_locked_library():
    # Settled by the locked wheel's source (sign(data, context=None), verify(signature, data,
    # context=None)) and here by use: None and b"" are one context, so the signer never passes None.
    key = MLDSA65PrivateKey.generate()
    key.public_key().verify(key.sign(DATA, None), DATA, b"")
    key.public_key().verify(key.sign(DATA, b""), DATA, None)


def test_a_tampered_byte_fails_each_half_by_itself(pair):
    # Failing before the signer existed. One half is left whole each time, so the other half's check alone refuses.
    document = signer.sign("scope", DATA, pair)
    tampered = DATA.replace(b"10.0.0.5", b"10.0.0.6")
    over_tampered = signer.sign("scope", tampered, pair)
    for half in ("ed25519", "mldsa65"):
        with pytest.raises(signer.SignerError, match=half):
            signer.verify("scope", DATA, {**document, half: _flip(document[half])}, pair.public())
        with pytest.raises(signer.SignerError, match=half):
            signer.verify("scope", DATA, {**document, half: over_tampered[half]}, pair.public())
    with pytest.raises(signer.SignerError):
        signer.verify("scope", tampered, document, pair.public())


def test_a_half_from_another_pair_is_refused(pair, other):
    document = signer.sign("scope", DATA, pair)
    theirs = signer.sign("scope", DATA, other)
    for half in ("ed25519", "mldsa65"):
        with pytest.raises(signer.SignerError, match=half):
            signer.verify("scope", DATA, {**document, half: theirs[half]}, pair.public())


@pytest.mark.parametrize(
    "change",
    [
        {"format": True},
        {"format": 2.0},
        {"format": "2"},
        {"format": 3},
        {"format": 0},
        {"extra": "x"},
        {"ed25519": 5},
        {"mldsa65": None},
        {"ed25519": "not base64!"},
    ],
)
def test_a_document_of_any_other_shape_is_refused(pair, change):
    document = {**signer.sign("scope", DATA, pair), **change}
    with pytest.raises(signer.SignerError):
        signer.verify("scope", DATA, document, pair.public())


def test_a_document_that_is_not_a_mapping_is_refused(pair):
    for document in (None, [], "x", b"x", 2):
        with pytest.raises(signer.SignerError):
            signer.verify("scope", DATA, document, pair.public())


def test_a_signature_in_a_second_base64_spelling_is_refused(pair):
    # One signature has one text: a second spelling of the same bytes (here, set padding bits) would give the
    # document a second hash for one signature.
    document = signer.sign("scope", DATA, pair)
    text = document["ed25519"]
    assert text.endswith("==")
    last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".index(text[-3])
    respelled = text[:-3] + "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[last ^ 1] + "=="
    assert base64.b64decode(respelled) == base64.b64decode(text)
    with pytest.raises(signer.SignerError, match="ed25519"):
        signer.verify("scope", DATA, {**document, "ed25519": respelled}, pair.public())
    with pytest.raises(signer.SignerError, match="ed25519"):
        signer.verify("scope", DATA, {**document, "ed25519": text + "\n"}, pair.public())


def test_a_signature_of_the_wrong_length_is_refused(pair):
    document = signer.sign("scope", DATA, pair)
    for half in ("ed25519", "mldsa65"):
        raw = base64.b64decode(document[half])
        for wrong in (raw[:-1], raw + b"\x00", b""):
            with pytest.raises(signer.SignerError, match=half):
                signer.verify("scope", DATA, {**document, half: base64.b64encode(wrong).decode("ascii")}, pair.public())


def test_the_halves_sign_the_kind_label_and_the_pair_as_written(pair):
    # It failed before its fix: the halves signed the label and the bytes alone. Both halves now sign the label, a
    # zero byte, the SHA-256 of the Ed25519 public key's raw bytes then the ML-DSA public key's raw bytes, then the
    # bytes; the ML-DSA half has the label as its context too. Checked with the library directly, so the form is fixed
    # for any other reader.
    document = signer.sign("approval", DATA, pair)
    label = b"knight/approval/2"
    assert signer.label("approval") == label
    public = pair.public()
    bound = hashlib.sha256(public.ed25519.public_bytes_raw() + public.mldsa65.public_bytes_raw()).digest()
    assert signer.binding(public) == bound
    message = label + b"\x00" + bound + DATA
    public.ed25519.verify(base64.b64decode(document["ed25519"]), message)
    public.mldsa65.verify(base64.b64decode(document["mldsa65"]), message, context=label)


def test_a_half_lifted_from_a_pair_that_shares_one_key_is_refused():
    # It failed before its fix: neither half named the other key, so when one key of a pair is kept and the other
    # rotated, a half signed under the old pair verified under the new one.
    ed_old, ed_new = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    ml_old, ml_new = MLDSA65PrivateKey.generate(), MLDSA65PrivateKey.generate()
    for old, new, lifted in (
        (signer.PrivatePair(ed_old, ml_old), signer.PrivatePair(ed_new, ml_old), "mldsa65"),
        (signer.PrivatePair(ed_old, ml_old), signer.PrivatePair(ed_old, ml_new), "ed25519"),
    ):
        spliced = {**signer.sign("scope", DATA, new), lifted: signer.sign("scope", DATA, old)[lifted]}
        with pytest.raises(signer.SignerError, match=lifted):
            signer.verify("scope", DATA, spliced, new.public())
        signer.verify("scope", DATA, signer.sign("scope", DATA, new), new.public())


def test_every_kind_is_a_short_closed_word():
    assert signer.KINDS >= {"scope", "approval", "batch"}
    for kind in signer.KINDS:
        assert kind.isascii() and kind.replace("_", "").isalpha() and kind.islower()
        assert len(signer.label(kind)) <= 255


def test_the_pair_pems_load_back_as_the_same_keys(pair):
    ed_private, ed_public, ml_private, ml_public = signer.pems(pair)
    assert ed_private.startswith(b"-----BEGIN PRIVATE KEY-----")
    assert ml_private.startswith(b"-----BEGIN PRIVATE KEY-----")
    loaded = serialization.load_pem_private_key(ed_private, password=None)
    loaded_ml = serialization.load_pem_private_key(ml_private, password=None)
    assert isinstance(loaded, Ed25519PrivateKey) and isinstance(loaded_ml, MLDSA65PrivateKey)
    public = serialization.load_pem_public_key(ed_public)
    public_ml = serialization.load_pem_public_key(ml_public)
    assert isinstance(public, Ed25519PublicKey) and isinstance(public_ml, MLDSA65PublicKey)
    again = signer.PrivatePair(loaded, loaded_ml)
    signer.verify("scope", DATA, signer.sign("scope", DATA, again), signer.PublicPair(public, public_ml))
    signer.verify("scope", DATA, signer.sign("scope", DATA, pair), again.public())


def test_a_pair_of_the_wrong_key_types_is_refused():
    ed = Ed25519PrivateKey.generate()
    ml = MLDSA65PrivateKey.generate()
    with pytest.raises(signer.SignerError):
        signer.PrivatePair(ml, ed)  # type: ignore[arg-type]
    with pytest.raises(signer.SignerError):
        signer.PublicPair(ed.public_key(), ed.public_key())  # type: ignore[arg-type]


# --- More cases, each failing before its fix ----------


def test_verify_takes_a_pair_of_exactly_that_type(pair):
    # It failed before its fix: isinstance let a subclass in. One that skips __post_init__ carries halves that
    # were never checked, so an object whose verify returns None would pass both; one that overrides the binding
    # changes the signed message on the verify side only.
    document = signer.sign("scope", DATA, pair)

    class Loose(signer.PublicPair):
        def __post_init__(self):
            pass

    class Passes:
        def verify(self, *args, **kwargs):
            return None

        def public_bytes_raw(self):
            return b"\x00" * 32

    class Rebound(signer.PublicPair):
        def binding(self):
            return b"\x00" * 32

    public = pair.public()
    for key in (Loose(public.ed25519, public.mldsa65), Loose(Passes(), Passes()), Rebound(public.ed25519, public.mldsa65)):
        with pytest.raises(signer.SignerError, match="pair"):
            signer.verify("scope", DATA, document, key)


def test_sign_takes_a_private_pair_of_exactly_that_type(pair):
    class Loose(signer.PrivatePair):
        def __post_init__(self):
            pass

    with pytest.raises(signer.SignerError, match="pair"):
        signer.sign("scope", DATA, Loose(pair.ed25519, pair.mldsa65))


def test_the_binding_is_taken_from_checked_halves():
    # The binding is a module function that checks each half's type before it reads its bytes.
    pair = signer.generate()
    public = pair.public()
    assert signer.binding(public) == hashlib.sha256(public.ed25519.public_bytes_raw() + public.mldsa65.public_bytes_raw()).digest()
    # Each half wrong alone, and both: a mutation survivor of the 357a2168 run swapped only the two together.
    for ed, ml in ((public.mldsa65, public.ed25519), (public.ed25519, public.ed25519), (public.mldsa65, public.mldsa65)):
        loose = object.__new__(signer.PublicPair)
        object.__setattr__(loose, "ed25519", ed)
        object.__setattr__(loose, "mldsa65", ml)
        with pytest.raises(signer.SignerError):
            signer.binding(loose)


def test_a_document_value_is_never_repr_d_into_a_refusal(pair):
    # It failed before its fix: repr of a format nested 100000 deep raised RecursionError, which is not a
    # SignerError, and a large value was copied whole before the cut.
    nested: list = []
    for _ in range(100000):
        nested = [nested]
    document = signer.sign("scope", DATA, pair)
    for found in (nested, "x" * 10**7, 10**5000, {"a": nested}):
        with pytest.raises(signer.SignerError) as refused:
            signer.verify("scope", DATA, {**document, "format": found}, pair.public())
        assert len(str(refused.value)) < 200
    # What is shown: a small int as itself, anything else by its type's name (survivors of the 357a2168 run).
    for found, shown in ((3, "format is 3,"), (-5, "format is -5,"), (999, "format is 999,"), (1000, "format is a int,"),
                         (-1000, "format is a int,"), (nested, "format is a list,"), ("2", "format is a str,"),
                         (None, "format is a NoneType,"), (-10**5000, "format is a int,")):
        with pytest.raises(signer.SignerError) as refused:
            signer.verify("scope", DATA, {**document, "format": found}, pair.public())
        assert shown in str(refused.value), str(refused.value)
    for kind in (nested, "k" * 10**7, 7):
        with pytest.raises(signer.SignerError) as refused:
            signer.sign(kind, DATA, pair)
        assert len(str(refused.value)) < 400


def test_a_half_of_the_right_length_that_is_not_base64_is_refused(pair):
    # A mutation survivor of the stopped run: the import behind the except clause could go, since no test reached it.
    document = signer.sign("scope", DATA, pair)
    for half in ("ed25519", "mldsa65"):
        with pytest.raises(signer.SignerError, match=f"{half} half is not base64"):
            signer.verify("scope", DATA, {**document, half: "!" * signer.TEXT_LENGTHS[half]}, pair.public())


def test_the_pairs_are_frozen(pair):
    # A mutation survivor: frozen=True could go, since no test set a half after the checks.
    public = pair.public()
    for value, field in ((public, "ed25519"), (public, "mldsa65"), (pair, "ed25519"), (pair, "mldsa65")):
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(value, field, getattr(value, field))


def test_every_annotation_resolves():
    # A mutation survivor: an import used only in annotations could go, unseen at run time.
    for function in (signer.sign, signer.verify, signer.verify_classical, signer.binding, signer.pems, signer.generate,
                     signer.label, signer._half, signer._format):
        typing.get_type_hints(function)
    typing.get_type_hints(signer.PublicPair)
    typing.get_type_hints(signer.PrivatePair)


def test_verify_classical_refuses_a_bad_signature_and_an_unknown_kind(pair, other):
    # Survivors of the b915dcca mutation run: no test handed verify_classical a format 1 signature that does not
    # verify, so deleting its Ed25519 check (or the refusal after it) passed every document; nor an unknown kind.
    good = pair.ed25519.sign(DATA)
    signer.verify_classical("scope", DATA, {"format": 1, "ed25519": base64.b64encode(good).decode("ascii")}, pair.public().ed25519)
    for signature, data in ((good, DATA + b" "), (other.ed25519.sign(DATA), DATA),
                            (bytes([good[0] ^ 1]) + good[1:], DATA)):
        document = {"format": 1, "ed25519": base64.b64encode(signature).decode("ascii")}
        with pytest.raises(signer.SignerError, match="does not verify"):
            signer.verify_classical("scope", data, document, pair.public().ed25519)
    document = {"format": 1, "ed25519": base64.b64encode(good).decode("ascii")}
    for kind in ("scopes", "", "knight/scope/2", 7):
        with pytest.raises(signer.SignerError, match="kind"):
            signer.verify_classical(kind, DATA, document, pair.public().ed25519)


# --- the strict reader and the stored forms -------------------------


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ('{"format": 2, "format": 2}', "holds one name twice"),
        ('{"a": {"b": 1, "b": 2}}', "holds one name twice"),
        ('{"format": NaN}', "which is no number"),
        ('{"format": Infinity}', "which is no number"),
        ('{"format": 2} {"format": 2}', "is not one JSON value"),
        ('{"format": 2}x', "is not one JSON value"),
        ("[" * 100000, "is not one JSON value"),
        (b"\xff\xfe", "is not one JSON value"),
        ("", "is not one JSON value"),
    ],
)
def test_the_strict_reader_refuses_a_name_twice_a_non_number_and_trailing_data(text, why):
    # Failing before W2 (condition 3): there was no strict reader, and json.loads keeps the last of two equal names.
    with pytest.raises(signer.SignerError, match=why):
        signer.loads(text)


def test_the_strict_reader_refuses_a_number_past_a_floats_range_as_it_refuses_infinity():
    # Failing before the fix: parse_constant sees only the words NaN, Infinity and -Infinity, so 1e999 read as
    # an infinite float, and a chain line holding it verified, its hash worked out over the word Infinity, which no
    # strict JSON reader takes. A float that is not finite is refused however it is written.
    from knight import audit

    for text in ('{"a": 1e999}', '{"a": -1e999}', '[1E400]', '{"a": 2.5e308}'):
        with pytest.raises(signer.SignerError, match="a number that is not finite"):
            signer.loads(text)
    assert signer.loads('{"a": 1e308, "b": -0.5, "c": 1e-999}') == {"a": 1e308, "b": -0.5, "c": 0.0}
    entry = {"seq": 0, "engagement": "lab-001", "kind": "note", "data": {"n": float("inf")}, "prev": audit.GENESIS, "time": "2026-12-04T00:00:00Z"}
    entry["hash"] = audit._digest(entry)
    line = json.dumps(entry, sort_keys=True).replace("Infinity", "1e999") + "\n"
    assert "1e999" in line
    with pytest.raises(audit.AuditError, match="line 1 is not JSON"):
        audit.verified_entries(line)


def test_a_stored_document_reads_back_as_written_and_is_an_object(pair):
    document = signer.sign("scope", b"data", pair)
    text = signer.dumps(document)
    assert "\n" not in text and " " not in text and signer.parse_document(text) == document
    assert signer.parse_document(text + "\n") == document  # white space after the value is no data
    signer.verify("scope", b"data", signer.parse_document(text.encode()), pair.public())
    with pytest.raises(signer.SignerError, match="a signature document is a JSON object"):
        signer.parse_document('["format", 2]')


def test_a_signature_stored_before_the_pair_is_wrapped_by_the_reader_as_format_1(pair):
    # Failing before W2 (condition 2): the chain holds an Ed25519 signature as 128 hex digits, and the reader, never
    # the stored value, says it is format 1.
    data = b"a statement signed before the pair"
    stored = pair.ed25519.sign(data).hex()
    document = signer.classical_document(stored)
    assert document == {"format": 1, "ed25519": base64.b64encode(bytes.fromhex(stored)).decode("ascii")}
    signer.verify_classical("acknowledge", data, document, pair.ed25519.public_key())
    for bad in (stored.upper(), stored[:-2], stored + "00", {"format": 1}, None, 5, "zz" * 64):
        with pytest.raises(signer.SignerError, match="128 lowercase hex digits"):
            signer.classical_document(bad)


def test_the_pair_entry_has_a_kind_of_its_own():
    # The chain entry that marks where the pair begins is a kind of its own, never a neighbour's.
    assert "signer_pair" in signer.KINDS and signer.label("signer_pair") == b"knight/signer_pair/2"
