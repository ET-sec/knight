"""src/knight/evidence.py: the sealed object format every engagement's evidence is kept in.

Each test below failed before its fix: there was no evidence.py, so tool output
was kept in plaintext under its SHA-256 and nothing could seal it to an
engagement's public key. The keys here are made fresh in each test; the
canary is synthetic.
"""

import hashlib
import tracemalloc
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem, x25519

from knight import evidence

ENGAGEMENT = "evidence-unit-001"
OTHER = "evidence-unit-002"
CANARY = b"KNIGHTCANARY21SEALME"


def keypair() -> evidence.PrivateKey:
    return evidence.PrivateKey(x25519=x25519.X25519PrivateKey.generate(),
                               mlkem768=mlkem.MLKEM768PrivateKey.generate())


def chunks(blob: bytes, prefix: int) -> list[bytes]:
    """The body of a sealed object cut into its sealed chunks, each a full chunk and its tag but the last."""
    body = blob[prefix:]
    size = evidence.CHUNK + 16
    return [body[i:i + size] for i in range(0, len(body), size)]


@pytest.mark.parametrize("suite", [evidence.HYBRID, evidence.X25519])
def test_a_sealed_object_opens_only_with_its_engagement_key(suite: int) -> None:
    key = keypair()
    header = evidence.Header(engagement=ENGAGEMENT, kind="evidence")
    data = b"open ports: 22, 80\n" + CANARY + b"\n" + bytes(range(256)) * 700
    digest = hashlib.sha256(data).hexdigest()
    blob = evidence.seal(key.public_key(), header, data, suite=suite)

    assert CANARY not in blob
    # The header is in clear, so it names no plaintext hash: a copy of the store without the chain confirms no guess.
    assert digest.encode() not in blob and bytes.fromhex(digest) not in blob
    assert evidence.open_(key, blob, header, digest) == data

    with pytest.raises(evidence.EvidenceError, match="does not open with this key"):
        evidence.open_(keypair(), blob, header, digest)
    # The refusal never says whose object it is: its words can reach a call's entry, which a bundle hands to a client.
    with pytest.raises(evidence.EvidenceError) as caught:
        evidence.open_(key, blob, evidence.Header(engagement=OTHER, kind="evidence"), digest)
    assert str(caught.value) == f"this sealed object belongs to another engagement, not {OTHER}"
    with pytest.raises(evidence.EvidenceError, match="holds evidence, not run"):
        evidence.open_(key, blob, evidence.Header(engagement=ENGAGEMENT, kind="run"), digest)
    with pytest.raises(evidence.EvidenceError, match="does not match its hash"):
        evidence.open_(key, blob, header, hashlib.sha256(b"other").hexdigest())
    # The header is bound into the key's encapsulation, so naming another engagement in it opens nothing.
    moved = blob.replace(ENGAGEMENT.encode(), OTHER.encode(), 1)
    assert moved != blob
    with pytest.raises(evidence.EvidenceError, match="does not open with this key"):
        evidence.open_(key, moved, evidence.Header(engagement=OTHER, kind="evidence"), digest)


def test_a_cut_reordered_or_unterminated_stream_is_refused() -> None:
    key = keypair()
    header = evidence.Header(engagement=ENGAGEMENT, kind="evidence")
    prefix = len(evidence.seal(key.public_key(), header, b"")) - 16
    data = bytes(range(251)) * (evidence.CHUNK * 7 // 2 // 251)
    digest = hashlib.sha256(data).hexdigest()
    blob = evidence.seal(key.public_key(), header, data)
    parts = chunks(blob, prefix)
    assert len(parts) == 4 and evidence.open_(key, blob, header, digest) == data
    head = blob[:prefix]
    exact = bytes(evidence.CHUNK * 2)
    exact_blob = evidence.seal(key.public_key(), header, exact)
    flipped = bytearray(blob)
    flipped[prefix + 5] ^= 1

    # Each case names the check that must catch it, so a stream check that stops working cannot hide behind the
    # final hash check, which every cut or reordered stream also fails.
    chunk = r"chunk \d+ of this sealed object is changed, out of order, or not the last one"
    cases = {
        "the last chunk cut off": (head + b"".join(parts[:3]), chunk),
        "a middle chunk cut out": (head + parts[0] + parts[2] + parts[3], chunk),
        "two chunks swapped": (head + parts[1] + parts[0] + parts[2] + parts[3], chunk),
        "a chunk repeated": (head + parts[0] + parts[0] + parts[1] + parts[2] + parts[3], chunk),
        "one byte cut from the end": (blob[:-1], chunk),
        "bytes after the last chunk": (blob + bytes(16), chunk),
        "a changed byte": (bytes(flipped), chunk),
        "no body at all": (head, "cut short: its last chunk is missing"),
        "the header alone": (blob[:20], "cut short"),
        "another magic": (b"XNEV" + blob[4:], "does not start with KNEV"),
        "another version": (blob[:4] + bytes([9]) + blob[5:], "format version 9"),
        "an unknown suite": (blob[:5] + bytes([7]) + blob[6:], "names suite 7"),
    }
    for case, (bad, reason) in cases.items():
        with pytest.raises(evidence.EvidenceError, match=reason):
            evidence.open_(key, bad, header, digest)
            pytest.fail(f"{case}: opened")
    # Data that fills its chunks exactly still ends on a marked last chunk, so cutting that chunk is seen too.
    exact_parts = chunks(exact_blob, prefix)
    assert len(exact_parts) == 2 and evidence.open_(key, exact_blob, header, hashlib.sha256(exact).hexdigest()) == exact
    with pytest.raises(evidence.EvidenceError, match=chunk):
        evidence.open_(key, head + exact_parts[0], header, hashlib.sha256(exact[:evidence.CHUNK]).hexdigest())


def test_the_writer_holds_one_chunk_of_plaintext(tmp_path: Path) -> None:
    key = keypair()
    header = evidence.Header(engagement=ENGAGEMENT, kind="evidence")
    piece = bytes(range(256)) * 400  # 102,400 bytes, so pieces and chunks never line up
    total = 64 * 1024 * 1024
    expected = hashlib.sha256()
    out = tmp_path / "sealed"
    with out.open("wb") as sink:
        tracemalloc.start()
        try:
            writer = evidence.Writer(key.public_key(), header, sink.write)
            sent = 0
            while sent < total:
                part = piece[:total - sent]
                writer.write(part)
                expected.update(part)
                sent += len(part)
            digest = writer.close()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    # 64 MiB went through; the writer held its one chunk, the chunk being sealed and the caller's piece.
    assert peak < 8 * evidence.CHUNK, peak
    assert digest == expected.hexdigest()
    assert hashlib.sha256(evidence.open_(key, out.read_bytes(), header, digest)).hexdigest() == digest
    with pytest.raises(evidence.EvidenceError, match="closed"):
        writer.write(b"more")
    with pytest.raises(evidence.EvidenceError, match="closed"):
        writer.close()


@pytest.mark.parametrize("fails_in", ["write", "close"])
@pytest.mark.parametrize("then", ["write", "close"])
def test_a_writer_whose_sink_failed_seals_nothing_more(fails_in: str, then: str) -> None:
    """A sink that raised (a full disk, a broken pipe) leaves the writer refusing: sealing the same chunk again would
    reuse its nonce under the same content key, and close would return a hash over data that was never sealed."""
    key = keypair()
    header = evidence.Header(engagement=ENGAGEMENT, kind="evidence")
    sent: list[bytes] = []

    def sink(part: bytes) -> None:
        sent.append(bytes(part))
        if len(sent) == 2:
            raise OSError(28, "No space left on device")

    writer = evidence.Writer(key.public_key(), header, sink)
    data = bytes(evidence.CHUNK + 1) if fails_in == "write" else b"short"
    with pytest.raises(OSError, match="No space"):
        writer.write(data)
        writer.close()
    assert len(sent) == 2
    with pytest.raises(evidence.EvidenceError, match="failed"):
        if then == "write":
            writer.write(b"more")
        else:
            writer.close()
    with pytest.raises(evidence.EvidenceError, match="failed"):
        writer.close()
    # The sink saw the header and the one chunk it refused, and no second ciphertext.
    assert len(sent) == 2


def test_an_x25519_object_opens_with_the_engagement_key() -> None:
    key = keypair()
    header = evidence.Header(engagement=ENGAGEMENT, kind="raw")
    data = b"a raw reply\n" + CANARY
    digest = hashlib.sha256(data).hexdigest()
    hybrid = evidence.seal(key.public_key(), header, data)
    alone = evidence.seal(key.public_key(), header, data, suite=evidence.X25519)

    assert len(hybrid) - len(alone) == 1088  # the ML-KEM-768 ciphertext
    assert evidence.open_(key, alone, header, digest) == data
    assert evidence.open_(evidence.PrivateKey(x25519=key.x25519), alone, header, digest) == data
    with pytest.raises(evidence.EvidenceError, match="no ML-KEM-768 part"):
        evidence.open_(evidence.PrivateKey(x25519=key.x25519), hybrid, header, digest)
    with pytest.raises(evidence.EvidenceError, match="no ML-KEM-768 part"):
        evidence.seal(evidence.PublicKey(x25519=key.x25519.public_key()), header, data)


def test_a_name_is_keyed_by_the_engagement_name_key() -> None:
    digest = hashlib.sha256(CANARY).hexdigest()
    one, two = bytes(range(32)), bytes(range(1, 33))
    name = evidence.name(one, "evidence", digest)

    assert len(name) == 64 and name == evidence.name(one, "evidence", digest)
    assert name not in (digest, evidence.name(two, "evidence", digest), evidence.name(one, "run", digest))
    with pytest.raises(evidence.EvidenceError, match="32 bytes"):
        evidence.name(b"short", "evidence", digest)
    with pytest.raises(evidence.EvidenceError, match="SHA-256"):
        evidence.name(one, "evidence", "not-a-hash")


@pytest.mark.parametrize(("engagement", "kind"), [("", "evidence"), ("../up", "evidence"), (ENGAGEMENT, ""),
                                                   (ENGAGEMENT, "Run Record"), ("x" * 129, "evidence")])
def test_a_header_names_a_safe_engagement_and_kind(engagement: str, kind: str) -> None:
    with pytest.raises(evidence.EvidenceError):
        evidence.Header(engagement=engagement, kind=kind)
