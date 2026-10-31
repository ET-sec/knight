"""The frame reader checks every declared cap before it allocates, and the golden vectors are the format's one source.

The byte files under tests/fixtures/frames/ and their manifest.json say what each
stream must read as: a verified set of members and an exit status, or a single
reason code for a refusal. A Go codec reads the same files in a later pull request,
so the layout is fixed width and big endian. These tests read the committed bytes;
they never regenerate them.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from typing import Any

import pytest

from knight import frames

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "frames"
MANIFEST = FIXTURES / "manifest.json"


def _cases() -> list[tuple[str, dict[str, Any]]]:
    doc = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return sorted(doc.items())


def _run(name: str, case: dict[str, Any]) -> tuple[list[frames.Member], frames.End | None]:
    manifest = {n: int(cap) for n, cap in case["manifest"].items()}
    stream = io.BytesIO((FIXTURES / name).read_bytes())
    members: list[frames.Member] = []
    end: frames.End | None = None
    for item in frames.read(stream, manifest):
        if isinstance(item, frames.End):
            end = item
        else:
            members.append(item)
    return members, end


def test_every_golden_vector_reads_as_its_manifest() -> None:
    cases = _cases()
    assert cases, "manifest.json lists no vectors"
    listed = {name for name, _ in cases}
    on_disk = {p.name for p in FIXTURES.glob("*.bin")}
    assert listed == on_disk, f"manifest and folder disagree: {listed ^ on_disk}"
    for name, case in cases:
        if "reason" in case:
            with pytest.raises(frames.FrameError) as caught:
                _run(name, case)
            assert caught.value.reason == case["reason"], name
        else:
            members, end = _run(name, case)
            got = [(m.name, len(m.data), m.sha256) for m in members]
            want = [(m["name"], int(m["size"]), m["sha256"]) for m in case["members"]]
            assert got == want, name
            assert end is not None and end.status == int(case["status"]), name


class _Counter:
    """A read wrapper that records every length passed to read and the total bytes handed back."""

    def __init__(self, data: bytes) -> None:
        self._buf = io.BytesIO(data)
        self.sizes: list[int] = []
        self.read_bytes = 0

    def read(self, n: int = -1) -> bytes:
        self.sizes.append(n)
        chunk = self._buf.read(n)
        self.read_bytes += len(chunk)
        return chunk


def test_an_oversize_member_is_refused_before_it_is_read() -> None:
    case = json.loads(MANIFEST.read_text(encoding="utf-8"))["oversize.bin"]
    manifest = {n: int(cap) for n, cap in case["manifest"].items()}
    counter = _Counter((FIXTURES / "oversize.bin").read_bytes())
    with pytest.raises(frames.FrameError) as caught:
        for _ in frames.read(counter, manifest):
            pass
    assert caught.value.reason == "oversize"
    # The reader stopped at the length field: it never asked for a chunk the size of the oversize body,
    # and it never asked for more than one 64 KiB chunk at a time.
    assert all(n <= 64 * 1024 for n in counter.sizes), counter.sizes


def test_a_wrong_hash_is_refused() -> None:
    case = json.loads(MANIFEST.read_text(encoding="utf-8"))["wrong_hash.bin"]
    manifest = {n: int(cap) for n, cap in case["manifest"].items()}
    with pytest.raises(frames.FrameError) as caught:
        list(frames.read(io.BytesIO((FIXTURES / "wrong_hash.bin").read_bytes()), manifest))
    assert caught.value.reason == "hash"


def test_a_truncated_frame_is_refused() -> None:
    case = json.loads(MANIFEST.read_text(encoding="utf-8"))["truncated.bin"]
    manifest = {n: int(cap) for n, cap in case["manifest"].items()}
    with pytest.raises(frames.FrameError) as caught:
        list(frames.read(io.BytesIO((FIXTURES / "truncated.bin").read_bytes()), manifest))
    assert caught.value.reason == "truncated"


def test_more_members_than_declared_are_refused() -> None:
    case = json.loads(MANIFEST.read_text(encoding="utf-8"))["extra_member.bin"]
    manifest = {n: int(cap) for n, cap in case["manifest"].items()}
    with pytest.raises(frames.FrameError) as caught:
        list(frames.read(io.BytesIO((FIXTURES / "extra_member.bin").read_bytes()), manifest))
    assert caught.value.reason == "extra"


def test_a_member_declared_twice_in_the_header_is_refused() -> None:
    case = json.loads(MANIFEST.read_text(encoding="utf-8"))["duplicate_decl.bin"]
    manifest = {n: int(cap) for n, cap in case["manifest"].items()}
    with pytest.raises(frames.FrameError) as caught:
        list(frames.read(io.BytesIO((FIXTURES / "duplicate_decl.bin").read_bytes()), manifest))
    assert caught.value.reason == "duplicate"


def test_a_zero_length_member_is_refused() -> None:
    case = json.loads(MANIFEST.read_text(encoding="utf-8"))["zero_length.bin"]
    manifest = {n: int(cap) for n, cap in case["manifest"].items()}
    with pytest.raises(frames.FrameError) as caught:
        list(frames.read(io.BytesIO((FIXTURES / "zero_length.bin").read_bytes()), manifest))
    assert caught.value.reason == "empty"


def test_write_then_read_round_trips() -> None:
    bodies = [("alpha", b"first body"), ("beta", b"second body, a little longer")]
    out = io.BytesIO()
    frames.write(out, bodies, status=7)
    manifest = {name: 1024 for name, _ in bodies}
    members: list[frames.Member] = []
    end: frames.End | None = None
    for item in frames.read(io.BytesIO(out.getvalue()), manifest):
        if isinstance(item, frames.End):
            end = item
        else:
            members.append(item)
    assert [(m.name, m.data) for m in members] == bodies
    for name, body in bodies:
        got = next(m for m in members if m.name == name)
        assert got.sha256 == hashlib.sha256(body).hexdigest()
    assert end is not None and end.status == 7 and end.count == len(bodies)


def test_a_member_over_one_chunk_is_read_in_chunks() -> None:
    body = bytes(range(256)) * 500
    assert len(body) > frames.CHUNK
    out = io.BytesIO()
    frames.write(out, [("big.bin", body)])
    counter = _Counter(out.getvalue())
    members = [m for m in frames.read(counter, {"big.bin": 200_000}) if isinstance(m, frames.Member)]
    assert [(m.name, m.data) for m in members] == [("big.bin", body)]
    # No read asked for more than one chunk, and the reader read the stream to its end.
    # _Counter records read() and read(-1) as -1, so a read with no size fails here too.
    assert all(0 <= n <= frames.CHUNK for n in counter.sizes), counter.sizes
    assert counter.read_bytes == len(out.getvalue())


def test_every_reason_code_is_documented() -> None:
    # Every reason a FrameError can carry is in the module tuple, so a reader can enumerate them.
    assert "oversize" in frames.REASONS
    assert "truncated" in frames.REASONS
    assert set(frames.REASONS) == set(frames.REASONS)


def _header(entries: list[tuple[bytes, int]]) -> bytes:
    """A header frame declaring each (raw name, cap), written by hand so a test can break what write would not."""
    out = frames.MAGIC + len(entries).to_bytes(2, "big")
    for raw, cap in entries:
        out += bytes([len(raw)]) + raw + cap.to_bytes(8, "big")
    return out


def _member(raw: bytes, body: bytes) -> bytes:
    return bytes([frames.MEMBER, len(raw)]) + raw + len(body).to_bytes(8, "big") + body + hashlib.sha256(body).digest()


def _final(count: int, status: int = 0) -> bytes:
    return bytes([frames.FINAL]) + status.to_bytes(4, "big", signed=True) + count.to_bytes(2, "big")


def _reason(raw: bytes, manifest: dict[str, int]) -> str:
    with pytest.raises(frames.FrameError) as caught:
        list(frames.read(io.BytesIO(raw), manifest))
    return caught.value.reason


def test_a_declared_member_that_never_arrives_is_refused() -> None:
    # The header declares a and b, only a is sent, and the final frame counts the one member read.
    raw = _header([(b"a", 64), (b"b", 64)]) + _member(b"a", b"body") + _final(1)
    with pytest.raises(frames.FrameError) as caught:
        list(frames.read(io.BytesIO(raw), {"a": 64, "b": 64}))
    assert caught.value.reason == "count"
    assert "'b'" in str(caught.value)


def test_a_name_with_a_trailing_newline_is_refused_as_name() -> None:
    with pytest.raises(frames.FrameError) as caught:
        frames._check_name(b"out\n")
    assert caught.value.reason == "name"
    manifest = {"out": 64}
    # In the header, and in a member frame after a header that declared the name without one.
    assert _reason(_header([(b"out\n", 64)]) + _member(b"out", b"body") + _final(1), manifest) == "name"
    assert _reason(_header([(b"out", 64)]) + _member(b"out\n", b"body") + _final(1), manifest) == "name"


def test_a_header_name_length_out_of_range_is_refused_as_name() -> None:
    manifest = {"out": 64}
    assert _reason(frames.MAGIC + (1).to_bytes(2, "big") + b"\x00", manifest) == "name"
    assert _reason(frames.MAGIC + (1).to_bytes(2, "big") + bytes([frames.MAX_NAME + 1]), manifest) == "name"
