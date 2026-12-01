"""The frame reader checks every declared cap before it allocates, and the golden vectors are the format's one source.

The byte files under tests/fixtures/frames/ and their manifest.json say what each
stream must read as: a verified set of members and an exit status, or a single
reason code for a refusal. A refusal also names its check, a fragment of the
message this reader gives, so a vector that is refused for the right reason by the
wrong check fails; a codec in another language matches the reason alone. A Go codec
reads the same files in a later pull request, so the layout is fixed width and big
endian. These tests read the committed bytes; they never regenerate them.
"""

from __future__ import annotations

import ast
import hashlib
import io
import json
from pathlib import Path
from typing import Any

import pytest

from knight import frames

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "frames"
MANIFEST = FIXTURES / "manifest.json"
FRAMES_PY = Path(frames.__file__)
# The codes run.py adds on top of the reader's own (run.read_members); no vector pins them, since the reader never raises them.
HARNESS_REASONS = {"status"}
# Every vector, by file name, so a vector removed from both the folder and manifest.json still fails.
VECTORS = {
    "bad_magic.bin", "count_over_64.bin", "count_over_manifest.bin", "count_zero.bin", "duplicate_decl.bin",
    "duplicate_member.bin", "empty_exit_nonzero.bin", "empty_exit_vs_final.bin", "empty_in_v1.bin", "empty_not_marked.bin", "empty_ok.bin",
    "empty_spoke.bin", "empty_stdout_read.bin", "empty_truncated.bin", "extra_member.bin", "good.bin", "good_v2.bin",
    "good_v4.bin", "kill_after_member.bin", "kill_count.bin", "kill_deadline.bin", "kill_drain.bin", "kill_heartbeat.bin",
    "kill_in_v2.bin", "kill_oversize.bin", "kill_term.bin", "kill_trailing.bin", "kill_truncated.bin", "kill_unknown.bin",
    "name_control.bin", "name_empty_header.bin", "name_empty_member.bin", "name_length_65.bin", "name_nul.bin",
    "never_sent.bin", "oversize.bin", "oversize_body_under_manifest.bin", "oversize_header_cap.bin",
    "oversize_u64_max.bin", "status_01020304.bin", "status_minus_two.bin", "trailing.bin", "truncated.bin",
    "truncated_header.bin", "undeclared_header.bin", "undeclared_member.bin", "unknown_type.bin", "wrong_count.bin",
    "wrong_hash.bin", "zero_length.bin",
}


def _cases() -> list[tuple[str, dict[str, Any]]]:
    doc = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return sorted(doc.items())


def _run(name: str, case: dict[str, Any]) -> tuple[list[frames.Member], frames.End | None]:
    manifest = {n: int(cap) for n, cap in case["manifest"].items()}
    stream = io.BytesIO((FIXTURES / name).read_bytes())
    # A member the profile marks may-be-empty is listed under may_be_empty; the reader refuses an empty frame for any other.
    may_be_empty = frozenset(case.get("may_be_empty", []))
    members: list[frames.Member] = []
    end: frames.End | None = None
    for item in frames.read(stream, manifest, may_be_empty):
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
    assert on_disk == VECTORS, f"vectors missing: {sorted(VECTORS - on_disk)}, not listed here: {sorted(on_disk - VECTORS)}"
    # The Go codec reads only these bytes, so every reason the reader can give is pinned by at least one vector.
    pinned = {case["reason"] for _, case in cases if "reason" in case}
    assert pinned == set(frames.REASONS), f"reasons no vector pins: {sorted(set(frames.REASONS) - pinned)}, unknown: {sorted(pinned - set(frames.REASONS))}"
    for name, case in cases:
        if "reason" in case:
            with pytest.raises(frames.FrameError) as caught:
                _run(name, case)
            assert caught.value.reason == case["reason"], name
            assert case["check"] in str(caught.value), (name, case["check"], str(caught.value))
        else:
            members, end = _run(name, case)
            got = [(m.name, len(m.data), m.sha256, m.empty) for m in members]
            want = [(m["name"], int(m["size"]), m["sha256"], m.get("empty", "")) for m in case["members"]]
            assert got == want, name
            assert end is not None and end.status == int(case["status"]), name
            # A version 4 kill frame names why the wrapper killed; every other end names no kill.
            assert end.kill == case.get("kill", ""), name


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
    data = (FIXTURES / "oversize.bin").read_bytes()
    counter = _Counter(data)
    with pytest.raises(frames.FrameError) as caught:
        for _ in frames.read(counter, manifest):
            pass
    assert caught.value.reason == "oversize"
    # The reader stopped where the member's length field ends: the header frame (magic, count, one entry), then the
    # member's type, name length, name and the 8 byte body length. It never asked for the body, nor a chunk its size,
    # and it never asked for more than one 64 KiB chunk at a time.
    (name,) = manifest
    stop = len(frames.MAGIC) + 2 + (1 + len(name) + 8) + (1 + 1 + len(name) + 8)
    assert counter.read_bytes == stop, counter.read_bytes
    body = int.from_bytes(data[stop - 8 : stop], "big")
    assert body > manifest[name] and body not in counter.sizes, (body, counter.sizes)
    assert all(n <= 64 * 1024 for n in counter.sizes), counter.sizes


def test_the_exit_status_is_signed_and_big_endian() -> None:
    # good.bin carries status 0, which reads the same in any byte order and either sign, so two vectors pin the rest.
    doc = json.loads(MANIFEST.read_text(encoding="utf-8"))
    for name, raw, status in [("status_minus_two.bin", b"\xff\xff\xff\xfe", -2), ("status_01020304.bin", b"\x01\x02\x03\x04", 0x01020304)]:
        data = (FIXTURES / name).read_bytes()
        # The final frame is its type byte, the 4 byte status and the 2 byte count.
        assert data[-7] == frames.FINAL and data[-6:-2] == raw, name
        members, end = _run(name, doc[name])
        assert end is not None and end.status == status == int(doc[name]["status"]), name
        assert end.count == len(members) == 1, name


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


def _raised_reasons(path: Path) -> set[str]:
    """Every reason passed to FrameError( in a module: the first argument or the reason= keyword, or the one _exact
    passes on for it."""
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if not isinstance(node, ast.Call):
            continue
        func = node.func.id if isinstance(node.func, ast.Name) else node.func.attr if isinstance(node.func, ast.Attribute) else ""
        # FrameError(reason, message) raises its first argument, as frames.FrameError does in run.py; _exact(stream, n,
        # reason) raises its third. Either may take it as the keyword reason= instead.
        at = {"FrameError": 0, "_exact": 2}.get(func)
        if at is None:
            continue
        keyword = [k.value for k in node.keywords if k.arg == "reason"]
        if len(node.args) > at:
            arg = node.args[at]
        elif keyword:
            arg = keyword[0]
        else:
            raise AssertionError(f"{func} at line {node.lineno} passes no reason, positional or reason=")
        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
            found.add(arg.value)
        elif not (isinstance(arg, ast.Name) and arg.id == "reason"):
            raise AssertionError(f"{func} at line {node.lineno} takes a reason that is not a string literal")
    return found


def test_the_reason_scan_reads_a_keyword_reason_and_refuses_a_call_with_none(tmp_path: Path) -> None:
    # A reason passed as reason= counts, and a call that passes none fails the scan instead of being skipped.
    module = tmp_path / "module.py"
    module.write_text('FrameError(reason="kw", message="m")\n_exact(stream, 4, reason="also")\nFrameError("pos", "m")\n', encoding="utf-8")
    assert _raised_reasons(module) == {"kw", "also", "pos"}
    module.write_text('FrameError(message="m")\n', encoding="utf-8")
    with pytest.raises(AssertionError, match="passes no reason"):
        _raised_reasons(module)


def test_every_reason_code_is_documented() -> None:
    # Every reason the reader can raise is in the module tuple and no other is, so a codec can enumerate them.
    assert _raised_reasons(FRAMES_PY) == set(frames.REASONS)
    # run.py's own codes are a separate set the reader never raises.
    assert not HARNESS_REASONS & set(frames.REASONS)
    assert _raised_reasons(Path(frames.__file__).with_name("run.py")) == HARNESS_REASONS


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


@pytest.mark.parametrize("manifest", [{"a": 1}, {"scan.xml": 1024}, {"a": 1024, "b-2.txt": 1024}, {"m" * frames.MAX_NAME: 7, "z": 65537}])
def test_the_largest_stream_is_what_write_sends_with_every_member_at_its_cap(manifest: dict[str, int]) -> None:
    # The run loop cuts one member's cap so its largest possible stream fits the call's output cap
    # (container.member_caps), and refuses several members whose stream is over it (run.check_output_manifest), so
    # the count must equal the bytes write sends when every declared member arrives with a body at its cap.
    out = io.BytesIO()
    frames.write(out, [(name, b"x" * cap) for name, cap in manifest.items()], status=-1)
    assert frames.largest_stream(manifest) == len(out.getvalue())


def test_the_largest_stream_counts_the_framing_byte_by_byte() -> None:
    # One member named "scan.xml" (8 bytes): the header is 4 + 2 + (1 + 8 + 8), the member frame 1 + 1 + 8 + 8 + body
    # + 32, the final frame 1 + 4 + 2.
    assert frames.largest_stream({"scan.xml": 100}) == 23 + 50 + 100 + 7


def _empty(raw: bytes, stdout: int = 0, status: int = 0, stderr: int = 0) -> bytes:
    """An empty member frame: the type, the name, then what the wrapper measured of the tool."""
    return bytes([frames.EMPTY, len(raw)]) + raw + stdout.to_bytes(8, "big") + status.to_bytes(4, "big", signed=True) + stderr.to_bytes(8, "big")


def _read(raw: bytes, manifest: dict[str, int], may_be_empty: frozenset[str] = frozenset()) -> list[frames.Member]:
    return [m for m in frames.read(io.BytesIO(raw), manifest, may_be_empty) if isinstance(m, frames.Member)]


def test_the_format_is_version_2_and_a_version_1_stream_still_reads() -> None:
    # The magic names the version: write sends version 2, and the reader keeps reading version 1, which has no empty frame.
    assert frames.MAGIC == b"KNF2" and frames.MAGIC_V1 == b"KNF1"
    out = io.BytesIO()
    frames.write(out, [("alpha", b"first body")])
    assert out.getvalue()[:4] == b"KNF2"
    v1 = (FIXTURES / "good.bin").read_bytes()
    assert v1[:4] == b"KNF1"
    assert [m.name for m in _read(v1, {"alpha": 1024, "beta": 1024})] == ["alpha", "beta"]
    old = frames.MAGIC_V1 + _header([(b"alpha", 64)])[4:] + _empty(b"alpha") + _final(1)
    assert _reason(old, {"alpha": 64}) == "header"
    with pytest.raises(frames.FrameError, match="unknown frame type byte 0x03"):
        _read(old, {"alpha": 64}, frozenset({"alpha"}))


def test_an_empty_member_is_accepted_only_when_marked_and_measured_as_nothing_read_and_exit_0() -> None:
    manifest = {"alpha": 64, "beta": 64}
    head = _header([(b"alpha", 64), (b"beta", 64)])
    tail = _member(b"beta", b"x") + _final(2)
    marked = frozenset({"alpha"})
    (alpha, beta) = _read(head + _empty(b"alpha") + tail, manifest, marked)
    assert (alpha.name, alpha.data, alpha.sha256, alpha.empty) == ("alpha", b"", hashlib.sha256(b"").hexdigest(), "clean")
    assert beta.empty == ""
    # Not marked, or marked for another member: refused "may not be empty", before the stdout and exit checks, as is any
    # zero length body frame. That refusal still carries the tool's measured exit as a typed number when it is non-zero
    # and no stdout byte was read, so a tool that ran and exited non-zero with no stdout on a
    # may-not-be-empty member can still be counted; an exit of 0, or any stdout byte, carries None, which keeps this the
    # same as the marked path's stdout refusal. The reason and words do not change.
    assert _reason(head + _empty(b"alpha") + tail, manifest) == "empty"
    for stdout, status, exit_status in [(0, 0, None), (0, 127, 127), (0, -9, -9), (5, 127, None)]:
        with pytest.raises(frames.FrameError, match="may not be empty") as not_marked:
            _read(head + _empty(b"alpha", stdout=stdout, status=status) + tail, manifest, frozenset({"beta"}))
        assert not_marked.value.reason == "empty" and not_marked.value.exit_status == exit_status
    # Bytes read from stdout, or a non-zero exit, refuse the frame even for a marked member. A non-zero exit is carried on
    # the refusal as a typed number (exit_status), so a reader can tell a tool's own docker-exit from the wrapper giving
    # up without parsing this message; the stdout refusal comes before the exit is read, so it carries none.
    for raw, check, exit_status in [(_empty(b"alpha", stdout=1), "1 bytes were read", None),
                                    (_empty(b"alpha", status=1), "exited 1", 1),
                                    (_empty(b"alpha", status=-9), "exited -9", -9)]:
        with pytest.raises(frames.FrameError) as caught:
            _read(head + raw + tail, manifest, marked)
        assert caught.value.reason == "empty" and check in str(caught.value), str(caught.value)
        assert caught.value.exit_status == exit_status
    assert _reason(head + _member(b"alpha", b"") + tail, manifest) == "empty"


def test_an_empty_member_whose_tool_wrote_to_stderr_reads_as_spoke() -> None:
    raw = _header([(b"alpha", 64)]) + _empty(b"alpha", stderr=1) + _final(1)
    (alpha,) = _read(raw, {"alpha": 64}, frozenset({"alpha"}))
    assert alpha.empty == "spoke" and alpha.data == b""


def test_an_empty_frame_is_checked_in_the_member_frames_order() -> None:
    # extra before the name, then the name, undeclared, duplicate, a short measurement, and last the marks and measures.
    marked = frozenset({"alpha", "beta"})
    one = _header([(b"alpha", 64)])
    assert _reason(one + _member(b"alpha", b"x") + _empty(b"Bad"), {"alpha": 64}) == "extra"
    assert _reason(one + _empty(b"Bad", stdout=1), {"alpha": 64}) == "name"
    assert _reason(one + _empty(b"beta", stdout=1), {"alpha": 64, "beta": 64}) == "undeclared"
    two = _header([(b"alpha", 64), (b"beta", 64)])
    assert _reason(two + _member(b"alpha", b"x") + _empty(b"alpha", stdout=1), {"alpha": 64, "beta": 64}) == "duplicate"
    with pytest.raises(frames.FrameError) as caught:
        _read(two + _empty(b"alpha") + _empty(b"alpha"), {"alpha": 64, "beta": 64}, marked)
    assert caught.value.reason == "duplicate"
    assert _reason(one + _empty(b"alpha", stdout=1)[:-1], {"alpha": 64}) == "truncated"
    # A type byte past 0x03 is unknown in version 2.
    assert _reason(one + bytes([0x04]), {"alpha": 64}) == "header"


def test_write_sends_a_measured_empty_member_and_refuses_one_in_version_1() -> None:
    out = io.BytesIO()
    frames.write(out, [("alpha", frames.Measured(stderr=12))], caps={"alpha": 1024})
    assert out.getvalue() == (FIXTURES / "empty_spoke.bin").read_bytes()
    with pytest.raises(ValueError, match="version 1"):
        frames.write(io.BytesIO(), [("alpha", frames.Measured())], magic=frames.MAGIC_V1)
    v1 = io.BytesIO()
    frames.write(v1, [("alpha", b"first body"), ("beta", b"second body, a little longer")], caps={"alpha": 1024, "beta": 1024},
                 magic=frames.MAGIC_V1)
    assert v1.getvalue() == (FIXTURES / "good.bin").read_bytes()


def test_an_empty_members_exit_must_equal_the_final_frames_status() -> None:
    # The final frame carries the wrapper's exit status and an empty member the exit it measured; a stream where they
    # differ is refused, after the final frame's counts and before the check for a trailing byte.
    manifest = {"alpha": 64}
    marked = frozenset({"alpha"})
    head = _header([(b"alpha", 64)])
    with pytest.raises(frames.FrameError, match=r"is empty with exit 0 but the final frame's status is 3") as caught:
        _read(head + _empty(b"alpha") + _final(1, status=3), manifest, marked)
    assert caught.value.reason == "empty"
    with pytest.raises(frames.FrameError, match=r"the final frame's status is -9"):
        _read(head + _empty(b"alpha") + _final(1, status=-9), manifest, marked)
    with pytest.raises(frames.FrameError, match="final count 2") as caught:
        _read(head + _empty(b"alpha") + _final(2, status=3), manifest, marked)
    assert caught.value.reason == "count"
    with pytest.raises(frames.FrameError, match=r"the final frame's status is 3") as caught:
        _read(head + _empty(b"alpha") + _final(1, status=3) + b"\x00", manifest, marked)
    assert caught.value.reason == "empty"
    # A member with a body under a non-zero final status is the harness's to judge (run.py's status check), not the reader's.
    assert [m.data for m in _read(head + _member(b"alpha", b"x") + _final(1, status=3), manifest, marked)] == [b"x"]
    assert [m.empty for m in _read(head + _empty(b"alpha") + _final(1), manifest, marked)] == ["clean"]


def _kill(code: int, status: int = 137, count: int = 0) -> bytes:
    """A kill frame: the type, the exit status, the writer's count and the byte that says why the wrapper killed."""
    return bytes([0x04]) + status.to_bytes(4, "big", signed=True) + count.to_bytes(2, "big") + bytes([code])


def test_version_4_ends_a_killed_stream_with_a_kill_frame_that_names_why() -> None:
    # Version 4, b"KNF4", is version 2 plus the kill frame: the in-image wrapper that killed the tool says why, so the
    # harness tells a kill at a member cap from one at the deadline, after a lost heartbeat, a forwarded SIGTERM or a
    # stdout still held, and each of them from a kill the wrapper did not send.
    assert frames.MAGIC_V4 == b"KNF4" and frames.KILL == 0x04
    assert frames.KILLS == ("oversize", "deadline", "heartbeat", "term", "drain")
    assert frames.MAGIC == b"KNF2", "write() still sends version 2 unless it is asked for version 4"
    head = frames.MAGIC_V4 + _header([(b"alpha", 1024)])[4:]
    for code, kill in enumerate(frames.KILLS, start=1):
        raw = head + _kill(code)
        assert raw == (FIXTURES / f"kill_{kill}.bin").read_bytes(), kill
        assert list(frames.read(io.BytesIO(raw), {"alpha": 1024})) == [frames.End(137, 0, kill)], kill
        out = io.BytesIO()
        frames.write(out, [("alpha", b"")], status=137, caps={"alpha": 1024}, magic=frames.MAGIC_V4, kill=kill)
        assert out.getvalue() == raw, kill
    # A version 4 stream with no kill ends in the final frame, as version 2 does, and its end names no kill.
    out = io.BytesIO()
    frames.write(out, [("alpha", b"first body")], caps={"alpha": 1024}, magic=frames.MAGIC_V4)
    assert out.getvalue() == (FIXTURES / "good_v4.bin").read_bytes()
    assert out.getvalue()[4:] == (FIXTURES / "good_v2.bin").read_bytes()[4:]
    *_, end = frames.read(io.BytesIO(out.getvalue()), {"alpha": 1024})
    assert end == frames.End(0, 1) and isinstance(end, frames.End) and end.kill == ""
    # A killed stream is never longer than one whose members all arrive, so the largest stream is unchanged.
    assert len(head + _kill(1)) < frames.largest_stream({"alpha": 1024})


def test_a_kill_frame_is_checked_in_order_and_read_only_in_version_4() -> None:
    manifest = {"alpha": 1024}
    v4 = frames.MAGIC_V4 + _header([(b"alpha", 1024)])[4:]
    # Its 7 bytes first, then the kill byte, then the count, then a member sent before it, then a byte after it.
    with pytest.raises(frames.FrameError, match="wanted 7 bytes, got 6") as caught:
        list(frames.read(io.BytesIO(v4 + _kill(2)[:-1]), manifest))
    assert caught.value.reason == "truncated"
    for code in (0, len(frames.KILLS) + 1, 0xFF):
        with pytest.raises(frames.FrameError, match=f"unknown kill reason byte {code:#04x}") as caught:
            list(frames.read(io.BytesIO(v4 + _kill(code, count=1) + b"\x00"), manifest))
        assert caught.value.reason == "header"
    with pytest.raises(frames.FrameError, match="kill count 1 does not equal the 0 members read") as caught:
        list(frames.read(io.BytesIO(v4 + _kill(2, count=1) + b"\x00"), manifest))
    assert caught.value.reason == "count"
    for sent in (_member(b"alpha", b"x"), _empty(b"alpha")):
        with pytest.raises(frames.FrameError, match="a killed run sends no member") as caught:
            list(frames.read(io.BytesIO(v4 + sent + _kill(2, count=1) + b"\x00"), manifest, frozenset({"alpha"})))
        assert caught.value.reason == "count"
    with pytest.raises(frames.FrameError, match="a byte follows the kill frame") as caught:
        list(frames.read(io.BytesIO(v4 + _kill(2) + b"\x00"), manifest))
    assert caught.value.reason == "trailing"
    # In version 2 and version 1 its type byte is unknown, and version 4 still reads the empty member frame.
    assert _reason(_header([(b"alpha", 1024)]) + _kill(2), manifest) == "header"
    assert _reason(frames.MAGIC_V1 + _header([(b"alpha", 1024)])[4:] + _kill(2), manifest) == "header"
    # There is no version 3: b"KNF3" is the magic bad_magic.bin holds as one the reader refuses.
    assert (FIXTURES / "bad_magic.bin").read_bytes()[:4] == b"KNF3"
    assert _reason(b"KNF3" + _header([(b"alpha", 1024)])[4:] + _kill(2), manifest) == "header"
    assert [m.empty for m in _read(v4 + _empty(b"alpha") + _final(1), manifest, frozenset({"alpha"}))] == ["clean"]
    # write refuses a kill outside version 4, a kill it does not know and a kill with a member body to send.
    for magic, kill, body, check in [(frames.MAGIC, "deadline", b"", "version 4"), (frames.MAGIC_V4, "memory", b"", "unknown kill"),
                                     (frames.MAGIC_V4, "deadline", b"x", "withholds every member"),
                                     (frames.MAGIC_V4, "deadline", frames.Measured(), "withholds every member")]:
        with pytest.raises(ValueError, match=check):
            frames.write(io.BytesIO(), [("alpha", body)], status=137, magic=magic, kill=kill)


def test_write_refuses_a_magic_that_is_no_version() -> None:
    # The reader refuses b"KNF3" (bad_magic.bin), so write never makes a stream that starts with it.
    with pytest.raises(ValueError, match=r"magic b'KNF3' is not version 1, 2 or 4"):
        frames.write(io.BytesIO(), [("alpha", b"x")], magic=b"KNF3")
