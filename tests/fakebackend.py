"""A container backend with no Docker behind it, for tests that drive Knight's real run loop.

FakeBackend implements container.Backend in container.Docker's order: the
spec check (container.check_isolation, so a spec Docker refuses is refused
here in the same words), the runtime check of a gvisor spec on the fake
daemon's own identity (container.check_runtime), the stop check, the guard (its limit asked of the
call's budget, `step`, as guard.start asks it), the stop check again,
the window check, the call's `commit`, handed the source address the
guard's daemon reports for it (SOURCE_ADDRESSES, or None with
`source_unread`), its read's limit asked of the call's budget, the stop check once more after a commit that went through, the window check again with the tool's timeout cut
to what is left, the tool, `ran`, and the guard's removal in a
`finally`, whatever came of the tool. A `none` spec takes the same order with
no guard: no start, no budget asked for one and no removal, as Docker runs
it. A lab name lookup runs behind its own guard in that same order,
and a list scan on any other network fails the test, since a name off the
lab is looked up by the harness over DNS over HTTPS and never in a
container. It answers a lookup from a table and a tool run from a function
per profile, and keeps what each run was handed (the profile, the argv,
the image and the isolation), so a test reads the address and port a call's
guard opened instead of the docker argv positions that happened to carry
them.

Every container it starts carries the labels Docker's would, the call's
id, attempt and deadline among them when its spec names a call, so a kill by
label or a guard drop finds what a real one would find, and `place` puts
one there already running, created and not yet started, or stopped (exited
or dead) for a test of what a halt finds; a halt's `remove_created` removes the
created ones, and its lease-aware stopped step finds the exited and dead ones by
`labelled_stopped` and removes those of a free-lease call by `kill_call`. A
placed container may carry a call's labels, for a test of what reconcile
finds by `labelled` and removes by `kill_call`. It answers who
its daemon is as conftest's test daemon does (rootful, id `test-daemon`,
Docker Engine 28.5.1), with one difference: it registers `runc` as its one
runtime, which conftest's TEST_IDENTITY does not name. With `down` set it refuses that question, the lab's
subnets, a kill and a guard drop in the words container.Docker uses for a
daemon that does not answer; `lab_down` fails the subnets alone. It gives each
image an id made from its name (`fake_image_id`) unless `image_ids` says
otherwise. A tool run it
has no answer for fails the test instead of getting a reply made up for it.

`install` puts it behind container.backend, for a call's own backend and for
its daemon's socket, with more fakes for other sockets when a halt is to
sweep several daemons, and hides `docker` from PATH, so a path around the
seam fails instead of finding a daemon. A test that halts or stops a lane on
it also asks for conftest's `real_stop_containers`, so the sweep in
audit.halt and audit.stop_containers reaches the fake. tests/test_container.py
holds the fake and container.Docker to one order. `framed` builds the
stdout of a scripted tool that writes its members in frames (frames.py).

A call container.wrapped names runs under a fake of the in-image wrapper. The
fake records the control header the harness would send (`Run.header`), runs the
harness's own stdin feed (container.control_feed, through daemons' writer) into
a pipe for as long as the tool runs, and keeps what arrived (`Run.stdin`). It
frames a scripted tool's stdout and exit code as the wrapper does (`wrapper_output`),
in format version 4, and passes an answer already built with `framed` or
`withheld` through unchanged. With `heartbeat_lost` true for a run, the wrapper
stops reading after the header, as one that heard no heartbeat, and the tool is
killed: exit 137, its member withheld, a kill frame that names the heartbeat,
and a ("heartbeat_lost", name) event. A call that sends input members
(`Run.inputs`) feeds them as input frames after the header; the fake wrapper
waits for them, holds each to the size and the pin its header gives it as
sandbox/wrapper/control does, and refuses a mismatch as the wrapper does, exit
wire.INPUT_REFUSED with no frame and the tool never answered. Otherwise the
bodies it verified are what the tool reads on its stdin (`Run.handed`).

and passes an answer already built with `framed` through unchanged. With
`heartbeat_lost` true for a run, the wrapper stops reading after the header, as
one that heard no heartbeat, and the tool is killed: exit 137, its member
withheld, and a ("heartbeat_lost", name) event.

A call handed a `credential`, for a tool that takes its key on its standard
input, runs the harness's own key feed (container.key_feed) through daemons'
writer into a pipe once the tool starts, reads it to its end and keeps what
arrived (`Run.key_stdin`).

A call handed a model `pipe` is checked as Docker.run checks it (container.check_pipe). For a modelpipe.Pipe given the
notebook, once the tool starts, the pipe's feed runs through daemons' writer into a pipe the fake reads (`Run.feed`),
as Docker.run runs it on the tool's standard input, so its note is taken there; the tool is answered once the token
and the note frame have arrived, and the feed's end is set once the tool's stdout has been consumed, as
daemons.bounded sets it once the process has ended. Any other pipe's feed is never run, so the clock readings of its
feed's loop never fall among the call's own and a held clock's entries stay in one order. The fake's tool reads no
reply: tests/test_modelpipe.py drives the requests through Docker.run's own path.

A call handed an `egress` proxy (an egress.Launch) starts it where a broker
starts, in Docker.run's order: it keeps the proxy's spec, the leaf key's bytes
and its image (`Run.egress_spec`, `egress_key`, `egress_image`), zeroes the
leaf's key, raises egress.ProxyError with `egress_fails` set, its `left`
`egress_left`, and at the close says `egress_report`. The owner its guard is started with is not modelled here;
tests/test_container_egress.py reads it from guard.start's own words. A call handed a `relay` (a relaycall.Launch) is
modelled as the proxy is: `Run.relay_spec` and `relay_image`, relaycall.RelayError with `relay_fails` set, its
`left` `relay_left`, `relay_report` at the close, and a drop of the guard before its removal (`drop` in events),
which `drop_fails` leaves unconfirmed and the guard standing. The drop follows Docker's rule (container.Docker._guard_end):
a relay whose start was tried and that is not confirmed gone, or a tool beside it whose container's removal was not
confirmed. `discard_fails`, when set, is why that removal was not confirmed, as Docker's `_discard` says it: the
container stays and is named as left. A tool whose kill was not confirmed (`kill_fails`) is left running for a halt to
find, but Docker removes such a tool with docker rm -f, so that alone asks no drop here either.
"""

from __future__ import annotations

import functools
import hashlib
import io
import ipaddress
import itertools
import math
import os
import secrets
import shutil
import struct
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

import pytest

from knight import broker as kbroker
from knight import commit as kcommit
from knight import container, daemons, frames, guard, images, lab, modelshim, paths, profile, supply, wire
from knight import egress as kegress
from knight import relaycall as krelay

REAL_WHICH = shutil.which
# The address the fake daemon reports for every guard on its network, by family, as guard.source_address reads it.
SOURCE_ADDRESSES = {4: "172.18.0.250", 6: "fd00:db8::250"}
# OOM-FC (M1/L2): the default for the holder's count knob. Left at this sentinel, a tool call's `counted` is derived
# from its memory record, so a kill Docker recorded is one the hierarchical parent counts too (counted True) and a clean
# record reads counted False; the fake then never reports the impossible oom_killed True with counted False. A test sets
# holder_count to True (the lost case), False, or None with a why (an unreadable count) to drive the other verdicts.
DERIVE_COUNT: object = object()


@dataclass
class Box:
    """One container on the fake daemon, labelled as Docker's would be."""

    id: str
    name: str
    role: str  # "guard", "tool" or "resolve"
    labels: dict[str, str]
    state: str = "running"  # created, running, exited, dead, killed or removed
    dropped: bool = False  # a guard told to drop all traffic, as a halt does before it kills


@dataclass
class Run:
    """One Backend.run: what the run loop handed over, and what the fake daemon did with it."""

    prof: profile.Profile
    argv: list[str]
    image: str | None
    isolation: container.Isolation
    name: str
    timeout: int
    asked: list[bool] = field(default_factory=list)
    # What the call's budget allowed the guard's start, as guard.start asks it for its docker run (`step`).
    guard_limits: list[float] = field(default_factory=list)
    # What the call's budget allowed the read of its guard's own address, as Docker._source asks it (`step`).
    source_limits: list[float] = field(default_factory=list)
    guard_box: Box | None = None
    tool_box: Box | None = None
    # The out-of-memory (OOM) holder (OOM-FC): the container that keeps the call's parent cgroup alive, started before the tool and removed after
    # it, as container.Docker._run does; counted/count_why are the parent's reading the fake carries into MemoryRecord.
    holder_box: Box | None = None
    # The bundle a lab call's tool reads in its pinned bundle's place, as box.run was handed it.
    bundle: bytes | None = None
    # The image the fake's holder actually ran: the readied one its spec carries. A holder-path spec
    # that names none is refused, as container._holder_start does.
    holder_image_run: str | None = None
    counted: bool | None = None
    count_why: str | None = None
    # A wrapped call's control header, as container.control_header builds it, and what its stdin carried meanwhile.
    header: bytes | None = None
    stdin: bytes | None = None
    # A wrapped call's stdin while the tool runs, or a notebook model pipe call's, so an answer can wait for what the feed has
    # sent (Stdin.arrived).
    feed: Stdin | None = None
    # What the call's broker was handed when it started: its spec, its key's bytes as they were then, and its image.
    # Test-only: a real broker's key leaves the harness on the broker's stdin alone, and nothing keeps a copy of it.
    broker_spec: kbroker.Spec | None = None
    broker_key: bytes | None = None
    broker_image: str | None = None
    # The input members the call sent (name, pin, bytes), and what the fake wrapper handed the tool on its stdin once
    # each was held to its pin: None when the tool was handed none.
    inputs: list[tuple[str, str, bytes]] = field(default_factory=list)
    handed: bytes | None = None
    # What a tool that takes its key on its standard input read there, to the end the harness's feed closes it at.
    # Test-only, as broker_key is: a real tool's key leaves the harness on that pipe alone.
    key_stdin: bytes | None = None
    # What the call's egress proxy was handed when it started: its spec, its leaf key's bytes as they were then, and its
    # image. Test-only, as broker_key is.
    egress_spec: kegress.Spec | None = None
    egress_key: bytes | None = None
    egress_image: str | None = None
    # What the call's relay was handed when it started: its spec and its image.
    relay_spec: krelay.Spec | None = None
    relay_image: str | None = None

    @property
    def profile_id(self) -> str:
        return self.prof.data["id"]

    @property
    def resolving(self) -> bool:
        """A name lookup: the profile's own list scan of one name, which sends nothing to the target."""
        return "resolve_argv" in self.prof.data and self.argv == self.prof.resolve_argv(self.argv[-1])


# A tool's reply: its stdout alone, for exit 0, or (exit code, stdout, stderr).
Answer = Callable[[Run], "bytes | tuple[int, bytes, bytes]"]


def fake_image_id(wanted: str) -> str:
    """The id the fake daemon gives the image `wanted` by default: the same for the same name, so a run is repeatable."""
    return "sha256:" + hashlib.sha256(wanted.encode()).hexdigest()


# The fake's own name for the image of a build folder, as FakeBackend.image gives it.
FAKE_TAG = "knight-{folder}:fake"
# When a test's manifest rows say each tool was built.
INSTALLED_AT = "2026-11-03T00:00:00+00:00"


@functools.cache
def third_party_folders() -> tuple[str, ...]:
    """Every build folder that carries a tool.lock in the checkout (supply.locked_folders), read once."""
    return tuple(sorted(supply.locked_folders()))


def installed(*folders: str, tag: str = FAKE_TAG, image_id: str | None = None) -> None:
    """Write the manifest row knight tools install writes for each of `folders`, every third-party build folder when
    none is named, as if the fake daemon held the installed image: bound to the folder's hash now in the repository
    the images are read from, and holding `image_id`, or the id `fake_image_id` makes from `tag` with the folder in it.
    A folder that repository does not hold is left out, and other tools' rows stay."""
    rows = {tool: row.as_dict() for tool, row in supply.manifest().items()}
    for folder in folders or third_party_folders():
        try:
            entry = supply.read_lock(folder, images.repo_root())
            context = images.source_sha256(folder, lock=supply.effective_lock(folder))
        except (images.ImageError, supply.LockError):
            continue
        rows[entry["tool"]] = {
            "tool": entry["tool"], "version": entry["version"], "lock_entry_sha256": supply.lock_sha256(entry),
            "context_sha256": context, "tag": f"knight-{folder}:{context[:16]}",
            "image_id": image_id or fake_image_id(tag.format(folder=folder)),
            "daemon": {"name": "test", "host": "unix:///knight-test/docker.sock"}, "built": INSTALLED_AT,
        }
    _write_manifest(rows)


def answered(yes: bool = True) -> None:
    """Record the operator's answer to the consent screen for this checkout's locks, a yes or a no, as knight tools
    install does at a terminal. It installs nothing: `installed` writes the manifest rows."""
    supply.consent(at_terminal=True, confirm=lambda _: yes, accept_lock=None, show=lambda _: None)


def uninstalled(*tools: str) -> None:
    """Remove the manifest rows of `tools`, every row when none is named, as if knight tools install never built them."""
    rows = {tool: row.as_dict() for tool, row in supply.manifest().items() if tools and tool not in tools}
    _write_manifest(rows)


def _write_manifest(rows: dict[str, Any]) -> None:
    paths.private_dir(supply.manifest_path().parent)
    paths.replace_private(supply.manifest_path(), supply.canonical_lock_bytes(rows))


def framed(members: list[tuple[str, bytes | frames.Measured]], status: int = 0, caps: dict[str, int] | None = None) -> bytes:
    """What a tool that declares `output` writes to stdout: its members, each name with its body, in frames. A
    frames.Measured body is an empty member frame.

    Each header cap is the member's own body length unless `caps` names one (frames.write).
    """
    out = io.BytesIO()
    frames.write(out, members, status, caps)
    return out.getvalue()


def withheld(name: str, cap: int, status: int, kill: str = "") -> bytes:
    """What the wrapper writes, in format version 4, for a tool that never started or was killed: its member declared
    and never sent, then a kill frame that names why the wrapper killed it (frames.KILLS), or with no kill a final
    frame of count 0."""
    out = io.BytesIO()
    if kill:
        frames.write(out, [(name, b"")], status, {name: cap}, magic=frames.MAGIC_V4, kill=kill)
        return out.getvalue()
    raw = name.encode("ascii")
    return frames.MAGIC_V4 + struct.pack(">HB", 1, len(raw)) + raw + struct.pack(">QBiH", cap, frames.FINAL, status, 0)


def header_caps(header: bytes, manifest: dict[str, int]) -> dict[str, int]:
    """The member cap a control header hands the wrapper, under the one name `manifest` declares: the last eight bytes of
    the header (wire.header), which the wrapper enforces in place of the profile's own when the call's cap cut it."""
    ((name, _),) = manifest.items()
    return {name: int.from_bytes(header[-8:], "big")}


def header_inputs(header: bytes) -> list[tuple[str, int, str]]:
    """The (name, size, SHA-256 hex) of each input a control header names, read as sandbox/wrapper/control reads them; none for a
    header with no input section."""
    if not header.startswith(wire.MAGIC_INPUTS):
        return []
    at = 4 + 8
    (path,) = struct.unpack_from(">H", header, at)
    at += 2 + path
    (count,) = struct.unpack_from(">H", header, at)
    at += 2
    for _ in range(count):
        (length,) = struct.unpack_from(">I", header, at)
        at += 4 + length
    found = []
    count, at = header[at], at + 1
    for _ in range(count):
        length = header[at]
        name = header[at + 1:at + 1 + length].decode("ascii")
        at += 1 + length
        (size,) = struct.unpack_from(">Q", header, at)
        found.append((name, size, header[at + 8:at + 40].hex()))
        at += 40
    return found


def wrapper_inputs(header: bytes, sent: bytes) -> bytes | str:
    """What the wrapper hands the tool on its stdin from the input frames `sent` after `header`: each body, in the
    header's order, once each is its size and hashes to its pin (control.ReadInputs); or why it refuses them."""
    pins = header_inputs(header)
    bodies: dict[str, bytes] = {}
    try:
        for item in frames.read(io.BytesIO(sent), {name: size for name, size, _ in pins}):
            if isinstance(item, frames.Member):
                bodies[item.name] = item.data
            elif item.status != 0:
                return f"input: the input frames end with status {item.status}, not 0"
    except frames.FrameError as exc:
        return f"input: {exc}"
    for name, size, pin in pins:
        body = bodies.get(name, b"")
        if len(body) != size:
            return f"pin: input {name} is {len(body)} bytes, the header pins {size}"
        if hashlib.sha256(body).hexdigest() != pin:
            return f"pin: input {name} does not hash to the SHA-256 the header pins"
    return b"".join(bodies[name] for name, _, _ in pins)


def wrapper_output(manifest: dict[str, int], code: int, out: bytes, err: bytes) -> tuple[int, bytes]:
    """The exit code and stdout of a wrapped call whose tool exited `code` having written `out` and `err` (sandbox/wrapper/main.go).

    Already framed output passes through, and so do docker run's own exits (125, 126 and 127), which the harness
    classes before it reads a frame. Otherwise the one member carries the tool's stdout under the final frame's
    status; a tool that wrote nothing sends an empty member frame with what was measured, and one whose stdout passed
    the member's cap is killed, exit 137, with its member withheld and a kill frame that names the cap. The stream is
    format version 4, as the wrapper writes it.
    """
    if out.startswith((frames.MAGIC, frames.MAGIC_V1, frames.MAGIC_V4)) or code in (125, 126, 127):
        return code, out
    ((name, cap),) = manifest.items()
    if len(out) > cap:
        return 137, withheld(name, cap, 137, "oversize")
    body: bytes | frames.Measured = out if out else frames.Measured(stdout=0, exit=code, stderr=len(err))
    stream = io.BytesIO()
    frames.write(stream, [(name, body)], code, {name: cap}, magic=frames.MAGIC_V4)
    return code, stream.getvalue()



def handed(proc: subprocess.CompletedProcess[bytes], consume: daemons.Consumer | None, keep: int) -> subprocess.CompletedProcess[bytes]:
    """`proc` as Docker.run's capture gives it: with a consumer (a framed call's), stdout, at most `keep` bytes and one
    more, is handed to `consume` as it would arrive, and the process returned holds none of it; with none, `proc`."""
    if consume is None:
        return proc
    daemons.hand(io.BytesIO(proc.stdout), keep + 1, lambda: None, consume)
    return subprocess.CompletedProcess(proc.args, proc.returncode, b"", proc.stderr)

def control_headers(monkeypatch: pytest.MonkeyPatch) -> list[tuple[profile.Profile, list[str], bytes]]:
    """Keep the profile, the tool argv and the bytes of every control header the harness builds (container.control_header).

    A wrapped run's docker command names no tool arguments after its image: they travel in the control header on the
    container's stdin. A docker stand-in that answers commands by their words reads the tool's argv here instead,
    the last header built being the run it answers (`docker_reply`).
    """
    built: list[tuple[profile.Profile, list[str], bytes]] = []
    real = container.control_header

    def spy(prof: profile.Profile, argv: list[str], timeout: int, *args: Any, **kwargs: Any) -> bytes:
        header = real(prof, argv, timeout, *args, **kwargs)
        built.append((prof, list(argv), header))
        return header

    monkeypatch.setattr(container, "control_header", spy)
    return built


def docker_reply(cmd: list[str], built: list[tuple[profile.Profile, list[str], bytes]], answer: Callable[[list[str]], tuple[int, bytes]]) -> tuple[list[str], subprocess.CompletedProcess[bytes]]:
    """A docker stand-in's reply to the docker run `cmd`, and the tool argv it answered.

    `answer` gives the exit code and stdout of the tool run with an argv. An unwrapped run is answered for its own
    command; a wrapped run (the in-image wrapper as its entrypoint) for the argv of the last control header built
    (`control_headers`), its reply framed as the wrapper frames it under the cap that header carries (`wrapper_output`).
    """
    if container.WRAPPER not in cmd:
        return cmd, subprocess.CompletedProcess(cmd, *answer(cmd), b"")
    prof, argv, header = built[-1]
    code, out = wrapper_output(header_caps(header, prof.output_manifest or {}), *answer(argv), b"")
    return argv, subprocess.CompletedProcess(cmd, code, out, b"")


class Stdin:
    """A wrapped container's stdin: the harness's feed writes it from its thread, and the fake wrapper reads it.

    `inputs`, the input frames of a header that names inputs, follow the header as container.control_feed sends them.
    `upto`, when set, is how many bytes the wrapper reads before it stops listening and closes its end, so the
    feed's next write meets a closed pipe. `arrived` waits on a condition until a count of bytes has come, so a test
    never times the feed with a sleep.
    """

    def __init__(self, header: bytes, upto: int | None = None, inputs: bytes = b"", feed: daemons.Feed | None = None) -> None:
        # `feed`, when given, is run in place of the control feed: a model pipe's (FakeBackend._piped).
        r, w = os.pipe()
        self._read = os.fdopen(r, "rb", buffering=0)
        self.ended = threading.Event()
        self.got = bytearray()
        self.upto = upto
        self._grew = threading.Condition()
        self._done = False
        fed = container.control_feed(header, inputs) if feed is None else feed
        self.feeder = threading.Thread(target=daemons._fed, args=(fed, os.fdopen(w, "wb"), self.ended), daemon=True)
        self._reader = threading.Thread(target=self._drain, daemon=True)
        self.feeder.start()
        self._reader.start()

    def _drain(self) -> None:
        try:
            while self.upto is None or len(self.got) < self.upto:
                chunk = self._read.read(65536 if self.upto is None else self.upto - len(self.got))
                if not chunk:
                    break
                with self._grew:
                    self.got.extend(chunk)
                    self._grew.notify_all()
        finally:
            self._read.close()
            with self._grew:
                self._done = True
                self._grew.notify_all()

    def arrived(self, count: int, timeout: float) -> bool:
        """Wait up to `timeout` seconds until `count` bytes have arrived; False when they have not by then, or the wrapper stopped listening first."""
        with self._grew:
            self._grew.wait_for(lambda: len(self.got) >= count or self._done, timeout)
            return len(self.got) >= count

    def heard(self) -> None:
        """Wait until the wrapper has stopped listening."""
        self._reader.join(5)

    def close(self) -> bytes:
        """End the feed, as daemons.bounded does once the process ends, and return what arrived."""
        self.ended.set()
        self.feeder.join(5)
        self._reader.join(5)
        return bytes(self.got)


def _read_fed(feed: daemons.Feed) -> bytes:
    """Run `feed` through daemons' writer into a pipe and read the pipe to its end; fail the test if it never ends."""
    r, w = os.pipe()
    ended = threading.Event()
    feeder = threading.Thread(target=daemons._fed, args=(feed, os.fdopen(w, "wb"), ended), daemon=True)
    got = bytearray()

    def drain() -> None:
        with os.fdopen(r, "rb", buffering=0) as pipe:
            while chunk := pipe.read(65536):
                got.extend(chunk)

    reader = threading.Thread(target=drain, daemon=True)
    feeder.start()
    reader.start()
    reader.join(5)
    if reader.is_alive():
        ended.set()
        pytest.fail("the key's feed left the tool's standard input open")
    feeder.join(5)
    return bytes(got)


class FakeBackend:
    """container.Backend over a fake daemon.

    `names` maps a lowercase name with no trailing dot to the address its lookup finds, and `default_address`
    answers every other name (None: the lookup finds nothing). `answers` maps a profile id to the function
    that answers its tool run. `on_tool`, when set, is called while each container runs, so a test can halt
    or stop a lane mid tool; a container killed meanwhile exits 137, as one Docker killed does. `hang` says
    which runs never finish: the fake kills that tool by name at its timeout and raises the RunError
    Docker.run raises, or, with `kill_fails` set, leaves it running and raises the UnstoppedError Docker.run
    raises for a kill its daemon did not confirm, `kill_fails` being why. `remove_fails`, when set, is why a
    guard's removal was not confirmed: the guard stands, and the run ends as Docker.run ends it (container.ended).
    `rm_fails`, when set, is why `remove_created` could not remove a created container: it stays, and the daemon says so;
    `kill_call_fails` is the same for `kill_call`, the per-call removal reconcile and the halt's lease-aware stopped step use.
    `subnets` are the lab network's and `egress` the egress network's, as the daemon would report them, and `gateways`
    maps a lab subnet, written as `subnets` writes it, to the gateway the daemon reports for it; a subnet it does not
    name reports none. `egress_labelled` says whether knight-egress carries guard.FALLBACK_LABEL. `daemon`,
    `daemon_id`, `rootless`, `version`, `runtimes` and `desktop` are what the fake daemon says about itself, `runtimes`
    in docker info's own shape (read through daemons.runtimes_from_info, as Docker's are), `desktop` whether its reply
    names Docker Desktop's daemon (container.docker_desktop), and `down`, when set, is why it does
    not answer. `image_ids` maps an image to the id the daemon gives it, None for one it lacks, and an id that is not
    sha256:<64 hexadecimal characters> raises images.ImageError as Docker's does; any other image has the id
    `fake_image_id` makes from its name. `id_reads` keeps each image whose id was asked, with how many
    containers had started by then.
    """

    def __init__(
        self,
        names: dict[str, str] | None = None,
        default_address: str | None = None,
        subnets: list[str] | None = None,
        daemon: daemons.Daemon | None = None,
        daemon_id: str = "test-daemon",
        rootless: bool = False,
        down: str | None = None,
        version: str | None = "28.5.1",
        egress: list[str] | None = None,
        runtimes: dict[str, Any] | None = None,
        gateways: dict[str, str] | None = None,
        desktop: bool = False,
        networks: list[tuple[str, list[str]]] | None = None,
    ) -> None:
        self.names = dict(names or {})
        # The daemon's networks other than knight-egress and the lab network, as (driver, subnets) pairs
        # (container.Backend.daemon_networks): none unless a test names them.
        self.networks = [(driver, [ipaddress.ip_network(s) for s in subs]) for driver, subs in (networks or [])]
        self.desktop = desktop
        self.default_address = default_address
        self.subnets = [ipaddress.ip_network(s) for s in subnets or []]
        self.gateways = dict(gateways or {})
        self.egress_labelled = False
        self.egress = [ipaddress.ip_network(s) for s in egress or []]
        self.daemon = daemon or daemons.Daemon("test", "unix:///knight-test/docker.sock")
        self.daemon_id, self.rootless, self.down, self.version = daemon_id, rootless, down, version
        # A host with no gVisor registers runc alone.
        self.runtimes: dict[str, Any] = {"runc": {"path": "runc"}} if runtimes is None else runtimes
        self.image_ids: dict[str, str | None] = {}
        self.id_reads: list[tuple[str, int]] = []
        # Why the daemon, answering who it is, fails `docker network inspect` on the lab network, or None.
        self.lab_down: str | None = None
        self.answers: dict[str, Answer] = {}
        self.on_tool: Callable[[Run], Any] | None = None
        # Called with the run once its guard is up, before the tool starts.
        self.on_guard_start: Callable[[Run], None] | None = None
        self.hang: Callable[[Run], bool] = lambda run: False
        # Which wrapped runs stop hearing heartbeats once their header arrived, so their wrapper kills the tool.
        self.heartbeat_lost: Callable[[Run], bool] = lambda run: False
        self.kill_fails: str | None = None
        self.remove_fails: str | None = None
        self.rm_fails: str | None = None
        self.kill_call_fails: str | None = None
        # Docker's record of a memory kill in each tool container that returned, as Docker.run reads it before the
        # container's removal: a clean one unless a test says otherwise for a run. A docker run that exited 125 has none,
        # as on a real daemon that refused the create: no container exists, and docker inspect finds no such object.
        self.memory: Callable[[Run, int], container.MemoryRecord] = lambda run, code: (
            container.MemoryRecord(None, "docker inspect exited with 1") if code == 125 else container.MemoryRecord(False)
        )
        # Why the read of a guard's own address fails, as guard.source_address words it, or None for SOURCE_ADDRESSES.
        self.source_unread: str | None = None
        # OOM-FC: the parent count the holder reads for a tool call (counted/count_why on the MemoryRecord). Left at
        # DERIVE_COUNT, it agrees with the memory record (clean reads False, a recorded kill reads True); a test sets it
        # to True (the lost case), False, or None with a why to drive the unknown verdict (an unreadable count while
        # Docker's own record was read clean).
        self.holder_count: bool | None | object = DERIVE_COUNT
        self.holder_count_why: str | None = None
        # A holder that could not start, or a "before" read that dooms the count, makes the real
        # backend raise before the tool and fail the call closed with no tool run. Set to the fault's words (without the
        # "; its tool was not run" suffix) to model that; the started holder is still removed. holder_count then plays no
        # part, since the tool never runs.
        self.holder_before_fault: str | None = None
        # holder_image raises images.SourceMoved with these words when set, to model a sandbox/holder/ folder
        # that changed after the call's exec_sha256 was taken, refused before any claim as the guard image is.
        self.holder_moved: str | None = None
        # Set True to model the knight-re daemon, where the holder image can never exist, so a
        # holder-path call there is refused before its tool runs. The fake otherwise stands in for the lanes daemon.
        self.on_knight_re: bool = False
        # The daemon's default runtime. A holder-path call is refused when it is not "runc", since
        # the tool and the holder then run under a runtime the holder is not shown to watch.
        self.default_runtime: str = "runc"
        # The `bound` ref the last holder_image call was given, so a test can hold the run site to
        # passing the holder image's exec_sha256-bound build ref.
        self.holder_bound: str | None = None
        # The `bound` ref of every holder_image call, in order: a run that readies one image and hands
        # it to its holder reads one bound entry; a hand-off dropped so the holder re-ensures one adds an unbound (None).
        self.holder_image_calls: list[str | None] = []
        # What a call's broker says at its close, and why one fails to start (raised as broker.start raises it), or None.
        self.broker_report = kbroker.Report(requests=0, refused={}, complete=True, unstopped=False)
        self.broker_fails: str | None = None
        # The same for a call's egress proxy, and a hook called with its launch as it starts, after its start is logged.
        self.egress_report = kegress.Report(exchanges=0, refused={}, complete=True, unstopped=False)
        self.egress_fails: str | None = None
        self.egress_left: str | None = None
        self.on_egress_start: Callable[[kegress.Launch], Any] | None = None
        # The same for a call's relay, and whether the drop of its guard, asked when the relay may still run, fails.
        self.relay_report = krelay.Report(refused={}, complete=True, unstopped=False)
        self.relay_fails: str | None = None
        self.relay_left: str | None = None
        self.drop_fails: str | None = None
        self.drop_raises: BaseException | None = None  # raised during the drop, as an interrupt is
        # What the fake daemon says of a user namespace remap (identity), and the connections a relay call's guard let
        # out as the backend reads them before its drop and removal (guard.Counts), or why they were not read.
        self.userns: bool | None = False
        self.relay_guard: guard.Counts | str = guard.Counts(v4=3, v6=0, dropped4=0, dropped6=0, cb4=0, cb6=0)
        # The counts a plain browse's guard holds before its removal, as the backend reads them,
        # or why they were not read.
        self.browse_guard: guard.Counts | str = guard.Counts(v4=2, v6=0, dropped4=4, dropped6=0, cb4=0, cb6=0)
        # Why the removal of a tool's container was not confirmed, as Docker._discard says it (see the docstring above).
        self.discard_fails: str | None = None
        self.runs: list[Run] = []
        self.boxes: list[Box] = []
        # What the fake daemon was told to do, in order: containers started and removed, kills and guard drops.
        self.events: list[tuple[Any, ...]] = []
        self._ids = itertools.count(1)
        # The dispatcher can run calls on several threads, and a halt can land from another one.
        self._lock = threading.Lock()

    @property
    def tools(self) -> list[Run]:
        """Runs whose tool container started, name lookups left out."""
        return [r for r in self.runs if r.tool_box is not None and not r.resolving]

    @property
    def resolves(self) -> list[Run]:
        return [r for r in self.runs if r.resolving]

    def image(self, prof: profile.Profile, engagement: str | None = None, *, bound: str | None = None) -> str:
        # Docker builds a folder's image here and checks it against `bound` (images.ready); the fake names it and
        # builds nothing.
        return prof.data.get("image") or f"knight-{prof.data['build']}:fake"

    def guard_image(self, engagement: str | None = None, *, bound: str | None = None) -> str:
        return "knight-guard:fake"

    def holder_image(self, engagement: str | None = None, *, bound: str | None = None) -> str:
        # OOM-FC: readied and held to `bound` before the claim, as guard_image is; the fake
        # names it and builds nothing. It records the `bound` ref the caller passed, so a test can hold
        # the run site to passing the call's exec_sha256-bound holder ref; holder_moved models a changed sandbox/holder/ folder.
        self.holder_bound = bound
        self.holder_image_calls.append(bound)
        if self.holder_moved is not None:
            raise images.SourceMoved(self.holder_moved)
        return "knight-holder:fake"

    def image_id(self, wanted: str) -> str | None:
        # Docker asks its daemon (images.image_id); the fake answers from `image_ids`, else with an id made from the name.
        with self._lock:
            self.id_reads.append((wanted, sum(1 for e in self.events if e[0] == "start")))
        found = self.image_ids[wanted] if wanted in self.image_ids else fake_image_id(wanted)
        if found is not None and not images.IMAGE_ID.fullmatch(found):
            raise images.ImageError(f"the Docker daemon gave {wanted} the id {found[:80]!r}, which is not sha256:<64 hexadecimal characters>")
        return found

    def lab_subnets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        # As container.Docker does: a daemon that cannot name the lab's subnets raises, so a lab address is never
        # sent to the egress bridge for want of an answer.
        self._answering()
        if self.lab_down is not None:
            raise daemons.DaemonError(f"the Docker daemon {self.daemon.name} at {self.daemon.host} did not answer: {self.lab_down}")
        return list(self.subnets)

    def lab_gateways(self) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ipaddress.IPv4Address | ipaddress.IPv6Address | None]]:
        # Read as lab_subnets is, so it fails where that fails.
        return [(n, ipaddress.ip_address(self.gateways[str(n)]) if str(n) in self.gateways else None) for n in self.lab_subnets()]

    def egress_subnets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        self._answering()
        return list(self.egress)

    def daemon_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        # As container.Docker does: every network the daemon names, knight-egress and the lab network among them, but
        # those of a driver whose subnet is the client's real network (container.SHARED_DRIVERS).
        self._answering()
        return [*self.egress, *self.subnets, *(n for driver, subs in self.networks if driver not in container.SHARED_DRIVERS for n in subs)]

    def egress_fallback(self) -> bool:
        self._answering()
        return self.egress_labelled

    def identity(self) -> dict[str, Any]:
        if self.down is not None:
            raise daemons.DaemonError(f"the Docker daemon {self.daemon.name} at {self.daemon.host} did not answer: {self.down}")
        return {
            "name": self.daemon.name, "host": self.daemon.host, "id": self.daemon_id, "rootless": self.rootless, "userns": self.userns, "version": self.version,
            "runtimes": daemons.runtimes_from_info({"Runtimes": self.runtimes}), "desktop": self.desktop,
        }

    def run(
        self,
        prof: profile.Profile,
        argv: list[str],
        image: str | None,
        isolation: container.Isolation,
        *,
        name: str | None = None,
        timeout: int | None = None,
        stopped: container.Stopped | None = None,
        ran: Callable[[], None] | None = None,
        deadline: datetime | None = None,
        clock: Callable[[], datetime] | None = None,
        commit: container.Commit | None = None,
        step: Callable[[float], float] | None = None,
        broker: kbroker.Launch | None = None,
        consume: daemons.Consumer | None = None,
        inputs: Sequence[tuple[str, str, bytes]] = (),
        credential: kbroker.Credential | tuple[kbroker.Credential, ...] | None = None,
        egress: kegress.Launch | None = None,
        pipe: daemons.Feed | None = None,
        bundle: bytes | None = None,
        relay: krelay.Launch | None = None,
    ) -> container.Outcome:
        try:
            return self._run(prof, argv, image, isolation, name, timeout, stopped, ran, deadline, clock, commit, step, broker, consume, inputs, credential, egress, pipe,
                             bundle, relay=relay)
        finally:
            # As Docker.run: the launch's key, the proxy leaf's and the tool's own are zeroed on every path, a refused or
            # stopped call's included.
            if isinstance(broker, kbroker.Launch) and isinstance(broker.credential, kbroker.Credential):
                broker.credential.zero()
            if isinstance(egress, kegress.Launch) and isinstance(egress.issued, kegress.Issued) and isinstance(egress.issued.leaf, kegress.Leaf):
                egress.issued.leaf.zero()
            # Both keys of a two-account read too, as Docker.run zeroes them.
            for one in container.keys_of(credential):
                one.zero()

    def _run(
        self,
        prof: profile.Profile,
        argv: list[str],
        image: str | None,
        isolation: container.Isolation,
        name: str | None,
        timeout: int | None,
        stopped: container.Stopped | None,
        ran: Callable[[], None] | None,
        deadline: datetime | None,
        clock: Callable[[], datetime] | None,
        commit: container.Commit | None,
        step: Callable[[float], float] | None,
        launch: kbroker.Launch | None,
        consume: daemons.Consumer | None,
        inputs: Sequence[tuple[str, str, bytes]] = (),
        credential: kbroker.Credential | tuple[kbroker.Credential, ...] | None = None,
        proxy: kegress.Launch | None = None,
        pipe: daemons.Feed | None = None,
        bundle: bytes | None = None,
        relay: krelay.Launch | None = None,
    ) -> container.Outcome:
        # Docker.run's own first steps, so a spec or a key it refuses, or a gvisor spec its daemon cannot run, never
        # reaches the fake daemon either.
        container.check_bundle(isolation, bundle)
        container.check_isolation(isolation, broker=launch, egress=proxy)
        container.check_delivery(prof, isolation, credential, launch, proxy)
        container.check_pipe(prof, isolation, pipe, credential, launch, proxy)
        container.check_relay(prof, isolation, relay, credential, launch, proxy, pipe)
        container.check_runtime(isolation, self.identity)
        run = Run(prof, list(argv), image, isolation, name or f"knight-{secrets.token_hex(6)}", prof.timeout_seconds if timeout is None else timeout, inputs=list(inputs),
                  bundle=bundle)
        if run.resolving and isolation.network != lab.NETWORK:
            # A name off the lab is looked up by the harness over DNS over HTTPS (decision 0023); a list scan anywhere
            # but the lab, whatever its mode, is a path the run loop must never take.
            pytest.fail(f"a list scan ran on {isolation.network!r}; a name off the lab is looked up over DNS over HTTPS, never in a container: {run.argv!r}")
        with self._lock:
            self.runs.append(run)

        def ask(guard_up: bool) -> str | None:
            if stopped is None:
                return None
            run.asked.append(guard_up)
            return stopped(guard_up)

        why = ask(False)
        if why:
            return container.Outcome(stopped=why)
        # As Docker.run: a none spec has no network and no guard, so none starts and none is removed.
        guarded = isolation.mode != container.NONE
        if guarded:
            port = isolation.port
            if port is not None and (type(port) is not int or not 1 <= port <= 65535):
                # guard.start's own check, so a port the real guard refuses is refused here too.
                raise guard.GuardError(f"egress port {port!r} is not a whole number from 1 to 65535")
            if step is not None:
                # As guard.start asks the call's budget for its docker run's limit; a budget spent raises before any guard.
                run.guard_limits.append(step(guard.START_SECONDS))
            run.guard_box = self._start(f"{run.name}-guard", "guard", isolation)
            if self.on_guard_start is not None:
                # Starting the real guard takes time; a test moves its clock here to show it.
                self.on_guard_start(run)
        why, proc, failed, started, closed, window_cut = None, None, None, time.monotonic(), False, False
        broker_up, report, holder_left = False, None, None
        proxy_up, proxy_report = False, None
        relay_up, relay_tried, relay_report, relay_guard, browse_guard, tool_started = False, False, None, None, None, False
        try:
            why = ask(True)
            if not why and container.capped(run.timeout, deadline, (clock or container._wall)()) is None:
                # As Docker.run: the window end is checked once the guard is up, so a call out of time commits nothing.
                why, closed = "the engagement window ended before the tool started", True
            if not why and isolation.call_id is not None and isolation.attempt is not None:
                # OOM-FC: as container.Docker._run, the holder and the runtime refusal come before the commit, so a call
                # whose verdict could only be unknown spends nothing. A runtime the holder cannot watch
                # (runsc, a non-runc default) or a daemon where it cannot exist (knight-re), a holder that cannot start,
                # or a doomed before-read refuses here; the tool is not run. A clean fresh parent reads counted False.
                blocked = container.second_source_unavailable(self.on_knight_re, run.isolation.isolation, self.default_runtime)
                if blocked is not None:
                    raise container.RunError(f"{blocked}; its tool was not run")
                try:
                    # As container._holder_start: the holder runs the image the caller readied and bound before the
                    # claim. A holder-path spec must carry one; a spec that reached here with none is a caller error,
                    # refused as container._holder_start does, never quietly ensured unbound.
                    if run.isolation.holder_image is None:
                        raise container.RunError("no holder image was made ready for this call; the caller readies and binds it before the call is claimed")
                    run.holder_image_run = run.isolation.holder_image
                    run.holder_box = self._start(f"{run.name}-holder", "holder", run.isolation)
                except container.RunError as exc:
                    # As container.Docker._run, a _holder_start failure is caught and surfaced as the
                    # generic "the holder did not start" reason box.run reports, the _holder_start wording kept only as
                    # the cause; a recorded stop that landed while it started wins over it, as it does over the
                    # before-read fault below.
                    why = ask(True)
                    if not why:
                        raise container.RunError("the holder did not start, so the call's cgroup could not be read; its tool was not run") from exc
                if not why and self.holder_before_fault is not None:
                    # As container.Docker._run's before-read fault branch, a recorded stop that landed
                    # while the holder started or its before-read ran wins over the fault (why is asked before the
                    # raise); only a fault with no stop fails closed, the tool not run and the started holder removed in
                    # the finally.
                    why = ask(True)
                    if not why:
                        raise container.RunError(f"{self.holder_before_fault}; its tool was not run")
                if not why:
                    # The holder's start and read take time, so the stop and the window are asked again, before the commit.
                    why = ask(True)
                    if not why:
                        cut = container.capped(run.timeout, deadline, (clock or container._wall)())
                        if cut is None:
                            why, closed = "the engagement window ended before the tool started", True
                        else:
                            window_cut, run.timeout = window_cut or cut < run.timeout, cut
            if not why and commit is not None:
                # As Docker.run: the call's commit, after the stop check and handed its source address, then the stop
                # asked once more before the tool.
                why = commit(source=self._source(isolation, run, step) if guarded else {"address": None, "reason": container.NO_SOURCE})
                if not why:
                    why = ask(True)
            if not why:
                # As Docker.run: the timeout is cut to what is left once the commit is written, keeping any cut the
                # holder's start (now before the commit) already made.
                cut = container.capped(run.timeout, deadline, (clock or container._wall)())
                if cut is None:
                    why, closed = "the engagement window ended before the tool started", True
                else:
                    window_cut, run.timeout = window_cut or cut < run.timeout, cut
            if not why and (launch is not None or proxy is not None or relay is not None):
                # As Docker.run: the broker, or the egress proxy, starts last before the tool, takes its key and says it
                # is ready, or raises with no tool started; then the stop is asked and the timeout cut again.
                if launch is not None:
                    run.broker_spec, run.broker_key, run.broker_image = launch.spec, bytes(launch.credential.key), launch.image
                    launch.credential.zero()
                    with self._lock:
                        self.events.append(("start", f"{run.name}-broker"))
                    if self.broker_fails is not None:
                        raise kbroker.BrokerError(self.broker_fails)
                    broker_up = True
                elif proxy is not None:
                    run.egress_spec, run.egress_key, run.egress_image = proxy.spec, bytes(proxy.issued.leaf.key), proxy.image
                    with self._lock:
                        self.events.append(("start", f"{run.name}-egress"))
                    if self.on_egress_start is not None:
                        self.on_egress_start(proxy)
                    proxy.issued.leaf.zero()
                    if self.egress_fails is not None:
                        raise kegress.ProxyError(self.egress_fails, left=self.egress_left)
                    proxy_up = True
                elif relay is not None:
                    relay_tried = True
                    run.relay_spec, run.relay_image = relay.spec, relay.image
                    with self._lock:
                        self.events.append(("start", f"{run.name}-relay"))
                    if self.relay_fails is not None:
                        raise krelay.RelayError(self.relay_fails, left=self.relay_left)
                    relay_up = True
                why = ask(True)
                if not why:
                    cut = container.capped(run.timeout, deadline, (clock or container._wall)())
                    if cut is None:
                        why, closed = "the engagement window ended before the tool started", True
                    else:
                        window_cut, run.timeout = window_cut or cut < run.timeout, cut
            if not why:
                started = time.monotonic()
                try:
                    tool_started = True
                    proc = handed(self._tool(run, credential, pipe), consume, isolation.max_output or container.MAX_OUTPUT)
                finally:
                    if pipe is not None and run.feed is not None:
                        # As daemons.bounded: the feed's end is set once the process has ended and its stdout is read.
                        run.feed.ended.set()
                    if ran:
                        ran()
        except Exception as exc:  # noqa: BLE001 - held until the guard's removal is tried, as Docker.run holds it
            failed = exc
        finally:
            if broker_up:
                # As Docker.run: the broker is closed before its guard is removed, and says what it did.
                with self._lock:
                    self.events.append(("close", f"{run.name}-broker"))
                report = self.broker_report
            if proxy_up:
                # The egress proxy too, in the same place.
                with self._lock:
                    self.events.append(("close", f"{run.name}-egress"))
                proxy_report = self.egress_report
            if relay_up:
                # The relay too.
                with self._lock:
                    self.events.append(("close", f"{run.name}-relay"))
                relay_report = self.relay_report
            # As Docker._discard: the tool's container, its removal not confirmed, is named as left.
            discarded = container.RunError(f"container {run.name} may not have been removed: {self.discard_fails}") if (
                self.discard_fails is not None and run.tool_box is not None) else None
            # As Docker._guard_end: a relay whose start was tried and that is not confirmed gone, or the tool beside it,
            # has this guard alone told to drop all traffic before its removal, and a guard whose drop is not confirmed
            # stands, named as left.
            refused = isinstance(failed, krelay.RelayError) and failed.left is None and relay_report is None
            stopped = relay_report is not None and not relay_report.unstopped and discarded is None
            may_run = relay_tried and not (refused or stopped)
            if relay_up and run.guard_box is not None:
                # As Docker._relay_counts: a relay call's guard is read for its counts while it still stands, and only
                # once the relay and the tool are confirmed gone; one that may still run has its guard dropped at once,
                # which clears the counts, so they are unread. The fake's read is at once and cannot fail: Docker's is a
                # docker exec of up to guard.COUNTS_SECONDS, and an error of it is unread.
                if stopped:
                    with self._lock:
                        self.events.append(("counts", run.guard_box.name))
                relay_guard = self.relay_guard if stopped else container.RELAY_COUNTS_DROPPED
            elif run.guard_box is not None and container.counts_browse(prof) and tool_started:
                # As Docker._guard_counts: a plain browse's guard is read while it still stands, once the browser's
                # container is confirmed gone.
                if discarded is None:
                    with self._lock:
                        self.events.append(("counts", run.guard_box.name))
                browse_guard = self.browse_guard if discarded is None else container.BROWSE_COUNTS_LEFT
            # As Docker._guard_end: the guard is removed in every case, since its removal cuts the
            # road, an interrupt during the drop included; only a removal not confirmed after a drop not
            # confirmed is named with both.
            try:
                if run.guard_box is not None and may_run:
                    with self._lock:
                        self.events.append(("drop", run.guard_box.name))
                    if self.drop_raises is not None:
                        raise self.drop_raises
            finally:
                removed = self._remove(run.guard_box) if run.guard_box is not None else None
            if run.guard_box is not None and may_run and self.drop_fails is not None and removed is not None:
                left = container.RunError(f"the guard {run.guard_box.name} was told to drop all traffic and did not confirm it ({self.drop_fails}), "
                                          f"and its removal was not confirmed ({removed}), so it may stand until its `until`")
            else:
                left = removed
            # OOM-FC: the holder is removed last, after the tool and the guard, as container.Docker._run removes it; a
            # holder that may still stand folds into `left`, so the call is marked unstopped, as for a guard. Its
            # message is _holder_stop's, naming it a holder, not a guard.
            if run.holder_box is not None:
                self.events.append(("remove", run.holder_box.name))
                if self.remove_fails is not None:
                    holder_left = container.RunError(f"holder {run.holder_box.name} may not have been removed: {self.remove_fails}")
                else:
                    run.holder_box.state = "removed"
        left = container.both_left(holder_left, container.relay_left(relay_report, run.name, container.egress_left(
            proxy_report, run.name, container.broker_left(report, run.name, container.both_left(discarded, left)))))
        container.broker_unstarted(failed, left)
        try:
            outcome = container.ended(why, proc, failed, left, round(time.monotonic() - started, 3))
        except container.RunError as exc:
            exc.window_cut = window_cut and isinstance(exc.__cause__, subprocess.TimeoutExpired)
            exc.broker = report
            exc.broker_started = broker_up
            exc.egress, exc.relay, exc.relay_guard, exc.browse_guard = proxy_report, relay_report, relay_guard, browse_guard
            raise
        outcome.closed, outcome.guarded, outcome.broker, outcome.egress = closed, guarded, report, proxy_report
        outcome.relay, outcome.relay_guard, outcome.browse_guard = relay_report, relay_guard, browse_guard
        if proc is not None:
            outcome.memory = self.memory(run, proc.returncode)
            # OOM-FC (M1/L2): the parent's count joins Docker's own record, as container.Docker._run attaches it. A name
            # lookup always reads a clean, fresh parent (counted False). For a tool, the count is derived from the record
            # when the knob is left at DERIVE_COUNT (a kill Docker recorded the hierarchical parent counts too, a clean
            # record reads False), so the fake never reports oom_killed True with counted False; the knob forces the lost
            # (True), unchanged (False) or unreadable (None) count the real backend can give.
            if run.holder_box is not None:
                if run.isolation.mode == container.RESOLVE:
                    counted, count_why = False, None
                elif self.holder_count is DERIVE_COUNT:
                    counted, count_why = outcome.memory.oom_killed is True, None
                else:
                    counted, count_why = self.holder_count, self.holder_count_why
                outcome.memory = replace(outcome.memory, counted=counted, count_why=count_why)
        return outcome

    def kill(self, engagement: str, lane: str | None = None) -> list[str]:
        """Kill the running containers, guards included, whose labels match, as Docker's ps and kill do.

        A real docker kill removes a container built with --rm (a guard, a broker, the egress proxy) and leaves one
        built without it exited: a tool, a holder and a lookup run without --rm and each carries a call id. So a halt
        that kills a live call's tool or holder leaves it exited, for the sweep's lease-aware stopped step to find. A
        placed container with no call id models a guard, broker or egress (--rm) or a legacy one the daemon removed, so it is gone.
        """
        self._answering()
        with self._lock:
            # The lane matches exactly, so an empty lane never widens a kill to the whole engagement.
            found = [b for b in self.boxes if b.state == "running" and b.labels["knight.engagement"] == engagement and (lane is None or b.labels["knight.lane"] == lane)]
            for b in found:
                b.state = "exited" if b.role not in ("guard", "broker", "egress") and b.labels.get("knight.call") else "killed"
            ids = [b.id for b in found]
            self.events.append(("kill", engagement, lane, ids))
        return ids

    def remove_created(self, engagement: str, lane: str | None = None) -> list[str]:
        """Remove the created containers whose labels match, as Docker's ps -a and rm -f do."""
        self._answering()
        with self._lock:
            found = [b for b in self.boxes if b.state == "created" and b.labels["knight.engagement"] == engagement and (lane is None or b.labels["knight.lane"] == lane)]
            ids = [b.id for b in found]
            self.events.append(("remove_created", engagement, lane, ids))
            if found and self.rm_fails is not None:
                raise daemons.UnconfirmedError(f"the Docker daemon {self.daemon.name} at {self.daemon.host} did not remove {', '.join(ids)}: {self.rm_fails}", [], ids)
            for b in found:
                b.state = "removed"
        return ids

    def labelled_stopped(self, engagement: str, lane: str | None = None) -> daemons.Labelled:
        """The exited and dead containers whose labels match, each with its call, as Docker's ps -a with status filters lists them.

        The halt's stopped pass reads each one's call to ask whether that call's lease is free before it removes the
        container (by the call label, kill_call); a held lease means a process holds it now, so the container is left to it.
        """
        self._answering()
        with self._lock:
            return daemons.Labelled({b.id: b.labels.get("knight.call", "") for b in self.boxes if b.state in ("exited", "dead") and b.labels["knight.engagement"] == engagement and (lane is None or b.labels["knight.lane"] == lane)})

    def labelled(self, engagement: str) -> daemons.Labelled:
        """The containers of the engagement still on the daemon, in any state, each with its call, as Docker's ps -a lists them.

        A guard and a broker run with --rm, and Docker.run removes a tool's container once it has read its State, so one
        of those that exited is gone, as a removed one is. A holder a crashed process left behind is not removed: it
        stops itself and is left exited, so docker ps -a lists it until a halt or reconcile removes it.
        """
        self._answering()
        with self._lock:
            return daemons.Labelled({b.id: b.labels.get("knight.call", "") for b in self.boxes if b.state in ("created", "running", "exited", "dead") and b.labels["knight.engagement"] == engagement})

    def kill_call(self, call_id: str, engagement: str | None = None, lane: str | None = None, deadline: float | None = None) -> list[str]:
        """Remove every container of the call still on the daemon, in any state, guards and lookups included, as Docker's ps -a and rm -f do.

        With `engagement` the removal is narrowed to that engagement's label too, and to one lane's with `lane`, as the
        production kill_call narrows it for the halt's lease-aware stopped step. With `deadline` (a time.monotonic) it
        removes nothing once the deadline has passed and raises as the production one does, with nothing confirmed gone.
        """
        self._answering()
        with self._lock:
            found = [b for b in self.boxes if b.state in ("created", "running", "exited", "dead") and b.labels.get("knight.call") == call_id
                     and (engagement is None or b.labels.get("knight.engagement") == engagement) and (lane is None or b.labels.get("knight.lane") == lane)]
            ids = [b.id for b in found]
            if deadline is not None and time.monotonic() >= deadline:
                raise daemons.UnconfirmedError(f"the Docker daemon {self.daemon.name} at {self.daemon.host} did not finish removing the containers of call {call_id} before the sweep's deadline", [], [])
            self.events.append(("kill_call", call_id, ids))
            if found and self.kill_call_fails is not None:
                raise daemons.UnconfirmedError(f"the Docker daemon {self.daemon.name} at {self.daemon.host} still listed {', '.join(ids)} of call {call_id}: {self.kill_call_fails}", [], ids)
            for b in found:
                b.state = "removed"
        return ids

    def drop_guards(self, engagement: str) -> list[str]:
        """Tell every running guard of the engagement to drop all traffic, as guard.drop_all does."""
        self._answering()
        with self._lock:
            found = [b for b in self.boxes if b.state == "running" and b.role == "guard" and b.labels["knight.engagement"] == engagement]
            for b in found:
                b.dropped = True
            ids = [b.id for b in found]
            self.events.append(("drop_guards", engagement, ids))
        return ids

    def place(self, engagement: str, lane: str = "", role: str = "tool", run_id: str = "placed", state: str = "running", call_id: str | None = None) -> Box:
        """A container already on this daemon, running or only created, labelled as Knight labels one, for a test of what a halt finds.

        With `call_id` it carries that call's knight.call, knight.attempt and knight.deadline labels too, as a container
        a dead process left behind would, for a test of what reconcile finds.
        """
        isolation = container.Isolation("knight-egress", run_id, engagement, lane, call_id=call_id, attempt=1 if call_id else None)
        box = self._start(f"knight-{secrets.token_hex(6)}", role, isolation)
        box.state = state
        return box

    def _answering(self) -> None:
        # A daemon that is down answers no ps, so it can kill nothing and drop no guard.
        if self.down is not None:
            raise daemons.DaemonError(f"the Docker daemon {self.daemon.name} at {self.daemon.host} did not answer: {self.down}")

    def _start(self, name: str, role: str, isolation: container.Isolation) -> Box:
        labels = {"knight.run": isolation.run_id, "knight.engagement": isolation.engagement, "knight.lane": isolation.lane}
        if role in ("guard", "holder"):
            # OOM-FC: the holder carries knight.role=holder as the guard carries knight.role=guard (container.HOLDER_ROLE).
            labels["knight.role"] = role
        # A call's container and its guard also carry knight.call, knight.attempt and knight.deadline, as guard.call_labels gives them to Docker's.
        labels.update(dict(item.split("=", 1) for item in guard.call_labels(isolation.call_id, isolation.attempt, isolation.deadline)[1::2]))
        with self._lock:
            box = Box(f"{next(self._ids):012x}", name, role, labels)
            self.boxes.append(box)
            self.events.append(("start", name))
        return box

    def _source(self, isolation: container.Isolation, run: Run, step: Callable[[float], float] | None) -> dict[str, str | None]:
        """What Docker.run hands the commit for a guarded call: the guard's address in the family it opened, or None and why.

        As Docker._source, the read's limit is guard.SOURCE_SECONDS or half of what the call's budget leaves, whichever
        is less, and a budget spent there gives container.SOURCE_SPENT."""
        if step is not None:
            try:
                run.source_limits.append(min(guard.SOURCE_SECONDS, step(math.inf) / 2))
            except kcommit.BudgetSpent:
                return {"address": None, "reason": container.SOURCE_SPENT}
        if self.source_unread is not None:
            return {"address": None, "reason": self.source_unread}
        ip = ipaddress.ip_address(isolation.allowed or "")
        return {"address": SOURCE_ADDRESSES[4 if ip.version == 4 or getattr(ip, "ipv4_mapped", None) else 6], "reason": None}

    def _remove(self, box: Box) -> guard.GuardError | None:
        # As guard.stop raises for a removal it could not confirm; the guard then stands, labelled, for a halt to find.
        with self._lock:
            self.events.append(("remove", box.name))
            if self.remove_fails is not None:
                return guard.GuardError(f"egress guard {box.name} may not have been removed: {self.remove_fails}")
            box.state = "removed"
        return None

    def _piped(self, run: Run, pipe: daemons.Feed) -> None:
        """As Docker.run: a notebook pipe's feed writes the tool's standard input from the container's start, and the
        tool is answered once the token and its note frame have arrived, so the note is taken when the tool starts,
        never after it ends. Any other pipe's feed is left unrun."""
        owner = getattr(pipe, "__self__", None)
        if owner is None or not callable(getattr(owner, "consume", None)) or not getattr(owner, "notebook", False):
            return
        piped = run.feed = Stdin(b"", feed=pipe)
        head = modelshim.HEADER.size
        ends = head + modelshim.TOKEN_BYTES
        if piped.arrived(ends + head, 5):
            ends += head + modelshim.HEADER.unpack(bytes(piped.got[ends:ends + head]))[3]
        if not piped.arrived(ends, 5):
            pytest.fail(f"the model pipe's feed of {run.name} did not write its token and its note frame")

    def _tool(self, run: Run, credential: kbroker.Credential | None = None, pipe: daemons.Feed | None = None) -> subprocess.CompletedProcess[bytes]:
        run.tool_box = self._start(run.name, "resolve" if run.resolving else "tool", run.isolation)
        if credential is not None:
            # As Docker.run: once the container starts, the harness's own feed writes the key's frame on the tool's
            # standard input through daemons' writer, and the tool reads it to the end the writer closes it at.
            run.key_stdin = _read_fed(container.key_feed(credential))
        if pipe is not None:
            self._piped(run, pipe)
        left_running = False
        stdin = None
        if container.wrapped(run.prof, run.isolation):
            # As Docker.run: the header is built from the timeout as cut, and the feed runs while the container does.
            run.header = container.control_header(run.prof, run.argv, run.timeout, keep=run.isolation.max_output or container.MAX_OUTPUT, inputs=run.inputs)
            sent = wire.input_frames([(member, data) for member, _, data in run.inputs]) if run.inputs else b""
            lost = self.heartbeat_lost(run)
            stdin = Stdin(run.header, upto=len(run.header) if lost else None, inputs=sent)
            run.feed = stdin
        try:
            if stdin is not None and stdin.upto is not None:
                stdin.heard()
                with self._lock:
                    self.events.append(("heartbeat_lost", run.name))
                ((member, cap),) = header_caps(run.header, run.prof.output_manifest or {}).items()
                return subprocess.CompletedProcess(run.argv, 137, withheld(member, cap, 137, "heartbeat"), b"knight-wrapper: the tool's output is not sent: heartbeat\n")
            if stdin is not None and run.inputs:
                # As the wrapper: the input frames are read whole and each held to its pin before the tool starts.
                ends = len(run.header) + len(sent)
                if not stdin.arrived(ends, 5):
                    pytest.fail(f"the input frames of {run.name} did not arrive after its control header")
                verified = wrapper_inputs(run.header, bytes(stdin.got[len(run.header):ends]))
                if isinstance(verified, str):
                    return subprocess.CompletedProcess(run.argv, wire.INPUT_REFUSED, b"", f"knight-wrapper: input refused: {verified}\n".encode())
                run.handed = verified
            if self.on_tool:
                self.on_tool(run)
            if run.tool_box.state in ("killed", "exited"):
                # A halt or a lane stop reached this call while its tool ran: the sweep's kill left the tool container
                # exited (no --rm), as a real docker kill does, so the tool exits 137 as one Docker killed does.
                return subprocess.CompletedProcess(run.argv, 137, b"", b"")
            if self.hang(run):
                timeout = subprocess.TimeoutExpired(run.argv, run.timeout)
                with self._lock:
                    self.events.append(("kill_name", run.name))
                    if self.kill_fails is None:
                        run.tool_box.state = "killed"
                if self.kill_fails is not None:
                    left_running = True
                    raise container.UnstoppedError(
                        f"tool did not finish in {run.timeout} seconds and Knight could not confirm its kill: {self.kill_fails}; its container {run.name} may still run"
                    ) from timeout
                raise container.RunError(f"tool did not finish in {run.timeout} seconds and was killed") from timeout
            return self._lookup(run) if run.resolving else self._answer(run)
        finally:
            if stdin is not None:
                run.stdin = stdin.close()
            with self._lock:
                # Docker.run reads the tool container's State and then removes it (docker rm -f, container.Docker._discard),
                # whether the tool finished or a halt or lane stop killed it mid-run, so once run.execute returns the daemon
                # no longer lists it (`labelled`). This is the live call's own cleanup the sweep's held-lease skip leaves to
                # it. A kill the daemon did not confirm (`left_running`) is one case the container may run on, for a
                # halt to find.
                # A removal the daemon did not confirm (`discard_fails`) leaves the container too.
                if not left_running and self.discard_fails is None and run.tool_box.state in ("running", "exited", "killed"):
                    run.tool_box.state = "removed"

    def _lookup(self, run: Run) -> subprocess.CompletedProcess[bytes]:
        # nmap's list scan prints the address a name resolves to, and nothing for a name that does not resolve.
        address = self.names.get(run.argv[-1].lower().rstrip("."), self.default_address)
        out = f'<address addr="{address}" addrtype="{"ipv6" if ":" in address else "ipv4"}"/>'.encode() if address else b""
        return subprocess.CompletedProcess(run.argv, 0, out, b"")

    def _answer(self, run: Run) -> subprocess.CompletedProcess[bytes]:
        answer = self.answers.get(run.profile_id)
        if answer is None:
            pytest.fail(f"the fake backend has no answer for a {run.profile_id} run: {run.argv!r}")
        reply = answer(run)
        code, out, err = (0, reply, b"") if isinstance(reply, bytes) else reply
        if run.header is not None:
            # The wrapper is the container's first process: it frames what the tool wrote, and the cap below reads frames.
            code, out = wrapper_output(header_caps(run.header, run.prof.output_manifest or {}), code, out, err)
        # As Docker.run's bounded reader: at most the spec's output cap and one byte are kept, and a tool that writes
        # more is killed by name.
        keep = (run.isolation.max_output or container.MAX_OUTPUT) + 1
        if len(out) > keep:
            with self._lock:
                self.events.append(("kill_name", run.name))
            out = out[:keep]
        return subprocess.CompletedProcess(run.argv, code, out, err)


def install(monkeypatch: pytest.MonkeyPatch, fake: FakeBackend, *more: FakeBackend) -> FakeBackend:
    """Put `fake` behind container.backend for this test, and leave no way to a real daemon around it.

    `fake` answers for a call's own backend and for its daemon's socket; each of `more` answers for its own
    socket, so a halt that sweeps several daemons reaches each. A socket no fake stands for answers as a daemon
    that is down.

    The test's Knight home then holds a manifest row for every third-party tool, holding the id `fake` gives its
    image (`installed`), as after knight tools install; a test of a tool not installed removes rows (`uninstalled`).
    """
    installed()
    by_host = {f.daemon.host: f for f in (fake, *more)}

    def backend(daemon: daemons.Daemon | None = None) -> FakeBackend:
        if daemon is None:
            return fake
        return by_host.get(daemon.host) or FakeBackend(daemon=daemon, down=f"Cannot connect to the Docker daemon at {daemon.host}. Is the docker daemon running?")

    monkeypatch.setattr(container, "backend", backend)
    # Anything that still looks for the docker binary finds none, so it fails instead of reaching a daemon.
    monkeypatch.setattr(shutil, "which", lambda cmd, *args, **kwargs: None if cmd == "docker" else REAL_WHICH(cmd, *args, **kwargs))
    return fake
