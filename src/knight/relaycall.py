"""Knight's side of the recording relay (sandbox/proxy/relay.py): the relay's container beside a browser map call's tool, and
what the relay says.

The relay is the one door out of a browser map call. It runs in its own container in the network of the call's guard,
as its own user (UID), and the guard opens the call's one address and port to that user alone; the browser, another
user in the same network, reaches loopback alone, where only the relay listens (PORT). The relay dials the address it
is given, takes requests for the one origin it is named for, refuses in read-only mode every request that carries a
cookie, an Authorization header, a body, an upgrade or one of the call's fixed markers, and keeps a capture of what it
did that holds hashes and lengths, never bodies.

It runs read-only unless its command line names the other mode, and this module names it for one call alone: a
signed-in workflow map, whose Spec names the scope's sign-in path. That relay runs with
--pass-credentials, --workflow and --signin-path and no marker, and its first standard input frame is the call's key
(Launch.key), written once and zeroed before the relay is awaited; with it every digest its capture keeps is keyed. It says on its
standard output, in the egress proxy's frames (a four byte length, a kind byte and the body; egress.py): first a ready
event that names its mode and how many markers it took, which this module holds to its own launch, killing a relay that
names any other; then a refusal event for each request it refused, naming its word and its shape, the first rule broken;
and, once its standard input closes, its capture in C frames and a done event with its counts. The run loop seals the
capture as the call's evidence, named by its hash (run.relay_facts), and nothing parses it: it holds strings the
pages chose. Standard error is read and
dropped, and the container keeps no Docker log. The relay's own side of these frames is sandbox/proxy/relay.py, which
tests/test_proxy.py holds to this module's reader by running the relay under it.

The container carries the call's labels and `knight.role=relay`, so a halt or a sweep by engagement or by call finds it
beside the tool and the guard, as it finds the egress proxy's.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, NamedTuple

from knight import daemons, guard, profile

UID = "65531:65531"  # the user sandbox/proxy/Dockerfile names: not egress's 65532, the broker's 65533 or a tool image's 65534
# The relay's build folder, which knight tools install builds from its consented lock (supply.IN_HOUSE).
FOLDER = "proxy"
PORT = 3128  # sandbox/proxy/relay.py DEFAULT_LISTEN_PORT: the one port the relay listens on, on 127.0.0.1
MEMORY = "128m"  # also its --memory-swap, so none of its memory reaches swap
PIDS = "64"  # the relay runs a thread for each of the browser's connections to it, and a thread it cannot start fails it
TMP = "/tmp:rw,noexec,nosuid,size=1m"
READY_SECONDS = 15.0
CLOSE_SECONDS = 10.0
KILL_SECONDS = 10  # container.KILL_SECONDS: how long one docker kill may take
CHUNK = 64 * 1024  # the most bytes of capture in one C frame
EVENT_MAX = 256  # the most bytes of one event
READ_CHUNK = 64 * 1024
MAX_MARKERS = 4  # containers/browser/apimap.py's fixed markers
MAX_REQUESTS = 4096  # the bound on the refusal events the harness reads, refused connections counted too: sandbox/proxy/relay.py's cap
# The request cap the harness hands a browser map's relay (--max-requests): the
# mapper's own cap, containers/browser/browse.py MAX_REQUESTS, which tests hold equal, and room for the refusals the relay counts
# beside them (a request the mapper never saw, a connection that was not HTTP), so a page cannot make its relay take
# eight times what the mapper lets through.
MAP_REQUESTS = 512
MAP_REFUSAL_ROOM = 64
MAP_MAX_REQUESTS = MAP_REQUESTS + MAP_REFUSAL_ROOM


def _token_part(value: dict[str, Any] | str) -> str:
    """One part of containers/browser/apimap.py's fake token, built as it builds one, so no file holds a token literal."""
    raw = value.encode("utf-8") if isinstance(value, str) else json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


_TOKEN_PARTS = (_token_part({"alg": "none", "typ": "JWT"}), _token_part({"sub": "knight-api-map", "role": "user", "exp": 4102444800}),
                _token_part("knight-api-map-unsigned"))
# What the browser map plants in every page and its relay refuses on sight (containers/browser/apimap.py's markers): the whole fake
# token and each of its three parts. run.API_MAP_MARKERS is this.
API_MAP_MARKERS = (".".join(_TOKEN_PARTS), *_TOKEN_PARTS)


# What the exec hash says of a disguised crawl's marker (map_bound): the hash is made before the marker is drawn, so it
# holds these words and never a value. MARKER_DRAWN is the shape run.call_markers draws.
DRAWN_MARKER = "one marker drawn at random for the call"
MARKER_DRAWN = re.compile(r"[0-9a-f]{32}")
# And of a signed-in workflow map's relay, which passes the account's session and refuses no marker.
NO_MARKER = "no marker, since the relay passes the account's session"


def request_cap(prof: profile.Profile) -> int:
    """The request cap the harness hands the relay of a call to `prof` (--max-requests): MAP_MAX_REQUESTS, whose room beside
    the browser's own cap holds a signed-in workflow map's sign-in, its check and the read after it too, and twice that
    for the variant, whose one relay carries two runs of a browser that is held to the browser's cap in each."""
    return MAP_MAX_REQUESTS * (2 if prof.data.get("id") == profile.VARIANT_PROFILE else 1)


def call_cap(prof: profile.Profile) -> int:
    """The bytes all replies of a call to `prof` may bring back, which the harness hands its relay (--call-max): CALL_MAX, and
    twice that for the variant, as its request cap is (request_cap)."""
    return CALL_MOST if prof.data.get("id") == profile.VARIANT_PROFILE else CALL_MAX


def map_bound(prof: profile.Profile) -> dict[str, Any]:
    """What the exec hash binds of the relay a call to `prof` runs behind (profile.behind_relay), beside the relay's image
    (binding's `relay`): its mode, the request cap the harness hands it, its own caps on
    the capture, its events and the bytes a reply and a call bring back, and what it refuses on sight, so an approval covers the relay as it runs and a change to
    any of them moves the call's hash. container.check_relay holds a launch to the same words (launch_refusal). A browser
    map's fixed markers are bound by their SHA-256, one per line; a disguised crawl's one marker is drawn for each call,
    so the hash says so in words, and never the browser map's four, which its relay does not hold. A
    signed-in workflow map and its variant bind the workflow mode, their own cap and that no marker is held, so no
    approval of one reads as a read-only relay's."""
    bound: dict[str, Any] = {"mode": MODE, "max_requests": request_cap(prof), "capture_max": CAPTURE_MAX, "event_max": EVENT_MAX,
                             "reply_max": REPLY_MAX, "call_max": call_cap(prof)}
    if profile.workflow_mode(prof):
        return {**bound, "mode": WORKFLOW_MODE, "markers": NO_MARKER}
    if prof.data.get("parser") in profile.DISGUISED_PARSERS:
        return {**bound, "markers": DRAWN_MARKER}
    return {**bound, "markers_sha256": hashlib.sha256("\n".join(API_MAP_MARKERS).encode("ascii")).hexdigest()}
CAPTURE_MAX = 4 * 1024 * 1024  # the most bytes of capture the harness keeps
# The most bytes one reply, and all replies of one call, may bring back: the relay's own caps, bound by the exec hash
# (map_bound). It cuts or refuses what is past them with the word reply_over_max.
REPLY_MAX = 32 * 1024 * 1024
CALL_MAX = 256 * 1024 * 1024
# The most a call may be given: twice CALL_MAX, for the variant, whose one relay carries two runs (call_cap).
CALL_MOST = 2 * CALL_MAX
# sandbox/proxy/relay.py NAME_RE and MARKER_RE; tests/test_relaycall.py holds them equal to the relay's own.
NAME = re.compile(r"(?=.{1,253}\Z)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*")
MARKER = re.compile(r"[A-Za-z0-9._~-]{8,512}")
MODE = "read_only"
# The workflow mode's ready event names this mode (sandbox/proxy/relay.py MODES), and no marker.
WORKFLOW_MODE = "pass_credentials"
KEY_BYTES = 32  # sandbox/proxy/relay.py KEY_BYTES, containers/browser-signin/workflow.py KEY_BYTES: the call's key
# sandbox/proxy/relay.py SIGNIN_PATH and SIGNIN_PATH_MAX; tests/test_relaycall.py holds them equal to the relay's own.
SIGNIN_PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
SIGNIN_PATH_MAX = 256
# Each word the relay refuses a request with: sandbox/proxy/relay.py's Refused words, held equal by tests/test_relaycall.py.
REFUSALS = ("authority_refused", "browser_framing_ambiguous", "connect_in_tunnel", "not_http", "read_only_refused",
            "reply_over_max", "request_refused", "target_framing_ambiguous", "tunnel_refused", "upgrade_refused", "upstream_failed")
# Each refusal names its shape too, the first rule the request or the reply broke. A read-only refusal is counted by its
# shape, one of sandbox/proxy/relay.py's read_only rules (held equal the same way); any other refusal's shape is one of the
# relay's own words, or one it takes from h11's errors, read as a word and dropped.
READ_ONLY_SHAPES = ("method", "upgrade", "body", "cookie", "authorization", "marker")
# So is reply_over_max, the relay's own cap on bytes: a reply that said it was too long, one cut at the cap on a reply
# or on the call, and a request never sent since the call was full, where no reply was cut and the target was not asked.
OVER_MAX = "reply_over_max"
UNSENT = "unsent"
OVER_SHAPES = ("length", "reply", "call", UNSENT)
SHAPED = {"read_only_refused": READ_ONLY_SHAPES, OVER_MAX: OVER_SHAPES}
SHAPE = re.compile(r"[a-z0-9_]{1,64}")
# What the relay may end with in place of done: one said before its ready event ends the start, and one
# said after it leaves the report not complete, which fails the call (run.RELAY_INCOMPLETE).
ERRORS = ("call_failed", "request_cap", "capture_cap", "thread_refused")
# sandbox/proxy/relay.py COUNTS: what its done event counts.
COUNTS = ("upstream_connections", "bytes_to_target", "bytes_from_target", "requests_forwarded", "requests_refused",
          "tunnels", "tunnels_refused", "socket_channels")


class Over(NamedTuple):
    """What a relay did at Knight's own cap on bytes: the replies it cut or refused, and the requests it never sent."""

    cut: int
    unsent: int


def over(refused: object) -> Over:
    """Over from a relay's `refused` table (Report.refused, or a record's, whose words and numbers are read and never
    believed): 0 and 0 for a table that holds none, or that is none."""
    table = refused if isinstance(refused, dict) else {}
    held = {shape: table.get(f"{OVER_MAX}:{shape}") for shape in OVER_SHAPES}
    counts = {shape: n if type(n) is int and n > 0 else 0 for shape, n in held.items()}
    return Over(sum(n for shape, n in counts.items() if shape != UNSENT), counts[UNSENT])


class RelayError(Exception):
    """A relay that was not started, or not ready, so no tool starts beside it. `left` says why its container may still
    run, when the daemon did not confirm its kill."""

    def __init__(self, message: str, left: str | None = None) -> None:
        super().__init__(message)
        self.left = left


def _whole(value: object, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _address(text: object) -> bool:
    """An address the relay may dial: written as Python writes it, and no loopback, unspecified, multicast or
    IPv4-mapped one, as egress.Spec holds the egress proxy's. sandbox/proxy/relay.py itself takes any address literal."""
    if not isinstance(text, str):
        return False
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    mapped = isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
    return str(ip) == text and not (mapped or ip.is_loopback or ip.is_unspecified or ip.is_multicast)


@dataclass(frozen=True)
class Spec:
    """What one call's relay serves and dials, as the gate approved it: the address and port it dials, the one name its
    requests must be for, and the call's fixed markers, which it refuses on sight. Held at its make to the rules the
    relay holds its arguments to, and stricter on the address; its scheme is http alone, since the relay ends no TLS.

    A Spec that names `signin_path` is a signed-in workflow map's: its relay runs in the workflow
    mode, takes no marker (the relay refuses one with --pass-credentials) and keys its capture with the call's key."""

    address: str
    port: int
    name: str
    markers: tuple[str, ...]
    scheme: str = "http"
    max_requests: int = MAX_REQUESTS
    signin_path: str | None = None
    call_max: int = CALL_MAX

    @property
    def workflow(self) -> bool:
        return self.signin_path is not None

    @property
    def mode(self) -> str:
        """The mode the relay's ready event must name for this spec."""
        return WORKFLOW_MODE if self.workflow else MODE

    def __post_init__(self) -> None:
        why = self._refusal()
        if why is not None:
            raise RelayError(f"the relay's spec is refused: {why}")

    def _refusal(self) -> str | None:
        if not _address(self.address):
            return "its address is not one the relay dials"
        if not _whole(self.port, 1, 65535):
            return "its port is not a whole number from 1 to 65535"
        if not isinstance(self.name, str) or not NAME.fullmatch(self.name):
            return "its name is not a lower case host name"
        if self.scheme != "http":
            return "its scheme is not http: the relay ends no TLS"
        if not _whole(self.max_requests, 1, MAX_REQUESTS):
            return f"its request cap is not a whole number from 1 to {MAX_REQUESTS}"
        if not _whole(self.call_max, 1, CALL_MOST):
            return f"its cap on bytes is not a whole number from 1 to {CALL_MOST}"
        markers = self.markers
        if self.signin_path is not None:
            path = self.signin_path
            if not isinstance(path, str) or len(path) > SIGNIN_PATH_MAX or not SIGNIN_PATH.fullmatch(path):
                return "its sign-in path is not the scope's: one / and then letters, digits and . _ ~ -"
            if markers != ():
                return "a workflow relay passes credentials and takes no marker"
            return None
        if not isinstance(markers, tuple) or not 1 <= len(markers) <= MAX_MARKERS:
            return f"it names no markers, or more than {MAX_MARKERS}"
        if not all(isinstance(m, str) and MARKER.fullmatch(m) for m in markers) or len(set(markers)) != len(markers):
            return "a marker is not 8 to 512 of letters, digits and . _ ~ -, or one repeats"
        return None


@dataclass(frozen=True, eq=False)
class Launch:
    """What a caller hands container.Docker.run to have the call's relay started beside its tool: its spec and its image,
    and for a workflow spec the call's key, KEY_BYTES in a bytearray start() writes as the relay's one frame and zeroes.
    The key is left out of the repr, and a Launch is never compared, so no key is read but by start()."""

    spec: Spec
    image: str
    key: bytearray | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if isinstance(self.spec, Spec) and self.spec.workflow != (self.key is not None):
            raise RelayError("a workflow relay's launch holds the call's key, and no other launch holds one")
        if self.key is not None and (not isinstance(self.key, bytearray) or len(self.key) != KEY_BYTES):
            raise RelayError(f"a workflow relay's key is {KEY_BYTES} bytes in a bytearray Knight can zero")


def launch_refusal(prof: profile.Profile, spec: Spec) -> str | None:
    """Why `spec` is not the relay the exec hash of a call to `prof` binds (map_bound), or None: its mode, its request cap,
    and its markers, a browser map's four by their hash, a disguised crawl's one by its shape and a signed-in workflow
    map's none."""
    bound = map_bound(prof)
    if bound.get("markers") == NO_MARKER:
        held = spec.markers == ()
    elif "markers" in bound:
        held = len(spec.markers) == 1 and bool(MARKER_DRAWN.fullmatch(spec.markers[0]))
    else:
        held = hashlib.sha256("\n".join(spec.markers).encode("ascii", "replace")).hexdigest() == bound["markers_sha256"]
    if held and spec.mode == bound["mode"] and spec.max_requests == bound["max_requests"] and spec.call_max == bound["call_max"]:
        return None
    return "the relay's mode, request cap, cap on bytes or markers are not the ones the call's exec hash binds (relaycall.map_bound)"


@dataclass(frozen=True)
class Report:
    """What a call's relay said it did. `complete` is True only when it said done and nothing else went wrong;
    `unstopped` when it was killed and the daemon did not confirm the kill; `garbled` when it said something the relay
    never writes; `error` the relay's fixed word when it ended with one. `refused` counts its refusals by word, a
    read-only refusal and a cut at the cap on bytes by word and shape (`read_only_refused:cookie`, SHAPED); `counts` holds its done event's counts, empty
    unless complete. `capture` holds its capture's bytes as they came, for the call's sealed evidence, empty for a
    garbled report, and is left out of the repr. `workflow` is whether it ran in the workflow mode, passing credentials and
    taking no marker, as its launch named it (Spec.workflow)."""

    refused: dict[str, int]
    complete: bool
    unstopped: bool
    garbled: bool = False
    error: str | None = None
    counts: dict[str, int] = field(default_factory=dict)
    capture: bytes = field(default=b"", repr=False)
    workflow: bool = False


def relay_args(spec: Spec) -> list[str]:
    """The words after the image, as sandbox/proxy/relay.py takes them since W1b: each option once, each value its own word,
    each marker after its own --marker. No word names a mode, so the relay runs read-only, its default, but for a
    workflow spec, whose words name --pass-credentials, --workflow and its sign-in path, and no marker."""
    words = ["--listen-port", str(PORT), "--address", spec.address, "--port", str(spec.port), "--name", spec.name,
             "--scheme", spec.scheme, "--max-requests", str(spec.max_requests), "--call-max", str(spec.call_max)]
    if spec.signin_path is not None:
        return [*words, "--pass-credentials", "--workflow", "--signin-path", spec.signin_path]
    for marker in spec.markers:
        words += ["--marker", marker]
    return words


def argv(
    spec: Spec,
    *,
    daemon: daemons.Daemon,
    name: str,
    image: str,
    guard_name: str,
    run_id: str,
    engagement: str,
    lane: str,
    call_id: str | None,
    attempt: int | None,
    deadline: datetime | None,
) -> list[str]:
    """The docker command line of the relay of the call whose tool container is `name`, in the network of `guard_name`.

    The egress proxy's flags (egress.argv) with the relay's own user: every hardening flag the tool gets but its seccomp
    file (the relay runs under Docker's default profile, where the browser runs under its own; a file of the relay's
    own could come with W1a's image), small limits, no core dump, no swap beyond its memory, no Docker log, `-i` and no
    `-d`, no port published and nothing mounted.
    The labels are the tool's with `knight.role=relay`.
    """
    return daemon.argv(
        "run", "-i", "--rm", "--log-driver", "none", "--name", f"{name}-relay",
        "--label", f"knight.run={run_id}",
        "--label", f"knight.engagement={engagement}",
        "--label", "knight.role=relay",
        "--label", f"knight.lane={lane}",
        *guard.call_labels(call_id, attempt, deadline),
        "--network", f"container:{guard_name}",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
        "--tmpfs", TMP,
        "--user", UID,
        "--memory", MEMORY,
        "--memory-swap", MEMORY,
        "--pids-limit", PIDS,
        "--cpus", "1",
        "--ulimit", "core=0",
        image,
        *relay_args(spec),
    )


def _kill(daemon: daemons.Daemon, name: str) -> str | None:
    """Kill the relay container `name`: None once the daemon confirms it does not run, else why Knight cannot say so.
    As egress._kill: bounded, and its reply never read. A kill that fails is checked with docker ps for the name, the
    name escaped whole, as a running container and as one created and not yet started, which docker run starts a moment
    later."""
    try:
        code = subprocess.run(daemon.argv("kill", name), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=KILL_SECONDS, check=False, env=daemon.env()).returncode
        why = None if code == 0 else f"docker kill exited with {code}"
    except subprocess.TimeoutExpired:
        why = f"docker kill did not finish in {KILL_SECONDS} seconds"
    except (OSError, daemons.DaemonError) as exc:
        # Fixed words: `left` reaches the audit chain, and a daemon's error can hold a line of its own.
        why = f"docker kill could not run ({type(exc).__name__})"
    if why is None:
        return None
    named = f"name=^/?{re.escape(name)}$"
    try:
        listed = daemons.running(daemon, "--filter", named)
        made = daemons.created(daemon, "--filter", named)
    except daemons.DaemonError:
        return f"{why}, and docker ps could not say whether it still runs"
    if listed or listed.more:
        return f"{why}, and docker ps still lists it"
    return f"{why}, and docker ps lists it created, about to start" if made or made.more else None


_NOT_KILLED = object()


def _event(body: bytes) -> dict[str, Any] | None:
    """One E frame's event, when it is a JSON object written as the relay writes one, compact and in ASCII."""
    try:
        said = json.loads(body.decode("ascii"))
    except ValueError:
        return None
    if not isinstance(said, dict) or json.dumps(said, separators=(",", ":")).encode("ascii") != body:
        return None
    return said


class Handle:
    """One running relay: its docker command line, the threads that read its output, and what it said."""

    def __init__(self, proc: subprocess.Popen[bytes], name: str, daemon: daemons.Daemon, spec: Spec) -> None:
        self._proc = proc
        self.name = name
        self._daemon = daemon
        self._spec = spec
        self._lock = threading.Lock()
        self._settled = threading.Event()
        # Set by _finish once its joins are done: each reader then stops within one slice and closes its own pipe.
        self._stop = threading.Event()
        self._ready = self._done = self._garbled = self._eof = False
        self._error: str | None = None
        self._refused: Counter[str] = Counter()
        self._requests = 0
        self._capture = bytearray()
        self._counts: dict[str, int] = {}
        self._killed: object = _NOT_KILLED
        self._report: Report | None = None
        self._out = threading.Thread(target=self._read_out, name="knight-relay-out", daemon=True)
        self._err = threading.Thread(target=self._drop_err, name="knight-relay-err", daemon=True)

    def __repr__(self) -> str:
        return f"Handle({self.name})"

    def _begin(self) -> None:
        try:
            self._out.start()
            self._err.start()
        except RuntimeError as exc:
            # The host gave no thread: a reader that started is told to stop and closes its own pipe, and the process
            # and its container are killed before the error goes up, its kill's answer kept.
            self._stop.set()
            for reader, pipe in ((self._out, self._proc.stdout), (self._err, self._proc.stderr)):
                if reader.ident is None and pipe is not None:
                    pipe.close()
            self._proc.kill()
            left = self._kill_once()
            raise RelayError(f"the relay {self.name} could not start a reader thread ({exc}), so it was killed{_still(left, self.name)}", left=left) from exc

    @property
    def ready(self) -> bool:
        """Whether the relay said it was ready, in read-only mode with the call's markers, and has said nothing since
        that ended it or that it never writes."""
        with self._lock:
            return self._ready and not self._garbled and not self._eof and self._error is None

    def _read_out(self) -> None:
        assert self._proc.stdout is not None
        pipe = daemons.OwnedPipe(self._proc.stdout, self._stop)
        partial = bytearray()
        try:
            while chunk := pipe.read(READ_CHUNK):
                if self._garbled:
                    continue  # read to the end and dropped, so the docker command line never blocks on its output
                partial += chunk
                while not self._garbled and len(partial) >= 4:
                    length = int.from_bytes(partial[:4], "big")
                    if not 1 <= length <= 1 + CHUNK:
                        self._garble()
                        break
                    if len(partial) < 4 + length:
                        break
                    frame = bytes(partial[: 4 + length])
                    del partial[: 4 + length]
                    self._take(frame[4:5], frame[5:])
                if self._garbled:
                    partial.clear()
        except OSError:
            pass
        finally:
            pipe.close()
            if partial and not self._garbled:
                self._garble()  # a frame cut short by the end of the output is no frame the relay writes
            with self._lock:
                self._eof = True
            self._settled.set()

    def _take(self, kind: bytes, body: bytes) -> None:
        """Count one frame, or mark the report garbled when it is no frame the relay writes at this point."""
        try:
            with self._lock:
                ok = self._count(kind, body)
        except Exception:  # noqa: BLE001 - a frame the reader cannot even judge is one the relay never writes
            ok = False
        if not ok:
            self._garble()
        elif self._ready or self._error is not None:
            self._settled.set()

    def _count(self, kind: bytes, body: bytes) -> bool:
        if self._done or self._error is not None:
            return False
        if kind == b"C":
            # The capture comes after ready and before done, whole, under its cap.
            if not self._ready or not body or len(self._capture) + len(body) > CAPTURE_MAX:
                return False
            self._capture += body
            return True
        if kind != b"E" or len(body) > EVENT_MAX:
            return False
        said = _event(body)
        if said is None:
            return False
        keys = list(said)
        if keys == ["error"] and said["error"] in ERRORS:
            self._error = said["error"]
            return True
        if not self._ready:
            # The first event is ready, and it names the mode and the markers of this module's own launch: a relay that
            # names any other runs as no call asked, and is killed before the tool starts.
            # The ready event names the relay's request cap too, held to the spec's: the exec hash
            # binds the cap, so the relay that runs takes the bound one; and its cap on the call's bytes the same way.
            if keys == ["ready", "mode", "markers", "max_requests", "call_max"] and said["ready"] is True and said["mode"] == self._spec.mode \
                    and _whole(said["markers"], len(self._spec.markers), len(self._spec.markers)) \
                    and _whole(said["max_requests"], self._spec.max_requests, self._spec.max_requests) \
                    and _whole(said["call_max"], self._spec.call_max, self._spec.call_max):
                self._ready = True
                return True
            return False
        if keys == ["refused", "shape"]:
            # Each value as the relay writes it, a word, before it is looked up: a list or an object is no word.
            word, shape = said["refused"], said["shape"]
            if not isinstance(word, str) or word not in REFUSALS or not isinstance(shape, str) or not SHAPE.fullmatch(shape):
                return False
            if (word in SHAPED and shape not in SHAPED[word]) or self._requests >= MAX_REQUESTS or self._capture:
                return False
            self._requests += 1
            self._refused[f"{word}:{shape}" if word in SHAPED else word] += 1
            return True
        if keys == ["done", "capture_bytes", *COUNTS] and said["done"] is True:
            # The relay hands on its capture, an HTTP Archive (HAR) document and never empty, before it says done, so a done after no
            # capture is a frame it never writes, even one whose capture_bytes says 0: no capture is never whole, and
            # the call fails as its relay not done whole.
            if not self._capture or not _whole(said["capture_bytes"], len(self._capture), len(self._capture)):
                return False
            if not all(_whole(said[k], 0, 2**62) for k in COUNTS):
                return False
            self._done = True
            self._counts = {k: said[k] for k in COUNTS}
            return True
        return False

    def _garble(self) -> None:
        """The relay said something it never writes: kill it by name and mark its report."""
        with self._lock:
            self._garbled = True
        self._settled.set()
        self._kill_once()
        self._proc.kill()

    def _drop_err(self) -> None:
        """Read standard error to its end and keep none of it: a traceback there can carry a page's bytes."""
        assert self._proc.stderr is not None
        pipe = daemons.OwnedPipe(self._proc.stderr, self._stop)
        try:
            while pipe.read(READ_CHUNK):
                pass
        except OSError:
            pass
        finally:
            pipe.close()

    def _kill_once(self) -> str | None:
        """Kill the relay by name once, and give the same answer to every later ask."""
        with self._lock:
            if self._killed is not _NOT_KILLED:
                return self._killed  # type: ignore[return-value]
        left = _kill(self._daemon, self.name)
        with self._lock:
            if self._killed is _NOT_KILLED:
                self._killed = left
            return self._killed  # type: ignore[return-value]

    def _finish(self, seconds: float) -> str | None:
        """Close standard input, which stops the relay, give it `seconds` to say done and end, kill it by name when it
        does not, and end the docker command line and both reader threads. Returns why the relay may still run, or None.

        A relay is taken as gone without a kill only when it said done or an error, its output ended and its docker
        command line exited 0 in time: a command line that ended any other way may have
        lost the daemon while the container lives, so the kill by name and its check decide."""
        end = time.monotonic() + seconds
        stdin = self._proc.stdin
        try:
            if stdin is not None:
                stdin.close()
        except OSError:
            pass
        self._out.join(max(0.0, end - time.monotonic()))
        with self._lock:
            said = (self._done or self._error is not None) and self._eof and not self._garbled
        try:
            exited = self._proc.wait(max(0.0, end - time.monotonic())) if said else None
        except subprocess.TimeoutExpired:
            exited = None
        left = None if exited == 0 and self._killed is _NOT_KILLED else self._kill_once()
        try:
            self._proc.wait(max(0.0, end - time.monotonic()))
        except subprocess.TimeoutExpired:
            self._proc.kill()
            try:
                self._proc.wait(KILL_SECONDS)
            except subprocess.TimeoutExpired:
                pass
        self._out.join(KILL_SECONDS)
        self._err.join(KILL_SECONDS)
        # A reader still on its pipe is told to stop and closes its own pipe within one slice.
        self._stop.set()
        self._out.join(2 * daemons.READ_SLICE_SECONDS)
        self._err.join(2 * daemons.READ_SLICE_SECONDS)
        return left

    def close(self, seconds: float = CLOSE_SECONDS) -> Report:
        """Stop the call's relay and return what it said it did: the same report however often it is asked."""
        if self._report is not None:
            return self._report
        left = self._finish(seconds)
        with self._lock:
            complete = self._done and not self._garbled and self._error is None
            self._report = Report(
                refused=dict(self._refused),
                complete=complete,
                unstopped=left is not None,
                garbled=self._garbled,
                error=self._error,
                counts=dict(self._counts) if complete else {},
                capture=b"" if self._garbled else bytes(self._capture),
                workflow=self._spec.workflow,
            )
            self._capture.clear()
        return self._report


def start(
    launch: Launch,
    *,
    daemon: daemons.Daemon,
    name: str,
    guard_name: str,
    run_id: str,
    engagement: str,
    lane: str,
    call_id: str | None = None,
    attempt: int | None = None,
    deadline: datetime | None = None,
) -> Handle:
    """Start the relay of the call whose tool container is `name`. Returns once the relay says it is ready, in read-only
    mode with the call's markers. Raises RelayError, with nothing started, when the command cannot run; and, with the
    relay killed by name, when it ends or says anything else as it starts, does not say it is ready within
    READY_SECONDS or anything else goes wrong meanwhile, with its `left` set when the daemon did not confirm that kill."""
    if not isinstance(launch, Launch) or not isinstance(launch.spec, Spec) or not isinstance(launch.image, str) or not launch.image:
        raise RelayError("a relay's launch holds a relaycall.Spec and the name of its image")
    shown = f"the relay for {launch.spec.name}"
    try:
        cmd = argv(launch.spec, daemon=daemon, name=name, image=launch.image, guard_name=guard_name, run_id=run_id,
                   engagement=engagement, lane=lane, call_id=call_id, attempt=attempt, deadline=deadline)
        env = daemon.env()
    except daemons.DaemonError as exc:
        raise RelayError(f"{shown} could not start: {exc}") from exc
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, bufsize=0)
    except OSError as exc:
        raise RelayError(f"{shown} could not start: {exc.strerror or type(exc).__name__}") from None
    handle = Handle(proc, f"{name}-relay", daemon, launch.spec)
    handle._begin()
    try:
        if launch.key is not None:
            _write_key(handle, launch.key, shown)
        _await_ready(handle, shown)
    except RelayError:
        raise
    except BaseException as exc:
        # Anything else once the relay's readers run: the relay is killed by name, its
        # kill's answer kept, before the error goes up, so no start that raised leaves a relay behind unnamed.
        left = handle._finish(0)
        if isinstance(exc, Exception):
            raise RelayError(f"{shown} failed as it started ({type(exc).__name__}) and was killed{_still(left, handle.name)}", left=left) from exc
        raise
    return handle


def _write_key(handle: Handle, key: bytearray, shown: str) -> None:
    """Write the workflow relay's one frame, a four byte big-endian length and the call's key, straight to its standard
    input's descriptor, and zero both the frame and the key whatever happens; a relay whose pipe refused it is stopped,
    killed by name, and RelayError raised (sandbox/proxy/relay.py read_key, which ends with call_failed on a short frame)."""
    frame = bytearray(4 + len(key))
    try:
        frame[:4] = len(key).to_bytes(4, "big")
        frame[4:] = key
        stdin = handle._proc.stdin
        if stdin is None:
            raise OSError("no standard input")
        fd, sent = stdin.fileno(), 0
        with memoryview(frame) as view:
            while sent < len(frame):
                sent += os.write(fd, view[sent:])
    except OSError as exc:
        left = handle._finish(0)
        raise RelayError(f"{shown} did not take the call's key ({exc.strerror or type(exc).__name__}) and was killed{_still(left, handle.name)}", left=left) from None
    finally:
        frame[:] = bytes(len(frame))
        key[:] = bytes(len(key))


def _await_ready(handle: Handle, shown: str) -> None:
    """Return once the relay says it is ready, as start() launched it; else stop it, killed by name unless it ended
    by itself, and raise RelayError, its `left` set when the daemon did not confirm the kill."""
    if handle._settled.wait(READY_SECONDS) and handle.ready:
        return
    with handle._lock:
        said, garbled, eof = handle._error, handle._garbled, handle._eof
    left = handle._finish(0 if said is None else CLOSE_SECONDS)
    if said is not None:
        raise RelayError(f"{shown} ended as it started: {said}{_still(left, handle.name)}", left=left)
    if garbled:
        raise RelayError(f"{shown} said something a relay never writes as it started, or named another mode or other markers, and was killed{_still(left, handle.name)}", left=left)
    if eof:
        raise RelayError(f"{shown} ended as it started{_still(left, handle.name)}", left=left)
    raise RelayError(f"{shown} did not say it was ready within {READY_SECONDS:g} seconds and was killed{_still(left, handle.name)}", left=left)


def _still(left: str | None, name: str) -> str:
    return "" if left is None else f"; {left}, so its container {name} may still run"
