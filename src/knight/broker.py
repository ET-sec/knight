"""The harness half of Knight's credential broker: one broker container per call that sends an API key.

A source whose profile names a broker map sends its application programming interface (API) key through a broker of
its own call, `sandbox/broker/serve.py`, which runs in a container of its own in the call's egress guard network namespace,
as the tool does, and adds the key to each request it forwards, as an Authorization header with the Bearer scheme or
as the `key` query parameter (CREDENTIAL_FORMS). This module builds that container from the profile
and the call's subject (`spec_for`, `argv`), starts it (`start`), and reads back only its counts (`Handle.close`).

The key goes one way only. `start` refuses before anything runs when the key's bytes appear in any word of the docker
command line, a label included, or in any name or value of the environment the command runs with. It then starts
`docker run -i` with every pipe unbuffered and writes one frame to the broker's standard input: a 4-byte big-endian
length, then the key, built in a bytearray and written with os.write through a memoryview, so no bytes copy of the
key is made on the way. The frame and the credential's own buffer are zeroed once it is written, whatever happened.
The pipe stays open as the call's live channel: closing it is the broker's stop, and without `-d`, `docker run -i`
sets StdinOnce, so a docker command line that dies closes the broker's standard input too.

The broker speaks only in fixed JSON lines on its standard output. A reader thread takes at most a bounded number of
lines of at most LINE_MAX bytes, each of which must be one the broker prints, in its order: ready first, then each
request by its number and each refusal by its code, then done or one error code. Anything else marks the report
garbled and kills the broker by name, since a broker that says something else is no longer the program Knight
built. Standard error is read and dropped, so nothing the docker command line or the container writes there is kept.
A broker that ends or does not say it is ready within READY_SECONDS is killed by name and the call is refused before
its tool starts; the BrokerError says why it may still run when the daemon does not confirm that kill. `Handle.close` closes the broker's standard input, waits for its done, kills it by name when that does not
come, and marks the report unstopped when the daemon does not confirm the kill.

A `Credential` never shows its key: its repr and str name the key id alone, and it cannot be pickled or copied. No
`Spec`, `Report`, `Handle` or error holds the key, and this module reads no environment variable of its own: the
environment the docker command line gets is its daemon's (daemons.Daemon.env).

The broker cannot import Knight, so the bounds and codes below are written again from `sandbox/broker/serve.py`, and
tests/test_broker.py holds the two to one table.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import struct
import subprocess
import threading
import time
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import IO, Any, NoReturn

from knight import daemons, guard, profile, records

PORT = 9480  # sandbox/broker/serve.py PORT, the only port the broker listens on
URL = f"http://127.0.0.1:{PORT}"
UID = "65533:65533"  # the user line of sandbox/broker/Dockerfile, a user no tool image runs as
MEMORY = "64m"  # also the broker's --memory-swap, so none of its memory reaches swap
PIDS = "16"
TMP = "/tmp:rw,noexec,nosuid,size=1m"
READY_SECONDS = 15.0
CLOSE_SECONDS = 10.0
KILL_SECONDS = 10  # container.KILL_SECONDS: how long one docker kill may take
MAX_PATHS = 16  # sandbox/broker/serve.py MAX_PATHS
MAX_REQUESTS = 32  # sandbox/broker/serve.py MAX_REQUESTS
MAX_INTERVAL = 3600  # sandbox/broker/serve.py MAX_INTERVAL: seconds between two upstream connections, at most
# The most of one reply the broker reads. serve.py takes up to 16 MiB, but it buffers the whole body and scrubbing
# copies it, inside a container with MEMORY, so the harness asks for a quarter of that.
MAX_REPLY = 4 * 1024 * 1024
REFUSAL_CAP = (
    32  # sandbox/broker/serve.py REFUSAL_CAP: past it the broker ends with refusal_cap
)
BACKLOG = 8  # sandbox/broker/serve.py BACKLOG: at its stop it answers at most this many queued connections call_ended
LINE_MAX = 256
READ_CHUNK = 4096
REFUSAL_CODES = (
    "call_ended",
    "malformed",
    "target",
    "method",
    "path",
    "body",
    "rate_cap",
    "upstream",
)
ERROR_CODES = (
    "arguments",
    "undumpable_failed",
    "key_frame",
    "key_rule",
    "listen_failed",
    "refusal_cap",
    "internal",
)
# The rules sandbox/broker/serve.py holds each argument to, written again here, so a spec the broker would refuse never starts.
NAME = re.compile(
    r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+"
)
MEDIA = re.compile(
    r"[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,63}/[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]{0,126}"
)
PATH = re.compile(r"/[\x21-\x7e]{0,2047}")
# A subject goes into a path as written, with nothing percent-encoded, so it must be one path segment that cannot
# end the path, start a query or fragment, climb a folder or carry an escape: an address or a name.
SEGMENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:_-]{0,252}")
SLOT = "{subject}"
# The credential forms the broker takes, as (header, scheme, query): an Authorization header with the Bearer scheme, or
# the key as the `key` query parameter, which the broker appends to the listed path (Shodan's form).
CREDENTIAL_FORMS = (("Authorization", "Bearer", ""), ("", "", "key"))


class BrokerError(Exception):
    """A call's broker cannot be built or started, or did not say it was ready. Its text names the key id, never the key.

    `left` says what of the call may still run once the broker did not start: why a broker that was started and then
    killed by name may still run, holding its key, when the daemon did not confirm that kill, and the call's guard,
    which container.Docker.run and tests/fakebackend.py add, to the text too, when the daemon did not confirm its
    removal. It is None when nothing is left. The call that raised it keeps its start open while it is set, so a halt
    or knight reconcile still looks for what it names.
    """

    def __init__(self, *args: object, left: str | None = None) -> None:
        super().__init__(*args)
        self.left = left


def _carries_key(path: str) -> bool:
    """Whether the query of `path` holds a parameter named `key` in any case, read as sandbox/broker/serve.py reads it: split on
    `&` and `;`, `+` as a space, each `%XX` escape decoded once, and the space around it dropped."""
    _, mark, query = path.partition("?")
    if not mark:
        return False
    for part in re.split(r"[&;]", query):
        name = part.partition("=")[0].replace("+", " ")
        name = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), name)
        if name.strip().lower() == "key":
            return True
    return False


def path_refused(path: str) -> bool:
    """Whether sandbox/broker/serve.py refuses `path` as a --path: origin form, printable ASCII, no `#`, `\\` or `%00`, and no
    query parameter named `key`, since the broker appends that one itself in the query form."""
    return (
        not PATH.fullmatch(path)
        or "#" in path
        or "\\" in path
        or "%00" in path
        or _carries_key(path)
    )


def _host_refused(host: str) -> bool:
    return (
        not NAME.fullmatch(host) or len(host) > 253 or host.rsplit(".", 1)[1].isdigit()
    )


def _address_refused(text: str) -> bool:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return True
    mapped = isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None
    return (
        str(ip) != text
        or mapped
        or ip.is_loopback
        or ip.is_unspecified
        or ip.is_multicast
    )


def _whole(value: object, low: int, high: int) -> bool:
    return (
        isinstance(value, int) and not isinstance(value, bool) and low <= value <= high
    )


@dataclass(frozen=True)
class Spec:
    """Everything one call's broker is started with, none of it secret: what it forwards, where, and until when."""

    source: str
    key_id: str
    host: str
    address: str
    method: str
    paths: tuple[str, ...]
    header: str
    scheme: str
    accept: str
    max_requests: int
    max_reply: int
    until: int  # seconds since the epoch: the guard's own until, past which the broker serves nothing
    # Seconds the broker keeps between two upstream connections: the source's catalog interval (osint.interval_seconds).
    interval: float = 0.0
    # The query parameter the key goes in, "key", with header and scheme empty; empty when the key goes in the header.
    query: str = ""

    def __post_init__(self) -> None:
        why = self._refusal()
        if why:
            raise BrokerError(
                f"the broker for key {self.key_id if isinstance(self.key_id, str) and records.KEY_ID.fullmatch(self.key_id) else '(unreadable)'} is not started: {why}"
            )

    def _refusal(self) -> str | None:
        """Why the broker would refuse this spec, naming the field and never its value."""
        texts = (
            "source",
            "key_id",
            "host",
            "address",
            "method",
            "header",
            "scheme",
            "accept",
            "query",
        )
        for name in texts:
            if not isinstance(getattr(self, name), str):
                return f"its {name} is not text"
        if not records.SOURCE.fullmatch(self.source):
            return "its source is not a source name"
        if not records.KEY_ID.fullmatch(self.key_id):
            return "its key id is not 16 lower-case hexadecimal digits"
        if _host_refused(self.host):
            return "its host is not a lower-case DNS name"
        if _address_refused(self.address):
            return "its address is not one IP address the broker may connect to"
        if self.method != "GET":
            return "it forwards a method other than GET"
        if not isinstance(self.paths, tuple) or not 1 <= len(self.paths) <= MAX_PATHS:
            return f"it lists no path or more than {MAX_PATHS}"
        for n, path in enumerate(self.paths, 1):
            if not isinstance(path, str) or path_refused(path):
                return f"path {n} is one the broker refuses"
        if (self.header, self.scheme, self.query) not in CREDENTIAL_FORMS:
            return "its credential is neither an Authorization header with the Bearer scheme nor the key query parameter"
        if not MEDIA.fullmatch(self.accept):
            return "its accept value is not one media type"
        if not _whole(self.max_requests, 1, MAX_REQUESTS):
            return f"its request cap is not from 1 to {MAX_REQUESTS}"
        if not _whole(self.max_reply, 1, MAX_REPLY):
            return f"its reply cap is not from 1 to {MAX_REPLY} bytes"
        if not _whole(self.until, 1, 2**53):
            return "its deadline is not a whole number of seconds since the epoch"
        interval = self.interval
        if (
            not isinstance(interval, (int, float))
            or isinstance(interval, bool)
            or not math.isfinite(interval)
            or not 0 <= interval <= MAX_INTERVAL
        ):
            return f"its interval is not from 0 to {MAX_INTERVAL} seconds"
        return None


def _epoch(until: datetime) -> int:
    if until.tzinfo is None:
        raise BrokerError("a broker's deadline is a time with its zone")
    return int(until.timestamp())


def spec_for(
    prof: profile.Profile,
    call: Mapping[str, Any],
    key_id: str,
    until: datetime,
    *,
    interval: float,
) -> Spec:
    """The spec for `call`'s broker: the profile's broker map, each path template filled from the subject alone.

    The subject goes in as written and nothing is percent-encoded, so a subject that is not one path segment
    (SEGMENT) is refused, and so is a template with any slot but `{subject}` or a filled path the broker would refuse.
    The address is the one the gate passed for the call's destination, `until` the guard's own until, and `interval`
    the source's catalog interval, which the broker keeps between the requests it forwards.
    """
    tool = call.get("tool")
    mapping = prof.data.get("broker")
    if not isinstance(mapping, dict):
        raise BrokerError(f"source {tool!r} names no broker in its profile")
    subject = call.get("subject")
    if not isinstance(subject, str) or not SEGMENT.fullmatch(subject):
        raise BrokerError(
            f"the subject of this {tool} lookup is not one path segment the broker can take as written"
        )
    templates = mapping.get("paths")
    if not isinstance(templates, list) or not 1 <= len(templates) <= MAX_PATHS:
        raise BrokerError(
            f"the broker map of {tool!r} lists no path or more than {MAX_PATHS}"
        )
    paths = []
    for n, template in enumerate(templates, 1):
        rest = template.replace(SLOT, "") if isinstance(template, str) else "{"
        if "{" in rest or "}" in rest:
            raise BrokerError(
                f"path template {n} of {tool!r}'s broker map fills from something other than {SLOT}"
            )
        paths.append(template.replace(SLOT, subject))
    credential = mapping.get("credential")
    if not isinstance(credential, dict):
        raise BrokerError(f"the broker map of {tool!r} names no credential form")
    # Spec checks the type and rule of every value it is given, so these are passed as read; a missing one reads as
    # empty, which Spec refuses.
    form: dict[str, Any] = mapping
    sent: dict[str, Any] = credential
    return Spec(
        source=str(tool),
        key_id=key_id,
        host=form.get("host", ""),
        address=call.get("destination_address", ""),
        method=form.get("method", ""),
        paths=tuple(paths),
        header=sent.get("header", ""),
        scheme=sent.get("scheme", ""),
        query=sent.get("query", ""),
        accept=form.get("accept", ""),
        max_requests=form.get("max_requests", 0),
        max_reply=MAX_REPLY,
        until=_epoch(until),
        interval=interval,
    )


def broker_args(spec: Spec) -> list[str]:
    """The broker's own arguments, after its image: every one of them a value the spec holds, and none of them secret."""
    words = [
        "--listen-port",
        str(PORT),
        "--host",
        spec.host,
        "--address",
        spec.address,
        "--method",
        spec.method,
    ]
    for path in spec.paths:
        words += ["--path", path]
    if spec.query:
        words += ["--query", spec.query]
    else:
        words += ["--header", spec.header, "--scheme", spec.scheme]
    return words + [
        "--accept",
        spec.accept,
        "--max-requests",
        str(spec.max_requests),
        "--max-reply",
        str(spec.max_reply),
        # In whole milliseconds, rounded up, so the broker never keeps less than the source's interval.
        "--interval",
        f"{math.ceil(round(spec.interval * 1000, 6)) / 1000:.3f}",
        "--until",
        str(spec.until),
    ]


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
    """The docker command line of the broker of the call whose tool container is `name`, in the network of `guard_name`.

    Every hardening flag the tool gets (container.container_argv), its own user, small limits, no core dump and no
    swap beyond its memory. `-i` keeps its standard input open for the key's frame and as the call's live channel,
    and no `-d`, so Docker sets StdinOnce. The labels are the tool's with `knight.role=broker`, so a halt or a sweep
    by engagement or by call finds it beside the tool and the guard.
    """
    return daemon.argv(
        "run",
        "-i",
        "--rm",
        "--log-driver",
        "none",
        "--name",
        f"{name}-broker",
        "--label",
        f"knight.run={run_id}",
        "--label",
        f"knight.engagement={engagement}",
        "--label",
        "knight.role=broker",
        "--label",
        f"knight.lane={lane}",
        *guard.call_labels(call_id, attempt, deadline),
        "--network",
        f"container:{guard_name}",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--read-only",
        "--tmpfs",
        TMP,
        "--user",
        UID,
        "--memory",
        MEMORY,
        "--memory-swap",
        MEMORY,
        "--pids-limit",
        PIDS,
        "--cpus",
        "1",
        "--ulimit",
        "core=0",
        image,
        *broker_args(spec),
    )


class Credential:
    """One source's key for one call, held in a bytearray `start` zeroes once the broker has it.

    Its repr and str name the key id alone, and it is never pickled or copied, so no log line, error or record that
    shows a credential shows its key.
    """

    __slots__ = ("key_id", "key")

    def __init__(self, key_id: str, key: bytearray) -> None:
        if not isinstance(key_id, str) or not records.KEY_ID.fullmatch(key_id):
            raise BrokerError(
                "a credential's key id is 16 lower-case hexadecimal digits"
            )
        if not isinstance(key, bytearray):
            raise BrokerError(
                f"the key of credential {key_id} is not a bytearray Knight can zero"
            )
        self.key_id = key_id
        self.key = key

    def __repr__(self) -> str:
        return f"Credential({self.key_id}, withheld)"

    __str__ = __repr__

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError(f"{self!r} is never pickled or copied")

    def __reduce__(self) -> NoReturn:
        raise TypeError(f"{self!r} is never pickled or copied")

    def zero(self) -> None:
        self.key[:] = bytes(len(self.key))


@dataclass(frozen=True)
class Launch:
    """What a caller hands container.Docker.run to have the call's broker started: its spec, its key and its image.

    The backend starts it after the guard and before the tool, and `start` zeroes the credential's key once the broker
    has it; a backend that refuses the launch or starts no broker zeroes it itself.
    """

    spec: Spec
    credential: Credential
    image: str


@dataclass(frozen=True)
class Report:
    """What a call's broker said it did: the requests it forwarded, its refusals by code, and how it ended.

    `complete` is True only when it said done and nothing else went wrong; `unstopped` when it was killed and the
    daemon did not confirm the kill; `garbled` when it said something the broker never prints; `error` the broker's
    fixed code when it ended with one.
    """

    requests: int
    refused: dict[str, int]
    complete: bool
    unstopped: bool
    garbled: bool = False
    error: str | None = None


def _kill(daemon: daemons.Daemon, name: str) -> str | None:
    """Kill the broker container `name`: None once the daemon confirms it does not run, else why Knight cannot say so.

    As container.Docker's kill by name: bounded, its reply never read, and a kill that fails is checked with one
    docker ps for the name, since a broker that ended on its own is gone and its kill fails for that alone.
    """
    try:
        code = subprocess.run(
            daemon.argv("kill", name),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=KILL_SECONDS,
            check=False,
            env=daemon.env(),
        ).returncode
        why = None if code == 0 else f"docker kill exited with {code}"
    except subprocess.TimeoutExpired:
        why = f"docker kill did not finish in {KILL_SECONDS} seconds"
    except (OSError, daemons.DaemonError) as exc:
        why = f"docker kill could not run: {exc}"
    if why is None:
        return None
    try:
        listed = daemons.running(daemon, "--filter", f"name=^/?{name}$")
    except daemons.DaemonError as exc:
        return f"{why}, and {exc}"
    return f"{why}, and docker ps still lists it" if listed or listed.more else None


_NOT_KILLED = object()


class Handle:
    """One running broker: its docker command line, the thread that reads its lines, and the counts they gave."""

    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        name: str,
        daemon: daemons.Daemon,
        spec: Spec,
    ) -> None:
        self._proc = proc
        self.name = name
        self.key_id = spec.key_id
        self._daemon = daemon
        self._max_requests = spec.max_requests
        # ready, each request and each refusal, then done or an error: the most lines a broker can print.
        self._line_cap = spec.max_requests + REFUSAL_CAP + BACKLOG + 2
        self._lock = threading.Lock()
        self._settled = threading.Event()
        # Set by _finish once its joins are done: each reader then stops within one slice and closes its own pipe.
        # No other thread closes a pipe a reader may still read.
        self._stop = threading.Event()
        self._ready = self._done = self._garbled = self._eof = False
        self._error: str | None = None
        self._requests = 0
        self._refused: Counter[str] = Counter()
        self._lines = 0
        self._killed: object = _NOT_KILLED
        self._report: Report | None = None
        self._out = threading.Thread(
            target=self._read_out, name="knight-broker-out", daemon=True
        )
        self._err = threading.Thread(
            target=self._drop_err, name="knight-broker-err", daemon=True
        )

    def __repr__(self) -> str:
        return f"Handle({self.name}, key {self.key_id})"

    def _begin(self) -> None:
        try:
            self._out.start()
            self._err.start()
        except RuntimeError as exc:
            # The host gave no thread: a reader that started is told to stop and closes its own
            # pipe, and the process and its container are killed before the error goes up.
            self._stop.set()
            # A pipe whose reader never started is read by no thread, so it is closed here.
            for reader, pipe in ((self._out, self._proc.stdout), (self._err, self._proc.stderr)):
                if reader.ident is None and pipe is not None:
                    pipe.close()
            self._proc.kill()
            # The kill's answer is kept, so a container the daemon did not confirm gone keeps the call's start open, as on
            # every other way start fails.
            left = self._kill_once()
            raise BrokerError(f"the broker {self.name} could not start a reader thread ({exc}), so it was killed{_still(left, self.name)}", left=left) from exc

    @property
    def ready(self) -> bool:
        """Whether the broker said it was ready. Whatever it says after that is the call's and its report's."""
        with self._lock:
            return self._ready

    def _read_out(self) -> None:
        assert self._proc.stdout is not None
        pipe = daemons.OwnedPipe(self._proc.stdout, self._stop)
        partial = bytearray()
        try:
            while chunk := pipe.read(READ_CHUNK):
                if self._garbled:
                    continue  # read to the end and dropped, so the docker command line never blocks on its output
                partial += chunk
                while (end := partial.find(b"\n")) >= 0 and not self._garbled:
                    line = bytes(partial[:end])
                    del partial[: end + 1]
                    self._take(line)
                if self._garbled:
                    partial.clear()
                elif len(partial) > LINE_MAX:
                    self._garble()
        except OSError:
            pass
        finally:
            pipe.close()
            if partial and not self._garbled:
                self._garble()  # a last line with no line feed is no line the broker prints
            with self._lock:
                self._eof = True
            self._settled.set()

    def _take(self, line: bytes) -> None:
        """Count one line, or mark the report garbled when it is no line the broker prints at this point."""
        with self._lock:
            self._lines += 1
            ok = (
                self._lines <= self._line_cap
                and len(line) <= LINE_MAX
                and self._count(line)
            )
        if not ok:
            self._garble()
        elif self._ready or self._error is not None:
            self._settled.set()

    def _count(self, line: bytes) -> bool:
        try:
            text = line.decode("ascii")
            said = json.loads(text)
        except ValueError:
            return False
        if not isinstance(said, dict) or len(said) != 1 or json.dumps(said) != text:
            return False
        ((what, value),) = said.items()
        if self._done or self._error is not None:
            return False
        if what == "error" and isinstance(value, str) and value in ERROR_CODES:
            self._error = value
            return True
        if not self._ready:
            if what == "ready" and value is True:
                self._ready = True
                return True
            return False
        if (
            what == "request"
            and _whole(value, self._requests + 1, self._requests + 1)
            and value <= self._max_requests
        ):
            self._requests += 1
        elif what == "refused" and isinstance(value, str) and value in REFUSAL_CODES:
            self._refused[value] += 1
        elif what == "done" and value is True:
            self._done = True
        else:
            return False
        return True

    def _garble(self) -> None:
        """The broker said something it never prints: kill it by name and mark its report."""
        with self._lock:
            self._garbled = True
        self._settled.set()
        self._kill_once()
        self._proc.kill()

    def _drop_err(self) -> None:
        """Read standard error to its end and keep none of it: it is the docker command line's or the container's."""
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
        """Kill the broker by name once, and give the same answer to every later ask."""
        with self._lock:
            if self._killed is not _NOT_KILLED:
                return self._killed  # type: ignore[return-value]
        left = _kill(self._daemon, self.name)
        with self._lock:
            if self._killed is _NOT_KILLED:
                self._killed = left
            return self._killed  # type: ignore[return-value]

    def _finish(self, seconds: float) -> str | None:
        """Close standard input, give the broker `seconds` to end on its own, kill it by name when it does not, and
        end the docker command line and both reader threads. Returns why the broker may still run, or None."""
        end = time.monotonic() + seconds
        stdin = self._proc.stdin
        try:
            if stdin is not None:
                stdin.close()
        except OSError:
            pass
        self._out.join(max(0.0, end - time.monotonic()))
        with self._lock:
            ended = (
                (self._done or self._error is not None)
                and self._eof
                and not self._garbled
            )
        left = None if ended and self._killed is _NOT_KILLED else self._kill_once()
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
        # A reader still on its pipe (one a process the docker command line left still holds) is told to stop and closes
        # its own pipe within one slice; one busy past that is left, holding only its own pipe.
        self._stop.set()
        self._out.join(2 * daemons.READ_SLICE_SECONDS)
        self._err.join(2 * daemons.READ_SLICE_SECONDS)
        return left

    def close(self, seconds: float = CLOSE_SECONDS) -> Report:
        """End the call's broker and return what it said it did: the same report however often it is asked."""
        if self._report is not None:
            return self._report
        left = self._finish(seconds)
        with self._lock:
            self._report = Report(
                requests=self._requests,
                refused=dict(self._refused),
                complete=self._done and not self._garbled and self._error is None,
                unstopped=left is not None,
                garbled=self._garbled,
                error=self._error,
            )
        return self._report


def _shows(key: bytearray, cmd: list[str], env: Mapping[str, str]) -> bool:
    """Whether the key's bytes appear in any word of `cmd` or any name or value of `env`, compared without a copy of it."""
    words = [*cmd, *env.keys(), *env.values()]
    return any(key in os.fsencode(word) for word in words)


def write_frame(stdin: IO[bytes], key: bytearray) -> None:
    """Write the one frame, a 4-byte big-endian length and the key, straight to the pipe's descriptor; zero it after.

    The broker's standard input takes it, and so does a tool that takes its key there (container.key_feed): one frame
    in one form. The pipe's own buffer is passed by, so no copy of the key is left in it.
    """
    frame = bytearray(4 + len(key))
    view = memoryview(frame)
    try:
        struct.pack_into(">I", frame, 0, len(key))
        frame[4:] = key
        fd = stdin.fileno()
        sent = 0
        while sent < len(frame):
            sent += os.write(fd, view[sent:])
    finally:
        view.release()
        frame[:] = bytes(len(frame))


def start(
    spec: Spec,
    credential: Credential,
    *,
    daemon: daemons.Daemon,
    name: str,
    image: str,
    guard_name: str,
    run_id: str,
    engagement: str,
    lane: str,
    call_id: str | None = None,
    attempt: int | None = None,
    deadline: datetime | None = None,
) -> Handle:
    """Start the broker of the call whose tool container is `name` and hand it `credential`'s key on standard input.

    Returns once the broker says it is ready. Raises BrokerError, with nothing started, when the key would show in its
    command line or environment or the command cannot run; and, with the broker killed by name, when it ends or says
    something else before it is ready or does not say it within READY_SECONDS, with its `left` set when the daemon
    did not confirm that kill. The credential's buffer is zeroed before this returns or raises.
    """
    shown = f"the broker for {spec.source} key {credential.key_id}"
    try:
        try:
            cmd = argv(
                spec,
                daemon=daemon,
                name=name,
                image=image,
                guard_name=guard_name,
                run_id=run_id,
                engagement=engagement,
                lane=lane,
                call_id=call_id,
                attempt=attempt,
                deadline=deadline,
            )
            env = daemon.env()
        except daemons.DaemonError as exc:
            raise BrokerError(f"{shown} could not start: {exc}") from exc
        if _shows(credential.key, cmd, env):
            raise BrokerError(
                f"{shown} was not started: its command line or environment would hold the key"
            )
        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=env,
                bufsize=0,
            )
        except OSError as exc:
            raise BrokerError(
                f"{shown} could not start: {exc.strerror or type(exc).__name__}"
            ) from None
        handle = Handle(proc, f"{name}-broker", daemon, spec)
        handle._begin()
        try:
            assert proc.stdin is not None
            write_frame(proc.stdin, credential.key)
        except OSError:
            left = handle._finish(0)
            raise BrokerError(
                f"{shown} closed its standard input before it took the key{_still(left, handle.name)}",
                left=left,
            ) from None
        if not handle._settled.wait(READY_SECONDS) or not handle.ready:
            with handle._lock:
                said, garbled, eof = handle._error, handle._garbled, handle._eof
            left = handle._finish(0 if said is None else CLOSE_SECONDS)
            if said is not None:
                raise BrokerError(
                    f"{shown} ended before it was ready: {said}{_still(left, handle.name)}",
                    left=left,
                )
            if garbled:
                raise BrokerError(
                    f"{shown} said something a broker never prints before it was ready and was killed{_still(left, handle.name)}",
                    left=left,
                )
            if eof:
                # Its output ended with no line at all: the docker command line or the broker exited before it was ready.
                raise BrokerError(
                    f"{shown} ended before it was ready{_still(left, handle.name)}",
                    left=left,
                )
            raise BrokerError(
                f"{shown} did not say it was ready within {READY_SECONDS:g} seconds and was killed{_still(left, handle.name)}",
                left=left,
            )
        return handle
    finally:
        credential.zero()


def _still(left: str | None, name: str) -> str:
    return "" if left is None else f"; {left}, so its container {name} may still run"


__all__ = [
    "BrokerError",
    "Credential",
    "Handle",
    "Launch",
    "Report",
    "Spec",
    "argv",
    "broker_args",
    "path_refused",
    "spec_for",
    "start",
    "write_frame",
]
