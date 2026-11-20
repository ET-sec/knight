"""One container pipeline for every tool call, behind a backend seam.

run.py and osint.py decide whether a call may run. This module runs it.
For one call it asks the caller's `stopped()` whether a halt or a stop has
come, starts an egress guard open to the one address the gate approved,
asks `stopped()` again once the guard is up, then calls the caller's
`commit()`, which writes the call's one start entry, its claim and its
spend, under the audit chain's lock (commit.py, run.py), asks `stopped()`
once more after a commit that went through, builds the tool container's
command and runs it inside the guard's network with Knight's hardening
flags, and removes the guard in a `finally`, whatever came of the run. A
commit that refuses ends the call there, stopped, with no tool started, and
so does a stop the last ask finds. The commit is asked after a stop check
and never around one, because the check can write to the chain, which
inside the commit's lock would wait for ever. The commit is handed the
source address the guard gives the tool, which its daemon reports
(guard.source_address), or None with a fixed reason when the address cannot
be read or the call has no network; the commit records it, and an address
that cannot be read never stops a call.

The work goes through a Backend, which offers images made ready (built or
found), the lab network's subnets, who its daemon is, a run under an
isolation spec, a guard drop and a kill by label. A guard drop or a kill on
a daemon that does not answer raises, so a halt can say which daemon it did
not reach (audit.py). Docker is the only backend. Its
isolation is a guard container per call (guard.py) whose network namespace
the tool joins, or no network at all for a `none` spec: no capabilities, a
read-only root, a non-root user, and memory, process and time limits. A
gvisor call runs on the same backend under the runsc runtime (below). The
seam is where a Firecracker backend (M6) and a VM backend (M7) are meant to
plug in. Neither is built.

An isolation spec is in one of three modes. A `guarded` spec opens the one
address the gate approved, for a tool. A `resolve` spec opens only Docker's
embedded resolver, for the list scan that looks a lab name up; it runs on
the internal lab network alone, where Docker answers lab names itself and
forwards nothing from the host. A `none` spec runs its container with no
network at all, on Docker's `none` network (decision 0023), which makes it
the one container with no guard: nothing is there for a guard to open, so
none starts and none is removed, and the call is still asked, committed and
timed in a guarded call's order. Every other container runs behind a guard.
A guarded or resolve spec with no address, a resolve spec on any other
network, one that opens anything but Docker's resolver, and a none spec on
any network but `none` or with an address, a port, a guard image or a
guard's `until` are refused before anything is asked or started
(`check_isolation`, which tests/fakebackend.py keeps too). No
container looks up the address of a target name off the lab: the harness
does that over DNS over HTTPS before the commit (run.py, decision 0023).

A spec also names its isolation class, the profile's: runc, gvisor or vm
(decision 0020). A class outside those three is refused, vm is refused as
unavailable, since no backend runs one yet, and a gvisor spec runs only in
mode `none`, since a guard's rules live in the network namespace and a
gVisor tool's frames and loopback never pass through it (`class_refusal`,
which check_isolation and the run loop share; decision 0020, as amended).
A gvisor spec is judged on the backend's own daemon before anything is
asked or started (`check_runtime`, daemons.runtime_refusal) and runs with
`--runtime runsc`; a runc spec names no runtime, so its docker argv is what
it always was. container_argv refuses a runtime on any network but `none`
as a second stop under the class rule, and scripts/check_repo.py
`check_runsc_network` holds every call site to the same rule in source.

One Docker backend serves one call, on one daemon (daemons.py): every
docker command of the call names it with `--host`, the timeout kill and the
kill for output over the cap included. The guard image the call made ready
before its first container is the one its guards start from, so it is not
checked again; a guard on the egress network makes that network exist
itself (guard.py), and so does the read of its subnets for the screen of a
name off the lab, which comes before the commit; a network still missing then
refuses the call. Images are built only here, on the daemon the call's
containers run on. A kill at the timeout that the daemon does not confirm
ends the call with UnstoppedError, and so does a guard it does not confirm
removed after a run that failed. A stopped call whose guard it does not
confirm removed is marked `unstopped`. A tool that finished keeps its
output when its guard's removal is not confirmed: the outcome is marked
`unstopped` and its `cleanup` says why the guard may still stand, so the
caller records and parses the output beside that mark. No record says a
container stopped when nobody confirmed it, and the chain keeps a committed
call's start open until the next halt reaches its daemon or knight reconcile
confirms the kill and writes a `slot_release`.

A container container_argv builds (a tool's, a lab name lookup's, an osint
fetcher's) runs without --rm, because Docker's record of whether the
memory limit killed a process in it (State.OOMKilled) lasts only until the
container is removed, and the exit code alone does not tell: a tool whose
child was killed for memory can still exit 0. Once its docker run returns,
Docker.run reads that State with one docker inspect on the call's daemon,
bounded in time and size, into the outcome's `memory` (MemoryRecord), and
then removes the container with docker rm -f in a `finally`, on every path
out of the run: a timeout, a read that failed and an interrupt included. A
removal the daemon does not confirm marks the call unstopped, as a guard's
does. What acts on the record is the caller's. run.py fails a tool call
whose record names a memory kill, whatever the tool exited, and fails
closed one whose record it cannot read unless docker run's own exit (125
to 127) says the daemon failed first; it takes no address from a name
lookup whose record names a kill or, after an exit 0, cannot be read.
osint.py fails a lookup whose record names a memory kill or cannot be
read, and keeps no facts from it (LIMITATIONS.md).

A call handed a credential broker (broker.py) runs it between its
guard and its tool: once the guard is up, the last stop asked, the commit
written and the timeout cut, the broker starts in the guard's network and
takes its key on its own standard input, apart from the tool's, which for a
wrapped tool carries the control stream. No tool starts until the broker
says it is ready, and the broker is closed in the `finally`, before the
guard is removed, so it never outlives the tool. A call handed no broker
runs exactly as before, with the same docker commands.

A call runs under the in-image wrapper (wrapper/, at WRAPPER in nmap's and
naabu's images) when `wrapped` says so: its profile declares `output` and its
spec is not a resolve lookup, so nmap's lab name lookup runs the tool itself.
Such a container starts with stdin open and the wrapper as its entrypoint, and
nothing follows the image: `control_feed` writes the control header, which
carries the tool's path, its arguments, its member caps and its deadline, then
the input frames of any `sha256` input, then a heartbeat every
wire.INTERVAL_SECONDS until the process ends. `consume`, the call's
run.FramedCapture, is handed the container's stdout as it arrives, under the
same cap and the same kill as a buffered call (daemons.bounded), so the
outcome holds no stdout of its own.

A tool that speaks no HTTP cannot sit behind the broker, and for it the
owner ruled: "Fallback, for a non-HTTP tool only: one-shot delivery
over a pipe or an anonymous memory file descriptor that the tool reads once
and zeroes. Never environment, files in the container, argv or image
config." Such a tool's profile names `credential_delivery: stdin` and
promises `reads_key_once: true` (profile.py), and a call to it is handed its
key as a broker.Credential. The tool runs with `-i`; once its container
starts the harness writes the frame the broker takes, a 4-byte big-endian
length and the key, on the tool's standard input and closes it at once
(key_feed), and the key is zeroed on every path, a write the tool refused
included. Such a profile names no broker and no `output`, since the
wrapper reads a wrapped tool's standard input as its control stream, and
check_delivery refuses a key handed any other call. scripts/check_repo.py
refuses every other way a key could reach a tool: a profile or catalog key
named env, environment or key_file, a slot that names a key, or an image
ENV that names one. No catalog tool takes its key this way yet.

Once per call, after its images and before any container, the caller asks the
backend who its daemon is: the name and socket Knight reaches it by, the id
the daemon reports, whether it runs rootless, its engine version, which
decides whether a lab name may be looked up there, and the runtimes it
registers, which decide whether a gvisor call may run there. Docker reads
that from one `docker info` with a time limit and a size cap, because
knight-re's daemon answers in the words of a VM root Knight does not trust
(decision 0020), refuses an id that is not an engine id's letters, digits,
colons and dashes, and keeps a runtime's path and arguments only when they
are already clean, so nothing else from a daemon reaches a record or the
audit chain.
"""

from __future__ import annotations

import contextlib
import io
import ipaddress
import json
import math
import re
import secrets
import subprocess
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import IO, Any, Protocol

from knight import broker as brokers
from knight import commit as commits
from knight import daemons, frames, guard, images, lab, observe, parse, profile, wire

MAX_OUTPUT = 64 * 1024 * 1024
MAX_STDERR = 1024 * 1024
# docker info: how long a daemon has to say who it is, and the most of its reply Knight keeps.
INFO_SECONDS = 5
MAX_INFO = 1024 * 1024
# An engine id as Docker writes one: a UUID on Docker 26 and later, colon-separated base32 groups before.
DAEMON_ID = re.compile(r"[A-Za-z0-9:-]{1,128}")
# A call id as run.execute mints one (daemons.CALL_ID).
CALL_ID = daemons.CALL_ID
# How long a daemon has to name one of Knight's networks' subnets, and Docker's words for a network it does not have
# (older engines say "No such network", newer ones "network knight-lab not found").
NETWORK_SECONDS = 10
NO_NETWORK = "No such network|network {} not found"
# How long the kill of one container by name may take: a timeout kill or a kill for output over the cap.
KILL_SECONDS = 10
# docker inspect of a tool container's State once it has exited: how long the daemon has to answer, and the most of its
# reply Knight reads. A State is a few hundred bytes; a reply past the cap is not believed.
INSPECT_SECONDS = 5
MAX_STATE = 64 * 1024

# Where the in-image wrapper (wrapper/) sits in an image that carries it: the entrypoint of a wrapped call.
WRAPPER = "/usr/local/bin/knight-wrapper"
# How long past the harness's own timeout the wrapper's deadline lands. The harness kills the tool at its timeout and
# the call ends as Knight's timeout; the wrapper's deadline is a second enforcement for a harness that is gone, and
# were it first the tool would exit 137 and the call would read as the tool's own failure. So it comes after the kill
# and the kill's own bound (KILL_SECONDS). The call is classed when daemons.bounded's timeout fires, and KILL_SECONDS
# only bounds the docker kill after that, so a daemon VM's clock running ahead of the host's makes the call read as
# the tool's exit only once it leads by more than about this grace. That room is all there is: no check compares the
# two clocks (LIMITATIONS.md, the row on the daemon's clock).
WRAPPER_GRACE_SECONDS = 30


# An isolation spec's modes: a tool behind a guard open to one address, a lab name lookup behind a guard open to Docker's
# resolver, or a container with no network at all and no guard. A none spec's network is Docker's `none` network.
GUARDED = "guarded"
RESOLVE = "resolve"
NONE = "none"
MODES = (GUARDED, RESOLVE, NONE)


class RunError(Exception):
    """The call cannot run, for a reason the run record names."""

    # Set by Backend.run when the tool was killed at a timeout its deadline, the window end, had cut short.
    window_cut = False
    # Set by Backend.run to the call's broker report when its close read one, so a fetch that ended in a run error
    # still records what its broker forwarded; None when the call had no broker or its report was not read.
    broker: brokers.Report | None = None


class UnstoppedError(RunError):
    """A container of the call may still run: its daemon did not confirm the tool's kill or the guard's removal.

    The record says so and its chain entry keeps the call's start open (audit.open_starts), so every later halt dials
    that daemon until one reaches it. `ran` is False for a call stopped before its tool started, which is still refused.
    """

    def __init__(self, message: str, *, ran: bool = True) -> None:
        super().__init__(message)
        self.ran = ran


@dataclass(frozen=True)
class Isolation:
    """Where one container runs, what it may reach, and the labels a halt finds it by.

    Every container but a `none` one runs behind a guard of its own. In `guarded` mode `allowed` is the one address
    the guard opens, and `port` the one TCP port there for a one-port profile or an osint source (443). In `resolve`
    mode `allowed` is Docker's embedded resolver (guard.EMBEDDED_RESOLVER), `port` stays None and `network` is the
    lab's. In `none` mode the container has no network at all: `network` is Docker's `none` network and `allowed`,
    `port`, `guard_image` and `until` stay None, since no guard runs. `guard_image` is the guard image the call
    already made ready. `call_id` and `attempt` name the call the
    container belongs to and `deadline` the time its call must be over by, in the knight.call, knight.attempt and
    knight.deadline labels of the container and its guard (guard.call_labels); a spec with no call id carries none.
    `until` is when the guard drops all traffic and exits (guard.sh --until): 120 seconds after the call's hard
    deadline for a tool, or after the latest its name lookup can end, never past the window end (commit.guard_until).
    """

    network: str
    run_id: str
    engagement: str
    lane: str = ""
    allowed: str | None = None
    port: int | None = None
    guard_image: str | None = None
    mode: str = GUARDED
    call_id: str | None = None
    attempt: int | None = None
    deadline: datetime | None = None
    until: datetime | None = None
    # The profile's isolation class (profile.ISOLATION_CLASSES): runc, gvisor or vm. Last, so every spec built by
    # position reads as it did before the field.
    isolation: str = "runc"
    # The most stdout, in bytes, Knight keeps of the container: the call's own cap (binding.output_cap), from 1 to
    # MAX_OUTPUT. None is MAX_OUTPUT, as for a name lookup and the osint lane. Last, for the reason `isolation` gives.
    max_output: int | None = None


# Why a gVisor tool never runs behind a guard (decision 0020, as amended): the reason is structural, so no fix to the
# guard's rules lifts it. class_refusal and container_argv both give it.
UNGUARDED_GVISOR = ("a guard's rules live in the network namespace, and a gVisor tool's frames and loopback never pass through it,"
                    " so a gVisor tool behind a guard would be an unguarded tool")


def class_refusal(isolation: object, mode: object) -> str | None:
    """Why a spec of isolation class `isolation` in mode `mode` never runs, or None: the rule check_isolation and the run loop share.

    A class outside profile.ISOLATION_CLASSES is never run as runc. vm is unavailable, since no backend runs one yet,
    and a call that needs it is refused, never run under a weaker class. gvisor runs only in mode none, with no network
    (decision 0020, as amended): a guard's rules live in the network namespace, and a gVisor tool's frames and loopback
    never pass through it, so a guarded or resolve spec of that class is refused before its address is read.
    """
    if not isinstance(isolation, str) or isolation not in profile.ISOLATION_CLASSES:
        return f"isolation class {isolation!r} is not one of {', '.join(map(repr, profile.ISOLATION_CLASSES))}"
    if isolation == "vm":
        return daemons.VM_UNAVAILABLE
    if isolation == "gvisor" and mode != NONE:
        return f"isolation gvisor runs only in mode {NONE!r}, with no network: {UNGUARDED_GVISOR}; a {mode!r} spec is refused (decision 0020, as amended)"
    return None


def check_runtime(isolation: Isolation, identity: Callable[[], dict[str, Any]]) -> None:
    """Refuse a gvisor spec its backend's daemon cannot run under runsc, asking that daemon who it is (`identity`).

    Every backend calls this right after check_isolation, before the stop question, a guard or a container, so a call
    made straight to a backend is judged as the run loop judges one. A runc spec costs no docker info.
    """
    if isolation.isolation != "gvisor":
        return
    refused = daemons.runtime_refusal(identity(), isolation.isolation)
    if refused:
        raise RunError(refused)


def check_isolation(isolation: Isolation, *, broker: object = None) -> None:
    """Refuse a spec Knight never runs, before anything is asked or started: every backend calls this first.

    A call handed a `broker` hands a broker.Launch, on a guarded spec alone, since the broker runs in its guard's
    network and a `none` or `resolve` spec has no guard a broker may use; and its spec's address is the one the guard
    opens, since the guard would drop anything else the broker sent.

    A guarded or resolve spec with no address would run its container on the open network. A resolve spec runs only
    on the lab network: Docker's resolver forwards nothing from the host only on an internal network, and the lab's is
    the one Knight looks names up on. It opens Docker's resolver and nothing else, with no port. A none spec runs on
    Docker's `none` network alone, since on any other one its container would reach what that network reaches with no
    guard in front, and takes nothing a guard would use: no address, no port, no guard image and no `until`. A call
    id is 32 lowercase hexadecimal digits with a whole attempt number from 1, and a deadline and a guard's `until` each
    a time with its time zone; an attempt, a deadline or an `until` with no call id is refused, since every label of a call names the call.
    The spec's class meets class_refusal once its call reads right and before its mode's own checks. An output cap is
    None or a whole number of bytes from 1 to MAX_OUTPUT; a bool is not a whole number here.
    """
    if broker is not None:
        if not isinstance(broker, brokers.Launch):
            raise RunError(f"a call's broker is a broker.Launch, not {type(broker).__name__}")
        if not isinstance(broker.spec, brokers.Spec) or not isinstance(broker.credential, brokers.Credential) or not isinstance(broker.image, str) or not broker.image:
            raise RunError("a broker's launch holds a broker.Spec, a broker.Credential and the name of its image")
        if isolation.mode != GUARDED:
            raise RunError(f"a broker runs only beside a guarded call, in its guard's network; a {isolation.mode!r} spec takes none")
        if broker.spec.address != isolation.allowed:
            raise RunError(f"the broker would connect to {broker.spec.address}, and the call's guard opens only {isolation.allowed}")
    cap = isolation.max_output
    if cap is not None and (type(cap) is not int or not 1 <= cap <= MAX_OUTPUT):
        raise RunError(f"output cap {cap!r} is not a whole number of bytes from 1 to {MAX_OUTPUT}")
    if isolation.call_id is None:
        if isolation.attempt is not None or isolation.deadline is not None or isolation.until is not None:
            raise RunError("an attempt, a deadline or a guard's until belongs to a call, and this spec names no call id")
    else:
        if not isinstance(isolation.call_id, str) or not CALL_ID.fullmatch(isolation.call_id):
            raise RunError(f"call id {isolation.call_id!r} is not 32 lowercase hexadecimal digits")
        if type(isolation.attempt) is not int or isolation.attempt < 1:
            raise RunError(f"attempt {isolation.attempt!r} is not a whole number from 1")
        until = isolation.deadline
        if isinstance(until, datetime):
            if until.utcoffset() is None:
                raise RunError(f"deadline {until} is not a time with its time zone")
        elif until is not None:
            raise RunError(f"deadline {until!r} is not a time with its time zone")
        drop = isolation.until
        if isinstance(drop, datetime):
            if drop.utcoffset() is None:
                raise RunError(f"guard until {drop} is not a time with its time zone")
        elif drop is not None:
            raise RunError(f"guard until {drop!r} is not a time with its time zone")
    refused = class_refusal(isolation.isolation, isolation.mode)
    if refused:
        raise RunError(refused)
    if isolation.mode == NONE:
        if isolation.network != NONE:
            raise RunError(f"a none spec runs on Docker's network {NONE!r}, with no network at all; not on {isolation.network!r}")
        if isolation.allowed is not None:
            raise RunError(f"a none spec opens nothing and takes no address, not {isolation.allowed!r}")
        if isolation.port is not None:
            raise RunError("a none spec opens nothing and takes no port")
        if isolation.guard_image is not None:
            raise RunError("a none spec runs no guard and takes no guard image")
        if isolation.until is not None:
            raise RunError("a none spec runs no guard and takes no guard's until")
        return
    if isolation.allowed is None:
        raise RunError("the isolation spec names no address for its guard, and Knight runs no container on an open network")
    if isolation.mode not in MODES:
        raise RunError(f"isolation mode {isolation.mode!r} is not one of {', '.join(map(repr, MODES))}")
    if isolation.mode == RESOLVE:
        if isolation.network != lab.NETWORK:
            raise RunError(f"a name lookup runs only on the lab network {lab.NETWORK!r}, where Docker's resolver forwards nothing; not on {isolation.network!r}")
        if isolation.allowed != guard.EMBEDDED_RESOLVER:
            raise RunError(f"a resolve spec opens only Docker's resolver {guard.EMBEDDED_RESOLVER!r}, not {isolation.allowed!r}")
        if isolation.port is not None:
            raise RunError("a resolve spec opens Docker's resolver alone and takes no port")


def check_delivery(prof: profile.Profile, isolation: Isolation, credential: object, broker: object = None) -> None:
    """Refuse a key on the tool's standard input anywhere but the one call that takes it: every backend calls this first.

    A key handed a call is a broker.Credential, for a profile that names `credential_delivery: stdin`, and such a
    profile's call needs one, since its tool reads its standard input for it. A call takes its key from a broker or on
    its tool's standard input, never both, and a wrapped tool takes none there, since its standard input is the
    wrapper's control stream; profile.validate refuses such a profile, and this holds for one built some other way.
    """
    tool = prof.data.get("id")
    stdin = prof.credential_delivery == "stdin"
    if credential is None:
        if stdin:
            raise RunError(f"{tool} takes its key on its standard input, and the call was handed none")
        return
    if not isinstance(credential, brokers.Credential):
        raise RunError(f"a call's key on standard input is a broker.Credential, not {type(credential).__name__}")
    if broker is not None:
        raise RunError("a call takes its key from a broker or on its tool's standard input, not both")
    if not stdin:
        raise RunError(f"{tool} names no credential_delivery: stdin, so its tool takes no key on its standard input")
    if wrapped(prof, isolation):
        raise RunError("a wrapped tool's standard input is its control stream and takes no key")


@dataclass
class Outcome:
    """What came of one run: the tool's output, or why it stopped before the tool started.

    `guarded` says the guard came up, so the record can name the egress it allowed. `seconds` runs from the
    tool's start to the guard's removal. `unstopped` says the call's guard, or its tool's container, may not have been
    removed: for a stopped call `stopped` then names it, and for a tool that finished `cleanup` says why, beside the
    output in `proc`. `memory` is Docker's record of a memory kill in the tool's container.
    """

    proc: subprocess.CompletedProcess[bytes] | None = None
    stopped: str | None = None
    guarded: bool = False
    seconds: float | None = None
    unstopped: bool = False
    cleanup: str | None = None
    # The deadline had passed when the guard came up, so the tool never started; `stopped` says so.
    closed: bool = False
    # What the call's broker said it did, once it was closed; None for a call handed no broker or stopped before it.
    broker: brokers.Report | None = None
    # Docker's record of whether the memory limit killed a process in the tool's container, read once the tool exited
    # and before its removal; None for a call whose tool never returned. The caller fails a call it is not sure of.
    memory: MemoryRecord | None = None


@dataclass(frozen=True)
class MemoryRecord:
    """Whether Docker recorded an out-of-memory kill in a tool's container: its State.OOMKilled once the tool exited.

    `oom_killed` is True or False as the daemon recorded it, or None when Knight cannot read it, and then `why` says
    why in Knight's own words, never the daemon's. A process the kernel killed for the memory limit sets it whichever
    process it was, so a tool that exits 0 after its child was killed for memory carries True: the exit alone does not
    tell.
    """

    oom_killed: bool | None
    why: str | None = None


def memory_record(proc: subprocess.CompletedProcess[bytes], code: int) -> MemoryRecord:
    """The record `docker inspect --format {{json .State}}` gave in `proc`, for a tool whose docker run exited `code`.

    Unreadable when the inspect failed, wrote past MAX_STATE, printed anything but a JSON object, names no OOMKilled
    true or false, or names an exit code other than the one docker run gave, since then the State may not be this
    run's. The runtime is never asked: a runsc container's clean State reads as a runc one's.
    """
    if len(proc.stdout) > MAX_STATE:
        return MemoryRecord(None, f"docker inspect wrote more than {MAX_STATE} bytes")
    if proc.returncode != 0:
        return MemoryRecord(None, f"docker inspect exited with {proc.returncode}")
    try:
        state = json.loads(proc.stdout)
    except ValueError:
        return MemoryRecord(None, "docker inspect did not print JSON")
    if not isinstance(state, dict):
        return MemoryRecord(None, "docker inspect did not print a State object")
    oom = state.get("OOMKilled")
    if not isinstance(oom, bool):
        return MemoryRecord(None, "the State names no OOMKilled true or false")
    exit_code = state.get("ExitCode")
    if type(exit_code) is not int or exit_code != code:
        return MemoryRecord(None, f"the State's exit code is not the {code} docker run gave")
    return MemoryRecord(oom)


def _wall() -> datetime:
    return datetime.now(UTC)


def capped(timeout: int, deadline: datetime | None, now: datetime) -> int | None:
    """A tool's timeout cut to the whole seconds left before `deadline`, at least one; None once the deadline has passed."""
    if deadline is None:
        return timeout
    left = (deadline - now).total_seconds()
    if left <= 0:
        return None
    return min(timeout, max(1, int(left)))


# Asked with False before the guard starts and with True once it is up; returns why the call must not go on, or None.
Stopped = Callable[[bool], str | None]
# Why the read of a guard's own address gave none: the call's budget before its commit was spent at the read, or the
# read failed in a way guard.source_address does not word itself. Fixed words, so no text of the failure is kept.
SOURCE_SPENT = f"{guard.SOURCE_UNREAD}: the call's budget before its commit was spent"
SOURCE_FAILED = f"{guard.SOURCE_UNREAD}: the read failed on Knight's side"
# Why a call with no network, a `none` spec's, has no source address to hand its commit.
NO_SOURCE = "the call runs with no network, so no guard gives it a source address"


class Commit(Protocol):
    """The caller's commit (run.py): handed `source`, the address the call's guard gives the tool as its daemon reports
    it, `{"address": <address>, "reason": None}`, or `{"address": None, "reason": <fixed words>}` when there is none to
    read; returns None once the commit is written, or why the call may not start."""

    def __call__(self, *, source: dict[str, str | None]) -> str | None: ...


class Backend(Protocol):
    """A place to run tool containers, each behind a guard of its own or, for a `none` spec, with no network and no guard.
    Docker is the only one."""

    def image(self, prof: profile.Profile, engagement: str | None = None, *, bound: str | None = None) -> str:
        """The tool's image, built or found, and refused when its scan flags it and no waiver covers it (images.vet).
        A waiver applied goes into `engagement`'s audit chain. `bound` is the image as the call's exec_sha256 names it
        (binding.py): a folder that hashes to anything else raises images.SourceMoved before anything is built.
        Raises images.ImageError, profile.ProfileError or daemons.DaemonError."""
        ...

    def guard_image(self, engagement: str | None = None, *, bound: str | None = None) -> str:
        """The egress guard's image, built or found and vetted as `image` is, with `bound` as there. Raises
        images.SourceMoved, guard.GuardError or daemons.DaemonError."""
        ...

    def image_id(self, wanted: str) -> str | None:
        """The id this backend's daemon gives the image `wanted` now, or None when it has no such image.

        The daemon's own word, asked before the run: it says which image the daemon held then, never what ran,
        and a container still runs by its image's name. Raises daemons.DaemonError when the daemon fails in any way
        other than saying it has no such image, a daemon that does not answer in time included (daemons.DaemonTimeout),
        and images.ImageError when it gives an id that is not sha256:<64 hexadecimal characters>.
        """
        ...

    def lab_subnets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """The lab network's subnets on this backend; empty only when the daemon says it has no lab network.

        Raises daemons.DaemonError when the daemon fails, hangs or names a subnet Knight cannot read, so a lab address
        is never sent to the egress network for want of an answer.
        """
        ...

    def lab_gateways(self) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ipaddress.IPv4Address | ipaddress.IPv6Address | None]]:
        """Each of the lab network's subnets with the gateway the daemon reports for it, None where it reports none;
        empty only when the daemon says it has no lab network. Raises daemons.DaemonError as lab_subnets does, and when
        the daemon names a gateway Knight cannot read."""
        ...

    def egress_subnets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """The egress network's subnets on this backend, the network made to exist first, as a guard there would make it;
        the screen of a name off the lab refuses answers inside them. Raises daemons.DaemonError when the daemon does not
        answer or the network still does not exist, and the screen refuses on it."""
        ...

    def egress_fallback(self) -> bool:
        """Whether the egress network carries guard.FALLBACK_LABEL, the label it gets when made IPv4 only because the
        daemon refused IPv6. Raises daemons.DaemonError when the daemon does not show the network."""
        ...

    def identity(self) -> dict[str, Any]:
        """Who this backend's daemon is, asked now: `name` and `host` as Knight reaches it, the `id` it reports, `rootless`,
        the Docker Engine `version` it reports, or None, the `runtimes` it registers, each with its path and
        arguments as daemons.runtimes_from_info keeps them, and `desktop`, whether the reply names Docker Desktop's
        daemon (docker_desktop).

        Raises daemons.DaemonTimeout, a daemons.DaemonError, when the daemon does not answer within INFO_SECONDS, and
        daemons.DaemonError when it does not answer otherwise or answers with something Knight cannot record.
        """
        ...

    def run(
        self,
        prof: profile.Profile,
        argv: list[str],
        image: str | None,
        isolation: Isolation,
        *,
        name: str | None = None,
        timeout: int | None = None,
        stopped: Stopped | None = None,
        ran: Callable[[], None] | None = None,
        deadline: datetime | None = None,
        clock: Callable[[], datetime] | None = None,
        commit: Commit | None = None,
        step: Callable[[float], float] | None = None,
        broker: brokers.Launch | None = None,
        consume: daemons.Consumer | None = None,
        inputs: Sequence[tuple[str, str, bytes]] = (),
        credential: brokers.Credential | None = None,
    ) -> Outcome:
        """Run one tool container under `isolation`, behind a guard of its own, or with no network for a `none` spec.

        A `none` spec starts no guard and removes none: the stop is asked before and after where the guard would
        start, with nothing between, `step` is never asked, the window, the commit, the last stop and the timeout follow
        in the guarded order, the tool runs with `--network none` and the call's labels, and the outcome's `guarded`
        stays False.

        Raises RunError for a spec check_isolation refuses, or a gvisor spec check_runtime finds its daemon cannot run
        under runsc, both before anything is asked or started, and when the
        container could not run or was killed at its timeout; UnstoppedError, a RunError, when the daemon did not
        confirm the kill at the timeout or, after a run that failed, the guard's removal; guard.GuardError when the
        guard does not come up; and daemons.DaemonError when no docker command line can be found or, for a gvisor spec,
        when the daemon's identity cannot be read (check_runtime asks for it). A call stopped
        before its tool started returns its stop, with `unstopped` set when its guard may not have been removed. A
        tool that finished returns its output, with `unstopped` set and `cleanup` naming why when its guard's removal
        was not confirmed. `ran`, when
        given, is called as soon as the tool container is done, whatever came of it, while the guard is still up.
        `deadline`, the time the tool must be gone by (run.execute passes the call's hard deadline, never past the
        window end: commit.hard_deadline), cuts `timeout` to the seconds left on `clock` (the wall clock when
        None), measured once the commit is written and just before the tool starts, so a commit that waited on the
        chain's lock never lets the tool run past it; once it has passed, at the check before the commit or at that
        one, the tool never starts and the outcome is stopped with `closed` set. `commit`, when given, is called once the guard is up,
        the stop asked again and the window found open, just before the tool starts, and never after a stop: it
        writes the call's commit (run.py) and returns None, or why the call may not start, which stops it as a stop
        does, its guard removed. It is handed `source` as Commit says, the guard's address read just before it.
        After a commit that returns None the stop is asked once more, and a stop then keeps the tool from starting
        as any stop does. `step`, the call's budget before its commit (commit.Deadline.step), cuts each docker command
        of the guard's start to what is left of it, and raises commit.BudgetSpent once nothing is, the guard removed.
        `consume`, when given, is handed the tool's stdout as it arrives (daemons.bounded), under the same cap, and
        the outcome's stdout is then empty; what it raises is raised as the run's failure.

        `broker`, a broker.Launch the caller built, starts the call's credential broker (broker.py) in the guard's
        network once the timeout is cut, after the last stop asked and just before the tool, on this backend's daemon.
        No tool starts until the broker says it is ready: a broker.BrokerError it raises ends the call there with no
        tool started, its guard removed, and is raised as the run's failure. Once it is ready the stop is asked again
        and the timeout cut again, since its start takes time, so a halt or a window end in that time keeps the tool
        from starting. The broker is closed in the `finally`, before the guard is removed, and its report lands on the
        outcome's `broker`; a broker its close did not confirm gone marks the call unstopped as a guard that may still
        stand does. A launch on a `none` or `resolve` spec is refused with everything else check_isolation refuses,
        and the launch's key is zeroed on every path, a refused or stopped call's included. A call handed no broker
        runs exactly as it did before brokers existed.

        `inputs`, each a sha256 input member's name, the pin the harness checked it against and its bytes
        (run.check_input_members), go to a wrapped call's container as input frames after its control header, and the
        wrapper checks each against its pin again before the tool starts; a call that is not wrapped sends none.
        `credential`, a broker.Credential, is the key of a tool whose profile names `credential_delivery: stdin`, and
        such a call needs one. The tool runs with `-i`, and key_feed writes the key's one frame on its standard input
        once its `docker run` starts and closes it. check_delivery refuses a key with everything check_isolation
        refuses, and the key is zeroed on every path, a refused or stopped call's included. A call handed no key runs
        exactly as it did before.
        """
        ...

    def drop_guards(self, engagement: str) -> list[str]:
        """Tell every running guard of this engagement on this backend to drop all traffic; returns the guards told.

        Raises daemons.DaemonError when no docker command line can be found or the daemon does not answer, and
        daemons.UnconfirmedError when a guard that still runs did not drop its traffic.
        """
        ...

    def kill(self, engagement: str, lane: str | None = None) -> list[str]:
        """Kill every running container labelled with this engagement, or with this engagement and lane.

        Raises daemons.DaemonError when no docker command line can be found or the daemon does not answer, so a
        halt never reads a daemon it did not reach as one with nothing running, and daemons.UnconfirmedError when
        the daemon still lists a container it was told to kill.
        """
        ...

    def remove_created(self, engagement: str, lane: str | None = None) -> list[str]:
        """Remove every container in the created state labelled with this engagement, or with this engagement and lane.

        A halt calls it after the kill, for a container docker run had made and not yet started. Raises
        daemons.DaemonError when no docker command line can be found or the daemon does not answer, and
        daemons.UnconfirmedError when the daemon still lists a created container after its removal.
        """
        ...

    def labelled(self, engagement: str) -> daemons.Labelled:
        """Every container labelled with this engagement, in any state, each with its knight.call label (daemons.labelled).

        Raises daemons.DaemonError when no docker command line can be found or the daemon does not answer.
        """
        ...

    def kill_call(self, call_id: str) -> list[str]:
        """Remove every container labelled with this call, in any state, guards and name lookups included; returns the ids removed.

        Returns once a listing by the call's label shows none of them. Raises daemons.DaemonError when no docker command
        line can be found or the daemon does not answer, and daemons.UnconfirmedError when the daemon still lists one.
        """
        ...


def docker_desktop(info: dict[str, Any]) -> bool:
    """Whether a docker info reply names Docker Desktop's daemon, in its `OperatingSystem` or its `Name`, in any case.

    The same two fields confine.net_runtime_problems reads for doctor's knight-net rows, so the run loop refuses Docker
    Desktop behind knight-net's socket on every host, off macOS too, from the reply identity already holds.
    """
    named = f"{info.get('OperatingSystem') or ''} {info.get('Name') or ''}".lower()
    return "docker desktop" in named or "docker-desktop" in named


def backend(daemon: daemons.Daemon | None = None) -> Backend:
    """The backend for one call, on `daemon` or the lanes daemon, named once here so every command of the call reaches it."""
    return Docker(daemon or daemons.lanes())


def wrapped(prof: profile.Profile, isolation: Isolation) -> bool:
    """Whether a call runs under the in-image wrapper: its profile declares `output` and its spec is not a resolve lookup.

    The lab name lookup hands nmap's profile over in resolve mode and reads plain XML, so it runs the tool itself.
    Docker.run and tests/fakebackend.py both ask here, so the two cannot differ.
    """
    return prof.output_manifest is not None and isolation.mode != RESOLVE


# The smallest cap a member can run under; wire.header refuses a cap of 0. A call whose own cap leaves less than this
# once the framing is counted is refused before its tool starts (run.check_output_manifest).
MIN_MEMBER = 1


def member_caps(manifest: dict[str, int], keep: int) -> dict[str, int]:
    """The caps the members of `manifest` run under when Knight keeps at most `keep` bytes of the call's output.

    A manifest whose largest stream (frames.largest_stream: every member at its cap, with the framing) fits `keep` runs
    under its own caps. Otherwise one member's cap is cut so the member and its framing come to exactly `keep`: a
    catalog max_output_mb under the profile's cap then holds the member to what the container keeps, and a tool that
    writes more is killed by the wrapper at that cap, nothing trimmed. Several members are handed back as declared,
    since no one of them is the member to cut; run.check_output_manifest refuses those. The cut cap can be under
    MIN_MEMBER, which that check refuses too.
    """
    if len(manifest) != 1 or frames.largest_stream(manifest) <= keep:
        return dict(manifest)
    ((name, cap),) = manifest.items()
    return {name: min(cap, keep - frames.largest_stream({name: 0}))}


def control_header(
    prof: profile.Profile, argv: list[str], timeout: int, now: Callable[[], float] = time.time, *, keep: int | None = None,
    inputs: Sequence[tuple[str, str, bytes]] = (),
) -> bytes:
    """The control header for a wrapped call (wire.py): the tool's path, its arguments, the deadline, each input's name,
    size and pin when `inputs` names any, and its member.

    The deadline is WRAPPER_GRACE_SECONDS past the harness's own timeout on this host's clock. The call is classed as
    Knight's timeout once daemons.bounded's timeout fires, whatever the container does after, so it reads as the
    tool's own exit only when the daemon's clock runs ahead of this one by more than about that grace, less the short
    gap between building the header and starting the docker command. KILL_SECONDS bounds only the harness's docker
    kill after the timeout has classed the call.
    The member's cap is the one it runs under when Knight keeps `keep` bytes of the call's output (member_caps), or
    MAX_OUTPUT when no cap is given, so the wrapper kills a tool past it before the container's own cap is reached.
    """
    manifest = member_caps(prof.output_manifest or {}, MAX_OUTPUT if keep is None else keep)
    deadline_ms = int((now() + timeout + WRAPPER_GRACE_SECONDS) * 1000)
    pins = [(name, pin, len(data)) for name, pin, data in inputs]
    return wire.header(prof.binary, argv[1:], deadline_ms, list(manifest.items()), pins)


def control_feed(header: bytes, inputs: bytes = b"") -> daemons.Feed:
    """A stdin feed for daemons.bounded: `header`, then `inputs`, the input frames of a header that names inputs
    (wire.input_frames), then a heartbeat each wire.INTERVAL_SECONDS until the process ends."""

    def feed(pipe: IO[bytes], ended: threading.Event) -> None:
        pipe.write(header + inputs)
        pipe.flush()
        while not ended.wait(wire.INTERVAL_SECONDS):
            pipe.write(wire.HEARTBEAT)
            pipe.flush()

    return feed


def key_feed(credential: brokers.Credential) -> daemons.Feed:
    """A stdin feed for daemons.bounded that writes the key's one frame (broker.write_frame) and zeroes the key.

    It returns once the frame is written, and daemons' writer closes the pipe then, so the tool reads one frame and the
    end of its input. The key is zeroed in the `finally`, after a write the tool's closed pipe refused too.
    """

    def feed(pipe: IO[bytes], ended: threading.Event) -> None:
        try:
            brokers.write_frame(pipe, credential.key)
        finally:
            credential.zero()

    return feed


def container_argv(
    prof: profile.Profile, argv: list[str], network: str, name: str, run_id: str, engagement: str, lane: str = "", image: str | None = None, *, daemon: daemons.Daemon,
    call_id: str | None = None, attempt: int | None = None, deadline: datetime | None = None, runtime: str | None = None, wrapped: bool = False,
    stdin: bool = False,
) -> list[str]:
    if runtime is not None and network != NONE:
        # A second stop under class_refusal, whatever spec reached here: the one runtime Knight names is gVisor's, and
        # it never runs on a network (scripts/check_repo.py check_runsc_network reads every call site for the same rule).
        raise RunError(f"runtime {runtime!r} runs only on network {NONE!r}: {UNGUARDED_GVISOR}; network {network!r} is refused (decision 0020, as amended)")
    if not image:
        # The backend made the image ready before the call was claimed; a build here would land on whatever daemon built it.
        raise RunError(f"no image was made ready for {prof.data.get('id')!r}; the backend makes it ready before the call is claimed")
    # --log-driver none: Docker keeps no copy of the tool's output under its data root, so the output lives only in
    # the folders records.py writes under $KNIGHT_HOME (06-build-review).
    # No --rm: Docker's State of the container, which alone records whether the memory limit killed a process in it,
    # lasts only until the container is removed, so Docker.run reads it and then removes the container itself.
    cmd = daemon.argv(
        "run", "--log-driver", "none", "--name", name,
        "--label", f"knight.run={run_id}",
        "--label", f"knight.engagement={engagement}",
        "--label", f"knight.lane={lane}",
        # The call this container belongs to, as its guard is labelled (guard.call_labels), so a sweep finds both.
        *guard.call_labels(call_id, attempt, deadline),
        "--network", network,
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only", "--tmpfs", f"/tmp:rw,noexec,nosuid,size={prof.tmp_mb}m",
        "--user", "65534:65534",
        "--memory", str(prof.data.get("memory", "512m")),
        "--pids-limit", str(prof.data.get("pids", 128)),
        "--cpus", "1",
        # A gvisor call's runtime, named after --cpus so every other word stays where it was; runc names none.
        *(("--runtime", runtime) if runtime else ()),
    )
    for cap in prof.data.get("capabilities") or []:
        cmd += ["--cap-add", cap]
    if wrapped:
        # The wrapper is the entrypoint, with stdin open for its control stream; the tool's path, its arguments and the
        # deadline travel in the control header, so nothing follows the image. --init=false overrides a daemon whose
        # daemon.json sets "init": true, so docker-init never takes process 1: the wrapper's kills, its sweep and the
        # kernel's guard of a namespace's init hold only while the wrapper is process 1.
        return cmd + ["--init=false", "-i", "--entrypoint", WRAPPER, image]
    # The binary is the entrypoint and argv[1:] its arguments: no shell parses them. A tool that takes its key on its
    # standard input (key_feed) runs with it open; every other call's words are as they were.
    return cmd + [*(("-i",) if stdin else ()), "--entrypoint", prof.binary, image, *argv[1:]]


def _capture(
    cmd: list[str], name: str, timeout: int, *, kill: Callable[[str], str | None], env: dict[str, str] | None = None, cap: int | None = None,
    feed: daemons.Feed | None = None, consume: daemons.Consumer | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Run a container and read at most `cap` + 1 bytes of stdout and MAX_STDERR of stderr; `cap` is MAX_OUTPUT when None.

    A tool that writes more is killed as soon as it passes the limit, so a
    compromised or hostile tool cannot make Knight hold more than the caps in
    memory. The extra byte lets the caller see that stdout went over. `kill`
    kills the container by name on the daemon it runs on; rebuilding a kill
    from `cmd` would drop the daemon flag and reach the shell's daemon. A
    kill for output over the cap that does not take leaves the container to
    finish or to reach its timeout, whose kill is checked. `feed`, for a wrapped call, writes the container's stdin.
    `consume`, for a framed call, is handed stdout as it arrives in place of the buffer, under the same limit and the
    same kill (daemons.bounded).
    """
    limits = ((MAX_OUTPUT if cap is None else cap) + 1, MAX_STDERR)
    given: dict[str, Any] = {}
    if feed is not None:
        given["feed"] = feed
    if consume is not None:
        given["consume"] = consume
    return daemons.bounded(cmd, timeout, limits, lambda proc: kill(name), env, **given)


def _container(
    cmd: list[str], name: str, timeout: int, *, kill: Callable[[str], str | None], env: dict[str, str] | None = None, cap: int | None = None,
    feed: daemons.Feed | None = None, consume: daemons.Consumer | None = None,
) -> subprocess.CompletedProcess[bytes]:
    handed: list[bool] = []

    def consumed(stream: daemons.Handed) -> None:
        handed.append(True)
        if consume is not None:
            consume(stream)

    try:
        proc = _capture(cmd, name, timeout, kill=kill, env=env, cap=cap, feed=feed, consume=None if consume is None else consumed)
        if consume is not None and not handed:
            # A capture that kept stdout whole in place of handing it on (a stand-in for _capture) has it handed here,
            # under the same limit, so the consumer reads every stream one way and the outcome holds no copy of it.
            daemons.hand(io.BytesIO(proc.stdout), (MAX_OUTPUT if cap is None else cap) + 1, lambda: None, consume)
            proc = subprocess.CompletedProcess(proc.args, proc.returncode, b"", proc.stderr)
        return proc
    except subprocess.TimeoutExpired as exc:
        left = kill(name)
        if left is None:
            raise RunError(f"tool did not finish in {timeout} seconds and was killed") from exc
        raise UnstoppedError(f"tool did not finish in {timeout} seconds and Knight could not confirm its kill: {left}; its container {name} may still run") from exc


def ended(
    why: str | None, proc: subprocess.CompletedProcess[bytes] | None, failed: Exception | None, left: Exception | None, seconds: float,
) -> Outcome:
    """What one run comes to once its guard's removal was tried: Docker.run and tests/fakebackend.py both end here.

    `why` is the stop asked once the guard was up, `proc` the tool's output, `failed` what the run raised, and `left`
    why the guard may still stand, or None once it is removed. A guard that may still stand never replaces what the
    run came to: a stop stays a stop, with the guard named, a failure keeps its message and its cause, so a tool
    killed at its timeout still reads as Knight's timeout, and a tool that finished keeps its output, with the guard
    named in `cleanup`. Each way the call is marked unstopped. After its commit the chain keeps its start open until a
    halt reaches its daemon or knight reconcile confirms the kill and writes a `slot_release`. Before the commit (a
    name lookup, or a guard refused before its tool) no start exists, and a halt or knight reconcile's orphan sweep
    finds the containers by their labels.
    """
    if left is not None:
        if failed is not None:
            cause = failed.__cause__ if isinstance(failed, RunError) and failed.__cause__ is not None else left
            raise UnstoppedError(f"{failed}; {left}") from cause
        if why:
            return Outcome(stopped=f"{why}; {left}", guarded=True, unstopped=True)
        # The tool finished, so what it wrote stands; only its guard may still stand, and the caller records that.
        return Outcome(proc=proc, guarded=True, seconds=seconds, unstopped=True, cleanup=str(left))
    if failed is not None:
        raise failed
    if why:
        return Outcome(stopped=why, guarded=True)
    return Outcome(proc=proc, guarded=True, seconds=seconds)


def broker_left(report: brokers.Report | None, name: str, left: Exception | None) -> Exception | None:
    """`left`, why the guard may still stand, with the call's broker added when its close did not confirm it gone.

    A broker that may still run may still hold its key, so the call is marked unstopped for it as it is for a guard
    that may still stand: Docker.run and tests/fakebackend.py both hand ended() what this returns.
    """
    if report is None or not report.unstopped:
        return left
    still = f"the broker {name}-broker may still run"
    if left is None:
        return RunError(still)
    both = RunError(f"{left}; {still}")
    both.__cause__ = left
    return both


def both_left(container_left: Exception | None, left: Exception | None) -> Exception | None:
    """`left`, why the guard may still stand, with the tool's container added when its removal was not confirmed.

    The container carries the call's labels, so the call is marked unstopped for it as for its guard, and knight
    reconcile's sweep by those labels removes it.
    """
    if container_left is None:
        return left
    if left is None:
        return container_left
    both = RunError(f"{container_left}; {left}")
    both.__cause__ = left
    return both


def broker_unstarted(failed: Exception | None, left: Exception | None) -> None:
    """Raise `failed`, a broker that did not start, with `left` added when its guard's removal was not confirmed.

    No tool started beside it and no request went out, so the call stays a broker that did not start, with nothing
    sent, rather than a run error, and BrokerError.left says what may still stand so the call is marked unstopped.
    Docker.run and tests/fakebackend.py both call this before ended(); it returns for any other run.
    """
    if not isinstance(failed, brokers.BrokerError) or left is None:
        return
    failed.left = f"{failed.left}; {left}" if failed.left else str(left)
    failed.args = (f"{failed}; {left}",)
    raise failed


class Docker:
    """Containers on one local Docker daemon, each tool behind a guard container of its own, except a `none` spec's, which has no network and no guard."""

    def __init__(self, daemon: daemons.Daemon) -> None:
        self.daemon = daemon

    def image(self, prof: profile.Profile, engagement: str | None = None, *, bound: str | None = None) -> str:
        if "build" in prof.data:
            return images.ensure(prof.data["build"], daemon=self.daemon, engagement=engagement, bound=bound)
        return prof.data["image"]

    def guard_image(self, engagement: str | None = None, *, bound: str | None = None) -> str:
        return guard.ensure_image(daemon=self.daemon, engagement=engagement, bound=bound)

    def image_id(self, wanted: str) -> str | None:
        return images.image_id(wanted, daemon=self.daemon)

    def lab_subnets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return self._subnets(lab.NETWORK, "the lab network")

    def lab_gateways(self) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ipaddress.IPv4Address | ipaddress.IPv6Address | None]]:
        # Docker gives an IPv6 network with an ip_range and no gateway named the first free address of that range, so
        # only the daemon's own report places the gateway; IPAM.Config holds each subnet beside its gateway.
        shown = "the lab network"
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        out = self._inspect(lab.NETWORK, "{{json .IPAM.Config}}")
        if out is None or out.strip() in ("", "null"):
            return []
        try:
            config = json.loads(out)
        except ValueError:
            config = None
        if not isinstance(config, list) or not all(isinstance(e, dict) and isinstance(e.get("Subnet"), str) for e in config):
            raise daemons.DaemonError(f"{where} gave {shown} an address configuration Knight cannot read")
        found: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ipaddress.IPv4Address | ipaddress.IPv6Address | None]] = []
        for entry in config:
            try:
                net = ipaddress.ip_network(entry["Subnet"])
            except ValueError as exc:
                raise daemons.DaemonError(f"{where} gave {shown} a subnet Knight cannot read: {parse.clean(entry['Subnet'])[:80]!r}") from exc
            said = entry.get("Gateway")
            if said is None or said == "":
                found.append((net, None))
                continue
            try:
                if not isinstance(said, str):
                    raise ValueError(said)
                found.append((net, ipaddress.ip_address(said)))
            except ValueError as exc:
                raise daemons.DaemonError(f"{where} gave {shown} a gateway Knight cannot read: {parse.clean(str(said))[:80]!r}") from exc
        return found

    def egress_subnets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        # A guard creates the network only after the claim, and Docker picks a new network's subnet from its free pools
        # then. Read before that, the network has no subnet, and the screen would pass an answer inside the one about to
        # be made, its gateway on the Docker host included.
        try:
            guard.ensure_egress_network(daemon=self.daemon)
        except guard.GuardError as exc:
            raise daemons.DaemonError(f"the Docker daemon {self.daemon.name} at {self.daemon.host} did not answer: {exc}") from exc
        # ensure_egress_network leaves a network the daemon would not create missing, so a network still missing here
        # is one the daemon did not create: read as no subnets, it would pass the very answer the read is for.
        return self._subnets(guard.EGRESS_NETWORK, f"the {guard.EGRESS_NETWORK} network", created=True)

    def egress_fallback(self) -> bool:
        try:
            return guard.egress_fallback(daemon=self.daemon)
        except guard.GuardError as exc:
            raise daemons.DaemonError(f"the Docker daemon {self.daemon.name} at {self.daemon.host} did not answer: {exc}") from exc

    def _subnets(self, network: str, shown: str, created: bool = False) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """The subnets Docker gives `network`; none when the daemon has no such network, unless the network was just
        made to exist (`created`), when a missing one raises daemons.DaemonError."""
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        out = self._inspect(network, "{{range .IPAM.Config}}{{.Subnet}} {{end}}", created)
        found = []
        for word in (out or "").split():
            try:
                found.append(ipaddress.ip_network(word))
            except ValueError as exc:
                raise daemons.DaemonError(f"{where} gave {shown} a subnet Knight cannot read: {parse.clean(word)[:80]!r}") from exc
        return found

    def _inspect(self, network: str, template: str, created: bool = False) -> str | None:
        """What `docker network inspect` prints for `network` with the format `template`, or None when the daemon has
        no such network, unless the network was just made to exist (`created`), when a missing one raises
        daemons.DaemonError. Any other failure, a hang or an answer past MAX_INFO raises daemons.DaemonError."""
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        try:
            proc = daemons.bounded(
                self.daemon.argv("network", "inspect", network, "--format", template),
                NETWORK_SECONDS, (MAX_INFO + 1, MAX_INFO), lambda p: p.kill(), self.daemon.env(),
            )
        except subprocess.TimeoutExpired as exc:
            raise daemons.DaemonError(f"{where} did not answer: docker network inspect did not finish in {NETWORK_SECONDS} seconds") from exc
        except OSError as exc:
            raise daemons.DaemonError(f"{where} did not answer: {exc}") from exc
        said = daemons.reason(proc, "docker network inspect") if proc.returncode != 0 else ""
        # Only Docker's own words for a network it does not have mean no such network: anything else would leave a lab
        # address unplaced, sent to the egress bridge and out by the host's default route, or an answer inside one of
        # Knight's own networks unscreened.
        if proc.returncode != 0 and re.search(NO_NETWORK.format(re.escape(network)), said):
            if created:
                raise daemons.DaemonError(f"{where} has no {network!r} network after Knight asked it to create one, so the subnet Docker will give it cannot be read")
            return None
        if proc.returncode != 0:
            raise daemons.DaemonError(f"{where} did not answer: {said}")
        if len(proc.stdout) > MAX_INFO:
            raise daemons.DaemonError(f"{where} answered docker network inspect with more than {MAX_INFO} bytes")
        return proc.stdout.decode("utf-8", "replace")

    def identity(self) -> dict[str, Any]:
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        try:
            proc = daemons.bounded(self.daemon.argv("info", "--format", "{{json .}}"), INFO_SECONDS, (MAX_INFO + 1, MAX_INFO), lambda p: p.kill(), self.daemon.env())
        except subprocess.TimeoutExpired as exc:
            raise daemons.DaemonTimeout(f"{where} did not answer: docker info did not finish in {INFO_SECONDS} seconds") from exc
        if len(proc.stdout) > MAX_INFO:
            raise daemons.DaemonError(f"{where} answered docker info with more than {MAX_INFO} bytes")
        try:
            info = json.loads(proc.stdout) if proc.stdout.strip() else None
        except ValueError:
            info = None
        # With a format, docker info prints what it has and names an unreachable daemon in ServerErrors, maybe with exit 0.
        errors = info.get("ServerErrors") if isinstance(info, dict) else None
        if proc.returncode != 0 or errors:
            lines = proc.stderr.decode("utf-8", "replace").strip().splitlines()
            said = str(errors[0]) if isinstance(errors, list) and errors else lines[-1] if lines else ""
            # Control characters from a daemon's error never reach a record, the chain or the terminal.
            raise daemons.DaemonError(f"{where} did not answer: {parse.clean(said) or f'docker info exited with {proc.returncode}'}")
        if not isinstance(info, dict):
            raise daemons.DaemonError(f"{where} answered docker info with something other than a JSON object")
        found = info.get("ID")
        if not isinstance(found, str) or not DAEMON_ID.fullmatch(found):
            raise daemons.DaemonError(f"{where} reported an id Knight cannot record")
        return {"name": self.daemon.name, "host": self.daemon.host, "id": found, "rootless": daemons.rootless_from_info(info), "version": daemons.engine_version(info),
                "runtimes": daemons.runtimes_from_info(info), "desktop": docker_desktop(info)}

    def _kill(self, name: str) -> str | None:
        """Kill one container by name: None once the daemon confirms it does not run, else why Knight cannot say so.

        Bounded, so a daemon that stalls here never holds the call, and its reply is never read, so none of it is kept.
        A kill that did not exit 0 in time is checked with one bounded docker ps for the name: a container that
        exited on its own at its timeout is gone, and its kill fails for that alone.
        """
        try:
            code = subprocess.run(self.daemon.argv("kill", name), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=KILL_SECONDS, check=False, env=self.daemon.env()).returncode
            why = None if code == 0 else f"docker kill exited with {code}"
        except subprocess.TimeoutExpired:
            why = f"docker kill did not finish in {KILL_SECONDS} seconds"
        except (OSError, daemons.DaemonError) as exc:
            why = f"docker kill could not run: {exc}"
        if why is None:
            return None
        try:
            # The pattern takes the name with or without the leading slash Docker stores it with.
            listed = daemons.running(self.daemon, "--filter", f"name=^/?{name}$")
        except daemons.DaemonError as exc:
            return f"{why}, and {exc}"
        return f"{why}, and docker ps still lists it" if listed or listed.more else None

    def _memory(self, name: str, code: int) -> MemoryRecord:
        """Docker's record of a memory kill in the exited tool container `name`, read on the call's own daemon.

        Bounded in time and size, so a daemon that stalls or answers at length never holds the call; a read that
        fails in any way is unreadable, which the caller fails closed. An interrupt is never swallowed.
        """
        try:
            proc = daemons.bounded(
                self.daemon.argv("inspect", "--format", "{{json .State}}", "--", name), INSPECT_SECONDS, (MAX_STATE + 1, MAX_STATE), lambda p: p.kill(),
                self.daemon.env(),
            )
        except subprocess.TimeoutExpired:
            return MemoryRecord(None, f"docker inspect did not finish in {INSPECT_SECONDS} seconds")
        except (OSError, daemons.DaemonError) as exc:
            return MemoryRecord(None, f"docker inspect could not run: {exc}")
        return memory_record(proc, code)

    def _discard(self, name: str) -> Exception | None:
        """Remove the tool container `name` with docker rm -f: None once the daemon confirms it gone, else why it may stand.

        A container already gone counts as removed. One that may still stand carries the call's labels, so the call is
        marked unstopped and knight reconcile removes it.
        """
        try:
            why = daemons.failure(self.daemon, "rm", "-f", "--", name)
        except daemons.DaemonError as exc:
            why = str(exc)
        if why is None or "No such container" in why:
            return None
        return RunError(f"container {name} may not have been removed: {why}")

    def _source(self, guard_name: str, isolation: Isolation, step: Callable[[float], float] | None) -> dict[str, str | None]:
        """What the commit is handed as its source: the guard's address as its daemon reports it, or None and fixed
        words why it could not be read. The read's limit is guard.SOURCE_SECONDS or half of what `step`, the call's
        budget before its commit, leaves, whichever is less: a read that hangs leaves the commit the other half, so an
        unread address never spends the budget the call commits with. A spent budget gives SOURCE_SPENT, the guard's own
        fixed reason is kept, and any other failure of the read gives SOURCE_FAILED. A read that fails never stops the
        call; the commit, handed it, decides."""
        try:
            seconds = min(guard.SOURCE_SECONDS, step(math.inf) / 2) if step is not None else guard.SOURCE_SECONDS
            return {"address": guard.source_address(guard_name, isolation.network, isolation.allowed or "", daemon=self.daemon, seconds=seconds), "reason": None}
        except commits.BudgetSpent:
            return {"address": None, "reason": SOURCE_SPENT}
        except guard.GuardError as exc:
            return {"address": None, "reason": str(exc)}
        except Exception:  # noqa: BLE001 - any other failure of the read is a null address in fixed words, never the call's end
            return {"address": None, "reason": SOURCE_FAILED}

    def _remove(self, guard_name: str) -> Exception | None:
        """Remove a call's guard: None once guard.stop confirms it is gone, else the error that says it may still stand."""
        try:
            guard.stop(guard_name, daemon=self.daemon)
        except (guard.GuardError, daemons.DaemonError) as exc:
            return exc
        return None

    def run(
        self,
        prof: profile.Profile,
        argv: list[str],
        image: str | None,
        isolation: Isolation,
        *,
        name: str | None = None,
        timeout: int | None = None,
        stopped: Stopped | None = None,
        ran: Callable[[], None] | None = None,
        deadline: datetime | None = None,
        clock: Callable[[], datetime] | None = None,
        commit: Commit | None = None,
        step: Callable[[float], float] | None = None,
        broker: brokers.Launch | None = None,
        consume: daemons.Consumer | None = None,
        inputs: Sequence[tuple[str, str, bytes]] = (),
        credential: brokers.Credential | None = None,
    ) -> Outcome:
        try:
            return self._run(prof, argv, image, isolation, name, timeout, stopped, ran, deadline, clock, commit, step, broker, consume, inputs, credential)
        finally:
            # broker.start zeroes the key once the broker has it; a call refused or stopped before that zeroes it here.
            if isinstance(broker, brokers.Launch) and isinstance(broker.credential, brokers.Credential):
                broker.credential.zero()
            # key_feed zeroes a tool's own key once it is written; a call refused or stopped before that zeroes it here.
            if isinstance(credential, brokers.Credential):
                credential.zero()

    def _run(
        self,
        prof: profile.Profile,
        argv: list[str],
        image: str | None,
        isolation: Isolation,
        name: str | None,
        timeout: int | None,
        stopped: Stopped | None,
        ran: Callable[[], None] | None,
        deadline: datetime | None,
        clock: Callable[[], datetime] | None,
        commit: Commit | None,
        step: Callable[[float], float] | None,
        launch: brokers.Launch | None,
        consume: daemons.Consumer | None,
        inputs: Sequence[tuple[str, str, bytes]] = (),
        credential: brokers.Credential | None = None,
    ) -> Outcome:
        timeout = prof.timeout_seconds if timeout is None else timeout
        check_isolation(isolation, broker=launch)
        check_delivery(prof, isolation, credential, launch)
        check_runtime(isolation, self.identity)
        why = stopped(False) if stopped else None
        if why:
            return Outcome(stopped=why)
        name = name or f"knight-{secrets.token_hex(6)}"
        guard_name = f"{name}-guard"
        # A none spec has no network, so no guard: the tool runs on Docker's none network and nothing is removed after it.
        guarded = isolation.mode != NONE
        if guarded:
            # A brokered call's tool shares the guard's namespace with its broker, so the guard opens the destination
            # to the broker's user alone. Every other call's guard is started with no owner, as before.
            owner: dict[str, Any] = {"owner": int(brokers.UID.split(":")[0])} if launch is not None else {}
            guard.start(
                isolation.allowed, isolation.network, guard_name, isolation.run_id, isolation.engagement, isolation.lane,
                port=isolation.port, image=isolation.guard_image, daemon=self.daemon, resolve=isolation.mode == RESOLVE,
                call_id=isolation.call_id, attempt=isolation.attempt, deadline=isolation.deadline, until=isolation.until, step=step, **owner,
            )
        why: str | None = None
        closed = window_cut = False
        proc: subprocess.CompletedProcess[bytes] | None = None
        failed: Exception | None = None
        handle: brokers.Handle | None = None
        report: brokers.Report | None = None
        memory: MemoryRecord | None = None
        discarded: Exception | None = None
        started = time.monotonic()
        try:
            # Starting the guard can take a while; a halt or a stop in that time still stops the tool.
            why = stopped(True) if stopped else None
            if not why and capped(timeout, deadline, (clock or _wall)()) is None:
                # The window end is checked after the guard start, so a call whose time ran out meanwhile commits nothing.
                why, closed = "the engagement window ended before the tool started", True
            if not why and commit is not None:
                # The call's commit, after the stop check: nothing it spends is written for a call stopped here. It is
                # handed the source address the guard gives the tool, read now the guard is up; a none spec has none.
                why = commit(source=self._source(guard_name, isolation, step) if guarded else {"address": None, "reason": NO_SOURCE})
                if not why and stopped:
                    # Asked once more now the commit is written, outside the chain's lock, so a halt or a stop that
                    # landed while the commit was written still keeps the tool from starting; the call's outcome then
                    # names the commit and closes it.
                    why = stopped(True)
            if not why:
                # The tool's timeout is cut to what is left once the commit is written, since a commit that waited on
                # the chain's lock spent part of the time, so the tool never runs past its deadline or the window end.
                cut = capped(timeout, deadline, (clock or _wall)())
                if cut is None:
                    why, closed = "the engagement window ended before the tool started", True
                else:
                    window_cut, timeout = cut < timeout, cut
            if not why and launch is not None:
                # The broker starts last before the tool, in the guard's network, and returns only once it says it is
                # ready; a BrokerError lands in `failed` below, so no tool starts beside a broker that is not ready.
                # It can take broker.READY_SECONDS, so a bound call names it as its docker run in flight, in its start stage.
                with observe.stage("start"), observe.in_flight("docker run"):
                    handle = brokers.start(
                        launch.spec, launch.credential, daemon=self.daemon, name=name, image=launch.image, guard_name=guard_name,
                        run_id=isolation.run_id, engagement=isolation.engagement, lane=isolation.lane,
                        call_id=isolation.call_id, attempt=isolation.attempt, deadline=isolation.deadline,
                    )
                # Its start can take up to broker.READY_SECONDS, so a halt or a stop in that time, or the window's
                # end, still keeps the tool from starting, as for the guard's start.
                why = stopped(True) if stopped else None
                if not why:
                    cut = capped(timeout, deadline, (clock or _wall)())
                    if cut is None:
                        why, closed = "the engagement window ended before the tool started", True
                    else:
                        window_cut, timeout = window_cut or cut < timeout, cut
            if not why:
                wrap = wrapped(prof, isolation)
                if guarded and isolation.isolation == "gvisor":
                    raise RunError(UNGUARDED_GVISOR)
                # The network and the runtime hang on the same `guarded` test, which check_runsc_network reads: a
                # guarded or resolve gvisor spec never gets here, since check_isolation refused it above by class.
                cmd = container_argv(
                    prof, argv, f"container:{guard_name}" if guarded else NONE, name, isolation.run_id, isolation.engagement, isolation.lane, image, daemon=self.daemon,
                    call_id=isolation.call_id, attempt=isolation.attempt, deadline=isolation.deadline,
                    runtime="runsc" if not guarded and isolation.isolation == "gvisor" else None, wrapped=wrap, stdin=credential is not None,
                )
                # Built from the timeout as cut above, so the wrapper's deadline is past the kill this call waits for.
                keep = isolation.max_output or MAX_OUTPUT
                feed = (
                    control_feed(
                        control_header(prof, argv, timeout, keep=keep, inputs=inputs),
                        wire.input_frames([(member, data) for member, _, data in inputs]) if inputs else b"",
                    )
                    if wrap else None
                )
                if credential is not None:
                    # check_delivery has refused a key for a wrapped tool, so this feed is the tool's standard input alone.
                    feed = key_feed(credential)
                started = time.monotonic()
                try:
                    try:
                        # A call bound to this thread (observe.bind, knightd's pump) is named with its docker run in flight, in
                        # its start stage unless this is a name lookup's container, which runs before the call commits.
                        with observe.stage("start") if isolation.mode != RESOLVE else contextlib.nullcontext(), observe.in_flight("docker run"):
                            proc = _container(cmd, name, timeout, kill=self._kill, env=self.daemon.env(), cap=keep, feed=feed, consume=consume)
                    finally:
                        if ran:
                            ran()
                    # Read before the removal below, which takes the record with the container.
                    memory = self._memory(name, proc.returncode)
                finally:
                    # Every path out of the run removes the container, a timeout, a failed read and an interrupt included.
                    discarded = self._discard(name)
        except Exception as exc:  # noqa: BLE001 - held until the guard's removal is tried, which may add that the guard still stands
            failed = exc
        finally:
            try:
                # The broker never outlives the tool: closed first, while its guard still stands. Its close can take
                # broker.CLOSE_SECONDS, so it is named as its start is.
                if handle is not None:
                    with observe.stage("start"), observe.in_flight("docker run"):
                        report = handle.close()
            finally:
                left = self._remove(guard_name) if guarded else None
        left = broker_left(report, name, both_left(discarded, left))
        broker_unstarted(failed, left)
        try:
            outcome = ended(why, proc, failed, left, round(time.monotonic() - started, 3))
        except RunError as exc:
            exc.window_cut = window_cut and isinstance(exc.__cause__, subprocess.TimeoutExpired)
            exc.broker = report
            raise
        outcome.closed, outcome.guarded, outcome.broker, outcome.memory = closed, guarded, report, memory
        return outcome

    def drop_guards(self, engagement: str) -> list[str]:
        return guard.drop_all(engagement, daemon=self.daemon)

    def kill(self, engagement: str, lane: str | None = None) -> list[str]:
        filters = _labelled(engagement, lane)
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        cut = f"listed more running containers than the {daemons.MAX_PS} bytes of docker ps Knight reads"
        listing = daemons.running(self.daemon, *filters)
        lists, rounds = 1, 0
        killed: list[str] = []
        # Ids a failed docker kill named, with why: in doubt until a whole listing leaves them out, which means they
        # stopped, or any listing shows them, which means they run on; those are refused and not told again.
        doubt: dict[str, str] = {}
        refused: dict[str, str] = {}
        while True:
            told = [cid for cid in listing if cid not in killed and cid not in refused]
            if not told or rounds == daemons.ROUNDS:
                break
            rounds += 1
            # Every id listed, MAX_IDS to a docker kill.
            for start in range(0, len(told), daemons.MAX_IDS):
                batch = told[start : start + daemons.MAX_IDS]
                # `--` ends the options, so even an id that got past the check could never be read as a flag.
                failed = daemons.failure(self.daemon, "kill", "--", *batch)
                if failed is None:
                    killed += batch
                else:
                    doubt.update(dict.fromkeys(batch, failed))
            if not doubt and not listing.more:
                break
            # A kill that failed, or a reply cut at the cap: the daemon is listed again. docker kill fails as a whole
            # when one id fails, and an id fails when its container exited meanwhile, so what the daemon lists now
            # decides; and the containers a cut reply left out show once those killed are gone.
            try:
                listing = daemons.running(self.daemon, *filters)
            except daemons.DaemonError as exc:
                failures = {**refused, **doubt}
                said = f"did not kill {daemons.named(list(failures))}: {next(iter(failures.values()))}; listing them again: {exc}" if failures else f"{cut}, and listing them again failed: {exc}"
                raise daemons.UnconfirmedError(f"{where} {said}", killed, list(failures)[: daemons.MAX_IDS]) from exc
            lists += 1
            for cid in list(doubt):
                if cid in listing:
                    refused[cid] = doubt.pop(cid)
                elif not listing.more:
                    # While a listing is cut at the cap, an id missing from it may still run past the cut.
                    killed.append(cid)
                    del doubt[cid]
        # Whatever the daemon still lists may run. An id listed again after its kill counts only while the reply is
        # cut; a second sweep a second later checks the others.
        failures = {**refused, **doubt}
        others = [cid for cid in listing if cid not in failures and (listing.more or cid not in killed)]
        if not failures and not others and not listing.more:
            return killed
        said = []
        if failures:
            said.append(f"did not kill {daemons.named(list(failures))}: {next(iter(failures.values()))}")
        if others:
            said.append(f"still listed {daemons.named(others)}")
        if listing.more:
            said.append(cut if listing else f"{cut}, with no container id in what it read")
        left = [*failures, *others]
        raise daemons.UnconfirmedError(
            f"{where} {'; '.join(said)}, after {_count(lists, 'listing')} and {_count(rounds, 'round')} of kills",
            [cid for cid in killed if cid not in left], left[: daemons.MAX_IDS],
        )


    def remove_created(self, engagement: str, lane: str | None = None) -> list[str]:
        filters = _labelled(engagement, lane)
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        listing = daemons.created(self.daemon, *filters)
        removed: list[str] = []
        failures: dict[str, str] = {}
        for start in range(0, len(listing), daemons.MAX_IDS):
            batch = listing[start : start + daemons.MAX_IDS]
            # -f removes a container that started meanwhile too; `--` ends the options, as for a kill.
            failed = daemons.failure(self.daemon, "rm", "-f", "--", *batch)
            if failed is None:
                removed += batch
            else:
                failures.update(dict.fromkeys(batch, failed))
        if not failures and not listing.more:
            return removed
        # docker rm fails as a whole when one id fails, and an id fails when its container went meanwhile, so what the
        # daemon lists now decides: whatever it still lists as created may yet start.
        said = [f"did not remove {daemons.named(list(failures))}: {next(iter(failures.values()))}"] if failures else []
        try:
            again = daemons.created(self.daemon, *filters)
        except daemons.DaemonError as exc:
            if listing.more:
                said.append(f"listed more created containers than the {daemons.MAX_PS} bytes of docker ps Knight reads")
            raise daemons.UnconfirmedError(f"{where} {'; '.join(said)}; listing them again: {exc}", removed, list(failures)[: daemons.MAX_IDS]) from exc
        if not again and not again.more:
            return removed
        if again:
            said.append(f"still listed {daemons.named(list(again))} as created after docker rm -f")
        if again.more:
            said.append(f"listed more created containers than the {daemons.MAX_PS} bytes of docker ps Knight reads")
        raise daemons.UnconfirmedError(f"{where} {'; '.join(said)}", [cid for cid in removed if cid not in again], list(again)[: daemons.MAX_IDS])


    def labelled(self, engagement: str) -> daemons.Labelled:
        return daemons.labelled(self.daemon, *_labelled(engagement, None))

    def kill_call(self, call_id: str) -> list[str]:
        if not CALL_ID.fullmatch(call_id):
            raise RunError(f"call id {call_id!r} is not one run.execute mints")
        filters = ["--filter", f"label=knight.call={call_id}"]
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        removed: list[str] = []
        failed: str | None = None
        # docker rm -f kills a running container and removes it in one step, and removes a created or exited one too.
        # Each round lists the call's containers again, so one docker run made meanwhile is caught by the next.
        for _ in range(daemons.ROUNDS):
            listing = daemons.labelled(self.daemon, *filters)
            if not listing and not listing.more:
                return removed
            for start in range(0, len(listing), daemons.MAX_IDS):
                batch = listing[start : start + daemons.MAX_IDS]
                # `--` ends the options, as for a kill.
                failed = daemons.failure(self.daemon, "rm", "-f", "--", *batch) or failed
                removed += [cid for cid in batch if cid not in removed]
        listing = daemons.labelled(self.daemon, *filters)
        if not listing and not listing.more:
            return removed
        said = f"still listed {daemons.named(list(listing))} of call {call_id} after {daemons.ROUNDS} rounds of docker rm -f" if listing else f"listed more containers of call {call_id} than the {daemons.MAX_PS} bytes of docker ps Knight reads"
        raise daemons.UnconfirmedError(f"{where} {said}" + (f": {failed}" if failed else ""), [cid for cid in removed if cid not in listing], list(listing)[: daemons.MAX_IDS])


def _labelled(engagement: str, lane: str | None) -> list[str]:
    """The docker ps filters for an engagement's containers, or one lane's: every label must match."""
    filters = ["--filter", f"label=knight.engagement={engagement}"]
    if lane is not None:
        filters += ["--filter", f"label=knight.lane={lane}"]
    return filters


def _count(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"
