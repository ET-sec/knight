"""One container pipeline for every tool call, behind a backend seam.

run.py and osint.py decide whether a call may run. This module runs it.
For one call it holds the seccomp file the profile names, if any, to the
hash the call bound and copies it for Docker, then asks the caller's
`stopped()` whether a halt or a stop has come, starts an egress guard open to the one address the gate approved,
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
read-only root, a non-root user, and memory, process and time limits. The
one capture call is the exception: root inside its container, with NET_RAW
(CAPTURE_USER). A gvisor call runs on the same backend under the runsc
runtime (below). The seam is where a Firecracker backend (M6) and a VM backend (M7) are meant to
plug in. Neither is built.

An isolation spec is in one of four modes. A `guarded` spec opens the one
address the gate approved, for a tool. A `resolve` spec opens only Docker's
embedded resolver, for the list scan that looks a lab name up; it runs on
the internal lab network alone, where Docker answers lab names itself and
forwards nothing from the host. A `none` spec runs its container with no
network at all, on Docker's `none` network (decision 0023), so it has
no guard: nothing is there for a guard to open, so
none starts and none is removed, and the call is still asked, committed and
timed in a guarded call's order. A `sensor` spec runs the capture profile's
container on its sensor host's own network, behind no guard either, since a
guard holds a call in a network of its own (decision 0007, the note of
2026-12-22); no other profile runs in that mode, and that one runs in no
other. Every other container runs behind a guard.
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
bounded in time and size, into the outcome's `memory` (MemoryRecord). A
call that carries an id also runs under a Knight-owned parent cgroup kept
alive by a holder container: the holder reads the
parent's memory.events oom_kill before the tool and after the tool's own
container is removed, so the parent's own count (MemoryRecord.counted)
catches a memory kill Docker's State may miss. Docker.run then removes the
tool container, and the holder last, with docker rm -f in a `finally`, on
every path out of the run: a timeout, a read that failed and an interrupt
included. A removal the daemon does not confirm marks the call unstopped,
as a guard's does. So does a daemon that, asked after the last removal,
does not give the id the call's start records (Isolation.daemon_id): docker rm
-f of a container the daemon does not have exits 0, so another daemon behind
the same socket would confirm every removal. What acts on the record is the caller's, which weighs
the two sources in one place (run.memory_verdict): run.py fails a tool
call a memory kill either source names, whatever the tool exited, and fails
closed one that neither source can settle unless docker run's own exit (125
to 127) with a container that never started says the daemon could not start
it (Row 13); it takes no address from a name
lookup a kill names or that neither source can settle. osint.py fails a
lookup a memory kill names or that cannot be settled, and keeps no facts
from it (docs/engineering/known-gaps.md).

A call handed a credential broker (broker.py) runs it between its
guard and its tool: once the guard is up, the last stop asked, the commit
written and the timeout cut, the broker starts in the guard's network and
takes its key on its own standard input, apart from the tool's, which for a
wrapped tool carries the control stream. No tool starts until the broker
says it is ready, and the broker is closed in the `finally`, before the
guard is removed, so it never outlives the tool. A call handed no broker
runs exactly as before, with the same docker commands.

A call handed an egress proxy (egress.py) runs it in that same
place, the broker's, and never beside a broker. Its guard opens the call's
one address and port to the proxy's user alone (guard.start's `owner`), so
the tool, another user in the same network namespace, reaches nothing but
loopback, where the proxy listens. The proxy takes the call's leaf, its key
and the upstream trust on its own standard input, and the call's signing
authority is zero before the proxy or the tool starts. The proxied bytes
come back in the proxy's report, never in the tool's output, so none counts
toward the call's output cap. The tool is handed one file it may trust: the
authority's public certificate alone, written to a new file in a folder of
its own (trust_file) and mounted read-only at TRUST_TARGET, the path its
profile's {proxy.trust} slot names. The folder is removed once the call is
over. The daemon reads the file from this host's path, so a daemon that
cannot see that path fails the tool's docker run and no tool starts;
knight-net's VM mounts no host folder, so the run loop refuses a proxied
call there before anything is built or claimed (run.PROXY_KNIGHT_NET).

A call runs under the in-image wrapper (sandbox/wrapper/, at WRAPPER in nmap's,
naabu's, re-identify's, ghidra's, rea's and zap-active's images) when `wrapped` says so: its profile declares `output` and its
spec is not a resolve lookup, so nmap's lab name lookup runs the tool itself.
Such a container starts with stdin open and the wrapper as its entrypoint, and
nothing follows the image: `control_feed` writes the control header, which
carries the tool's path, its arguments, its member caps and its deadline, then
the input frames of any `sha256` input, then a heartbeat every
wire.INTERVAL_SECONDS until the process ends. `consume`, the call's
run.FramedCapture, is handed the container's stdout as it arrives, under the
same cap and the same kill as a buffered call (daemons.bounded), so the
outcome holds no stdout of its own.

A tool that speaks no HTTP cannot sit behind the broker, and for it the owner
ruled: "Fallback, for a non-HTTP tool only: one-shot delivery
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
ENV that names one. The mcp-fuzz `audience` profile takes its key this way
(the first catalog tool to), and mcp-call's `call_token` profile does too.
A profile that takes its key on standard input names no egress proxy:
the token would land in the proxy's sealed log the watch never searches, so
check_delivery refuses the two together, after profile.validate and the run
loop.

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
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import IO, Any, Protocol

from knight import broker as brokers
from knight import commit as commits
from knight import anchor, confine, daemons, frames, guard, images, lab, layout, observe, parse, paths, profile, relaycall, wire
from knight import egress as proxies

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
# The most networks Knight reads from one daemon for its own networks (Backend.daemon_networks). A daemon past the
# limit, or a driver or subnet Knight cannot read, refuses the call, never a part read.
MAX_NETWORKS = 512
# The drivers whose subnet is the real network the machine's interface is on, a client's own, and never the Docker
# host's side of a bridge: their networks are not counted as Knight's own. Every other
# driver, one Knight does not know among them, is.
SHARED_DRIVERS = frozenset({"macvlan", "ipvlan"})
# How long the kill of one container by name may take: a timeout kill or a kill for output over the cap.
KILL_SECONDS = 10
# docker inspect of a tool container's State once it has exited: how long the daemon has to answer, and the most of its
# reply Knight reads. A State is a few hundred bytes; a reply past the cap is not believed.
INSPECT_SECONDS = 5
MAX_STATE = 64 * 1024
# The one `docker inspect` _memory reads of the exited tool container: Docker's own record (its State, for OOMKilled and
# the exit) and the runtime it actually ran under (`.HostConfig.Runtime`), as one JSON object so one read gives
# both. The State stays nested under "state", the shape memory_record and the live test read.
STATE_FORMAT = '{"state":{{json .State}},"runtime":{{json .HostConfig.Runtime}}}'

# The out-of-memory (OOM) holder (OOM-FC): the Knight-owned container that keeps each call's parent cgroup alive and reads its memory.events from
# inside, so the parent's hierarchical oom_kill counts a kill Docker's own watcher can lose.
HOLDER_FOLDER = "holder"                 # the holder image's build folder (images.ensure build name)
HOLDER_ROLE = ("knight.role", "holder")  # marks a container a holder in a listing; reconcile and halt reach a leftover one by the call and engagement labels it also carries
# One docker run of the holder on the daemon, bounded as the guard's docker run, the same command on the same daemon, is:
# by guard.START_SECONDS. The guard's wait is also cut to what is left of the call's budget and the holder's is not; a
# call whose budget a slow holder spends is refused at its commit (commit.check). A daemon stalled past the bound still
# refuses the call before its tool runs (at 15 seconds a 16 second stall under other lanes' builds
# refused one).
HOLDER_START_SECONDS = guard.START_SECONDS
HOLDER_READ_SECONDS = 5                  # one `holder.sh read` by docker exec (as guard.COUNTS_SECONDS)
# A docker exec or docker run of the holder that could not bring the command up is retried on exit 125 to 128: Docker
# exits 125 for any daemon refusal (a name already in use among them), 126 or 127 when the command could not be invoked
# inside the holder, and the lab runner's diagnostic saw 128 for runc's "procReady not received" under load. Some of
# these are transient (the load flake) and some are not (a missing command), but retrying is harmless either way, since
# a persistent one still fails closed after the tries: the read holds no side effect, and the start retry removes only
# this run's own labelled leftover first (_holder_leftover), never a container it did not make. holder.sh's own exits are below this
# (it refuses with 2 or 3, and a failed command under `set -eu` exits 1 or 2), a gone holder's exec exits 1, and a signal
# that killed the exec'd process exits 129 or higher (137 for a memory kill); none of those is a start the runtime could
# retry, so each is taken as it stands. Every try failing keeps the last reason, so an unreadable parent still fails
# closed and is never recorded clean.
HOLDER_RUNTIME_EXITS = range(125, 129)   # 125 a daemon refusal, 126 or 127 a command not invoked in the holder, 128 runc's procReady
HOLDER_READ_TRIES = 3
HOLDER_START_TRIES = 3
HOLDER_RETRY_SECONDS = 0.5
# How long past the call's `until` the holder keeps holding the parent: after the
# window ends the tool is killed at the wrapper's grace past its timeout, its container's kill is confirmed, the memory
# record is read, the container is discarded, and the holder is read once more, now retried a few times on a transient
# runtime failure. The holder must outlive its `until` by the sum of those bounds, 71 seconds (the grace 30, the kill 10,
# the memory inspect 5, the discard 10, the retried read 16); the margin is 90 to cover it with slack. The holder opens
# no network, so outliving the window end costs no traffic, and a live Knight removes it as soon as the after-read is
# done.
HOLDER_END_MARGIN_SECONDS = 90
HOLDER_MEMORY = "16m"
# runc's init joins the holder's leaf cgroup for a `docker exec` read, so the pid limit must leave room for its threads
# beside the holder's own two tasks. A limit of 8 refused them on GitHub's ubuntu-24.04 runner (pids.events max rose, 11
# of 40 churn rounds failed the read with "procReady not received"); 32 cleared it, memory unchanged at 16m, since memory
# was never the cause (the fifth measurement showed 32 and 64 each 0 of 40). The read and start
# retry below stays a second line for a flake from any other cause, which with this limit should almost never fire.
HOLDER_PIDS = 32
# A default-runtime read that failed: not `runc`, not cached, refused with a reason that says to run
# the call again (behind the gVisor and knight-re reasons, which no retry can fix), so a daemon whose default is runsc
# cannot slip past the holder-path refusal on one failed `docker info`.
RUNTIME_UNREAD = "\x00unread"

# Where the in-image wrapper (sandbox/wrapper/) sits in an image that carries it: the entrypoint of a wrapped call.
WRAPPER = "/usr/local/bin/knight-wrapper"
# The folder of the Knight home that holds the copies of seccomp profiles Docker reads (_seccomp_copy).
SECCOMP_COPIES = "seccomp"
# How long past the harness's own timeout the wrapper's deadline lands. The harness kills the tool at its timeout and
# the call ends as Knight's timeout; the wrapper's deadline is a second enforcement for a harness that is gone, and
# were it first the tool would exit 137 and the call would read as the tool's own failure. So it comes after the kill
# and the kill's own bound (KILL_SECONDS). The call is classed when daemons.bounded's timeout fires, and KILL_SECONDS
# only bounds the docker kill after that, so a daemon VM's clock running ahead of the host's makes the call read as
# the tool's exit only once it leads by more than about this grace. That room is all there is: no check compares the
# two clocks (docs/engineering/known-gaps.md, the row on the daemon's clock).
WRAPPER_GRACE_SECONDS = 30


# What the one container that records traffic gets and no other does (decision 0007, the note of 2026-12-22):
# its sensor host's own network, since a container in a network of its own sees only its own traffic, and NET_RAW, which
# lets a program read raw packets. container_argv adds both itself, for that one profile alone, so no profile names
# either and scripts/check_repo.py still refuses one that does. No other capability is ever added: a capture that
# proved to need NET_ADMIN is a question for the owner, never an edit here.
HOST_NETWORK = "host"
CAPTURE_CAPABILITY = "NET_RAW"
# The user that container runs as: root inside the container, since NET_RAW gives Knight's powerless user nothing there.
# Measured on 2026-12-22 with these capability and privilege flags and no network: user 65534 held an empty effective set and was
# refused a packet socket, and user 0 held NET_RAW, no other capability, and opened one. The hash binds this word
# (capture_mode), so changing it makes every approval of a capture call signed before it no longer match.
CAPTURE_USER = "0:0"
# What keeps other people's packets in that container's memory: no swap past its own limit,
# where the sensor's daemon honors that flag, and a core limit of 1 byte. Not 0: a kernel whose core_pattern hands a dump to
# a program, as Ubuntu's does, ignores 0, and at exactly 1 it hands none over; 1 is also under the least it writes to a
# file. That was read in Linux 7.0 (fs/coredump.c, coredump_pipe and coredump_file); no crash was made. `{memory}` is the
# profile's own limit, which the hash binds by itself; the hash binds these words too (capture_mode).
CAPTURE_KEPT_IN = ("--memory-swap", "{memory}", "--ulimit", "core=1")


def capture_mode() -> dict[str, Any]:
    """What a capture call's exec_sha256 binds in place of the guarded network (binding.members): the host's network, the
    one capability, the user and the words that keep packets in its memory (CAPTURE_KEPT_IN), so an approval covers exactly this
    much power and an edit to any of it moves the hash."""
    return {"kind": HOST_NETWORK, "capability": CAPTURE_CAPABILITY, "user": CAPTURE_USER, "kept_in": list(CAPTURE_KEPT_IN)}


# An isolation spec's modes: a tool behind a guard open to one address, a lab name lookup behind a guard open to Docker's
# resolver, a container with no network at all and no guard, or the one capture container on its sensor host's own
# network, which no guard can hold (host_network_refusal). A none spec's network is Docker's `none` network.
GUARDED = "guarded"
RESOLVE = "resolve"
NONE = "none"
SENSOR = "sensor"
MODES = (GUARDED, RESOLVE, NONE, SENSOR)


class RunError(Exception):
    """The call cannot run, for a reason the run record names."""

    # Set by Backend.run when the tool was killed at a timeout its deadline, the window end, had cut short.
    window_cut = False
    # Set when the reason is a host or harness misconfiguration no retry mends (a TMPDIR a bind mount cannot name), so
    # the call fails infra_fatal and no run credential counts it, never policy.
    fatal = False
    # Set by Backend.run to the call's broker report when its close read one, so a fetch that ended in a run error
    # still records what its broker forwarded; None when the call had no broker or its report was not read.
    broker: brokers.Report | None = None
    # Set by Backend.run: True once the broker started, False when the run error was raised before it (a holder fault,
    # a pre-commit refusal), so osint charges a key's budget only for a broker that actually started.
    broker_started = False
    # The call's egress proxy report, as `broker` is the broker's; None when the call had no proxy or its report was
    # not read.
    egress: proxies.Report | None = None
    # The call's relay's report, as `egress` holds the proxy's: None for a call handed no relay or that never closed one.
    relay: relaycall.Report | None = None
    relay_guard: guard.Counts | str | None = None
    # A plain browse's guard counts, as Outcome.browse_guard holds them, so a browse that ended in a run error keeps them.
    browse_guard: guard.Counts | str | None = None
    # Set by _container when the tool exited but a pipe of its stayed open past daemons.READER_END_SECONDS, or its
    # consumer ran past its time: the exit code, which pipes, and what was read, which is incomplete and never parsed.
    # run.py records the call as output_held.
    held: daemons.StreamsHeld | None = None


class SeccompError(RunError):
    """The seccomp file a profile names, or the Knight home's seccomp folder, refused the call.

    _seccomp_copy raises it, and Docker._run asks for the copy before the guard and the commit, so a call it refuses
    spends no approval, claims no plan rank and writes no start. container_argv also raises it, after the commit, for a
    profile that names a seccomp file when its caller passed no copy; Docker._run always passes the one _seccomp_copy
    returned, so only a caller that skipped _seccomp_copy meets that second stop, and nothing runs. The file and the
    folder are Knight's own state, which a retry meets again, so the run loop records it infra_fatal (run._execute).
    """


class UnstoppedError(RunError):
    """A container of the call may still run: its daemon did not confirm the tool's kill or the guard's removal.

    The record says so and its chain entry keeps the call's start open (audit.open_starts), so every later halt dials
    that daemon until one reaches it. `ran` is False for a call stopped before its tool started, which is still refused.
    """

    def __init__(self, message: str, *, ran: bool = True) -> None:
        super().__init__(message)
        self.ran = ran


def fatal(message: str) -> RunError:
    """A RunError marked `fatal`, for a host or harness misconfiguration no retry mends."""
    error = RunError(message)
    error.fatal = True
    return error


@dataclass(frozen=True)
class Isolation:
    """Where one container runs, what it may reach, and the labels a halt finds it by.

    Every container but a `none` or a `sensor` one runs behind a guard of its own. In `guarded` mode `allowed` is the one address
    the guard opens, and `port` the one TCP port there for a one-port profile or an osint source (443). In `resolve`
    mode `allowed` is Docker's embedded resolver (guard.EMBEDDED_RESOLVER), `port` stays None and `network` is the
    lab's. In `none` mode the container has no network at all: `network` is Docker's `none` network and `allowed`,
    `port`, `guard_image` and `until` stay None, since no guard runs. In `sensor` mode, the capture profile's alone,
    `network` is the sensor host's own (HOST_NETWORK) and the same four stay None: a guard holds a call in a network of
    its own, and this one joins the host's. `guard_image` is the guard image the call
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
    # The holder image the call already made ready: ensured with its bound build ref
    # before the claim, as guard_image is, and handed in here so _holder_start never ensures one unbound at call time.
    # None only for a spec that runs no holder (no call id and attempt); a holder-path spec that carries none is refused
    # at the holder start, not ensured there. Last-but-one, so every spec built by position reads as it did before.
    holder_image: str | None = None
    # The SHA-256 of the seccomp file the call's exec_sha256 bound (binding.members `seccomp_sha256`), for a profile that
    # names one; Docker.run copies those bytes before the commit (_seccomp_copy) and container_argv runs the container
    # under the copy or not at all. Last; every spec is built by keyword, so the two added fields keep every call reading as before.
    seccomp_sha256: str | None = None
    # Knight's OAST callback listener, the second guard address opened only for an OAST call: `callback` is
    # the listener's recorded address and `callback_port` its port, and `oast` says the call's profile the catalog lists
    # under oast, which guard.start requires before it opens any second address. None/None/False for every other call, so
    # its guard.start arguments and the guard's docker command are byte for byte as before. Last, so every spec built by
    # position reads as before.
    callback: str | None = None
    callback_port: int | None = None
    oast: bool = False
    # The id of the daemon the call's start records, which Docker._run asks for once more after the last removal
    # (_changed). None for a spec whose call has no start yet, a name lookup's, which is then not asked. Last, so every
    # spec built by position reads as before.
    daemon_id: str | None = None


# Why a gVisor tool never runs behind a guard (decision 0020, as amended): the reason is structural, so no fix to the
# guard's rules lifts it. class_refusal and container_argv both give it.
UNGUARDED_GVISOR = ("a guard's rules live in the network namespace, and a gVisor tool's frames and loopback never pass through it,"
                    " so a gVisor tool behind a guard would be an unguarded tool")

# The fixed reason container_argv gives when a profile names a seccomp profile but its caller passed no checked copy of
# it. It is raised after the commit; Docker._run always passes the copy _seccomp_copy made, so only a stand-in backend
# that skipped _seccomp_copy meets it, and the container never starts. A fixed string, so the Joust reads this failure
# as a tool that never started rather than one that ran (joust.SECCOMP_NO_COPY, held equal by a test).
SECCOMP_NO_COPY = "a profile named a seccomp profile and the backend passed no checked copy of it, so the container never started"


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


def check_isolation(isolation: Isolation, *, broker: object = None, egress: object = None) -> None:
    """Refuse a spec Knight never runs, before anything is asked or started: every backend calls this first.

    A call handed a `broker` hands a broker.Launch, on a guarded spec alone, since the broker runs in its guard's
    network and a `none` or `resolve` spec has no guard a broker may use; and its spec's address is the one the guard
    opens, since the guard would drop anything else the broker sent.

    A call handed an `egress` proxy hands an egress.Launch, and no broker beside it, since the guard opens its one
    address to one user. It runs on a guarded spec alone, for the broker's reason, whose address and one port are the
    proxy's, and whose leaf is for the proxy's one name. The call's signing authority must be zero already: the proxy
    and the tool start only once it is.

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
    if egress is not None:
        check_proxy(isolation, egress, broker)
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
    if isolation.mode == SENSOR:
        if isolation.network != HOST_NETWORK:
            raise RunError(f"a sensor spec runs on its host's own network {HOST_NETWORK!r} alone; not on {isolation.network!r}")
        for given, word in ((isolation.allowed, "address"), (isolation.port, "port"), (isolation.guard_image, "guard image"),
                            (isolation.until, "guard's until"), (isolation.callback, "callback address")):
            if given is not None:
                raise RunError(f"a sensor spec runs behind no guard and takes no {word}")
        if isolation.call_id is None:
            raise RunError("a sensor spec names its call, so a halt finds the one container no guard holds")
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


def check_proxy(isolation: Isolation, egress: object, broker: object = None) -> None:
    """Refuse an egress proxy check_isolation's docstring says a call never takes, in the order it says them."""
    if not isinstance(egress, proxies.Launch):
        raise RunError(f"a call's egress proxy is an egress.Launch, not {type(egress).__name__}")
    issued = egress.issued
    if (not isinstance(egress.spec, proxies.Spec) or not isinstance(issued, proxies.Issued) or not isinstance(issued.leaf, proxies.Leaf)
            or not isinstance(issued.authority, proxies.Authority) or not isinstance(egress.trust, bytes)
            or not isinstance(egress.image, str) or not egress.image):
        raise RunError("an egress proxy's launch holds an egress.Spec, the call's egress.Issued, the trust as bytes and the name of its image")
    if broker is not None:
        raise RunError("a call runs a credential broker or an egress proxy beside its tool, not both")
    if isolation.mode != GUARDED:
        raise RunError(f"an egress proxy runs only beside a guarded call, in its guard's network; a {isolation.mode!r} spec takes none")
    spec = egress.spec
    if isolation.allowed is None:
        raise RunError("a proxied call names the one address its guard opens, and this spec names none")
    if spec.address != isolation.allowed:
        raise RunError(f"the egress proxy would connect to {spec.address}, and the call's guard opens only {isolation.allowed}")
    if isolation.port is None:
        raise RunError(f"the egress proxy would connect to port {spec.port}, and the call's guard opens no one port")
    if spec.port != isolation.port:
        raise RunError(f"the egress proxy would connect to port {spec.port}, and the call's guard opens only port {isolation.port}")
    if issued.leaf.name != spec.host:
        raise RunError(f"the egress proxy serves {spec.host}, and the call's leaf is for another name")
    if not issued.authority.zeroed:
        raise RunError("the call's authority still holds its key; the proxy and the tool start only once it is zero")


def check_delivery(prof: profile.Profile, isolation: Isolation, credential: object, broker: object = None, egress: object = None) -> None:
    """Refuse a key on the tool's standard input anywhere but the one call that takes it: every backend calls this, just after check_isolation and before the tool starts.

    A key handed a call is a broker.Credential, for a profile that names `credential_delivery: stdin`, and such a
    profile's call needs one, since its tool reads its standard input for it. A call takes its key from a broker or on
    its tool's standard input, never both, and a wrapped tool takes none there, since its standard input is the
    wrapper's control stream; profile.validate refuses such a profile, and this holds for one built some other way. A
    call that takes a token on its tool's standard input never runs an egress proxy beside its tool: the token would
    land in the proxy's sealed exchange log the harness watch never searches, so the two are refused together here,
    the last of the three layers that catch it (profile.validate and run._execute refuse it first) and a bug's net all the same.

    First, a sensor spec and the capture profile go together or not at all, so the one container no guard holds is the
    one decision 0007's note names, refused here before anything starts and again by container_argv. So do a profile that
    reads a stored recording and a spec with no network.
    """
    if (isolation.mode == SENSOR) != profile.records_traffic(prof.data):
        raise RunError(f"{prof.data.get('id')!r} in mode {isolation.mode!r}: only the capture profile runs in mode {SENSOR!r}, and it runs in no other (decision 0007)")
    if profile.reads_recording(prof.data) and isolation.mode != NONE:
        raise RunError(f"{prof.data.get('id')!r} in mode {isolation.mode!r}: a call that reads a stored recording runs with no network at all")
    tool = prof.data.get("id")
    stdin = prof.credential_delivery == "stdin"
    if credential is None:
        if stdin:
            raise RunError(f"{tool} takes its key on its standard input, and the call was handed none")
        return
    if isinstance(credential, tuple):
        # A two-account read takes two keys, the owner's then the actor's, each its own frame (key_feed).
        if len(credential) != 2 or not all(isinstance(one, brokers.Credential) for one in credential):
            raise RunError("a call's keys on standard input are one broker.Credential or a pair of them")
    elif not isinstance(credential, brokers.Credential):
        raise RunError(f"a call's key on standard input is a broker.Credential, not {type(credential).__name__}")
    if broker is not None:
        raise RunError("a call takes its key from a broker or on its tool's standard input, not both")
    if egress is not None:
        raise RunError("a call takes a token on its tool's standard input or runs an egress proxy beside its tool, not both")
    if not stdin:
        raise RunError(f"{tool} names no credential_delivery: stdin, so its tool takes no key on its standard input")
    if wrapped(prof, isolation):
        raise RunError("a wrapped tool's standard input is its control stream and takes no key")


def check_pipe(prof: profile.Profile, isolation: Isolation, pipe: object, credential: object = None, broker: object = None, egress: object = None) -> None:
    """Refuse a model pipe on the tool's standard input anywhere but a call whose profile declares one (modelpipe.py):
    every backend calls this just after check_delivery, before the tool starts.

    The pipe is the call's feed, as a key's is, so a call carries one or the other. A wrapped tool's standard input is
    its control stream, and a broker or an egress proxy beside the tool would be a second way out for what a model is
    asked; profile.validate refuses each such profile first, and this holds for one built some other way.
    """
    tool = prof.data.get("id")
    if pipe is None:
        if prof.model_pipe is not None:
            raise RunError(f"{tool} declares a model_pipe, and the call was handed none")
        return
    if not callable(pipe):
        raise RunError(f"a call's model pipe is a feed, not {type(pipe).__name__}")
    if prof.model_pipe is None:
        raise RunError(f"{tool} declares no model_pipe, so its standard input carries no model frames")
    if credential is not None:
        raise RunError("a call's standard input carries its key or its model pipe, not both")
    if broker is not None:
        raise RunError("a call's model pipe never runs beside a broker")
    if egress is not None:
        raise RunError("a call's model pipe never runs beside an egress proxy")
    if wrapped(prof, isolation):
        raise RunError("a wrapped tool's standard input is its control stream and carries no model frames")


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
    # What the call's egress proxy said it did, once it was closed, its exchanges' bytes among it; None for a call
    # handed no proxy or stopped before it.
    egress: proxies.Report | None = None
    # The call's relay's report (relaycall.Report): None for a call handed no relay or stopped before it.
    relay: relaycall.Report | None = None
    # The connections the relay call's guard let out (guard.Counts), read before its drop and removal, or why not.
    relay_guard: guard.Counts | str | None = None
    # A plain browse's guard counts (guard.Counts), read before its removal, or why not: None for
    # every call that is not a plain browse (counts_browse).
    browse_guard: guard.Counts | str | None = None


@dataclass(frozen=True)
class MemoryRecord:
    """Whether Docker recorded an out-of-memory kill in a tool's container: its State.OOMKilled once the tool exited.

    `oom_killed` is True or False as the daemon recorded it, or None when Knight cannot read it, and then `why` says
    why in Knight's own words, never the daemon's. A process the kernel killed for the memory limit sets it whichever
    process it was, so a tool that exits 0 after its child was killed for memory carries True: the exit alone does not
    tell.

    `counted` is OOM-FC's second source: whether the call's own Knight-owned parent cgroup counted a
    memory kill between the holder's "before" read and its later "after" read: True when the parent's oom_kill rose,
    False when it was unchanged, or None when it cannot be told, and then `count_why` says why in Knight's own fixed
    words. Docker's watcher can miss a kill when the container's cgroup is gone before it reads it; the parent, kept
    alive by the holder, does not race that way. The verdict (run.memory_verdict) reads `oom_killed` and `counted`
    together; both default unset so a record made without the holder keeps its old shape.
    """

    oom_killed: bool | None
    why: str | None = None
    counted: bool | None = None
    count_why: str | None = None
    # The runtime the exited tool container actually ran under, read from its own inspect (`.HostConfig.Runtime`):
    # the default runtime is read and refused before the tool, but a daemon reload could change it inside one call, so
    # the count under anything but runc cannot be trusted and _run forces it None. None when the inspect did not name it.
    # Not compared, so a record reads equal to one made before OOM-FC whatever runtime the daemon reports.
    ran_runtime: str | None = field(default=None, compare=False)
    # Whether the tool's container ever ran, from the State's StartedAt
    # and, when the daemon names none, its Status (see `_started`): True on a real StartedAt the Status does not
    # contradict (or, with no StartedAt, Status "exited"); False on the zero StartedAt Docker writes, or Status "created"
    # with no StartedAt; None when a real StartedAt meets a "created" Status, or neither field can be read. The caller
    # (run._docker_own) classes a docker run exit of 125 to 127 as Docker's own unless the container started; None keeps
    # today's class, so a tool is never guessed to have run. Not compared, so a record reads equal to one made before this
    # field whatever the State said.
    started: bool | None = field(default=None, compare=False)


def memory_record(proc: subprocess.CompletedProcess[bytes], code: int) -> MemoryRecord:
    """The record the one inspect `container.STATE_FORMAT` asks (`{"state": <State>, "runtime": <.HostConfig.Runtime>}`)
    gave in `proc`, for a tool whose docker run exited `code`.

    Unreadable when the inspect failed, wrote past MAX_STATE, printed anything but a JSON object, carries no State
    object, names no OOMKilled true or false, or names an exit code other than the one docker run gave, since then the
    State may not be this run's. The runtime it ran under is kept (`ran_runtime`): the State reads the same under
    runc or runsc, so Docker's record is read whatever the runtime, but _run trusts the parent's count only under runc.
    """
    if len(proc.stdout) > MAX_STATE:
        return MemoryRecord(None, f"docker inspect wrote more than {MAX_STATE} bytes")
    if proc.returncode != 0:
        return MemoryRecord(None, f"docker inspect exited with {proc.returncode}")
    try:
        doc = json.loads(proc.stdout)
    except ValueError:
        return MemoryRecord(None, "docker inspect did not print JSON")
    if not isinstance(doc, dict) or not isinstance(doc.get("state"), dict):
        return MemoryRecord(None, "docker inspect did not print a State object")
    state = doc["state"]
    runtime = doc.get("runtime")
    ran_runtime = runtime if isinstance(runtime, str) else None
    oom = state.get("OOMKilled")
    if not isinstance(oom, bool):
        return MemoryRecord(None, "the State names no OOMKilled true or false", ran_runtime=ran_runtime)
    exit_code = state.get("ExitCode")
    if type(exit_code) is not int or exit_code != code:
        return MemoryRecord(None, f"the State's exit code is not the {code} docker run gave", ran_runtime=ran_runtime)
    return MemoryRecord(oom, ran_runtime=ran_runtime, started=_started(state))


# The years Docker writes into a container's State.StartedAt (and FinishedAt) when its process never ran: Go's zero
# time, year 0001 ("0001-01-01T00:00:00Z" in RFC 3339), or 0000 kept defensively. A real start carries the daemon's own
# date, so only a time whose year is one of these is the never-ran time, whatever the digits that follow.
ZERO_YEARS = ("0000", "0001")


def _started(state: dict[str, Any]) -> bool | None:
    """Whether the tool's container ever ran, read from the State docker inspect gave, so the caller can tell a tool
    that started and exited 125 to 127 by itself (a shell wrapper whose command is missing gives 127) from a create
    docker could not start. The zero StartedAt Docker
    writes is a definitive never-ran, so a readable zero time is False whatever the Status says. A real StartedAt is True,
    unless a "created" Status contradicts it (the tool may or may not have run, so the record never guesses "ran": None).
    When no StartedAt can be read, the Status alone decides: "exited" True, "created" False, any other Status no verdict
    (None). None also when neither field can be read. A real daemon never shows a zero time with an "exited" Status, or a
    real time with "created": moby derives the Status from StartedAt.IsZero(); the disagreement branches are defensive."""
    at_ran = _started_at(state.get("StartedAt"))
    if at_ran is False:
        return False  # the zero StartedAt Docker writes for a process that never ran, authoritative over any Status
    status = state.get("Status")
    # Only "exited" and "created" are a Status verdict for an exited tool container; "running", "dead" or anything else
    # gives none. isinstance keeps an unhashable Status off dict.get, which would raise.
    status_ran = {"created": False, "exited": True}.get(status) if isinstance(status, str) else None
    if at_ran is None:
        return status_ran  # no readable StartedAt: the Status alone decides
    return None if status_ran is False else True  # a real StartedAt, unless a "created" Status contradicts it


def _started_at(at: object) -> bool | None:
    """Whether a State's StartedAt is a real start time (True), the zero time Docker writes for a process that never ran
    (False, any year 0000 or 0001), or not a time Knight can read (None, so the Status alone decides)."""
    if not isinstance(at, str) or len(at) < 5 or at[4] != "-" or not at[:4].isdigit():
        return None
    return at[:4] not in ZERO_YEARS


# The holder prints its answer as exactly these four lines, in this order, each a key and one decimal count, each
# ended by a newline, and nothing else. The parser takes at most HOLDER_ANSWER_MAX bytes (it rejects a
# longer answer; the bounded read of the holder's stdout is the caller's) and matches it whole: a hostile or
# broken holder cannot smuggle text through, since anything that is not this grammar is unreadable and its bytes
# never reach a reason, a record, a log line or a report.
HOLDER_ANSWER_MAX = 256
_HOLDER_GRAMMAR = re.compile(rb"oom_kill ([0-9]+)\noom ([0-9]+)\nprocs ([0-9]+)\nlocalevents (0|1)\n")
_INT64_MAX = 2**63 - 1


@dataclass(frozen=True)
class HolderAnswer:
    """The call's parent cgroup, as the holder read it from inside its own container and printed in Knight's grammar.

    `oom_kill` and `oom` are the parent `memory.events` counts, `procs` the number of child scopes the parent held
    when the holder read it (one, the holder's own, means no tool container had joined yet), and `localevents` whether
    the parent counts only its own kills. Each is a whole number the holder gave, or None when the answer did not match
    the grammar; then `why` says why in Knight's own closed words, never a byte the holder wrote.
    """

    oom_kill: int | None = None
    oom: int | None = None
    procs: int | None = None
    localevents: int | None = None
    why: str | None = None
    # True when this answer came from a retried read: the retried try's own failed exec, if
    # the kernel killed it for memory inside the holder's leaf, would have raised the parent's hierarchical count too, so
    # a count that rose on a retried read cannot be told from the tool's kill and holder_counted calls it unknown.
    retried: bool = False


def holder_answer(raw: bytes) -> HolderAnswer:
    """Parse the holder's printed answer, within HOLDER_ANSWER_MAX bytes, by a full match of the fixed grammar.

    The grammar is exactly four lines, in this order: `oom_kill <n>`, `oom <n>`, `procs <n>`, `localevents <0|1>`,
    each `<n>` a decimal whole number from 0 to 2**63 - 1, one line each, each ended by a newline, and nothing else.
    Any other answer is unreadable: `why` names the fault in Knight's own words, and the holder's bytes are never
    copied into it, as `memory_record` keeps the daemon's text out of a MemoryRecord.
    """
    if len(raw) > HOLDER_ANSWER_MAX:
        return HolderAnswer(why=f"the holder wrote more than {HOLDER_ANSWER_MAX} bytes")
    if not raw:
        return HolderAnswer(why="the holder wrote nothing")
    match = _HOLDER_GRAMMAR.fullmatch(raw)
    if match is None:
        return HolderAnswer(why="the holder's answer did not match the fixed grammar")
    oom_kill, oom, procs, localevents = (int(group) for group in match.groups())
    if oom_kill > _INT64_MAX or oom > _INT64_MAX or procs > _INT64_MAX:
        return HolderAnswer(why="the holder's answer named a count above 2**63 - 1")
    return HolderAnswer(oom_kill, oom, procs, localevents)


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
# The same for a capture call: it runs on its sensor's own network behind no guard, and sends nothing by design.
SENSOR_SOURCE = "the call records traffic on its sensor's own network, so no guard gives it a source address"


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

    def daemon_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        """Every subnet of every network the daemon names but those of SHARED_DRIVERS (macvlan and ipvlan, whose subnet
        is the client's real network), knight-egress and the lab network among them, read in one bounded `docker
        network ls` and one bounded `docker network inspect`, both once more when a network went between the two; at
        most MAX_NETWORKS networks. On a Mac the lanes daemon is a Linux VM, whose docker0 and other bridges no interface
        of the Mac shows. A network's name is not read. Raises daemons.DaemonError
        when the daemon fails, hangs, names more networks than that, or a driver or subnet Knight cannot read, and the
        screen refuses on it."""
        ...

    def egress_fallback(self) -> bool:
        """Whether the egress network carries guard.FALLBACK_LABEL, the label it gets when made IPv4 only because the
        daemon refused IPv6. Raises daemons.DaemonError when the daemon does not show the network."""
        ...

    def identity(self) -> dict[str, Any]:
        """Who this backend's daemon is, asked now: `name` and `host` as Knight reaches it, the `id` it reports, `rootless`,
        `userns`, whether it says it remaps containers into a user namespace, or None when its reply says nothing of it
        (daemons.userns_from_info, which run.relay_held reads), the Docker Engine `version` it reports, or None, the
        `runtimes` it registers, each with its path and arguments as daemons.runtimes_from_info keeps them, and
        `desktop`, whether the reply names Docker Desktop's daemon (docker_desktop).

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
        credential: brokers.Credential | tuple[brokers.Credential, ...] | None = None,
        egress: proxies.Launch | None = None,
        pipe: daemons.Feed | None = None,
        bundle: bytes | None = None,
        relay: relaycall.Launch | None = None,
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
        such a call needs one; a two-account read hands a pair, the owner's and then the actor's, each its
        own frame. The tool runs with `-i`, and key_feed writes each frame on its standard input
        once its `docker run` starts and closes it. check_delivery refuses a key with everything check_isolation
        refuses, and the key is zeroed on every path, a refused or stopped call's included. A call handed no key runs
        exactly as it did before.

        `egress`, an egress.Launch the caller built once the call's authority signed its one leaf and was zeroed,
        starts the call's egress proxy (egress.py) where a broker starts, in the broker's order, and is refused beside
        a broker. Its guard is started with the proxy's user as its owner, so only the proxy reaches the call's one
        address. An egress.ProxyError it raises ends the call as a BrokerError does, its report lands on the outcome's
        `egress`, a proxy its close did not confirm gone marks the call unstopped, and the leaf's key is zeroed on
        every path. A call handed no proxy runs exactly as it did before.

        `pipe`, a model pipe's feed (modelpipe.Pipe.feed), is the stdin feed of a tool whose profile declares
        `model_pipe`, and such a call needs one. The tool runs with `-i` as a key's does, and the feed writes the call's
        token, then each reply, until the tool's stdout ends. check_pipe refuses a pipe beside a key, a broker or an
        egress proxy, and for a wrapped tool. A call handed no pipe runs exactly as it did before.

        `relay`, a relaycall.Launch, starts the call's recording relay (sandbox/proxy/relay.py) where a broker starts, in the
        broker's order. A profile behind its relay (profile.behind_relay: a browser map, a disguised crawl,
        or the signed-in workflow map, whose relay runs in the workflow mode beside its tool's two frames)
        needs one and every other profile takes none, and check_relay refuses one beside a broker, an egress proxy, a key
        (but a workflow map's two frames) or a pipe, or on any spec but a guarded one
        whose address and one port are the relay's. Its guard is started with the relay's user as its owner, so only
        the relay reaches the call's address. A relaycall.RelayError it raises ends the call as a BrokerError does, and
        its report lands on the outcome's `relay`. A relay its close did not confirm gone marks the call unstopped, and
        when the relay, or the tool beside it, may still run, the guard is told to drop all traffic before its removal
        (guard.drop_one) and then removed in every case, since its removal cuts the road; a removal
        not confirmed is named as left, with the drop's word when that was not confirmed either. A call handed no relay runs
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

    def labelled_stopped(self, engagement: str, lane: str | None = None) -> daemons.Labelled:
        """Every exited or dead container labelled with this engagement, or this engagement and lane, each with its knight.call label (daemons.stopped).

        A halt calls it after remove_created, for a holder a crashed process left exited, or a container the daemon
        could not fully remove; the halt then removes only the ones whose call lease is free, by the call label
        (kill_call), leaving one whose lease a process still holds to whoever holds it. A lane stop and a revoked proof
        only list them. Raises daemons.DaemonError when no docker command line can be found or the daemon does not answer.
        """
        ...

    def labelled(self, engagement: str) -> daemons.Labelled:
        """Every container labelled with this engagement, in any state, each with its knight.call label (daemons.labelled).

        Raises daemons.DaemonError when no docker command line can be found or the daemon does not answer.
        """
        ...

    def kill_call(self, call_id: str, engagement: str | None = None, lane: str | None = None, deadline: float | None = None) -> list[str]:
        """Remove every container labelled with this call, in any state, guards and name lookups included; returns the ids removed.

        With `engagement` the removal is narrowed to that engagement's label as well, and to one lane's with `lane` too,
        so it never reaches another engagement's or lane's container. With `deadline` (a time.monotonic, the halt's stopped step) no
        listing and no removal starts once it has passed. Returns once a listing by those labels shows none of them.
        Raises daemons.DaemonError when no docker command line can be found or the daemon does not answer its first
        listing, so nothing was removed, and daemons.UnconfirmedError, naming the ids a listing confirmed gone, when the
        daemon still lists one, a later listing fails, or the deadline passes first.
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


def keys_of(credential: object) -> tuple[brokers.Credential, ...]:
    """The keys a call's `credential` holds, in the order they go out: one, or the pair a two-account read hands (the
    owner's then the actor's); none for anything else, which check_delivery refuses."""
    if isinstance(credential, brokers.Credential):
        return (credential,)
    if isinstance(credential, (tuple, list)):
        return tuple(one for one in credential if isinstance(one, brokers.Credential))
    return ()


def key_feed(credential: brokers.Credential | tuple[brokers.Credential, ...]) -> daemons.Feed:
    """A stdin feed for daemons.bounded that writes each key's frame (broker.write_frame) in turn and zeroes every key.

    It returns once the frames are written, and daemons' writer closes the pipe then, so the tool reads its frames and
    the end of its input. Every key is zeroed in the `finally`, after a write the tool's closed pipe refused too.
    """

    def feed(pipe: IO[bytes], ended: threading.Event) -> None:
        try:
            for one in keys_of(credential):
                brokers.write_frame(pipe, one.key)
        finally:
            for one in keys_of(credential):
                one.zero()

    return feed


def _seccomp_copy(prof: profile.Profile, bound: str | None) -> Path:
    """The private copy of the seccomp file the profile names, which Docker reads for the call, from one read of the file.

    The profile's file in sandbox/seccomp/ is read once and its SHA-256 held to `bound`, the one the call's exec_sha256 bound
    (binding.members): a file that changed since, or a call that bound none, is refused, never run under other bytes or Docker's default.
    The bytes read are written, owner-only, to seccomp/<SHA-256>.json in the Knight home, an
    owner-only folder of this user (one already there that is not is refused), through a new temp file that takes the name (paths.replace_private), so Docker reads those
    bytes and no later edit of the repository's file. The Docker client reads the file and hands the daemon its
    contents, so the copy holds wherever the daemon runs. Docker.run calls it before the guard and the commit, and
    every refusal is a SeccompError, so a refused call spends nothing.
    """
    name = prof.seccomp
    shown = f"{layout.place(profile.SECCOMP_FOLDER)}/{name}.json"
    try:
        path = profile.seccomp_path(str(name))
    except profile.ProfileError as exc:
        raise SeccompError(str(exc)) from exc
    if not path.is_file():
        raise SeccompError(f"profile {prof.data.get('id')!r} names seccomp {name!r}, and {path} is not a file")
    if bound is None:
        raise SeccompError(f"profile {prof.data.get('id')!r} names seccomp {name!r}, and the call bound no seccomp file to its exec_sha256; nothing was run")
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise SeccompError(f"profile {prof.data.get('id')!r} names seccomp {name!r}, and {shown} cannot be read: {exc}") from exc
    got = hashlib.sha256(data).hexdigest()
    if got != bound:
        raise SeccompError(f"profile {prof.data.get('id')!r} names seccomp {name!r}, and {shown} has SHA-256 {got}, not {bound}, "
                           "the one the call's exec_sha256 bound; nothing was run")
    try:
        folder = paths.private_dir(paths.home() / SECCOMP_COPIES)
        # private_dir leaves a folder that is already there as it found it, so its kind, owner and mode are read here,
        # without following a link: a folder another user owns or can open could swap the copy before Docker reads it.
        found = os.lstat(folder)
        if not stat.S_ISDIR(found.st_mode) or found.st_uid != os.geteuid() or found.st_mode & 0o077:
            raise SeccompError(f"the seccomp folder {folder} in the Knight home must be a folder of user {os.geteuid()} that no one else can open; "
                               f"it has mode {stat.filemode(found.st_mode)} and owner uid {found.st_uid}, so nothing was run")
        copy = folder / f"{got}.json"
        paths.replace_private(copy, data)
    except (OSError, anchor.AnchorError) as exc:
        raise SeccompError(f"cannot keep a private copy of {shown} for Docker to read: {exc}") from exc
    return copy


# Where a proxied call's tool finds the one certificate it may trust, inside its container (profile.PROXY_TRUST), the
# name of the file trust_file writes, and the host paths a --mount can name whole: docker reads its value as comma
# separated key=value fields, so a path with a comma, an equals sign, a quote or a space could add a field of its own.
TRUST_TARGET = "/knight/egress/trust.pem"
TRUST_NAME = "trust.pem"
TRUST_SOURCE = re.compile(r"/[A-Za-z0-9._/-]+")
# Where an image of lab.BUNDLE_BUILDS keeps the pinned bundle, which a lab call's bundle file is mounted over,
# and the name bundle_file writes.
BUNDLE_TARGET = "/opt/knight/cacert.pem"
BUNDLE_NAME = "cacert.pem"
PEM_CERTIFICATE = b"-----BEGIN CERTIFICATE-----\n"


def trust_file(issued: proxies.Issued, folder: Path) -> Path:
    """Write the call's authority's public certificate, and nothing else, to a new file in `folder` that anyone may read
    and nobody may write, and return its path. The authority is the one trust the tool is given: no other certificate
    and no key. A name already there, a link among them, is never written over or followed."""
    pem = issued.authority.certificate
    if not isinstance(pem, bytes) or not pem.startswith(PEM_CERTIFICATE) or pem.count(b"-----BEGIN ") != 1 or pem.count(b"-----END ") != 1:
        raise RunError("a proxied call's trust file holds its authority's one certificate, and nothing else")
    path = folder / TRUST_NAME
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444)
    with os.fdopen(fd, "wb") as out:
        os.fchmod(out.fileno(), 0o444)
        out.write(pem)
    return path


def check_lab_bundle(data: bytes, pinned: bytes) -> None:
    """Refuse, as RunError, a lab call's bundle (lab.bundle) that is not `pinned`, the pinned bundle, byte for byte and
    then one certificate. Reads nothing but its arguments."""
    rest = data[len(pinned):] if data.startswith(pinned) else b""
    rest = rest[1:] if rest.startswith(b"\n") and not pinned.endswith(b"\n") else rest
    if not rest.startswith(PEM_CERTIFICATE) or rest.count(b"-----BEGIN ") != 1 or rest.count(b"-----END ") != 1:
        raise RunError("a lab call's bundle is the pinned bundle byte for byte and then the lab authority's one certificate")


def bundle_file(data: bytes, folder: Path) -> Path:
    """Write a checked lab bundle (check_lab_bundle) to a new file in `folder` that anyone may read and nobody may
    write, and return its path. A name already there, a link among them, is never written over or followed."""
    path = folder / BUNDLE_NAME
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o444)
    with os.fdopen(fd, "wb") as out:
        os.fchmod(out.fileno(), 0o444)
        out.write(data)
    return path


def check_bundle(isolation: "Isolation", bundle: bytes | None) -> None:
    """A lab bundle reaches a tool on the lab network alone, whatever handed it to the backend."""
    if bundle is not None and isolation.network != lab.NETWORK:
        raise RunError(f"a lab bundle is mounted only for a call on the lab network {lab.NETWORK!r}, not on {isolation.network!r}")


def bundle_mount(bundle: bytes) -> tuple[str, str]:
    """A lab call's bundle file (bundle_file) in a folder of its own, made for this call before its commit: (the folder,
    the file's path), the path one a bind mount can name, or a RunError. The bundle is checked against the pinned
    bundle (check_lab_bundle), and the certificate after it to the shape `knight lab up --https` makes (lab's
    authority check, at the clock's time, so a caller that hands another authority on the lab network mounts
    nothing), before any folder is made; a pinned bundle that cannot be read is a fatal RunError too. A write that
    fails in any way removes its folder; the caller removes the folder once the call ends."""
    from knight import trust

    try:
        pinned = trust.verified(trust.CA_BUNDLE)
        check_lab_bundle(bundle, pinned)
        lab._check_authority(bundle[len(pinned):], Path("handed to this call"), datetime.now(UTC))
    except (trust.TrustError, lab.LabError) as exc:
        raise fatal(str(exc)) from exc
    try:
        folder = tempfile.mkdtemp(prefix="knight-lab-bundle-")
    except OSError as exc:
        raise fatal(f"a lab call's bundle file could not be written here ({type(exc).__name__}); set TMPDIR to a folder you can write") from exc
    try:
        written = str(bundle_file(bundle, Path(folder)))
        if TRUST_SOURCE.fullmatch(written) is None:
            raise fatal("a lab call's bundle is mounted from an absolute path of letters, digits, dots, dashes, underscores "
                        "and slashes; set TMPDIR to such a path")
    except OSError as exc:
        shutil.rmtree(folder, ignore_errors=True)
        raise fatal(f"a lab call's bundle file could not be written here ({type(exc).__name__}); set TMPDIR to a folder you can write") from exc
    except BaseException:
        shutil.rmtree(folder, ignore_errors=True)
        raise
    return folder, written


# The proxy variables the docker client adds to every container it runs from the operator's ~/.docker/config.json
# "proxies", unless the command names the variable itself. A tool container names each one empty, so
# no proxy reaches a tool's environment whatever that file holds.
PROXY_CLEARED = tuple(word for name in ("HTTP_PROXY", "HTTPS_PROXY", "FTP_PROXY", "NO_PROXY", "ALL_PROXY")
                      for case in (name, name.lower()) for word in ("--env", f"{case}="))

# The tools that run with no swap beyond their memory in every call, by profile id: each one's most needed memory is measured
# (tests/test_container.py PEAKS). One that is not measured keeps the swap Docker gives, since a tool that lives on swap would
# be killed at its limit. naabu waits for a measured scan of 1,000 ports, the most its profile allows. ZAP is not among them:
# its heap, its in-memory /tmp and what Java holds beside them can pass its memory on a target that answers much.
# docs/engineering/known-gaps.md names both kinds.
NO_SWAP = frozenset({"garak.harmful-content", "nmap.service_scan"})


def host_network_refusal(prof: profile.Profile, network: str, daemon: daemons.Daemon, *, runtime: str | None = None,
                         extras: bool = False) -> str | None:
    """Why a container may not start on `network`, for the two rules decision 0007's note adds, or None.

    A host's own network goes to the one profile that records traffic (profile.records_traffic) and to no other, and
    that profile runs nowhere else, so it never runs half allowed. It never runs on knight-re's or knight-net's daemon,
    under another runtime, or with anything a target or a key reaches it by (`extras`: a trust file, a bundle or an open
    standard input for a key), it names no capability of its own, and it names a seccomp file, since the kernel's system
    call filter is one of the walls that stand where Knight's guard cannot (its packets pass a guard's rules).
    """
    if not profile.records_traffic(prof.data):
        if network == HOST_NETWORK:
            return f"{prof.data.get('id')!r} may not join its host's network: only the capture profile does, on its sensor (decision 0007)"
        return None
    if network != HOST_NETWORK:
        return f"the capture profile records its sensor's own network, so it does not start on network {network!r} (decision 0007)"
    if daemon.on_knight_net or daemon.on_knight_re:
        return "a capture call never runs on knight-net or knight-re: neither VM's daemon is a sensor (decision 0007)"
    if runtime is not None or extras:
        return "a capture call runs under runc with no key, trust file or bundle handed to it (decision 0007)"
    if prof.data.get("capabilities"):
        return "the capture profile names no capability of its own: the harness adds the one it gets (decision 0007)"
    if prof.seccomp is None:
        return "the capture profile names no seccomp file, and it runs with one alone (decision 0007)"
    return None


def container_argv(
    prof: profile.Profile, argv: list[str], network: str, name: str, run_id: str, engagement: str, lane: str = "", image: str | None = None, *, daemon: daemons.Daemon,
    call_id: str | None = None, attempt: int | None = None, deadline: datetime | None = None, runtime: str | None = None, wrapped: bool = False,
    stdin: bool = False, cgroup_parent: str | None = None, seccomp: Path | None = None, trust: str | None = None,
    bundle: str | None = None,
) -> list[str]:
    if runtime is not None and network != NONE:
        # A second stop under class_refusal, whatever spec reached here: the one runtime Knight names is gVisor's, and
        # it never runs on a network (scripts/check_repo.py check_runsc_network reads every call site for the same rule).
        raise RunError(f"runtime {runtime!r} runs only on network {NONE!r}: {UNGUARDED_GVISOR}; network {network!r} is refused (decision 0020, as amended)")
    refused = host_network_refusal(prof, network, daemon, runtime=runtime, extras=stdin or trust is not None or bundle is not None)
    if refused is not None:
        raise RunError(refused)
    records = network == HOST_NETWORK
    if not image:
        # The backend made the image ready before the call was claimed; a build here would land on whatever daemon built it.
        raise RunError(f"no image was made ready for {prof.data.get('id')!r}; the backend makes it ready before the call is claimed")
    memory = str(prof.data.get("memory", "512m"))
    # `seccomp` is the checked copy _seccomp_copy made of the file the profile names, before the call's commit: the caller
    # passes only the path _seccomp_copy returned (Docker._run), and none at all is refused below.
    words: tuple[str, ...] = ()
    if prof.seccomp is not None:
        if seccomp is None:
            raise SeccompError(SECCOMP_NO_COPY)
        words = ("--security-opt", f"seccomp={seccomp}")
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
        "--user", CAPTURE_USER if records else "65534:65534",
        "--memory", memory,
        # No swap beyond it. A tool that needs more is killed at its limit, and the call fails by that name
        # (run.memory_verdict); nothing it read from a target and no key it was handed reaches a disk as swap.
        *(("--memory-swap", memory) if stdin or prof.data.get("id") in NO_SWAP else ()),
        "--pids-limit", str(prof.data.get("pids", 128)),
        # A tool that crashes on a target's bytes leaves no core file of them. A host that pipes its cores to a collector
        # may keep one all the same (core(5), docs/engineering/known-gaps.md). The capture container names a limit of its own below (CAPTURE_KEPT_IN),
        # so no container is started with two.
        *(() if records else ("--ulimit", "core=0")),
        "--cpus", "1",
        # The tool joins the call's own Knight-owned parent cgroup (OOM-FC): the holder keeps that parent alive and its
        # memory.events counts a kill Docker's own watcher may miss. Docker.run sets it for a call that carries an id
        # and an attempt; None for one that does not, and then container_argv builds as before.
        *(("--cgroup-parent", cgroup_parent) if cgroup_parent else ()),
        # A gvisor call's runtime, named after --cpus so every other word stays where it was; runc names none.
        *(("--runtime", runtime) if runtime else ()),
        # A profile's seccomp file, named after the runtime words so every other word stays where it was; a profile
        # that names none runs under Docker's default and names nothing.
        *words,
        # Every proxy variable empty, after every other word, so none moves (PROXY_CLEARED).
        *PROXY_CLEARED,
    )
    if records:
        cmd += [memory if word == "{memory}" else word for word in CAPTURE_KEPT_IN]
    for cap in [CAPTURE_CAPABILITY] if records else prof.data.get("capabilities") or []:
        cmd += ["--cap-add", cap]
    if trust is not None:
        # A proxied call's trust file (trust_file), read-only at TRUST_TARGET; every other call mounts nothing.
        if not TRUST_SOURCE.fullmatch(trust):
            raise RunError("a proxied call's trust file is mounted from an absolute path of letters, digits, dots, dashes, underscores and slashes")
        cmd += ["--mount", f"type=bind,source={trust},target={TRUST_TARGET},readonly"]
    if bundle is not None:
        # A lab call's bundle file (bundle_file), read-only over the image's pinned bundle; every other call mounts nothing.
        if not TRUST_SOURCE.fullmatch(bundle):
            raise RunError("a lab call's bundle is mounted from an absolute path of letters, digits, dots, dashes, underscores and slashes")
        cmd += ["--mount", f"type=bind,source={bundle},target={BUNDLE_TARGET},readonly"]
    if wrapped:
        # The wrapper is the entrypoint, with stdin open for its control stream; the tool's path, its arguments and the
        # deadline travel in the control header, so nothing follows the image. --init=false overrides a daemon whose
        # daemon.json sets "init": true, so docker-init never takes process 1: the wrapper's kills, its sweep and the
        # kernel's guard of a namespace's init hold only while the wrapper is process 1.
        return cmd + ["--init=false", "-i", "--entrypoint", WRAPPER, image]
    # The binary is the entrypoint and argv[1:] its arguments: no shell parses them. A tool fed on its standard input,
    # its key (key_feed) or its model pipe's token and replies (modelpipe.Pipe.feed), runs with it open, and, as the
    # broker does for its key, with no swap beyond its memory (above) beside the core limit every tool has, so neither host
    # swap nor a core dump writes the key or the token to the host's disk. It also passes
    # --init=false, as the wrapped branch does: a daemon whose daemon.json turns init on would otherwise put an init
    # at process 1 and make the tool its child, and Knight's token rule reads the exit the container reports, so the
    # tool is process 1 on every daemon and no init between it and the daemon can pass that exit on differently (a
    # custom init-path could exit 0 after its child died by a signal). Every call with neither keeps its words.
    held = ("--init=false", "-i")
    return cmd + [*(held if stdin else ()), "--entrypoint", prof.binary, image, *argv[1:]]


def holder_parent(name: str, *, systemd: bool) -> str:
    """The parent cgroup for the container `name`, one per container and never shared, so a kill in one is never read
    in another (OOM-FC). It is keyed on the container name, not the call, because one call's tool and its lab name
    lookup (knight-<c>-<a> and knight-<c>-<a>-resolve), and successive osint hops, have different names: each gets its
    own parent, so a count one leaves never poisons the next. Both forms pass the holder's own basename check
    (holder.sh verify_parent): the systemd driver takes a slice name, which the dash rule places under knight.slice at
    the root of the systemd manager the daemon uses (the cgroup root on the rootful daemon, user@<uid>.service on the
    rootless one, measured on both); cgroupfs takes the same name with no suffix. Where a cgroupfs daemon places a
    relative --cgroup-parent is not measured (only the systemd driver was): Docker documents a relative parent as
    replacing the default /docker rather than nesting under it, so the cgroupfs form's exact place in the cgroup tree is
    unverified. A wrong guess leaves the count unknown, never wrong (the holder's own basename check refuses a parent
    that is not its own), so the cgroupfs form is used unmeasured.
    """
    digest = hashlib.sha256(name.encode()).hexdigest()[:12]
    return f"knight-{digest}.slice" if systemd else f"knight-{digest}"


def holder_argv(
    parent: str, name: str, run_id: str, engagement: str, lane: str, image: str, *, daemon: daemons.Daemon,
    call_id: str | None = None, attempt: int | None = None, deadline: datetime | None = None, until: datetime | None = None,
) -> list[str]:
    """The docker run of the holder for one call's parent cgroup. It keeps the parent alive, opens no network, holds no
    capability and writes no file; `hold <parent> --until <epoch>` verifies the holder's own parent and waits until that
    time, as the guard does, so a dead Knight does not leave it holding past the call;
    reconcile stays the backstop. Its labels carry the call, as the tool's and the guard's do, so reconcile and halt
    reach a leftover one by them, plus knight.role=holder to mark it a holder in a listing.
    """
    return daemon.argv(
        "run", "--detach", "--log-driver", "none", "--name", name,
        "--label", f"knight.run={run_id}",
        "--label", f"knight.engagement={engagement}",
        "--label", f"knight.lane={lane}",
        "--label", "=".join(HOLDER_ROLE),
        *guard.call_labels(call_id, attempt, deadline),
        "--cgroup-parent", parent,
        "--network", NONE,
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--user", "65534:65534",
        "--memory", HOLDER_MEMORY,
        "--pids-limit", str(HOLDER_PIDS),
        "--cgroupns", "host",
        image, "hold", parent, *(["--until", str(int(until.timestamp()))] if until is not None else []),
    )


def second_source_unavailable(on_knight_re: bool, isolation: str, default_runtime: str) -> str | None:
    """Why OOM-FC's second memory source (the call's own parent cgroup count, read through the holder) cannot watch or
    cannot exist for this call, or None. It cannot watch a tool under gVisor (runsc): the sandbox can be killed for
    memory without the call's own cgroup counting it, and nothing proves the tool's process ever joined the parent, so a
    clean count there would be vacuous. It cannot watch a tool under a default runtime that is not runc either: a runc
    call names no runtime, so it and the holder run under the daemon's default, and only runc is a runtime the holder is
    shown to watch (keyed on the runtime that actually runs the tool, not the declared class). It cannot
    exist on knight-re, whose daemon builds no image and loads only the images a reverse engineering profile names
    (decision 0020), so no holder image is ever there. A
    holder-path call whose verdict could therefore only be unknown is refused before its tool runs, never run for a
    result that can only be unknown, as a doomed before-read is (holder_before_fault). The
    runtime strings are compared, never printed, so a daemon's own word never reaches a reason (sanitized tier). A
    default runtime that could not be read (RUNTIME_UNREAD) is refused the same way, with a reason that
    says to run the call again, so a runsc default cannot slip past on one failed read; it is named behind gVisor and
    knight-re, the reasons no retry can fix, so the "run again" hint is given only where a retry could succeed (an unread
    read must still be named ahead of the plain non-runc reason, since RUNTIME_UNREAD is itself not "runc"). No shipped
    profile or catalog entry runs under runsc, under a non-runc default runtime, or on knight-re today.

    One case is ruled apart (`one_record`): a gvisor call on knight-re, by its class and its daemon together, whose
    verdict rests on the one record confine.MEMORY_RECORD names. While it names none, that call is refused here too."""
    if one_record(on_knight_re, isolation):
        return None if confine.MEMORY_RECORD in confine.MEMORY_RECORDS else MEMORY_UNRULED
    if isolation == "gvisor":
        return "the tool runs under gVisor, whose sandbox a memory kill can end without the call's cgroup counting it, so the call's memory verdict cannot be told"
    if on_knight_re:
        return ("the call runs on knight-re, which builds no image and loads only the images a reverse engineering profile names, "
                "so the holder that reads the call's cgroup cannot exist there")
    if default_runtime == RUNTIME_UNREAD:
        return "the daemon's default runtime could not be read, so whether the holder watches the tool cannot be told; run the call again"
    if default_runtime != "runc":
        return "the daemon's default runtime is not runc, so the tool and the holder run under a runtime the holder is not shown to watch, where a memory kill can go uncounted in the call's cgroup; the call's memory verdict cannot be told"
    return None


# Why a call under gVisor on knight-re is refused while confine.MEMORY_RECORD names no record.
MEMORY_UNRULED = ("no record of a memory kill is trusted for a call under gVisor on knight-re yet (confine.MEMORY_RECORD), "
                  "so the call's memory verdict could only be unknown")


def one_record(on_knight_re: bool, isolation: str) -> bool:
    """Whether a call's memory verdict rests on one record with no holder: a gvisor call on knight-re's daemon alone."""
    return on_knight_re and isolation == "gvisor"


def holder_needed(on_knight_re: bool, isolation: str, default_runtime: Callable[[], str]) -> bool:
    """Whether a call that carries an id runs beside a holder, asked before its commit. RunError when its memory verdict
    could only be unknown (second_source_unavailable), so its tool is not run. The daemon is asked for its default
    runtime only when a holder would run under it."""
    alone = one_record(on_knight_re, isolation)
    blocked = second_source_unavailable(on_knight_re, isolation, "" if alone else default_runtime())
    if blocked is not None:
        raise RunError(f"{blocked}; its tool was not run")
    return not alone


def holder_before_fault(before: HolderAnswer) -> str | None:
    """Why the holder's "before" read already dooms the count to unknown, judged from that one read: it could not be
    read, the parent was not an empty, zeroed cgroup of the holder's own (more than the holder's own scope, or a count
    already carried), or the parent counts only its own kills (localevents is 1), where a descendant's kill would not
    show. None when the "before" read is one a tool's kill could be counted in. Known before the tool runs, so a call on
    a daemon whose parent can never carry the count (cgroup v1, a memory_localevents mount) need not run its tool for a
    verdict that can only be unknown (run.memory_verdict)."""
    if before.why is not None or before.oom_kill is None:
        return "the call's cgroup could not be read before the tool ran"
    if not (before.procs == 1 and before.oom_kill == 0 and before.oom == 0):
        return "the call's cgroup was not empty and zeroed before the tool ran"
    if before.localevents == 1:
        return "the call's cgroup counts only its own kills, so a tool's kill would not show"
    return None


def holder_counted(before: HolderAnswer, after: HolderAnswer) -> tuple[bool | None, str | None]:
    """Whether the call's parent counted a memory kill, from the holder's before and after reads: True (oom_kill rose),
    False (unchanged), or None with a fixed why when it cannot be told. It cannot be told when the "before" read already
    dooms it (holder_before_fault), when the "after" read was unreadable, when the parent counts only its own kills
    (localevents is 1), since then a descendant's kill would not show, or when a count rose on a retried after-read, since
    the retried try's own exec, killed for memory, would have raised the parent's count too.
    """
    fault = holder_before_fault(before)
    if fault is not None:
        return None, fault
    if after.why is not None or after.oom_kill is None:
        return None, "the call's cgroup could not be read after the tool ran"
    if after.localevents == 1:
        return None, "the call's cgroup counts only its own kills, so a tool's kill would not show"
    rose = after.oom_kill > before.oom_kill
    if rose and after.retried:
        # The after-read only read on a try after the first. The earlier try's own exec, if the kernel
        # killed it for memory inside the holder's leaf, raised the parent's hierarchical count too, so a count that rose
        # here cannot be told from the tool's own kill: unknown, never a kill the tool did not suffer.
        return None, "the holder's read was retried, so a count that rose on it cannot be told from the tool's own kill"
    return rose, None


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
    except daemons.StreamsHeld as exc:
        # The tool exited; what held its pipe is a process the docker command line left, never the tool's container.
        error = RunError(f"the tool exited with {exc.returncode}, but {exc.why}")
        error.held = exc
        raise error from exc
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
    why the guard, the tool, the broker or the holder may still stand, or None once each is removed. One that may still
    stand never replaces what the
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
            unstopped = UnstoppedError(f"{failed}; {left}")
            # A `fatal` run error (a host or harness misconfiguration no retry mends) stays infra_fatal
            # even when a guard or holder left standing turns the close into an UnstoppedError: run._execute files
            # infra_fatal on exc.fatal alone, and a fresh UnstoppedError would otherwise drop the mark.
            unstopped.fatal = getattr(failed, "fatal", False)
            # A tool whose pipe was held stays output_held, with its exit code and what was read, when its guard is left too.
            unstopped.held = getattr(failed, "held", None)
            raise unstopped from cause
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


def egress_left(report: proxies.Report | None, name: str, left: Exception | None) -> Exception | None:
    """`left`, with the call's egress proxy added when its close did not confirm it gone, as broker_left adds a broker.

    A proxy that may still run may still hold its leaf's key, so the call is marked unstopped for it.
    """
    if report is None or not report.unstopped:
        return left
    still = f"the egress proxy {name}-egress may still run"
    if left is None:
        return RunError(still)
    both = RunError(f"{left}; {still}")
    both.__cause__ = left
    return both


# Why a relay call's guard counts were not read when the relay or the tool beside it may still run: its guard is then
# told to drop all traffic at once, and the drop clears its counts (Docker._relay_counts).
RELAY_COUNTS_DROPPED = ("guard counts unread: the relay or the tool beside it may still run, so its guard was told to drop "
                        "all traffic first, which clears its counts")
# Why a plain browse's guard counts were not read: its browser's container was not confirmed gone,
# so the browser may still send, and a count read then is not the call's whole count.
BROWSE_COUNTS_LEFT = "guard counts unread: the browser's container was not confirmed gone, so it may still send"
# The parser of a browser that records its own capture (parse.playwright_har_v1): a call of a profile that names it and
# maps no pages is a plain browse, which goes out past no relay.
BROWSE_PARSER = "playwright_har_v1"


def counts_browse(prof: profile.Profile) -> bool:
    """Whether a call of `prof` is a plain browse, whose guard's counts are read before its removal so they stand
    beside the browser's own record: a profile that names the browser's capture parser and maps
    no pages. A browser map runs behind its relay, and its guard's count is the relay's (Docker._relay_counts)."""
    return prof.data.get("parser") == BROWSE_PARSER and not profile.maps_pages(prof)


def relay_left(report: relaycall.Report | None, name: str, left: Exception | None) -> Exception | None:
    """`left`, with the call's relay added when its close did not confirm it gone, as egress_left adds a proxy.

    A relay that may still run holds the guard's network, and with it the rule that opens the destination to its user,
    so the call is marked unstopped for it.
    """
    if report is None or not report.unstopped:
        return left
    still = f"the relay {name}-relay may still run"
    if left is None:
        return RunError(still)
    both = RunError(f"{left}; {still}")
    both.__cause__ = left
    return both


def _relay_close(handle: relaycall.Handle | None) -> tuple[relaycall.Report | None, Exception | None]:
    """Close the call's relay: its report, and None. When the close raised, a report that
    says the relay may still run, so the call is marked unstopped for it (relay_left) and its guard is told to drop
    first (Docker._guard_end), and the error, which the call keeps unless it already holds an earlier one; the relay is
    named as left either way."""
    if handle is None:
        return None, None
    try:
        return handle.close(), None
    except Exception as exc:  # noqa: BLE001 - a relay whose close raised may still run: named as left, its error kept
        return relaycall.Report(refused={}, complete=False, unstopped=True), exc


def _guard_owner(launch: object, proxy: object, relay: object) -> dict[str, Any]:
    """The guard's owner, for a call that runs a broker, an egress proxy or a relay beside its tool: that one user, the
    only one the guard opens the destination to, so the tool, another user in the same network, reaches loopback alone.
    Any other call's guard is started with no owner. The three never run together (check_isolation, check_relay)."""
    for beside, uid in ((proxy, proxies.UID), (launch, brokers.UID), (relay, relaycall.UID)):
        if beside is not None:
            return {"owner": int(uid.split(":")[0])}
    return {}


def _beside_labels(isolation: Isolation) -> dict[str, Any]:
    """The call's labels as a container started beside its tool takes them, so it is found by call and by engagement."""
    return {"run_id": isolation.run_id, "engagement": isolation.engagement, "lane": isolation.lane,
            "call_id": isolation.call_id, "attempt": isolation.attempt, "deadline": isolation.deadline}


def check_relay(prof: profile.Profile, isolation: Isolation, relay: object, credential: object = None, broker: object = None,
                egress: object = None, pipe: object = None) -> None:
    """Refuse a relay anywhere but a call that maps pages, and such a call with none: every backend calls this just
    after check_pipe, before anything starts.

    The relay is the one door out of a browser map call, so a profile that maps pages takes one and every other profile
    none, the second half of the run loop's own rule. Its user is the one the guard opens the destination to, so it runs
    beside no broker and no egress proxy, takes no key on the tool's standard input and no model pipe, and runs on a
    guarded spec alone, whose address and one port are the ones it dials; and its launch holds a relaycall.Spec and the
    name of its image, as check_proxy holds the egress proxy's.

    A signed-in workflow map (profile.workflow_mode) takes a relay too, in the workflow mode alone
    (its spec names the sign-in path and its launch the call's key), and its tool takes exactly two frames on standard
    input, the account's and the call's key; a workflow spec beside any other profile is refused.
    """
    tool = prof.data.get("id")
    if relay is None:
        if profile.workflow_mode(prof):
            raise RunError(f"{tool} carries a test account's session, and the call was handed no relay: its browser never runs without one")
        if profile.behind_relay(prof):
            raise RunError(f"{tool} runs behind its recording relay, and the call was handed no relay: its browser never runs without one")
        return
    if not isinstance(relay, relaycall.Launch) or not isinstance(relay.spec, relaycall.Spec) or not isinstance(relay.image, str) or not relay.image:
        raise RunError("a call's relay is a relaycall.Launch, holding a relaycall.Spec and the name of its image")
    if not profile.behind_relay(prof):
        raise RunError(f"{tool} runs behind no relay, so the call takes no relay")
    if broker is not None or egress is not None:
        raise RunError("a call runs one of a broker, an egress proxy and a relay beside its tool: its guard opens the destination to one user")
    if relay.spec.workflow != profile.workflow_mode(prof):
        raise RunError(f"{tool}'s relay runs in the workflow mode exactly when its tool is a signed-in workflow map")
    if profile.workflow_mode(prof):
        if not (isinstance(credential, tuple) and len(credential) == 2):
            raise RunError("a signed-in workflow map takes two frames on its tool's standard input, the account's and the call's key")
    elif credential is not None:
        raise RunError("a call with a relay takes no key on its tool's standard input")
    if pipe is not None:
        raise RunError("a call with a relay takes no model pipe")
    if isolation.mode != GUARDED:
        raise RunError(f"a relay runs only beside a guarded call, in its guard's network; a {isolation.mode!r} spec takes none")
    if relay.spec.address != isolation.allowed:
        raise RunError(f"the relay would connect to {relay.spec.address}, and the call's guard opens only {isolation.allowed}")
    if isolation.port is None:
        raise RunError("a relay runs only behind a guard that opens its one port, and the call's guard names none")
    if relay.spec.port != isolation.port:
        raise RunError(f"the relay would connect to port {relay.spec.port}, and the call's guard opens only port {isolation.port}")
    # The launch's request cap and markers are the ones the call's exec hash binds (relaycall.map_bound),
    # so the hash can never name one cap while another runs.
    unbound = relaycall.launch_refusal(prof, relay.spec)
    if unbound is not None:
        raise RunError(unbound)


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
    An egress proxy that did not start, an egress.ProxyError, and a relay, a relaycall.RelayError, are raised the same way. Docker.run and
    tests/fakebackend.py both call this before ended(); it returns for any other run.
    """
    if not isinstance(failed, (brokers.BrokerError, proxies.ProxyError, relaycall.RelayError)) or left is None:
        return
    failed.left = f"{failed.left}; {left}" if failed.left else str(left)
    failed.args = (f"{failed}; {left}",)
    raise failed


def _unless_stopped(stopped: Callable[[bool], str | None] | None, said: list[str], start: Callable[..., Any], *args: Any,
                    **kwargs: Any) -> Any:
    """`start(*args, **kwargs)`, a broker's, an egress proxy's or the recording relay's start;
    when it raises and the call's stop question then says stop (a halt kills the starting container by its labels),
    None, with that answer kept in `said`, so the call
    is filed as that stop and not as the start's fault, as the holder's start is. The answer
    is the one the call keeps: the question is not asked again after it. With no stop, or a start
    whose container may still stand (its error's `left`), which the run loop must record unstopped, the start's error
    is raised."""
    try:
        return start(*args, **kwargs)
    except Exception as exc:
        answer = stopped(True) if stopped is not None and getattr(exc, "left", None) is None else None
        if answer:
            said.append(answer)
            return None
        raise


class Docker:
    """Containers on one local Docker daemon, each tool behind a guard container of its own, except a `none` spec's, which has no network and no guard."""

    def __init__(self, daemon: daemons.Daemon) -> None:
        self.daemon = daemon
        # The daemon's cgroup driver, read once by _driver and cached here for this instance.
        self._cgroup_driver: str | None = None
        # The daemon's default runtime, read once by _default_runtime and cached: a call under a
        # default runtime that is not runc runs where the holder is not shown to watch it.
        self._default_rt: str | None = None

    def holder_image(self, engagement: str | None = None, *, bound: str | None = None) -> str:
        """The holder image's tag, built or found ready on this daemon, as the guard's is (OOM-FC)."""
        return images.ensure(HOLDER_FOLDER, daemon=self.daemon, engagement=engagement, bound=bound)

    def _driver(self) -> str:
        """The daemon's cgroup driver, 'systemd' or 'cgroupfs', from one docker info, cached for this Docker instance
        (a new Docker is made per call, so this reads once per call, not once per process). A read that
        fails or names neither falls back to 'systemd', every supported daemon's driver today. A wrong guess at most
        leaves the count unknown, never wrong: the holder's docker run under a parent form the driver refuses fails
        (caught, the count unknown), and the holder's own basename check refuses a parent that is not its own."""
        if self._cgroup_driver is None:
            try:
                proc = daemons.bounded(self.daemon.argv("info", "--format", "{{.CgroupDriver}}"), INFO_SECONDS, (MAX_INFO + 1, MAX_INFO), lambda p: p.kill(), self.daemon.env())
                driver = proc.stdout.decode("utf-8", "replace").strip() if proc.returncode == 0 else ""
            except (subprocess.TimeoutExpired, OSError, daemons.DaemonError):
                driver = ""
            self._cgroup_driver = driver if driver in ("systemd", "cgroupfs") else "systemd"
        return self._cgroup_driver

    def _default_runtime(self) -> str:
        """The daemon's default runtime, from one docker info, cached for this Docker instance.
        A tool whose argv names no runtime runs under this one, and the holder with it; only `runc` is a runtime the
        holder is shown to watch. A read that fails (a timeout, an OS error, a daemon error, or a non-zero exit) is not
        taken as `runc` and is not cached: it is `RUNTIME_UNREAD`, which second_source_unavailable refuses as a transient
        the call may run again, so a daemon whose default is runsc cannot slip past the refusal on one
        failed read. The exact string is compared, never printed, so a daemon's own word never reaches a reason."""
        if self._default_rt is None:
            try:
                proc = daemons.bounded(self.daemon.argv("info", "--format", "{{.DefaultRuntime}}"), INFO_SECONDS, (MAX_INFO + 1, MAX_INFO), lambda p: p.kill(), self.daemon.env())
            except (subprocess.TimeoutExpired, OSError, daemons.DaemonError):
                return RUNTIME_UNREAD
            if proc.returncode != 0:
                return RUNTIME_UNREAD
            self._default_rt = proc.stdout.decode("utf-8", "replace").strip()
        return self._default_rt

    def _holder_read(self, name: str, parent: str) -> HolderAnswer:
        """Read the call's parent via the holder: `holder.sh read <parent>` by docker exec, each try bounded by
        HOLDER_READ_SECONDS, tried up to HOLDER_READ_TRIES times when the exec exits in HOLDER_RUNTIME_EXITS, parsed by
        holder_answer. Any failure left (a name that is not a container, a docker command that cannot be built or run, an
        exec that does not finish or exits non-zero) is a HolderAnswer whose counts are None and whose why is Knight's own
        fixed words; the holder's own bytes reach a reason only through holder_answer, which never copies them."""
        if not guard.CONTAINER_NAME.fullmatch(name):
            return HolderAnswer(why="the holder's name is not a container name")
        try:
            argv = self.daemon.argv("exec", name, "/bin/sh", "/usr/local/bin/holder.sh", "read", parent)
        except daemons.DaemonError:
            return HolderAnswer(why="the holder's answer could not be read: the docker exec could not be built")
        # An exec the runtime could not start (exit in HOLDER_RUNTIME_EXITS) is retried: the read holds no side effect
        # and the parent is still there, so a transient exec failure is not an unreadable cgroup. holder.sh's own exit, a
        # gone holder (exit 1), a signal death (129 or higher), a timeout and an OSError are taken as they stand.
        answer = HolderAnswer(why="the holder's answer could not be read: the docker exec could not run")
        for attempt in range(HOLDER_READ_TRIES):
            if attempt:
                time.sleep(HOLDER_RETRY_SECONDS)
            try:
                proc = daemons.bounded(argv, HOLDER_READ_SECONDS, (HOLDER_ANSWER_MAX + 1, MAX_STDERR), lambda p: p.kill(), self.daemon.env())
            except subprocess.TimeoutExpired:
                return HolderAnswer(why=f"the holder did not answer in {HOLDER_READ_SECONDS} seconds")
            except (OSError, daemons.DaemonError):
                return HolderAnswer(why="the holder's answer could not be read: the docker exec could not run")
            if proc.returncode == 0:
                read = holder_answer(proc.stdout)
                # A read that only read clean on a try after the first carries `retried`, so holder_counted does not take
                # a count that rose on it as the tool's kill: the earlier try's own exec, killed for memory, raises the
                # count too.
                return replace(read, retried=True) if attempt else read
            answer = HolderAnswer(why=f"the holder exited {proc.returncode} without an answer")
            if proc.returncode not in HOLDER_RUNTIME_EXITS:
                return answer
        return answer

    def _holder_start(self, parent: str, name: str, isolation: Isolation) -> None:
        """Start the holder for the call's parent cgroup, before the tool, with a bounded docker run, tried up to
        HOLDER_START_TRIES times when it exits in HOLDER_RUNTIME_EXITS, the failed try's container removed first. Raises
        daemons.DaemonError or RunError if it does not start, as a guard that does not start does; the caller then does
        not run the tool at all and fails the call closed, since its memory verdict could only be unknown."""
        # The holder image the caller made ready and bound before the claim (run._execute, osint), as the guard image
        # is. A holder-path spec must carry one: a spec that reached here with none is a caller error, refused as
        # container_argv refuses a tool whose image was not made ready, never quietly ensured unbound here.
        if isolation.holder_image is None:
            raise RunError("no holder image was made ready for this call; the caller readies and binds it before the call is claimed")
        holder_image = isolation.holder_image
        # The holder outlives the call's `until` by HOLDER_END_MARGIN, so its own end never fails a clean call whose
        # after-read lands just past the window end or the deadline.
        end = isolation.until + timedelta(seconds=HOLDER_END_MARGIN_SECONDS) if isolation.until is not None else None
        argv = holder_argv(
            parent, name, isolation.run_id, isolation.engagement, isolation.lane, holder_image, daemon=self.daemon,
            call_id=isolation.call_id, attempt=isolation.attempt, deadline=isolation.deadline, until=end,
        )
        # A run the runtime could not bring up (exit in HOLDER_RUNTIME_EXITS) is retried, each try after removing any
        # container a failed one left, since the holder is a fresh container with no side effect. A timeout, an OSError, a
        # signal death and any other exit are raised as they stand, and a cleanup the daemon could not confirm stops the
        # retries, since a retry would only hit the leftover's name. Every try failing raises the last reason, so the call
        # still fails closed and runs no tool.
        last: RunError | None = None
        for attempt in range(HOLDER_START_TRIES):
            if attempt:
                # Only this run's own leftover is removed before a retry: docker run exits 125 for any daemon refusal, a
                # name already in use among them, so a container carrying this name without this run's `knight.run` label,
                # or one whose owner cannot be read, is left alone and the retries stop, failing closed with the first
                # reason, rather than force-removing a container that is not ours. An absent name (our
                # own failed try left nothing) or our own leftover is removed and retried.
                leftover = self._holder_leftover(name, isolation.run_id)
                if leftover == "foreign":
                    break
                if leftover == "ours" and self._holder_stop(name) is not None:
                    break
                time.sleep(HOLDER_RETRY_SECONDS)
            try:
                proc = daemons.bounded(argv, HOLDER_START_SECONDS, (MAX_STATE + 1, MAX_STATE), lambda p: p.kill(), self.daemon.env())
            except subprocess.TimeoutExpired as exc:
                raise RunError(f"the holder did not start in {HOLDER_START_SECONDS} seconds") from exc
            except OSError as exc:
                raise RunError(f"the holder could not be started: {exc}") from exc
            if proc.returncode == 0:
                return
            lines = (proc.stderr or b"").decode("utf-8", "replace").strip().splitlines()
            last = RunError(f"the holder did not start: {parse.clean(lines[-1] if lines else '') or f'docker run exited with {proc.returncode}'}")
            if proc.returncode not in HOLDER_RUNTIME_EXITS:
                raise last
        assert last is not None
        raise last

    def _holder_stop(self, name: str) -> Exception | None:
        """Remove the holder with docker rm -f: None once the daemon confirms it gone, else why it may stand. A holder
        that may stand carries the call's labels, so reconcile removes it, as a tool container does (_discard)."""
        try:
            why = daemons.failure(self.daemon, "rm", "-f", "--", name)
        except daemons.DaemonError as exc:
            why = str(exc)
        if why is None or "No such container" in why:
            return None
        return RunError(f"holder {name} may not have been removed: {why}")

    def _holder_leftover(self, name: str, run_id: str) -> str:
        """Whether a start retry may remove the container `name`: "ours" (it carries this run's `knight.run` label),
        "absent" (there is no such container), or "foreign" (it exists without this run's label, an empty label among
        them, or its state could not be read). The retry removes and goes on only for "ours" or "absent", and stops for
        "foreign", so a container this run did not make, or one whose owner cannot be told, is never force-removed.
        A name conflict a foreign container caused re-reads "foreign" on the next try, so a swap after this
        read is caught then."""
        try:
            proc = daemons.bounded(
                self.daemon.argv("inspect", "--format", '{{index .Config.Labels "knight.run"}}', "--", name),
                INSPECT_SECONDS, (MAX_STATE + 1, MAX_STATE), lambda p: p.kill(), self.daemon.env(),
            )
        except (OSError, subprocess.TimeoutExpired, daemons.DaemonError):
            return "foreign"
        if proc.returncode != 0:
            said = proc.stderr or b""
            return "absent" if b"No such container" in said or b"No such object" in said else "foreign"
        return "ours" if proc.stdout.decode("utf-8", "replace").strip() == run_id else "foreign"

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

    def daemon_networks(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        for attempt in (1, 2):
            ids = self._network_read(("network", "ls", "--no-trunc", "--quiet"), "docker network ls").split()
            if len(ids) > MAX_NETWORKS:
                raise daemons.DaemonError(f"{where} names {len(ids)} networks, more than the {MAX_NETWORKS} Knight reads for its own networks")
            if not all(re.fullmatch(r"[0-9a-f]{12,64}", i) for i in ids):
                raise daemons.DaemonError(f"{where} answered docker network ls with a network id Knight cannot read")
            if not ids:
                return []
            # One line per network, its driver as JSON and then its subnets. A network removed between the two reads
            # fails the inspect with Docker's words for a network it does not have, and both are read once more; a
            # second such failure, or any other, refuses the call rather than screening against part of the daemon.
            try:
                out = self._network_read(("network", "inspect", "--format", "{{json .Driver}} {{range .IPAM.Config}}{{.Subnet}} {{end}}", *ids), "docker network inspect")
            except daemons.DaemonError as exc:
                if attempt == 1 and re.search(NO_NETWORK.format(r"\S+"), str(exc)):
                    continue
                raise
            break
        lines = [line.strip() for line in out.splitlines() if line.strip()]
        if len(lines) != len(ids):
            raise daemons.DaemonError(f"{where} answered docker network inspect for {len(lines)} of the {len(ids)} networks it names")
        found: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for line in lines:
            try:
                driver, end = json.JSONDecoder().raw_decode(line)
            except ValueError:
                driver, end = None, 0
            if not isinstance(driver, str):
                raise daemons.DaemonError(f"{where} answered docker network inspect with a driver Knight cannot read: {parse.clean(line)[:80]!r}")
            subnets = line[end:].split()
            if driver in SHARED_DRIVERS:
                continue
            for word in subnets:
                try:
                    found.append(ipaddress.ip_network(word))
                except ValueError as exc:
                    raise daemons.DaemonError(f"{where} gave a network a subnet Knight cannot read: {parse.clean(word)[:80]!r}") from exc
        return found

    def _network_read(self, args: tuple[str, ...], label: str) -> str:
        """What one bounded docker network command prints; a failure, a hang or an answer past MAX_INFO raises
        daemons.DaemonError."""
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        try:
            proc = daemons.bounded(self.daemon.argv(*args), NETWORK_SECONDS, (MAX_INFO + 1, MAX_INFO), lambda p: p.kill(), self.daemon.env())
        except subprocess.TimeoutExpired as exc:
            raise daemons.DaemonError(f"{where} did not answer: {label} did not finish in {NETWORK_SECONDS} seconds") from exc
        except OSError as exc:
            raise daemons.DaemonError(f"{where} did not answer: {exc}") from exc
        if proc.returncode != 0:
            raise daemons.DaemonError(f"{where} did not answer: {daemons.reason(proc, label)}")
        if len(proc.stdout) > MAX_INFO:
            raise daemons.DaemonError(f"{where} answered {label} with more than {MAX_INFO} bytes")
        return proc.stdout.decode("utf-8", "replace")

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
            proc = daemons.short(self.daemon.argv("info", "--format", "{{json .}}"), INFO_SECONDS, (MAX_INFO + 1, MAX_INFO), self.daemon.env())
        except subprocess.TimeoutExpired as exc:
            raise daemons.DaemonTimeout(f"{where} did not answer: docker info did not finish in {INFO_SECONDS} seconds") from exc
        if len(proc.stdout) > MAX_INFO:
            raise daemons.DaemonError(f"{where} answered docker info with more than {MAX_INFO} bytes")
        try:
            info = json.loads(proc.stdout) if proc.stdout.strip() else None
        except (ValueError, RecursionError):  # a reply nested past the parser's depth is one Knight cannot read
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
        return {"name": self.daemon.name, "host": self.daemon.host, "id": found, "rootless": daemons.rootless_from_info(info), "userns": daemons.userns_from_info(info), "version": daemons.engine_version(info),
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
                self.daemon.argv("inspect", "--format", STATE_FORMAT, "--", name), INSPECT_SECONDS, (MAX_STATE + 1, MAX_STATE), lambda p: p.kill(),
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

    def _changed(self, started_on: str | None) -> Exception | None:
        """None when the daemon still gives the id `started_on`, else why the call's containers may still stand on another.

        Asked once the call's removals are over. Each removal takes a container the daemon does not have for gone, and
        docker rm -f exits 0 for it, so a daemon that took over the socket during the call confirms them all while the
        call's own containers run on behind it. A daemon that gave no answer is asked a second time, since one slow answer
        after a heavy tool would spend a whole VM (run.mark_vm_spent, mark_knight_net_spent); one that gave another id is
        not. The words name no id: the start holds the one that counts."""
        if started_on is None:
            return None
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        for last in (False, True):
            try:
                found = self.identity()["id"]
            except (daemons.DaemonError, OSError) as exc:
                if last:
                    return RunError(f"the call's containers may not have been removed: Knight could not ask which daemon answered their removal: {exc}")
            else:
                break
        return None if found == started_on else RunError(f"the call's containers may not have been removed: {where} is no longer the daemon the call started on")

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

    def _relay_counts(self, guard_name: str, relay_report: relaycall.Report | None, discarded: Exception | None) -> guard.Counts | str:
        """The connections a relay call's guard let out to the target, read with guard.counts while it still stands,
        before its removal: what the relay's record names beside the relay's own counts (run.relay_facts), or why they
        were not read, never 0 for a count that was not read.

        Read only when the relay's close says it stopped and the tool's removal was confirmed, the case _guard_end drops
        nothing for: a relay or a tool that may still run has its guard told to drop all traffic at once, with no read
        before it, and the drop clears the counts (guard.sh's drop), so they are unread, RELAY_COUNTS_DROPPED. A read that
        raises, a GuardError or anything else (a reply that is not UTF-8), is unread too, so the read never keeps the
        guard from its end."""
        if relay_report is None or relay_report.unstopped or discarded is not None:
            return RELAY_COUNTS_DROPPED
        return self._counts_read(guard_name)

    def _counts_read(self, guard_name: str) -> guard.Counts | str:
        """guard.counts for the call's guard, or why it was not read: a read that raises anything is unread, never 0."""
        try:
            return guard.counts(guard_name, daemon=self.daemon)
        except guard.GuardError as exc:
            return str(exc)
        except Exception as exc:  # noqa: BLE001 - the count is a witness, and the guard's end must still come
            return f"guard counts unread: the read raised {type(exc).__name__}"

    def _guard_counts(self, prof: profile.Profile, guard_name: str, relayed: bool, relay_report: relaycall.Report | None,
                      discarded: Exception | None, tool_started: bool) -> tuple[guard.Counts | str | None, guard.Counts | str | None]:
        """The call's guard counts before its removal, as (relay_guard, browse_guard): a relay call's (_relay_counts),
        or a plain browse's (counts_browse), read only once the browser's container is confirmed gone, since a browser
        that may still send has no whole count yet (BROWSE_COUNTS_LEFT); (None, None) for every other call, which reads
        nothing, and for a plain browse whose browser never started, which sent nothing to count."""
        if relayed:
            return self._relay_counts(guard_name, relay_report, discarded), None
        if not counts_browse(prof) or not tool_started:
            return None, None
        return None, BROWSE_COUNTS_LEFT if discarded is not None else self._counts_read(guard_name)

    def _guard_end(self, guard_name: str, guarded: bool, relay_tried: bool, relay_report: relaycall.Report | None,
                   failed: Exception | None, discarded: Exception | None) -> Exception | None:
        """Remove the call's guard, as _remove does, after telling this guard alone to drop all traffic when a relay's
        start was tried and the relay, or the tool beside it, is not confirmed gone.
        Gone is a start refused with its kill confirmed (a
        RelayError with no `left`), or a close whose report says the relay stopped while the tool's container's removal
        was confirmed too. Anything else, a start that raised something else, a kill or close not confirmed, a close
        that gave no report, or a tool's container whose removal was not confirmed, may leave something in the network.

        The guard's rules do not outlive its container: removing the guard takes its network card away, and the tool in
        its namespace keeps loopback alone (measured on Docker 29.10.1: from the guard's `docker rm -f`
        nothing arrived and the tool's eth0 was gone, while it kept running). So the guard is told to drop all traffic
        first, this guard's alone (guard.drop_one), never guard.drop_all's, which would cut every call of the
        engagement, and is then removed in every case, the drop confirmed or not: a guard left standing would keep the
        road open until its `until`. Only a removal not confirmed leaves `until` as the last cut, named as left.
        """
        if not guarded:
            return None
        refused = isinstance(failed, relaycall.RelayError) and failed.left is None and relay_report is None
        stopped = relay_report is not None and not relay_report.unstopped and discarded is None
        why = None
        try:
            if relay_tried and not (refused or stopped):
                why = guard.drop_one(guard_name, daemon=self.daemon)
        finally:
            # An interrupt during the drop still removes the guard.
            left = self._remove(guard_name)
        if left is not None and why is not None:
            return RunError(f"the guard {guard_name} was told to drop all traffic and did not confirm it ({why}), and its removal "
                            f"was not confirmed ({left}), so it may stand until its `until`")
        return left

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
        credential: brokers.Credential | tuple[brokers.Credential, ...] | None = None,
        egress: proxies.Launch | None = None,
        pipe: daemons.Feed | None = None,
        bundle: bytes | None = None,
        relay: relaycall.Launch | None = None,
    ) -> Outcome:
        # A lab call's bundle: refused off the lab network, then written, 0444, in a folder of its own before
        # any docker command, and removed once the call's containers are gone. Both in this try, so a refused call's key
        # is zeroed below too; the folder holds public certificates alone, so a removal that fails leaves nothing secret.
        bundled: tuple[str, str] | None = None
        try:
            check_bundle(isolation, bundle)
            bundled = None if bundle is None else bundle_mount(bundle)
            return self._run(prof, argv, image, isolation, name, timeout, stopped, ran, deadline, clock, commit, step, broker, consume, inputs, credential, egress, pipe,
                             None if bundled is None else bundled[1], relay=relay)
        finally:
            if bundled is not None:
                shutil.rmtree(bundled[0], ignore_errors=True)
            # broker.start zeroes the key once the broker has it; a call refused or stopped before that zeroes it here.
            if isinstance(broker, brokers.Launch) and isinstance(broker.credential, brokers.Credential):
                broker.credential.zero()
            # egress.start zeroes the leaf's key once the proxy has it; a call refused or stopped before that, here.
            if isinstance(egress, proxies.Launch) and isinstance(egress.issued, proxies.Issued) and isinstance(egress.issued.leaf, proxies.Leaf):
                egress.issued.leaf.zero()
            # key_feed zeroes a tool's own keys once they are written; a call refused or stopped before that zeroes them
            # here, both of a pair as well.
            for one in keys_of(credential):
                one.zero()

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
        credential: brokers.Credential | tuple[brokers.Credential, ...] | None = None,
        proxy: proxies.Launch | None = None,
        pipe: daemons.Feed | None = None,
        bundle: str | None = None,
        relay: relaycall.Launch | None = None,
    ) -> Outcome:
        timeout = prof.timeout_seconds if timeout is None else timeout
        check_isolation(isolation, broker=launch, egress=proxy)
        check_delivery(prof, isolation, credential, launch, proxy)
        check_pipe(prof, isolation, pipe, credential, launch, proxy)
        check_relay(prof, isolation, relay, credential, launch, proxy, pipe)
        check_runtime(isolation, self.identity)
        # The seccomp file is held to the hash the call bound and copied into the home's owner-only seccomp folder here,
        # before the guard and the commit, so a changed file or a folder others can open refuses a call that has spent
        # nothing. container_argv takes this copy and no other.
        seccomp = _seccomp_copy(prof, isolation.seccomp_sha256) if prof.seccomp is not None else None
        why = stopped(False) if stopped else None
        if why:
            return Outcome(stopped=why)
        name = name or f"knight-{secrets.token_hex(6)}"
        guard_name = f"{name}-guard"
        # A none spec has no network, so no guard: the tool runs on Docker's none network and nothing is removed after it. A
        # sensor spec's tool joins its host's own network, which no guard can hold, so it has none either.
        guarded = isolation.mode not in (NONE, SENSOR)
        if guarded:
            # The guard opens the destination to the one user beside the tool that may dial it (_guard_owner).
            owner = _guard_owner(launch, proxy, relay)
            guard.start(
                isolation.allowed, isolation.network, guard_name, isolation.run_id, isolation.engagement, isolation.lane,
                port=isolation.port, image=isolation.guard_image, daemon=self.daemon, resolve=isolation.mode == RESOLVE,
                call_id=isolation.call_id, attempt=isolation.attempt, deadline=isolation.deadline, until=isolation.until, step=step,
                callback=isolation.callback, callback_port=isolation.callback_port, oast=isolation.oast, **owner,
            )
        why: str | None = None
        closed = window_cut = False
        proc: subprocess.CompletedProcess[bytes] | None = None
        failed: Exception | None = None
        handle: brokers.Handle | None = None
        report: brokers.Report | None = None
        proxy_handle: proxies.Handle | None = None
        proxy_report: proxies.Report | None = None
        relay_handle: relaycall.Handle | None = None
        relay_tried, relay_guard, browse_guard, tool_started = False, None, None, False
        relay_report: relaycall.Report | None = None
        memory: MemoryRecord | None = None
        discarded: Exception | None = None
        # OOM-FC: the tool's own Knight-owned parent cgroup and the holder that keeps it alive. parent is set when the
        # holder is attempted and cleared if the holder's start fails; counted/count_why carry the parent's reading into
        # the MemoryRecord; holder_left says the holder may still stand (reconcile removes it, as for a guard).
        parent: str | None = None
        holder_name: str | None = None
        holder_before: HolderAnswer | None = None
        counted: bool | None = None
        # None until the holder is attempted: a call with no call id and attempt leaves the record as it was, so the
        # verdict (run.memory_verdict) reads counted None with no count to explain.
        count_why: str | None = None
        holder_left: Exception | None = None
        # A proxied call's trust file's folder, made before the commit and removed in the `finally`.
        trusted: str | None = None
        trust: str | None = None
        # Start order before the tool: the holder (pre-commit, for a call with an id and attempt), then a proxied call's
        # trust file (also pre-commit, and it can refuse the call), then the commit, then the broker or the egress proxy
        # (one or the other, after the commit). Stop order on every exit, each in its own finally: the tool's container,
        # then the broker or proxy close, then the guard, then the holder last of the containers (it holds the parent
        # cgroup until the count is read), and the trust folder strictly after the holder.
        started = time.monotonic()
        try:
            # Starting the guard can take a while; a halt or a stop in that time still stops the tool.
            why = stopped(True) if stopped else None
            if not why and capped(timeout, deadline, (clock or _wall)()) is None:
                # The window end is checked after the guard start, so a call whose time ran out meanwhile commits nothing.
                why, closed = "the engagement window ended before the tool started", True
            if not why and guarded and isolation.isolation == "gvisor":
                # A guarded gVisor spec is refused for a structural reason (decision 0020), before the holder or the
                # commit: check_isolation refuses it by class above, and this is the backstop should the class rule ever
                # let one through. Its own reason comes before the holder's runsc refusal, since it never runs at all.
                raise RunError(UNGUARDED_GVISOR)
            if (not why and isolation.call_id is not None and isolation.attempt is not None
                    and holder_needed(self.daemon.on_knight_re, isolation.isolation, self._default_runtime)):
                # OOM-FC: the holder and the runtime refusal come before the commit, so a call whose memory verdict could
                # only be unknown spends nothing. Since such a call ends unknown and never done
                # (run.memory_verdict), a runtime the holder is not shown to watch (gVisor/runsc, or a default runtime
                # that is not runc) or a daemon where the holder cannot exist (knight-re), a holder that
                # cannot start, or a "before" read that already dooms the count (cgroup v1, a memory_localevents mount, a
                # layout the basename check refused) is known here to doom the verdict. The tool is not run (it would send
                # its full traffic against the target for a result that can only be unknown): the call fails closed with
                # the reason, before the commit writes any claim or spends any approval. The holder
                # depends only on the guard, already up, and the daemon, not on the commit, so nothing orders it after it.
                parent = holder_parent(name, systemd=self._driver() == "systemd")
                holder_name = f"{name}-holder"
                try:
                    self._holder_start(parent, holder_name, isolation)
                    holder_before = self._holder_read(holder_name, parent)
                except Exception as exc:  # noqa: BLE001 - any holder start failure dooms the count; the tool is not run
                    # holder_name stays set so the outer finally removes any container a failed start left; parent is
                    # cleared so nothing downstream reads a stale parent.
                    parent = None
                    # A halt, run stop or lane stop after the guard is up kills the holder by its
                    # labels, so its start or its "before" read fails here, or, when a retried start brings up a new
                    # holder after the halt, the stop check after the holder block catches it. A recorded stop wins over the holder fault, so
                    # the call names the stop and nothing is spent, as a stop before the holder does; only a holder fault
                    # with no stop is the infrastructure close below.
                    why = stopped(True) if stopped else None
                    if not why:
                        raise RunError("the holder did not start, so the call's cgroup could not be read; its tool was not run") from exc
                if not why:
                    fault = holder_before_fault(holder_before)
                    if fault is not None:
                        # The holder started, but its parent is not one a tool's kill could ever be counted in: the
                        # verdict can only be unknown, so the tool is not run, as for a holder that could not start. A stop
                        # that landed while the "before" read ran wins over the fault, as above; the started holder is
                        # removed in the finally, and parent is cleared so nothing downstream reads it.
                        why = stopped(True) if stopped else None
                        if not why:
                            raise RunError(f"{fault}; its tool was not run")
                        parent = None
                # The holder's start and its "before" read take time, so a halt, a stop or the window's end in it still
                # keeps the tool from starting, before the commit, and cuts the tool's timeout to what is left.
                if not why:
                    why = stopped(True) if stopped else None
                if not why:
                    cut = capped(timeout, deadline, (clock or _wall)())
                    if cut is None:
                        why, closed = "the engagement window ended before the tool started", True
                    else:
                        window_cut, timeout = window_cut or cut < timeout, cut
            if not why and proxy is not None:
                # A proxied call's trust file and its mount source are made before the commit: a folder
                # the harness cannot make or write under, or a mount path a bind mount cannot name, refuses the call
                # before its commit spends a nonce and a rank. This catches only what the harness can see here: a TMPDIR
                # the lanes daemon cannot see (a VM-backed daemon, an SELinux host) still fails at docker run after the
                # commit, and is not caught here. The folder is removed in the `finally` whatever happens.
                try:
                    trusted = tempfile.mkdtemp(prefix="knight-egress-trust-")
                    made = str(trust_file(proxy.issued, Path(trusted)))
                except OSError as exc:
                    raise fatal(f"a proxied call's trust file could not be written here ({type(exc).__name__}); set TMPDIR to a folder you can write") from exc
                if TRUST_SOURCE.fullmatch(made) is None:
                    raise fatal("a proxied call's trust file is mounted from an absolute path of letters, digits, dots, dashes, "
                                 "underscores and slashes; set TMPDIR to such a path")
                trust = made
            if not why and commit is not None:
                # The call's commit, after the stop check: nothing it spends is written for a call stopped here. It is
                # handed the source address the guard gives the tool, read now the guard is up; a none spec has none.
                why = commit(source=self._source(guard_name, isolation, step) if guarded else {"address": None, "reason": SENSOR_SOURCE if isolation.mode == SENSOR else NO_SOURCE})
                if not why and stopped:
                    # Asked once more now the commit is written, outside the chain's lock, so a halt or a stop that
                    # landed while the commit was written still keeps the tool from starting; the call's outcome then
                    # names the commit and closes it.
                    why = stopped(True)
            if not why:
                # The tool's timeout is cut to what is left once the commit is written, since a commit that waited on
                # the chain's lock spent part of the time, so the tool never runs past its deadline or the window end. It
                # keeps any cut the holder's start already made (window_cut or ...), now the holder comes before it.
                cut = capped(timeout, deadline, (clock or _wall)())
                if cut is None:
                    why, closed = "the engagement window ended before the tool started", True
                else:
                    window_cut, timeout = window_cut or cut < timeout, cut
            if not why and (launch is not None or proxy is not None or relay is not None):
                # The broker, the egress proxy or the relay starts last before the tool, in the guard's network, and
                # returns only once it says it is ready; its error lands in `failed` below, so no tool starts beside one
                # that is not ready. It can take its READY_SECONDS, so it is named as a docker run in flight.
                said: list[str] = []
                with observe.stage("start"), observe.in_flight("docker run"):
                    if launch is not None:
                        handle = _unless_stopped(stopped, said, brokers.start, launch.spec, launch.credential, daemon=self.daemon, name=name,
                                                 image=launch.image, guard_name=guard_name, **_beside_labels(isolation))
                    elif proxy is not None:
                        proxy_handle = _unless_stopped(stopped, said, proxies.start, proxy, daemon=self.daemon, name=name, guard_name=guard_name,
                                                       **_beside_labels(isolation))
                    elif relay is not None:
                        # Set before the start, which may leave the relay's container up whatever it raises (_guard_end).
                        relay_tried = True
                        relay_handle = _unless_stopped(stopped, said, relaycall.start, relay, daemon=self.daemon, name=name, guard_name=guard_name, **_beside_labels(isolation))
                # Its start can take up to its READY_SECONDS, so a halt or a stop in that time, or the window's end,
                # still keeps the tool from starting, as for the guard's start. A stop a failed start was filed as is kept.
                why = said[0] if said else (stopped(True) if stopped else None)
                if not why:
                    cut = capped(timeout, deadline, (clock or _wall)())
                    if cut is None:
                        why, closed = "the engagement window ended before the tool started", True
                    else:
                        window_cut, timeout = window_cut or cut < timeout, cut
            if not why:
                wrap = wrapped(prof, isolation)
                # trust and its folder were made before the commit; the finally removes the folder, and
                # a guarded gVisor spec was already refused before the holder and the commit (UNGUARDED_GVISOR, above).
                # The network and the runtime hang on the same `guarded` test, which check_runsc_network reads: a
                # guarded or resolve gvisor spec never gets here, since check_isolation refused it above by class, and a
                # guarded gvisor is refused before the holder (above).
                cmd = container_argv(
                    prof, argv, f"container:{guard_name}" if guarded else isolation.network, name, isolation.run_id, isolation.engagement, isolation.lane, image, daemon=self.daemon,
                    call_id=isolation.call_id, attempt=isolation.attempt, deadline=isolation.deadline,
                    runtime="runsc" if not guarded and isolation.isolation == "gvisor" else None, wrapped=wrap, stdin=credential is not None or pipe is not None,
                    cgroup_parent=parent, seccomp=seccomp, trust=trust, bundle=bundle,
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
                elif pipe is not None:
                    # check_pipe has refused a pipe beside a key or for a wrapped tool: the model pipe's token and replies.
                    feed = pipe
                started, tool_started = time.monotonic(), True
                try:
                    try:
                        # A call bound to this thread (observe.bind, knightd's pump) is named with its docker run in flight, in
                        # its start stage unless this is a name lookup's container, which runs before the call commits.
                        with observe.stage("start") if isolation.mode != RESOLVE else contextlib.nullcontext(), observe.in_flight("docker run"):
                            proc = _container(cmd, name, timeout, kill=self._kill, env=self.daemon.env(), cap=keep, feed=feed, consume=consume)
                    except RunError as exc:
                        if exc.held is not None:
                            # A tool that exited with its pipe held: Docker's record of it is read before the removal too,
                            # so the call can be filed as a memory kill first.
                            exc.held.memory = self._memory(name, exc.held.returncode)
                        raise
                    finally:
                        if ran:
                            ran()
                    # Read before the removal below, which takes the record with the container.
                    memory = self._memory(name, proc.returncode)
                finally:
                    # Every path out of the run removes the container, a timeout, a failed read and an interrupt included.
                    discarded = self._discard(name)
                    if parent is not None and holder_before is not None:
                        if discarded is not None:
                            # The daemon did not confirm the tool's removal, so a process of it may still run in the
                            # parent and the count is not yet final: the call is marked unstopped anyway, and the count
                            # stays unknown rather than claim a kill did or did not happen.
                            count_why = "the tool's container may not have been removed, so its cgroup count is not final"
                        else:
                            # The tool and its every process are gone now, so the parent's oom_kill can no longer
                            # change: read it once more and judge the count. Unlike Docker's watcher, this never races a
                            # cgroup already gone, since the holder keeps the parent alive.
                            counted, count_why = holder_counted(holder_before, self._holder_read(holder_name, parent))
        except Exception as exc:  # noqa: BLE001 - held until the guard's removal is tried, which may add that the guard still stands
            failed = exc
        finally:
            try:
                # The broker never outlives the tool: closed first, while its guard still stands. Its close can take
                # broker.CLOSE_SECONDS, so it is named as its start is.
                if handle is not None:
                    with observe.stage("start"), observe.in_flight("docker run"):
                        report = handle.close()
                # The egress proxy or the relay is closed in the same place, for the same reason, and says what it did; a
                # relay's close that raised is kept as the call's error, and the relay named as left (_relay_close).
                if proxy_handle is not None or relay_handle is not None:
                    with observe.stage("start"), observe.in_flight("docker run"):
                        proxy_report = None if proxy_handle is None else proxy_handle.close()
                        relay_report, closing = _relay_close(relay_handle)
                        failed = failed or closing
            finally:
                try:
                    try:
                        relay_guard, browse_guard = self._guard_counts(prof, guard_name, relay_handle is not None, relay_report, discarded, tool_started) if guarded else (None, None)
                    finally:  # the guard's end comes whatever the read raised, an interrupt too
                        left = self._guard_end(guard_name, guarded, relay_tried, relay_report, failed, discarded)
                finally:
                    try:
                        # The holder is removed last, after the tool and the guard, so it holds the parent until the
                        # count is read, and in a finally of its own so it runs even when the guard's own removal raised
                        # a type _remove does not catch (a KeyboardInterrupt). A holder that may still stand carries the
                        # call's labels, so reconcile removes it, as for a guard.
                        if holder_name is not None:
                            holder_left = self._holder_stop(holder_name)
                    finally:
                        if trusted is not None:
                            # The trust folder is removed in its own finally too, so an interrupt in the holder's docker
                            # rm still clears it. The tool's container is gone by now; the file holds a public
                            # certificate, so a removal that fails leaves nothing secret behind.
                            shutil.rmtree(trusted, ignore_errors=True)
        # Every container that may still stand is folded into `left`: the broker or proxy's, the tool's own (discarded),
        # the guard's, and the holder's, so a leftover of either feature reaches reconcile and halt.
        left = both_left(holder_left, relay_left(relay_report, name, egress_left(proxy_report, name, broker_left(report, name, both_left(discarded, left)))))
        # Asked only when every removal was confirmed: one that was not has marked the call already.
        left = left or self._changed(isolation.daemon_id)
        broker_unstarted(failed, left)
        try:
            outcome = ended(why, proc, failed, left, round(time.monotonic() - started, 3))
        except RunError as exc:
            exc.window_cut = window_cut and isinstance(exc.__cause__, subprocess.TimeoutExpired)
            exc.broker = report
            exc.broker_started = handle is not None
            exc.egress, exc.relay, exc.relay_guard, exc.browse_guard = proxy_report, relay_report, relay_guard, browse_guard
            raise
        # OOM-FC: the parent's count joins Docker's own record, so the verdict (run.memory_verdict) reads both. A call whose tool
        # never ran keeps memory None, as before; its count is not judged.
        if memory is not None:
            if counted is not None and memory.ran_runtime is not None and memory.ran_runtime != "runc":
                # The default runtime was read and refused before the tool, but a daemon reload could have changed
                # it inside this one call. The runtime the container actually ran under (its own inspect's
                # `.HostConfig.Runtime`) is not runc, so the tool may not have joined the parent the holder watched and
                # the count cannot be trusted: it is unknown, never a clean that would let a kill go uncounted.
                # A daemon's own word never reaches a count_why (sanitized tier), so the phrase is Knight's own fixed words.
                counted, count_why = None, "the tool ran under a runtime that is not runc, so the call's cgroup count cannot be trusted"
            memory = replace(memory, counted=counted, count_why=count_why)
        outcome.closed, outcome.guarded, outcome.broker, outcome.memory = closed, guarded, report, memory
        outcome.egress, outcome.relay, outcome.relay_guard, outcome.browse_guard = proxy_report, relay_report, relay_guard, browse_guard
        return outcome

    def drop_guards(self, engagement: str) -> list[str]:
        return guard.drop_all(engagement, daemon=self.daemon)

    def kill(self, engagement: str, lane: str | None = None) -> list[str]:
        filters = _labelled(engagement, lane)
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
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
                said = f"did not kill {daemons.named(list(failures))}: {next(iter(failures.values()))}; listing them again: {exc}" if failures else f"{daemons.cut(listing, 'running containers')}, and listing them again failed: {exc}"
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
            cut = daemons.cut(listing, "running containers")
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
                said.append(daemons.cut(listing, "created containers"))
            raise daemons.UnconfirmedError(f"{where} {'; '.join(said)}; listing them again: {exc}", removed, list(failures)[: daemons.MAX_IDS]) from exc
        if not again and not again.more:
            return removed
        if again:
            said.append(f"still listed {daemons.named(list(again))} as created after docker rm -f")
        if again.more:
            said.append(daemons.cut(again, "created containers"))
        raise daemons.UnconfirmedError(f"{where} {'; '.join(said)}", [cid for cid in removed if cid not in again], list(again)[: daemons.MAX_IDS])


    def labelled_stopped(self, engagement: str, lane: str | None = None) -> daemons.Labelled:
        return daemons.stopped(self.daemon, *_labelled(engagement, lane))

    def labelled(self, engagement: str) -> daemons.Labelled:
        return daemons.labelled(self.daemon, *_labelled(engagement, None))

    def kill_call(self, call_id: str, engagement: str | None = None, lane: str | None = None, deadline: float | None = None) -> list[str]:
        if not CALL_ID.fullmatch(call_id):
            raise RunError(f"call id {call_id!r} is not one run.execute mints")
        # The call label alone would remove every container carrying it, on any engagement. With an engagement (the
        # halt's lease-aware stopped step, _stopped), the removal is narrowed to that engagement's label too, and to one
        # lane's when the sweep has a lane, so a forged knight.call shared with another engagement, or the same id handed
        # to two engagements, never widens a halt of one into the other's containers. reconcile's orphan pass
        # passes no engagement and removes by the call label alone, under the call's own lease, as it always did.
        filters = ["--filter", f"label=knight.call={call_id}", *(_labelled(engagement, lane) if engagement is not None else [])]
        where = f"the Docker daemon {self.daemon.name} at {self.daemon.host}"
        # `issued`: the ids a docker rm -f ran on (attempted). `gone`: the ids a later listing then confirmed absent, so a
        # rm that exits 0 is not believed until a listing leaves the id out. The method returns `gone`, and on any way it
        # cannot confirm the rest (a listing that fails, one that still lists some, or the deadline) raises UnconfirmedError
        # with done=gone and left=whatever it could not confirm gone, never claiming an id removed on the strength of the
        # rm's exit alone. A first listing that fails is the one exception: no rm
        # was issued, so there is nothing to confirm, and the listing's own DaemonError is raised as it was before any
        # of this, in words that claim no removal (reconcile reads it as it always did).
        issued: list[str] = []
        gone: list[str] = []
        failed: str | None = None

        def left_now(listing_ids: list[str]) -> list[str]:
            return [cid for cid in dict.fromkeys([*issued, *listing_ids]) if cid not in gone][: daemons.MAX_IDS]

        def unconfirmed(reason: str, listing_ids: list[str]) -> daemons.UnconfirmedError:
            return daemons.UnconfirmedError(f"{where} {reason}", list(gone), left_now(listing_ids))

        def past_deadline() -> bool:
            return deadline is not None and time.monotonic() >= deadline

        def relist() -> daemons.Labelled:
            try:
                return daemons.labelled(self.daemon, *filters)
            except daemons.DaemonError as exc:
                if not issued:
                    raise
                raise unconfirmed(f"could not list the containers of call {call_id} again after docker rm -f: {exc}", []) from exc

        # docker rm -f kills a running container and removes it in one step, and removes a created or exited one too.
        # Each round lists the call's containers again, so one docker run made meanwhile is caught by the next; the
        # deadline is checked before every listing and every removal, the closing listing after the last round too, so no
        # docker command starts once the sweep's time for the stopped step is up: at most the one already running then
        # is still to finish (the stopped step's deadline must bound kill_call itself, and the closing listing too).
        for _ in range(daemons.ROUNDS):
            if past_deadline():
                raise unconfirmed(f"did not finish removing the containers of call {call_id} before the sweep's deadline", [])
            listing = relist()
            gone += [cid for cid in issued if cid not in listing and cid not in gone]
            if not listing and not listing.more:
                return gone
            for start in range(0, len(listing), daemons.MAX_IDS):
                if past_deadline():
                    raise unconfirmed(f"did not finish removing the containers of call {call_id} before the sweep's deadline", list(listing))
                batch = listing[start : start + daemons.MAX_IDS]
                # `--` ends the options, as for a kill.
                failed = daemons.failure(self.daemon, "rm", "-f", "--", *batch) or failed
                issued += [cid for cid in batch if cid not in issued]
        if past_deadline():
            raise unconfirmed(f"did not finish removing the containers of call {call_id} before the sweep's deadline", [])
        listing = relist()
        gone += [cid for cid in issued if cid not in listing and cid not in gone]
        if not listing and not listing.more:
            return gone
        said = f"still listed {daemons.named(list(listing))} of call {call_id} after {daemons.ROUNDS} rounds of docker rm -f" if listing else daemons.cut(listing, f"containers of call {call_id}")
        raise unconfirmed(said + (f": {failed}" if failed else ""), list(listing))


def _labelled(engagement: str, lane: str | None) -> list[str]:
    """The docker ps filters for an engagement's containers, or one lane's: every label must match."""
    filters = ["--filter", f"label=knight.engagement={engagement}"]
    if lane is not None:
        filters += ["--filter", f"label=knight.lane={lane}"]
    return filters


def _count(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"
