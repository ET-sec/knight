"""A brokered call on the lanes daemon, as Knight runs one: its tool and its broker hold no key that docker inspect or
the tool itself can find, the tool cannot see the broker's process, and the broker refuses a path off its list and
every request once its call ends (GA-297).

Each call goes through container.Docker.run with a broker.Launch, so the guard, the broker and the tool start in the
harness's own order, with the harness's own flags. The guard stands on the internal lab network, open to port 443 of
an address no container on that network holds. The broker gets a canary key and the censys profile's one path, filled
for a documentation address. The tool is a probe from the osint image: the censys profile with /usr/local/bin/python
as its entrypoint, a `-c` program, and the fetcher's own flags after it. The probe reports its environment, its argv,
the processes it can see, every file in its readable filesystem that holds the canary's marker, and the broker's
answer to a path off its list; then it waits for the test.

The probe's own run is box.run's, with no docker run of its own. Two things the harness does not give a test are
reached around it. box.run reads the tool's output only once the tool ends and gives a tool no standard input unless
it is wrapped, so the test tells the probe to go on through a file in the probe's own /tmp, written by docker exec
through livelab.docker. And box.run keeps the broker's handle to itself, so the test wraps broker.start to hold the
handle the harness started, closes it while the tool still runs, or kills its docker command line, and box.run's own
close then returns the same report.

No packet of this module leaves loopback. The probe asks the broker on 127.0.0.1 in the guard's network namespace,
the broker refuses the path before it dials anything, and after its call it listens on nothing, so the capture
witness (decision 0037) sees nothing of these tests. Each test asserts the broker's report: no request forwarded and
one `path` refusal.

The guard, the broker and the probe carry this test's own engagement id (livelab.engagement), so a halt of any other
engagement leaves them alone. Every docker command goes through livelab.docker, never docker logs.

test_a_brokered_calls_containers_hold_no_key also writes the broker's HostConfig memory and swap values to the
terminal, so the lab run records whether the runner honours --memory-swap: a MemorySwap equal to its Memory says it
does, and -1 says the daemon dropped the swap limit.
"""

from __future__ import annotations

import base64
import contextlib
import ipaddress
import json
import os
import secrets
import shutil
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import binding, container, daemons, images, lab, profile
from knight import broker as brokers

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

PYTHON = "/usr/local/bin/python"
LANE = "osint"
SOURCE = "censys"
PORT = 443
# The canary key is this marker and random hex. The probe looks for the marker, written into its program in two
# halves, so neither its argv nor docker inspect of it holds the marker whole, and the test looks for the whole key.
MARKER = "knight-broker-canary-"
# The documentation addresses (RFC 5737) the broker's one path names, and the one off its list the probe asks for.
SUBJECT = "192.0.2.10"
OFF_LIST = "/v3/global/asset/host/192.0.2.11"
REFUSED = {"status": "HTTP/1.1 421 Misdirected Request", "broker": "path"}
# The files the probe and the test speak through, in the probe's own /tmp.
ASKED = "/tmp/asked"
GO = "/tmp/go"
# How long the probe waits to be told, how long the test waits for the probe to ask, and for a broker to exit.
WAIT_SECONDS = 120
ASK_SECONDS = 240
EXIT_SECONDS = 20
# broker.start as the harness calls it, held before any test wraps it.
REAL_START = brokers.start

PROBE = """\
import json, os, socket, sys, time

MARKER = (@HALVES@).encode()
OFF_LIST, ASKED, GO, WAIT = @OFF_LIST@, @ASKED@, @GO@, @WAIT@
SKIP = ("/proc", "/sys", "/dev")


def broker():
    url = sys.argv[sys.argv.index("--broker") + 1]
    host, port = url.removeprefix("http://").split(":")
    return host, int(port)


def processes():
    seen = {}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as f:
                words = [w.decode("utf-8", "replace") for w in f.read().split(b"\\0") if w]
            with open(f"/proc/{entry}/status") as f:
                uid = next(line.split()[1] for line in f if line.startswith("Uid:"))
        except (OSError, StopIteration):
            continue
        seen[entry] = {"cmdline": [w[:200] for w in words[:3]], "uid": uid}
    return seen


def scan():
    hits, read, unread = [], 0, 0
    for top, dirs, files in os.walk("/"):
        if top == "/":
            dirs[:] = [d for d in dirs if "/" + d not in SKIP]
        for name in files:
            path = os.path.join(top, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            try:
                with open(path, "rb") as f:
                    tail = b""
                    while chunk := f.read(1 << 20):
                        if MARKER in tail + chunk:
                            hits.append(path)
                            break
                        tail = chunk[-len(MARKER):]
                read += 1
            except OSError:
                unread += 1
    return {"hits": hits, "files": read, "unreadable": unread}


def ask(host, port, path):
    with socket.create_connection((host, port), timeout=10) as s:
        s.sendall(f"GET {path} HTTP/1.1\\r\\nHost: {host}:{port}\\r\\nConnection: close\\r\\n\\r\\n".encode())
        data = b""
        while chunk := s.recv(65536):
            data += chunk
    head = data.split(b"\\r\\n\\r\\n", 1)[0].decode("latin-1").split("\\r\\n")
    fields = dict(line.split(": ", 1) for line in head[1:] if ": " in line)
    return {"status": head[0], "broker": fields.get("X-Knight-Broker")}


def after(host, port):
    try:
        socket.create_connection((host, port), timeout=5).close()
    except ConnectionRefusedError:
        return "refused"
    except OSError as exc:
        return type(exc).__name__
    return "connected"


host, port = broker()
report = {"pid": os.getpid(), "uid": os.getuid(), "argv": sys.argv, "env": dict(os.environ), "processes": processes()}
report["scan"] = scan()
report["off_list"] = ask(host, port, OFF_LIST)
open(ASKED, "w").close()
end = time.monotonic() + WAIT
while not os.path.exists(GO) and time.monotonic() < end:
    time.sleep(0.2)
told = None
if os.path.exists(GO):
    with open(GO) as f:
        told = f.read()
report["told"] = told
if told == "after":
    report["after"] = after(host, port)
print(json.dumps(report))
"""


def probe_program() -> str:
    """The probe's `-c` program, with the marker in two halves and its paths and wait filled in."""
    filled = {
        "@HALVES@": f"{MARKER[:7]!r} + {MARKER[7:]!r}",
        "@OFF_LIST@": repr(OFF_LIST),
        "@ASKED@": repr(ASKED),
        "@GO@": repr(GO),
        "@WAIT@": str(WAIT_SECONDS),
    }
    program = PROBE
    for slot, value in filled.items():
        program = program.replace(slot, value)
    return program


@dataclass(frozen=True)
class Lab:
    """What every brokered call of a test shares: its daemon's backend, its engagement and its images."""

    box: container.Docker
    engagement: str
    prof: profile.Profile
    image: str
    guard_image: str
    broker_image: str
    address: str


@dataclass
class Call:
    """One brokered call running in a thread: its tool's name, its canary, the broker handles it started, and how it
    ended."""

    name: str
    canary: str
    thread: threading.Thread | None = None
    handles: list[brokers.Handle] = field(default_factory=list)
    result: dict[str, Any] = field(default_factory=dict)


# --- helpers local to this file ---------------------------------------------------------------------------------------


def _docker(*args: str, **options: Any) -> str:
    """One docker command on the lanes daemon that must succeed; what it printed."""
    out = livelab.docker(*args, **options)
    assert out.returncode == 0, (
        f"docker {' '.join(args[:2])} failed: {out.stderr.strip()[-300:]}"
    )
    return out.stdout


def unheld_address() -> str:
    """The highest IPv4 host address of the lab network that no container on it holds and that is not its gateway."""
    config = json.loads(
        _docker(
            "network", "inspect", "--format", "{{ json .IPAM.Config }}", lab.NETWORK
        )
    )
    subnets = [
        ipaddress.IPv4Network(c["Subnet"])
        for c in config
        if ":" not in c.get("Subnet", "")
    ]
    assert subnets, f"{lab.NETWORK} has no IPv4 subnet"
    held = {c.get("Gateway") for c in config}
    members = (
        json.loads(
            _docker(
                "network", "inspect", "--format", "{{ json .Containers }}", lab.NETWORK
            )
        )
        or {}
    )
    held |= {m.get("IPv4Address", "").split("/")[0] for m in members.values()}
    subnet = subnets[0]
    for n in range(1, 256):
        candidate = str(subnet.broadcast_address - n)
        if candidate not in held:
            return candidate
    raise AssertionError(f"every high address of {subnet} is held")


def fetcher_flags(prof: profile.Profile) -> list[str]:
    """The censys fetcher's flags as its profile fills them for SUBJECT, without the binary: the probe's arguments."""
    slots = {
        "subject": SUBJECT,
        "subject_kind": "address",
        "osint.interval_seconds": "1",
        profile.BROKER_SLOT: brokers.URL,
    }
    return prof.argv({}, slots)[1:]


def running(name: str) -> bool:
    return bool(livelab.ps("-q", "--filter", f"name=^/?{name}$"))


def gone(name: str, seconds: float) -> bool:
    """Whether the container `name` stops running within `seconds`."""
    end = time.monotonic() + seconds
    while running(name):
        if time.monotonic() >= end:
            return False
        time.sleep(0.5)
    return True


def in_probe(name: str, code: str) -> int:
    """Run `code` in the probe's container with its own python, as its own user; the return code."""
    return livelab.docker("exec", name, PYTHON, "-c", code, timeout=30).returncode


def wait_asked(call: Call) -> None:
    """Return once the probe has asked the broker its off-list path and waits to be told; fail if its call ended."""
    asked = f"import os, sys\nsys.exit(0 if os.path.exists({ASKED!r}) else 3)"
    end = time.monotonic() + ASK_SECONDS
    while True:
        assert call.thread is not None
        if not call.thread.is_alive():
            pytest.fail(
                f"the brokered call ended before its probe asked the broker: {call.result}"
            )
        if in_probe(call.name, asked) == 0:
            return
        if time.monotonic() >= end:
            pytest.fail(
                f"the probe did not ask the broker within {ASK_SECONDS} seconds"
            )
        time.sleep(0.5)


def tell(call: Call, word: str) -> int:
    """Tell the probe to go on: `after` to try the broker once more, `end` to stop. Written whole, then renamed."""
    code = f"import os\nwith open({GO + '.part'!r}, 'w') as f:\n    f.write({word!r})\nos.rename({GO + '.part'!r}, {GO!r})"
    return in_probe(call.name, code)


def finish(call: Call) -> tuple[container.Outcome, dict[str, Any]]:
    """The call's outcome once box.run returns, and the probe's report."""
    assert call.thread is not None
    call.thread.join(WAIT_SECONDS + 60)
    assert not call.thread.is_alive(), (
        "box.run did not return once the probe was told to go on"
    )
    assert "error" not in call.result, f"box.run raised: {call.result.get('error')!r}"
    outcome: container.Outcome = call.result["outcome"]
    assert outcome.proc is not None, f"the probe never ran: {outcome.stopped}"
    assert outcome.proc.returncode == 0, (
        f"the probe exited {outcome.proc.returncode}: {outcome.proc.stderr[-500:]!r}"
    )
    return outcome, json.loads(outcome.proc.stdout)


@contextlib.contextmanager
def brokered(where: Lab, monkeypatch: pytest.MonkeyPatch) -> Iterator[Call]:
    """One brokered call through box.run in a thread: a guard, a broker with a canary key, and the probe as its tool.

    broker.start is wrapped for the call, so the test holds the handle the harness started. On the way out a probe
    still waiting is told to end, and whatever of the call still stands is removed.
    """
    call = Call(
        name=f"knight-test-broker-{secrets.token_hex(6)}",
        canary=MARKER + secrets.token_hex(24),
    )

    def start(*args: Any, **kwargs: Any) -> brokers.Handle:
        handle = REAL_START(*args, **kwargs)
        call.handles.append(handle)
        return handle

    monkeypatch.setattr(brokers, "start", start)
    key_id = secrets.token_hex(8)
    deadline = datetime.now(timezone.utc) + timedelta(minutes=10)
    until = deadline + timedelta(seconds=120)
    lookup = {"tool": SOURCE, "subject": SUBJECT, "destination_address": where.address}
    spec = brokers.spec_for(where.prof, lookup, key_id, until=until)
    launch = brokers.Launch(
        spec,
        brokers.Credential(key_id, bytearray(call.canary.encode("ascii"))),
        where.broker_image,
    )
    argv = [PYTHON, "-c", probe_program(), *fetcher_flags(where.prof)]
    isolation = container.Isolation(
        lab.NETWORK,
        "broker-live",
        where.engagement,
        LANE,
        allowed=where.address,
        port=PORT,
        guard_image=where.guard_image,
        call_id=secrets.token_hex(16),
        attempt=1,
        deadline=deadline,
        until=until,
    )

    def run() -> None:
        try:
            call.result["outcome"] = where.box.run(
                where.prof,
                argv,
                where.image,
                isolation,
                name=call.name,
                timeout=where.prof.timeout_seconds,
                broker=launch,
            )
        except Exception as exc:  # noqa: BLE001 - handed to the test, which fails naming it
            call.result["error"] = exc

    call.thread = threading.Thread(
        target=run, name="knight-test-brokered-call", daemon=True
    )
    call.thread.start()
    try:
        yield call
    finally:
        if call.thread.is_alive():
            tell(call, "end")
            call.thread.join(WAIT_SECONDS + 60)
        livelab.docker(
            "rm", "-f", call.name, f"{call.name}-broker", f"{call.name}-guard"
        )


# --- fixtures --------------------------------------------------------------------------------------------------------


@pytest.fixture
def where() -> Lab:
    """The lab up, an engagement id of this test's own, and the guard, broker and osint images made ready under it.

    The probe's profile is the censys profile with python as its binary, so it runs with the fetcher's memory, process
    and /tmp limits and every flag container_argv gives a tool.
    """
    lab.up()
    eng = livelab.engagement("broker")
    box = container.Docker(daemons.lanes())
    censys = profile.load(LANE, SOURCE)
    assert censys.broker is not None and censys.data.get("build") == "osint", (
        "the censys profile names no broker or no osint build"
    )
    prof = profile.Profile({**censys.data, "binary": PYTHON})
    return Lab(
        box=box,
        engagement=eng,
        prof=prof,
        image=box.image(prof, eng),
        guard_image=box.guard_image(eng),
        broker_image=images.ensure(
            binding.BROKER_FOLDER, daemon=box.daemon, engagement=eng
        ),
        address=unheld_address(),
    )


# --- the tests -------------------------------------------------------------------------------------------------------


def test_a_brokered_calls_containers_hold_no_key(where, monkeypatch, request):
    with brokered(where, monkeypatch) as call:
        wait_asked(call)
        names = [call.name, f"{call.name}-broker", f"{call.name}-guard"]
        raw = _docker("inspect", *names)
        tell(call, "end")
        outcome, probe = finish(call)
    found = json.loads(raw)
    assert [c["Name"].lstrip("/") for c in found] == names
    # docker inspect of the tool, the broker and the guard holds the key neither as written nor in base64.
    for shown in (
        call.canary,
        base64.b64encode(call.canary.encode("ascii")).decode("ascii"),
    ):
        assert shown not in raw, (
            "docker inspect of the call's containers holds the broker's key"
        )
    tool, broker, _ = found
    # The key reached the broker on standard input alone: no log is kept, and its stdin closes with its docker client.
    assert broker["HostConfig"]["LogConfig"]["Type"] == "none"
    assert (
        broker["Config"]["OpenStdin"] is True and broker["Config"]["StdinOnce"] is True
    )
    assert tool["HostConfig"]["LogConfig"]["Type"] == "none"
    reporter = request.config.pluginmanager.get_plugin("terminalreporter")
    if reporter is not None:
        memory, swap = (
            broker["HostConfig"]["Memory"],
            broker["HostConfig"]["MemorySwap"],
        )
        reporter.write_line(
            f"broker live: the broker's HostConfig holds Memory {memory} and MemorySwap {swap}"
        )
    # The tool's own view: its environment and argv hold no marker, and no file it can read holds one.
    assert MARKER not in json.dumps(probe["env"]) and MARKER not in json.dumps(
        probe["argv"]
    )
    assert probe["argv"][1:] == fetcher_flags(where.prof), (
        "the probe did not run with the fetcher's flags"
    )
    assert probe["scan"]["hits"] == [], (
        f"files the tool can read hold the canary: {probe['scan']['hits']}"
    )
    assert probe["scan"]["files"] > 100, (
        f"the probe read too few files to say anything: {probe['scan']}"
    )
    assert probe["off_list"] == REFUSED
    report = outcome.broker
    assert report is not None and report.complete
    assert report.requests == 0 and report.refused == {"path": 1}


def test_the_tool_cannot_see_the_brokers_process(where, monkeypatch):
    with brokered(where, monkeypatch) as call:
        wait_asked(call)
        tool, broker = json.loads(_docker("inspect", call.name, f"{call.name}-broker"))
        tell(call, "end")
        outcome, probe = finish(call)
    # The tool and the broker share the guard's network namespace and each keeps a process namespace of its own.
    assert tool["HostConfig"]["NetworkMode"] == broker["HostConfig"]["NetworkMode"]
    assert tool["HostConfig"]["NetworkMode"].startswith("container:")
    assert tool["HostConfig"]["PidMode"] == "" and broker["HostConfig"]["PidMode"] == ""
    # The broker answered the probe, so it ran while the probe looked; the probe saw only its own user's processes,
    # none of them the broker's, and is itself process 1 of its namespace.
    assert probe["off_list"] == REFUSED
    seen = probe["processes"]
    assert probe["pid"] == 1 and "1" in seen
    assert {p["uid"] for p in seen.values()} == {"65534"}, (
        f"the tool sees another user's process: {seen}"
    )
    assert brokers.UID.split(":")[0] not in {p["uid"] for p in seen.values()}
    assert not any("serve.py" in " ".join(p["cmdline"]) for p in seen.values()), (
        f"the tool sees the broker: {seen}"
    )
    assert outcome.broker is not None and outcome.broker.refused == {"path": 1}


def test_the_live_broker_refuses_off_list_and_after_its_call(where, monkeypatch):
    # Ended as the harness ends it: its standard input closed by the handle box.run started, while the tool still runs.
    with brokered(where, monkeypatch) as call:
        wait_asked(call)
        [handle] = call.handles
        closed = handle.close()
        stopped = gone(f"{call.name}-broker", EXIT_SECONDS)
        tell(call, "after")
        outcome, probe = finish(call)
    assert probe["off_list"] == REFUSED
    assert stopped, "the broker still ran once its standard input was closed"
    assert probe["after"] == "refused", (
        f"the tool's connection after the broker's stop came to: {probe['after']}"
    )
    assert closed.complete and not closed.unstopped
    assert closed.requests == 0 and closed.refused == {"path": 1}
    assert outcome.broker is closed

    # Ended by its docker command line's death alone: docker run -i without -d sets StdinOnce, so the daemon closes
    # the broker's standard input and the broker exits with no kill from Knight. The handle keeps its process private;
    # the test reaches it there because no public call ends the command line without closing its stdin first.
    with brokered(where, monkeypatch) as call:
        wait_asked(call)
        [handle] = call.handles
        handle._proc.kill()
        stopped = gone(f"{call.name}-broker", EXIT_SECONDS)
        tell(call, "after")
        outcome, probe = finish(call)
    assert stopped, (
        f"the broker still ran {EXIT_SECONDS} seconds after its docker command line was killed"
    )
    assert probe["off_list"] == REFUSED
    assert probe["after"] == "refused", (
        f"the tool's connection after the broker's client died came to: {probe['after']}"
    )
    report = outcome.broker
    assert report is not None and not report.unstopped and report.requests == 0
