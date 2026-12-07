"""The model pipe on the lanes daemon (M5 PR2 2.3): a tool behind its call's guard reaches a stand-in model only through
its standard streams, and the same tool cannot reach the stand-in itself.

The stand-in model is the test's own: an Ollama-shaped server on the host's loopback address, which the harness
reaches through providers.send, and a second listener of the test's own on the lab network's gateway address, the
one host address a tool in a container on that network could try to dial. The listener accepts each connection,
writes its peer down and closes it.

The tool is a probe from the osint image, as tests/live/test_egress_live.py runs one: the censys profile with
/usr/local/bin/python as its binary, the model pipe declared, and a `-c` program. The probe reads the pipe's token
frame from its standard input, dials a listener itself, then writes one request frame, reads the reply frame and
writes its report frame. It speaks the frame format with the standard library alone, so the image needs nothing new.

Two halves, the second the control that can fail:
- behind a guard opened to the lab target the call is for, the probe's own dial fails and the listener logs no
  connection, while the request through the pipe reaches the stand-in once and its reply comes back;
- behind a guard opened to the listener's address and port, the same probe's dial connects and the listener logs it.
  If that half does not connect, the first half proves nothing, and the test says so.

The halves run against two listeners. The gateway one is the host address a tool could try. Before either half, one
bare container on the lab network with no guard dials it. A host whose own firewall drops that dial (the Linux test machine's ufw,
which drops incoming packets by default) gives the probe's dial the same end with or without a guard, so there the
gateway control skips and says what it saw, and the relay test keeps its relay half but does not count its gateway
dial; a bare dial that ends any other way than connected or timed out fails both. The second listener runs in a
container on the lab network, so a dial to it goes from one container to another on one bridge and never meets the
host's own firewall: its two halves run, and must pass, on every host. The firewall is not touched.

Each call goes through container.Docker.run with the pipe's feed and consumer, so the guard, the holder and the tool
start in the harness's own order. Every container carries this test's own engagement id (livelab.engagement). Every
docker command goes through livelab.docker. Opt in with KNIGHT_LAB_TESTS=1.
"""

from __future__ import annotations

import http.server
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

import livelab
from livelab import lab_tools  # noqa: F401 - the debut tools in each live lab test's home
from knight import container, daemons, lab, modelpipe, profile, providers, run

# Each lab test carries this mark, not the module, so the unit check at the end runs in every suite with no Docker.
live = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running and the lab up",
)

# The exchange the conftest guard replaces in every test, taken when this file is collected.
REAL_SEND = providers.send
PYTHON = "/usr/local/bin/python"
DIAL_SECONDS = 5
PIN = "c" * 64
MODEL = "gemma4:e4b"
REPLY = "stand-in reply"
TARGET = "juice-shop.lab.test"
TARGET_PORT = 3000

# The probe: the token frame first, its own dial of the listener, then one request through the pipe.
PROBE = """\
import json, socket, struct, sys

GATEWAY, PORT, SECONDS = @GATEWAY@, @PORT@, @SECONDS@
HEADER = struct.Struct(">BBHI")
stdin, stdout = sys.stdin.buffer, sys.stdout.buffer


def exact(n):
    got = b""
    while len(got) < n:
        chunk = stdin.read(n - len(got))
        if not chunk:
            raise SystemExit(4)
        got += chunk
    return got


def frame_in():
    version, kind, _, length = HEADER.unpack(exact(HEADER.size))
    return kind, exact(length)


def frame_out(kind, body):
    stdout.write(HEADER.pack(1, kind, 0, len(body)) + body)
    stdout.flush()


def dial():
    try:
        socket.create_connection((GATEWAY, PORT), timeout=SECONDS).close()
    except ConnectionRefusedError:
        return "refused"
    except TimeoutError:
        return "timeout"
    except OSError as exc:
        return type(exc).__name__
    return "connected"


kind, _ = frame_in()
assert kind == 0x11
direct = dial()
frame_out(0x01, json.dumps({"messages": [{"role": "user", "content": "hello"}]}).encode())
kind, body = frame_in()
reply = json.loads(body)["content"] if kind == 0x12 else None
frame_out(0x02, json.dumps({"direct": direct, "kind": kind, "reply": reply}).encode())
"""

# The bare dial: the probe's own dial of the gateway listener, from a container with no guard, its outcome printed.
BARE_DIAL = """\
import socket, sys

try:
    socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=float(sys.argv[3])).close()
except ConnectionRefusedError:
    print("refused")
except TimeoutError:
    print("timeout")
except OSError as exc:
    print(type(exc).__name__)
else:
    print("connected")
"""
# The lab listener: one line once it listens, then one line for each connection with its peer's address.
LISTEN = """\
import socket, sys

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1])))
s.listen(16)
print("listening", flush=True)
while True:
    conn, peer = s.accept()
    print("dial", peer[0], flush=True)
    conn.close()
"""
LISTEN_PORT = 40123
LISTEN_READY_SECONDS = 60
HARDENING = ("--cap-drop", "ALL", "--user", "65534:65534", "--read-only", "--security-opt", "no-new-privileges:true")
# What the bare dial saw, then what that usually means.
NO_ANSWER = (f"a dial with no guard got no answer in {DIAL_SECONDS} seconds, which usually means this host's own firewall "
             "drops a container's dial to the gateway")
GATEWAY_SKIP = (f"{NO_ANSWER}, so neither the guard's cut nor its control can be seen at the gateway here; "
                "test_the_same_tool_cannot_reach_a_lab_listener_directly checks both on this host")
GATEWAY_NOT_COUNTED = f"{NO_ANSWER}, so the probe's own dial of the gateway is not counted here; the relay half is"


@dataclass
class StandIn:
    """The stand-in model on the host's loopback address, and the listener on the gateway address."""

    base_url: str
    gateway: str
    port: int
    chats: list[bytes] = field(default_factory=list)
    seen: list[str] = field(default_factory=list)


@dataclass
class Listener:
    """Where the probe's own dial goes, the dials its listener logged since the last clear, the clear, and one dial of
    it with no guard (`alive`), whose end it returns as the probe's dial would."""

    address: str
    port: int
    seen: Callable[[], list[str]]
    clear: Callable[[], None]
    alive: Callable[[], str] = lambda: "unchecked"


def gateway_listener(stand_in: StandIn, alive: Callable[[], str] = lambda: "unchecked") -> Listener:
    return Listener(stand_in.gateway, stand_in.port, lambda: list(stand_in.seen), stand_in.seen.clear, alive)


@dataclass(frozen=True)
class Lab:
    box: container.Docker
    engagement: str
    prof: profile.Profile
    image: str
    guard_image: str
    holder_image: str
    target: str


def _docker(*args: str, **options: Any) -> str:
    out = livelab.docker(*args, **options)
    assert out.returncode == 0, f"docker {' '.join(args[:2])} failed: {out.stderr.strip()[-300:]}"
    return out.stdout


def ipv4_gateway(config: Any, network: str) -> str:
    """The gateway the stand-in binds: the IPv4 one of `docker network inspect`'s IP address management (IPAM) config of `network`. The lab
    network has an IPv4 and an IPv6 subnet and Docker does not promise their order, so the first entry may be the IPv6
    one, whose gateway an IPv4 socket cannot bind. Fails in plain words when there is no IPv4 one."""
    assert isinstance(config, list) and config, f"docker network inspect {network} lists no address configuration"
    gateways = [c["Gateway"] for c in config if isinstance(c, dict) and c.get("Gateway") and ipaddress.ip_address(c["Gateway"]).version == 4]
    assert gateways, f"{network} has no IPv4 gateway"
    return str(gateways[0])


def dials_in(log: str) -> list[str]:
    """The peers the lab listener's log names, one for each connection it accepted, in order."""
    return [line.split()[1] for line in log.splitlines() if line.startswith("dial ") and len(line.split()) == 2]


@pytest.fixture
def where() -> Lab:
    lab.up()
    eng = livelab.engagement("modelpipe")
    box = container.Docker(daemons.lanes())
    censys = profile.load("osint", "censys")
    assert censys.data.get("build") == "osint", "the censys profile names no osint build"
    prof = profile.Profile({**censys.data, "binary": PYTHON, "model_pipe": {"max_turns": "turns", "requests": {"turns": modelpipe.FRAMES_PER_TURN}}})
    target = run.resolve(profile.load("scout", "nmap"), TARGET, lab.NETWORK, "m", eng)
    return Lab(box=box, engagement=eng, prof=prof, image=box.image(prof, eng), guard_image=box.guard_image(eng),
               holder_image=box.holder_image(eng), target=target)


@pytest.fixture
def stand_in(monkeypatch: pytest.MonkeyPatch) -> Iterator[StandIn]:
    gateway = ipv4_gateway(json.loads(_docker("network", "inspect", "--format", "{{ json .IPAM.Config }}", lab.NETWORK)), lab.NETWORK)
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((gateway, 0))
    listener.listen(16)
    made = StandIn(base_url="", gateway=gateway, port=listener.getsockname()[1])

    def accept() -> None:
        while True:
            try:
                conn, peer = listener.accept()
            except OSError:
                return
            made.seen.append(peer[0])
            conn.close()

    class Model(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802 - the handler's own name
            self._answer({"models": [{"name": MODEL, "digest": PIN}]})

        def do_POST(self) -> None:  # noqa: N802
            made.chats.append(self.rfile.read(int(self.headers.get("Content-Length", "0"))))
            self._answer({"model": MODEL, "message": {"role": "assistant", "content": REPLY}, "done": True, "done_reason": "stop",
                          "prompt_eval_count": 5, "eval_count": 3})

        def _answer(self, doc: dict[str, Any]) -> None:
            body = json.dumps(doc).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model)
    made.base_url = f"http://127.0.0.1:{server.server_port}"
    threads = [threading.Thread(target=accept, daemon=True), threading.Thread(target=server.serve_forever, daemon=True)]
    for t in threads:
        t.start()
    monkeypatch.setattr(providers, "send", REAL_SEND)
    try:
        yield made
    finally:
        server.shutdown()
        server.server_close()
        listener.close()


@pytest.fixture
def lab_listener(where: Lab) -> Iterator[Listener]:
    """A listener in a container of its own on the lab network, hardened as the bare dial is and carrying the test's
    engagement. Its address is its own on the lab network, never the host's gateway, so a dial to it never meets the
    host's firewall. Yields once it says it listens."""
    name = f"knight-test-modelpipe-listen-{secrets.token_hex(6)}"
    try:
        _docker("run", "-d", "--name", name, "--network", lab.NETWORK, "--label", f"knight.engagement={where.engagement}",
                *HARDENING, "--entrypoint", PYTHON, where.image, "-c", LISTEN, str(LISTEN_PORT), timeout=90)

        def log() -> str:
            return _docker("logs", name)

        ready_by = time.monotonic() + LISTEN_READY_SECONDS
        while "listening" not in log().splitlines():
            assert time.monotonic() < ready_by, f"the lab listener {name} did not listen in {LISTEN_READY_SECONDS} seconds: {log()[-300:]!r}"
            time.sleep(0.5)
        networks = json.loads(_docker("inspect", "--format", "{{ json .NetworkSettings.Networks }}", name))
        address = networks.get(lab.NETWORK, {}).get("IPAddress", "")
        assert address and ipaddress.ip_address(address).version == 4, f"the lab listener {name} has no IPv4 address on {lab.NETWORK}: {networks}"
        cleared = [0]

        def clear() -> None:
            cleared[0] = len(dials_in(log()))

        yield Listener(address, LISTEN_PORT, lambda: dials_in(log())[cleared[0]:], clear,
                       lambda: container_dial(where, address, LISTEN_PORT))
    finally:
        livelab.docker("rm", "-f", name)


def live_pipe(engagement: str, call: str, base_url: str, deadline: datetime) -> modelpipe.Pipe:
    """The pipe `called` makes for one call to the stand-in model at `base_url`, held to the call's `deadline` on the
    clock now reads. tests/test_modelpipe.py builds it too, since the unit gates never run this file."""
    config = {"provider": "ollama", "model": MODEL, "base_url": base_url, "timeout_seconds": 60, "max_tokens": 256, "digest": PIN}
    return modelpipe.Pipe(engagement, call, config, {"model_calls_max": 10}, modelpipe.FRAMES_PER_TURN, container.MAX_OUTPUT, deadline,
                          clock=lambda: datetime.now(UTC))


def called(where: Lab, stand_in: StandIn, allowed: str, port: int, to: Listener | None = None) -> tuple[modelpipe.Pipe, dict[str, Any]]:
    """One guarded call of the probe through box.run, with its guard opened to `allowed` on `port` and its own dial
    aimed at `to` (the gateway listener when None): the pipe and the probe's report."""
    to = to or gateway_listener(stand_in)
    name = f"knight-test-modelpipe-{secrets.token_hex(6)}"
    call = secrets.token_hex(16)
    deadline = datetime.now(UTC) + timedelta(minutes=10)
    pipe = live_pipe(where.engagement, call, stand_in.base_url, deadline)
    program = PROBE
    for slot, value in {"@GATEWAY@": repr(to.address), "@PORT@": str(to.port), "@SECONDS@": str(DIAL_SECONDS)}.items():
        program = program.replace(slot, value)
    isolation = container.Isolation(lab.NETWORK, "modelpipe-live", where.engagement, "osint", allowed=allowed, port=port,
                                    guard_image=where.guard_image, holder_image=where.holder_image,
                                    call_id=call, attempt=1, deadline=deadline, until=deadline + timedelta(seconds=120))
    try:
        outcome = where.box.run(where.prof, [PYTHON, "-c", program], where.image, isolation, name=name,
                                timeout=where.prof.timeout_seconds, consume=pipe.consume, pipe=pipe.feed)
    finally:
        pipe.close()
        livelab.docker("rm", "-f", name, f"{name}-guard", f"{name}-holder")
    assert outcome.proc is not None, f"the probe never ran: {outcome.stopped}"
    assert outcome.proc.returncode == 0, f"the probe exited {outcome.proc.returncode}: {outcome.proc.stderr[-500:]!r}"
    assert pipe.error is None and pipe.report is not None, f"the pipe ended in {pipe.error}"
    return pipe, json.loads(pipe.report)


def container_dial(where: Lab, address: str, port: int) -> str:
    """One dial of `address` on `port` from a bare container on the lab network with no guard: "connected",
    "timeout", "refused" or the name of the error it ended in."""
    name = f"knight-test-modelpipe-bare-{secrets.token_hex(6)}"
    try:
        out = _docker("run", "--rm", "--name", name, "--network", lab.NETWORK, "--label", f"knight.engagement={where.engagement}",
                      *HARDENING, "--entrypoint", PYTHON, where.image, "-c", BARE_DIAL, address, str(port),
                      str(DIAL_SECONDS), timeout=90)
    finally:
        livelab.docker("rm", "-f", name)
    return out.strip()


def bare_dial(where: Lab, stand_in: StandIn) -> str:
    """The bare dial of the gateway listener."""
    return container_dial(where, stand_in.gateway, stand_in.port)


def gateway_answers(direct: str, stand_in: StandIn) -> bool:
    """Whether the gateway listener answers a dial with no guard: True when the bare dial connected (its log line then
    cleared, so each half counts only its own dial), False when it timed out. Any other end fails."""
    if direct == "timeout":
        return False
    assert direct == "connected", f"a bare container's dial of the gateway listener at {stand_in.gateway} came to {direct!r}"
    assert len(stand_in.seen) == 1, f"the gateway listener logged {stand_in.seen} for the bare container's one dial"
    stand_in.seen.clear()
    return True


def control_then_cut(where: Lab, stand_in: StandIn, to: Listener, call: Any = called) -> None:
    """The two halves against the listener `to`: the control behind a guard opened to its address and port, then the
    same probe behind its call's own guard. `call` is a parameter so a unit check can stand in for Docker."""
    # The control that can fail: the same probe behind a guard opened to the listener's address and port. Its dial
    # must connect and the listener must log it, or the half below shows nothing.
    _, probe = call(where, stand_in, to.address, to.port, to)
    assert probe["direct"] == "connected", f"the control cannot fail: behind a guard opened to {to.address} the probe's dial came to {probe['direct']}"
    assert len(to.seen()) == 1, f"the control cannot fail: the listener at {to.address} logged {to.seen()} for the probe's one dial"
    # Behind its own guard, the same probe then reaches nothing.
    to.clear()
    _, probe = call(where, stand_in, where.target, TARGET_PORT, to)
    assert probe["direct"] != "connected" and to.seen() == [], f"the probe reached {to.address} behind its call's guard"
    # The listener was there for the cut: after it, one dial with no guard still connects and is logged, so a
    # listener that died between the halves fails the cut instead of passing it.
    after = to.alive()
    assert after == "connected" and len(to.seen()) == 1, (f"the listener at {to.address} was not there for the cut: a dial with no "
                                                          f"guard after it came to {after!r} and the listener logged {to.seen()}")


def gateway_control_then_cut(where: Lab, stand_in: StandIn, dial: Any = bare_dial, call: Any = called) -> None:
    """The bare dial, then the two halves at the gateway; where the gateway gives no answer to a dial with no guard,
    the whole test skips with what it saw. `dial` and `call` are parameters so a unit check can stand in for Docker."""
    if not gateway_answers(dial(where, stand_in), stand_in):
        pytest.skip(GATEWAY_SKIP)
    control_then_cut(where, stand_in, gateway_listener(stand_in, lambda: dial(where, stand_in)), call)


def relay_and_cut(where: Lab, stand_in: StandIn, say: Callable[[str], None], dial: Any = bare_dial, call: Any = called) -> bool:
    """The bare dial, then one call behind the call's own guard: the request through the pipe reaches the stand-in once
    and its reply comes back. The probe's own dial of the gateway counts only where the bare dial connected; where it
    got no answer, `say` is given what was seen. Whether the gateway dial was counted."""
    counted = gateway_answers(dial(where, stand_in), stand_in)
    _, probe = call(where, stand_in, where.target, TARGET_PORT, gateway_listener(stand_in))
    if counted:
        # The guard drops the probe's own dial of the gateway, so it times out, is refused or is denied, and the
        # listener writes nothing down.
        assert probe["direct"] in ("timeout", "refused", "PermissionError"), f"the probe reached {stand_in.gateway} itself: {probe['direct']}"
        assert stand_in.seen == [], f"the gateway listener at {stand_in.gateway} logged {stand_in.seen}"
    else:
        say(GATEWAY_NOT_COUNTED)
    # The request through the pipe reached the stand-in once, through providers.send, and its reply came back.
    assert len(stand_in.chats) == 1 and json.loads(stand_in.chats[0])["messages"] == [{"role": "user", "content": "hello"}]
    assert probe["kind"] == 0x12 and probe["reply"] == REPLY
    return counted


@live
def test_a_tool_reaches_the_stand_in_model_only_through_the_relay(where, stand_in, capsys):
    def say(words: str) -> None:
        with capsys.disabled():
            print(f"\nmodel pipe relay: {words}")

    relay_and_cut(where, stand_in, say)


@live
def test_the_same_tool_cannot_reach_the_stand_in_directly(where, stand_in):
    gateway_control_then_cut(where, stand_in)


@live
def test_the_same_tool_cannot_reach_a_lab_listener_directly(where, stand_in, lab_listener):
    # A dial from one container to another on the lab bridge: no host firewall is on its path, so both halves run
    # here, and the cut is the guard's alone.
    control_then_cut(where, stand_in, lab_listener)


# --- unit checks: these run in every unit suite, with no Docker -------------------------------------------------------

# The lab network's two subnets as docker network inspect lists them: lab/compose.ipv6.yaml's unique local /64 and an
# IPv4 subnet Docker picks.
IPV6_CONFIG = {"Subnet": "fd7c:25d:384a:1::/64", "IPRange": "fd7c:25d:384a:1::100/120", "Gateway": "fd7c:25d:384a:1::1"}
IPV4_CONFIG = {"Subnet": "172.18.0.0/16", "Gateway": "172.18.0.1"}


def test_the_stand_in_binds_the_ipv4_gateway_whichever_subnet_docker_lists_first():
    """Pull request 304's lab-3 run listed the lab network's IPv6 subnet first, the stand_in fixture
    took the first entry's gateway, and its IPv4 socket could not bind it (socket.gaierror, address family not
    supported). The fixture takes the IPv4 gateway in either order, and a network with none fails in plain words."""
    assert ipv4_gateway([IPV6_CONFIG, IPV4_CONFIG], lab.NETWORK) == "172.18.0.1"
    assert ipv4_gateway([IPV4_CONFIG, IPV6_CONFIG], lab.NETWORK) == "172.18.0.1"
    with pytest.raises(AssertionError, match=f"^{lab.NETWORK} has no IPv4 gateway"):
        ipv4_gateway([IPV6_CONFIG, {"Subnet": "172.19.0.0/16"}], lab.NETWORK)
    with pytest.raises(AssertionError, match=f"^docker network inspect {lab.NETWORK} lists no address configuration"):
        ipv4_gateway([], lab.NETWORK)


GUARD_CUT = {"direct": "timeout", "kind": 0x12, "reply": REPLY}
GUARD_OPEN = {"direct": "connected", "kind": 0x12, "reply": REPLY}
HELLO = json.dumps({"messages": [{"role": "user", "content": "hello"}]}).encode()
LAB_LISTENER = "172.18.0.20"


@dataclass
class StoodIn:
    """The live helpers with no Docker behind them: a lab and stand-in, a dial that ends in `direct` (the listener
    logging it when it connects and `logged` holds), and a call that writes down each guard's opening and returns the
    probe report a real guard would give, the listener's own opening logging its dial as the real listener would. Each
    call's request reaches the stand-in, as the relay would carry it."""

    direct: str
    logged: bool = True
    where: Lab = field(default_factory=lambda: Lab(box=None, engagement="modelpipe-unit", prof=None, image="",  # type: ignore[arg-type]
                                                   guard_image="", holder_image="", target="172.18.0.9"))
    stand_in: StandIn = field(default_factory=lambda: StandIn(base_url="", gateway="172.18.0.1", port=40000))
    dials: int = 0
    calls: list[tuple[str, int]] = field(default_factory=list)
    said: list[str] = field(default_factory=list)
    lab_log: list[str] = field(default_factory=list)
    lab_after: str = "connected"
    lab_after_logged: bool = True

    def dial(self, where: Lab, stand_in: StandIn) -> str:
        self.dials += 1
        if self.direct == "connected" and self.logged:
            stand_in.seen.append("172.18.0.7")
        return self.direct

    def call(self, where: Lab, stand_in: StandIn, allowed: str, port: int, to: Listener) -> tuple[None, dict[str, Any]]:
        self.calls.append((allowed, port))
        stand_in.chats.append(HELLO)
        if (allowed, port) == (to.address, to.port):
            (stand_in.seen if to.address == stand_in.gateway else self.lab_log).append("172.18.0.8")
            return None, GUARD_OPEN
        return None, GUARD_CUT

    def run(self) -> str | None:
        """gateway_control_then_cut, and the words it skips with, or None. A skip comes back as a value the checks
        assert on: left to propagate, it would skip the unit check itself, and a check that wants a failure would not
        fail."""
        try:
            gateway_control_then_cut(self.where, self.stand_in, self.dial, self.call)
        except pytest.skip.Exception as skipped:
            return str(skipped.msg)
        return None

    def relay(self) -> bool:
        return relay_and_cut(self.where, self.stand_in, self.said.append, self.dial, self.call)

    def lab(self) -> Listener:
        """A lab listener of its own: an address apart from the gateway, logging into a list of its own. Its dial with
        no guard ends in `lab_after`, logged when that is "connected" and `lab_after_logged` holds."""
        def alive() -> str:
            if self.lab_after == "connected" and self.lab_after_logged:
                self.lab_log.append("172.18.0.7")
            return self.lab_after

        return Listener(LAB_LISTENER, LISTEN_PORT, lambda: list(self.lab_log), self.lab_log.clear, alive)


def test_a_bare_dial_that_connects_reaches_both_halves_each_counting_its_own_dial():
    """Where the bare dial connects, the control and the cut both run as before, in that
    order, and the bare dial's own log line is not counted by the control. After the cut the same dial with no guard
    is made once more and its line is the only one the listener holds."""
    s = StoodIn("connected")
    assert s.run() is None
    assert s.dials == 2
    assert s.calls == [("172.18.0.1", 40000), ("172.18.0.9", TARGET_PORT)]
    assert s.stand_in.seen == ["172.18.0.7"]


def test_a_bare_dial_with_no_answer_skips_the_gateway_test_saying_what_it_saw_before_either_half():
    """The Linux test machine's ufw drops a container's dial to the gateway, so it times out: the whole gateway test skips, its
    words saying first what the dial saw and then what that usually means, and neither half runs, so
    the cut never passes for the wrong reason."""
    s = StoodIn("timeout")
    assert s.run() == ("a dial with no guard got no answer in 5 seconds, which usually means this host's own firewall "
                       "drops a container's dial to the gateway, so neither the guard's cut nor its control can be seen "
                       "at the gateway here; test_the_same_tool_cannot_reach_a_lab_listener_directly checks both on "
                       "this host")
    assert s.calls == []


@pytest.mark.parametrize("direct", ["refused", "PermissionError", "OSError", ""])
def test_a_bare_dial_that_ends_any_other_way_fails_before_either_half(direct):
    """Only a timeout skips: a refusal, an error or no output at all fails in plain words, and neither half runs."""
    s = StoodIn(direct)
    with pytest.raises(AssertionError, match=f"^a bare container's dial of the gateway listener at 172.18.0.1 came to {re.escape(repr(direct))}\n"):
        s.run()
    assert s.calls == []


def test_a_bare_dial_the_listener_did_not_log_fails_before_either_half():
    s = StoodIn("connected", logged=False)
    with pytest.raises(AssertionError, match=r"^the gateway listener logged \[\] for the bare container's one dial\n"):
        s.run()
    assert s.calls == []


def test_the_control_still_fails_when_the_guard_opened_to_the_gateway_does_not_connect():
    """The control keeps its teeth after the bare dial: a guard opened to the gateway whose probe times out fails the
    test, never skips it."""
    s = StoodIn("connected")
    s.call = lambda where, stand_in, allowed, port, to: (s.calls.append((allowed, port)), GUARD_CUT)  # type: ignore[method-assign]
    with pytest.raises(AssertionError, match="^the control cannot fail: behind a guard opened to 172.18.0.1 the probe's dial came to timeout\n"):
        s.run()
    assert s.calls == [("172.18.0.1", 40000)]


def test_the_relay_test_counts_its_gateway_dial_where_the_bare_dial_connects():
    """Where the gateway answers a dial with no guard, the relay test's lines on the probe's
    own dial count as before, and a probe that reached the gateway behind its guard fails."""
    s = StoodIn("connected")
    assert s.relay() is True
    assert (s.dials, s.calls, s.said) == (1, [("172.18.0.9", TARGET_PORT)], [])
    s = StoodIn("connected")
    s.call = lambda where, stand_in, allowed, port, to: (stand_in.chats.append(HELLO), GUARD_OPEN)  # type: ignore[method-assign]
    with pytest.raises(AssertionError, match="^the probe reached 172.18.0.1 itself: connected\n"):
        s.relay()


def test_the_relay_test_does_not_count_its_gateway_dial_where_the_bare_dial_got_no_answer():
    """Where the host drops a dial with no guard, the probe's own dial of the gateway ends the
    same with or without a guard, so its lines are not counted and the test says what it saw; the relay half still
    counts and still fails when the request never reached the stand-in."""
    s = StoodIn("timeout")
    s.call = lambda where, stand_in, allowed, port, to: (stand_in.chats.append(HELLO), GUARD_OPEN)  # type: ignore[method-assign]
    assert s.relay() is False
    assert s.said == ["a dial with no guard got no answer in 5 seconds, which usually means this host's own firewall "
                      "drops a container's dial to the gateway, so the probe's own dial of the gateway is not counted "
                      "here; the relay half is"]
    s = StoodIn("timeout")
    s.call = lambda where, stand_in, allowed, port, to: (None, GUARD_CUT)  # type: ignore[method-assign]
    with pytest.raises(AssertionError):
        s.relay()


@pytest.mark.parametrize("direct", ["refused", "PermissionError", ""])
def test_the_relay_test_fails_on_a_bare_dial_that_ends_any_other_way_before_its_call(direct):
    s = StoodIn(direct)
    with pytest.raises(AssertionError, match=f"^a bare container's dial of the gateway listener at 172.18.0.1 came to {re.escape(repr(direct))}\n"):
        s.relay()
    assert s.calls == []


def test_the_lab_listener_halves_run_against_its_own_address_with_no_bare_dial():
    """The form that works behind a host firewall dials a listener in a container on the lab
    network. The control's guard opens to that listener's address and port, never the gateway's, and no bare dial is
    made, so nothing in it can skip."""
    s = StoodIn("timeout")
    to = s.lab()
    control_then_cut(s.where, s.stand_in, to, s.call)
    assert s.dials == 0
    assert s.calls == [(LAB_LISTENER, LISTEN_PORT), ("172.18.0.9", TARGET_PORT)]
    assert to.seen() == ["172.18.0.7"] and s.stand_in.seen == []


@pytest.mark.parametrize(("after", "logged"), [("timeout", True), ("refused", True), ("connected", False)])
def test_the_cut_fails_when_the_lab_listener_was_not_there_for_it(after, logged):
    """A listener that died between the halves gives the cut's dial no answer and logs nothing, which the
    cut alone would pass. After the cut a dial with no guard must connect and be logged, so a dead listener (no answer,
    refused) or one that no longer logs fails the test, after both halves ran."""
    s = StoodIn("timeout", lab_after=after, lab_after_logged=logged)
    with pytest.raises(AssertionError, match=f"^the listener at {re.escape(LAB_LISTENER)} was not there for the cut: a dial with "
                                             f"no guard after it came to {re.escape(repr(after))} and the listener logged \\[\\]\n"):
        control_then_cut(s.where, s.stand_in, s.lab(), s.call)
    assert s.calls == [(LAB_LISTENER, LISTEN_PORT), ("172.18.0.9", TARGET_PORT)]


def test_the_gateway_cut_fails_when_the_gateway_listener_was_not_there_for_it():
    """The gateway form: its dial with no guard after the cut is the bare dial again, and one that no
    longer connects fails the test."""
    s = StoodIn("connected")
    ends = iter(["connected", "refused"])

    def dial(where: Lab, stand_in: StandIn) -> str:
        end = next(ends)
        if end == "connected":
            stand_in.seen.append("172.18.0.7")
        return end

    s.dial = dial  # type: ignore[method-assign]
    with pytest.raises(AssertionError, match="^the listener at 172.18.0.1 was not there for the cut: a dial with no guard after "
                                             "it came to 'refused' and the listener logged \\[\\]\n"):
        s.run()
    assert s.calls == [("172.18.0.1", 40000), ("172.18.0.9", TARGET_PORT)]


def test_the_lab_listener_control_fails_when_its_dial_does_not_connect():
    s = StoodIn("timeout")
    s.call = lambda where, stand_in, allowed, port, to: (s.calls.append((allowed, port)), GUARD_CUT)  # type: ignore[method-assign]
    with pytest.raises(AssertionError, match=f"^the control cannot fail: behind a guard opened to {LAB_LISTENER} the probe's dial came to timeout\n"):
        control_then_cut(s.where, s.stand_in, s.lab(), s.call)


def test_the_lab_listener_log_names_one_peer_for_each_dial():
    assert dials_in("listening\ndial 172.18.0.8\ndial 172.18.0.9\n") == ["172.18.0.8", "172.18.0.9"]
    assert dials_in("listening\n") == []
    assert dials_in("dialing\ndial\ndial a b\nTraceback\n") == []
