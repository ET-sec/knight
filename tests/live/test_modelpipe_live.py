"""The model pipe on the lanes daemon (M5 PR2 2.3): a tool behind its call's guard reaches a stand-in model only through
its standard streams, and the same tool cannot reach the stand-in itself.

The stand-in model is the test's own: an Ollama-shaped server on the host's loopback address, which the harness
reaches through providers.send, and a second listener of the test's own on the lab network's gateway address, the
one host address a tool in a container on that network could try to dial. The listener accepts each connection,
writes its peer down and closes it.

The tool is a probe from the osint image, as tests/live/test_egress_live.py runs one: the censys profile with
/usr/local/bin/python as its binary, the model pipe declared, and a `-c` program. The probe reads the pipe's token
frame from its standard input, dials the gateway listener itself, then writes one request frame, reads the reply frame
and writes its report frame. It speaks the frame format with the standard library alone, so the image needs nothing
new.

Two halves, the second the control that can fail:
- behind a guard opened to the lab target the call is for, the probe's own dial fails and the listener logs no
  connection, while the request through the pipe reaches the stand-in once and its reply comes back;
- behind a guard opened to the gateway address and the listener's port, the same probe's dial connects and the
  listener logs it. If that half does not connect, the first half proves nothing, and the test says so.

Each call goes through container.Docker.run with the pipe's feed and consumer, so the guard, the holder and the tool
start in the harness's own order. Every container carries this test's own engagement id (livelab.engagement). Every
docker command goes through livelab.docker. Opt in with KNIGHT_LAB_TESTS=1.
"""

from __future__ import annotations

import http.server
import ipaddress
import json
import os
import secrets
import shutil
import socket
import threading
from collections.abc import Iterator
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

# The probe: the token frame first, its own dial of the gateway listener, then one request through the pipe.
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


@dataclass
class StandIn:
    """The stand-in model on the host's loopback address, and the listener on the gateway address."""

    base_url: str
    gateway: str
    port: int
    chats: list[bytes] = field(default_factory=list)
    seen: list[str] = field(default_factory=list)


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


def live_pipe(engagement: str, call: str, base_url: str, deadline: datetime) -> modelpipe.Pipe:
    """The pipe `called` makes for one call to the stand-in model at `base_url`, held to the call's `deadline` on the
    clock now reads. tests/test_modelpipe.py builds it too, since the unit gates never run this file."""
    config = {"provider": "ollama", "model": MODEL, "base_url": base_url, "timeout_seconds": 60, "max_tokens": 256, "digest": PIN}
    return modelpipe.Pipe(engagement, call, config, {"model_calls_max": 10}, modelpipe.FRAMES_PER_TURN, container.MAX_OUTPUT, deadline,
                          clock=lambda: datetime.now(UTC))


def called(where: Lab, stand_in: StandIn, allowed: str, port: int) -> tuple[modelpipe.Pipe, dict[str, Any]]:
    """One guarded call of the probe through box.run, with its guard opened to `allowed` on `port`: the pipe and the
    probe's report."""
    name = f"knight-test-modelpipe-{secrets.token_hex(6)}"
    call = secrets.token_hex(16)
    deadline = datetime.now(UTC) + timedelta(minutes=10)
    pipe = live_pipe(where.engagement, call, stand_in.base_url, deadline)
    program = PROBE
    for slot, value in {"@GATEWAY@": repr(stand_in.gateway), "@PORT@": str(stand_in.port), "@SECONDS@": str(DIAL_SECONDS)}.items():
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


@live
def test_a_tool_reaches_the_stand_in_model_only_through_the_relay(where, stand_in):
    _, probe = called(where, stand_in, where.target, TARGET_PORT)
    # The guard drops the probe's own dial of the gateway, so it times out, is refused or is denied, and the listener
    # writes nothing down.
    assert probe["direct"] in ("timeout", "refused", "PermissionError"), f"the probe reached {stand_in.gateway} itself: {probe['direct']}"
    assert stand_in.seen == [], f"the gateway listener at {stand_in.gateway} logged {stand_in.seen}"
    # The request through the pipe reached the stand-in once, through providers.send, and its reply came back.
    assert len(stand_in.chats) == 1 and json.loads(stand_in.chats[0])["messages"] == [{"role": "user", "content": "hello"}]
    assert probe["kind"] == 0x12 and probe["reply"] == REPLY


@live
def test_the_same_tool_cannot_reach_the_stand_in_directly(where, stand_in):
    # The control that can fail: the same probe behind a guard opened to the gateway address and the listener's port.
    # Its dial must connect and the listener must log it, or the half above shows nothing.
    _, probe = called(where, stand_in, stand_in.gateway, stand_in.port)
    assert probe["direct"] == "connected", f"the control cannot fail: behind a guard opened to {stand_in.gateway} the probe's dial came to {probe['direct']}"
    assert len(stand_in.seen) == 1, f"the control cannot fail: the gateway listener logged {stand_in.seen} for the probe's one dial"
    # Behind its own guard, the same probe then reaches nothing.
    stand_in.seen.clear()
    _, probe = called(where, stand_in, where.target, TARGET_PORT)
    assert probe["direct"] != "connected" and stand_in.seen == [], f"the probe reached {stand_in.gateway} behind its call's guard"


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
