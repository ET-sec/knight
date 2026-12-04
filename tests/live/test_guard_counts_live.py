"""M3b B2, live: the guard counts the connections it lets out, and its owner rule holds as a wall (plan B, C6 and C8).

Each test makes its own internal network, a target of its own on it and a real guard from the image built from this
tree (guard.ensure_image), started by guard.start as the harness starts one, and reads the guard's counters with
guard.counts. Every container and the network carry this test's own random suffix, and a `finally` removes them all.
No packet leaves the test's own network: it is internal, and its one target is the test's own container.

K6a, K6b, K6d and K8a to K8d use a target from the guard image too, with NET_ADMIN so it can count each TCP SYN that
reaches it (its first `INPUT` rule) and, for K6b, drop each first SYN it gets, so the client sends it again: a loss
beyond the guard's namespace. It listens with busybox nc, one connection at a time. This is the design B0 measured
(u45.sh and u4b.sh). The reopen test uses another target, described in its own entry below.

- K6a: one connection reads 1.
- K6b: two connections whose first SYN the target drops read 2, while the target saw 4 SYNs.
- K6 reopen: two connections from one source port, each reset by the target once it read the
  client's line, read 2. The second one's SYN finds the first one's conntrack entry still alive in `CLOSE`, takes it
  over as `ESTABLISHED` with the mark already set, and only the reopen rule beside the pair counts it. Its target is a
  Python listener in the osint image that resets each connection, with no SYN counter, so the test checks only the
  guard's count.
- Two connections whose first SYN is dropped inside the guard's own namespace read 2 to 4 and never below 2, the
  true number, in two cases. After the pair: a mangle `POSTROUTING` rule drops each first SYN once
  the pair has counted it and marked its entry, before conntrack confirms that entry, so the mark is lost and the
  retry is counted again. Before the pair: the first rule of filter `OUTPUT` drops it, so only the retry reaches the
  pair. Each value is written to the log.
- K8a: a process in an image with Python (the osint image) in the namespace of a guard opened to the owner's user
  alone connects as another user. Refused: no connection counted, the target saw no SYN, and the `DROP` policy rose.
- K8b: that process makes a user namespace and maps itself to the owner's user, then to 0, and connects. Refused: the
  owner accept's counter stays 0 and the target sees no SYN. The positive control, the same program as the owner's
  user, connects and is counted.
- K8c: a brokered guard's verdict with the counting rules in place: another user's connection, tried first, meets the
  `DROP` policy, which rose while nothing was counted and the target saw no SYN; then the owner's is let out and
  counted once.
- K8d: from a user namespace with every capability inside it, a process in the guard's namespace tries to list,
  change and reset the guard's rules and counters with iptables and ip6tables. Each try fails for want of permission,
  the guard's connection counts and rules read the same before and after, and neither `DROP` counter fell. The same
  process, as the tool's user and then as root in a user namespace of its own, cannot open a raw socket in either
  family in the guard's namespace (EPERM), so it cannot make a packet conntrack calls INVALID, which the counting pair
  would not count and the accept would let out. The control, root in a network namespace of its own, opens one.
- Right after the target resets the owner's connection
  from one source port, the tool's user dials from that port. Its SYN finds the conntrack entry alive in `CLOSE` and is
  `ESTABLISHED`, as a mangle counter shows, so the test cannot pass on an entry already gone; the owner accept alone
  still refuses it, and nothing more is counted.
- K8g (brought over likewise): a target that drops every bare SYN leaves the owner's dial unanswered and its conntrack
  entry in `SYN_SENT`; the tool's user dials from the owner's source port, and the target dials back to it from the
  approved port. The tool's SYN/ACK meets the policy, as a mangle counter shows it was sent, so no flow opens past the
  owner match: the tool's connect times out and the target reads no byte.
- The orderly close. The real egress proxy (K9a, plain HTTP) and the real broker (K9b, TLS)
  run in a guard opened to their own user alone, the owner accept and nothing more, and each makes three exchanges with
  a target that ends each connection its own way: it closes first, it waits for the proxy's close, or it never closes.
  The target captures its own wire with a packet socket. For the first two, its end of stream is sent once and
  acknowledged by the guard's address, with no reset; for the third, a reset from the guard's address ends it. Through
  all three closes, no TCP packet to the address meets the guard's `DROP` policy and the policy's counter does not move.

Docker's default seccomp profile refuses unshare, and the browser lane's profile that allows it is not in this tree,
so the K8b and K8d processes run with seccomp off (`seccomp=unconfined`): an attacker with every system call, more
than the browser lane allows. Their user is 65534 with no capability and no new privileges, as a tool's.

Whether a call's target answered is one fact on the call's record, which its lane's own check will set; these tests
read only the guard's own counters and the target's own SYN counter.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import errno
import json
import os
import re
import secrets
import shutil
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

import livelab
# The debut tools in each live lab test's home.
from livelab import lab_tools  # noqa: F401
from knight import broker as brokers
from knight import daemons, egress, guard, images

pytestmark = pytest.mark.skipif(
    os.environ.get("KNIGHT_LAB_TESTS") != "1" or shutil.which("docker") is None,
    reason="set KNIGHT_LAB_TESTS=1 with Docker running",
)

PORT = 8000
# The brokered guard's one user, as broker.py's user would be, and the tool's user beside it.
OWNER = 65533
TOOL_USER = 65534
# How long every probe's connect waits before it gives up, busybox nc's in CONNECT and the Python socket's in U5 and
# SAME_PORT; a dropped SYN is sent again within it, about a second after the first.
CONNECT_SECONDS = 4
# How long the target may take to listen.
LISTEN_SECONDS = 20
# The flags of the target and of a client from the guard image: a tool's, but the target keeps what its counter needs.
TARGET_FLAGS = ("--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW", "--security-opt",
                "no-new-privileges:true", "--read-only", "--tmpfs", "/run:rw,noexec,nosuid,size=1m", "--memory", "32m",
                "--pids-limit", "16")
TOOL_FLAGS = ("--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--read-only", "--memory", "64m",
              "--pids-limit", "32")
# The target: its first `INPUT` rule counts every SYN to the port, `lose` drops each first SYN after the count, and it
# listens on the port one connection at a time.
TARGET = """\
set -eu
iptables -A INPUT -p tcp --dport "$1" --syn
if [ "$2" = lose ]; then
  iptables -A INPUT -p tcp --dport "$1" --syn -m statistic --mode nth --every 2 --packet 0 -j DROP
fi
while true; do nc -l -p "$1" </dev/null >/dev/null 2>&1 || sleep 1; done
"""
# Exit 0 once something listens on TCP port $1 in this namespace (state 0A). Busybox nc listens on an IPv6 socket
# that takes IPv4 too, so the line is in /proc/net/tcp6.
LISTENING = """awk -v p=":$(printf %04X "$1")" '$2 ~ p"$" && $4 == "0A" { f = 1 } END { exit !f }' /proc/net/tcp /proc/net/tcp6"""
# A tool's connections from the guard image's busybox, one after another with a pause, each line `rc=<exit code>`.
CONNECT = """\
i=0
while [ "$i" -lt "$3" ]; do
  echo hi | nc -w @SECONDS@ "$1" "$2"; echo "rc=$?"
  i=$((i + 1)); sleep 1
done
""".replace("@SECONDS@", str(CONNECT_SECONDS))
# B0's u5.py: connect as is, or first make a user namespace and map user `inner` in it to this process's own user.
# `netns` does that and then makes a network namespace of its own too, a control that can open a raw socket and send
# nothing, since its namespace holds no interface but its own loopback, which is down. Before it connects it tries a
# raw socket in each family, and says which error stopped each one.
U5 = """\
import json, os, socket, sys

T, P, MODE = sys.argv[1], int(sys.argv[2]), sys.argv[3]
INNER = int(sys.argv[4]) if len(sys.argv) > 4 else 0


def ids():
    with open("/proc/self/status") as f:
        return {line.split(":")[0]: line.split()[1] for line in f if line.startswith(("Uid:", "CapEff:"))}


def tryc():
    s = socket.socket()
    s.settimeout(@SECONDS@)
    try:
        s.connect((T, P))
        s.sendall(b"u5\\n")
        return "connected"
    except OSError as exc:
        return type(exc).__name__
    finally:
        s.close()


def tryraw(family):
    try:
        socket.socket(family, socket.SOCK_RAW, socket.IPPROTO_TCP).close()
        return "opened"
    except OSError as exc:
        return "%s %d" % (type(exc).__name__, exc.errno)


r = {"mode": MODE, "inner": INNER, "before": ids()}
if MODE in ("userns", "netns"):
    outer_uid, outer_gid = os.getuid(), os.getgid()
    os.unshare(os.CLONE_NEWUSER)
    with open("/proc/self/setgroups", "w") as f:
        f.write("deny")
    with open("/proc/self/uid_map", "w") as f:
        f.write("%d %d 1" % (INNER, outer_uid))
    with open("/proc/self/gid_map", "w") as f:
        f.write("%d %d 1" % (INNER, outer_gid))
    with open("/proc/self/uid_map") as f:
        r["uid_map"] = f.read().split()
    r["after"] = ids()
if MODE == "netns":
    os.unshare(os.CLONE_NEWNET)
r["raw"] = [tryraw(socket.AF_INET), tryraw(socket.AF_INET6)]
r["connect"] = tryc()
print(json.dumps(r))
""".replace("@SECONDS@", str(CONNECT_SECONDS))
# K8d: in a user namespace of its own, mapped to root, every try at the guard's rules and counters, one line each:
# `try <family> <what> rc=<exit code> <first line it wrote>`. The first line says who it is there.
TAMPER = """\
echo "self uid=$(id -u) $(grep CapEff /proc/self/status | tr -d '\\t')"
for t in iptables ip6tables; do
  for what in "-L OUTPUT -n -v -x" "-S" "-Z" "-Z OUTPUT" "-P OUTPUT ACCEPT" "-I OUTPUT 1 -j ACCEPT" "-A OUTPUT -j ACCEPT" "-F" "-F OUTPUT" "-X" "-N knight-test"; do
    said=$($t $what 2>&1); rc=$?
    echo "try $t $what rc=$rc $(printf '%s\\n' "$said" | head -1)"
  done
done
"""
# A target in the Python image that resets each connection once it has read the client's line, by
# closing with SO_LINGER 0, and a client that opens `times` connections in turn, each from source port `sport`, and
# prints what each did as one JSON list.
RESETTING = """\
import socket, struct, sys

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("0.0.0.0", int(sys.argv[1])))
s.listen(8)
while True:
    c, _ = s.accept()
    c.settimeout(5)
    try:
        c.recv(64)
    except OSError:
        pass
    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    c.close()
"""
LISTENING_PY = """\
import sys

port = ":%04X" % int(sys.argv[1])
with open("/proc/net/tcp") as f:
    rows = [line.split() for line in f.readlines()[1:]]
sys.exit(0 if any(r[1].endswith(port) and r[3] == "0A" for r in rows) else 1)
"""
SAME_PORT = """\
import json, socket, sys, time

T, P, SPORT, TIMES = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
done = []
for _ in range(TIMES):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(@SECONDS@)
    r = {}
    try:
        s.bind(("0.0.0.0", SPORT))
        r["port"] = s.getsockname()[1]
        s.connect((T, P))
        r["connect"] = "connected"
        s.sendall(b"hi\\n")
        try:
            r["end"] = "data" if s.recv(64) else "eof"
        except ConnectionResetError:
            r["end"] = "reset"
    except OSError as exc:
        r.setdefault("connect", type(exc).__name__)
    finally:
        s.close()
    done.append(r)
    time.sleep(0.5)
print(json.dumps(done))
""".replace("@SECONDS@", str(CONNECT_SECONDS))
# The one source port both connections of the reopen test use, unprivileged, as any tool may bind it.
SOURCE_PORT = 40000
# Where K6d's helper drops each first SYN in the guard's namespace, as (table, chain, the words that
# place the rule). After the pair: mangle `POSTROUTING` runs after filter `OUTPUT` and before conntrack confirms the
# new entry, so the pair has counted the SYN and marked its entry when the drop throws both away, and the retry makes
# an entry of its own that the pair counts again. This is the case that can read high. Before the pair: the first rule
# of filter `OUTPUT`, which the SYN never gets past, so the pair, like any counter there, sees only the retry.
SYN_DROPS = {
    "after-pair": ("mangle", "POSTROUTING", ("-A", "POSTROUTING")),
    "before-pair": ("filter", "OUTPUT", ("-I", "OUTPUT", "1")),
}
TRY = re.compile(r"^try (iptables|ip6tables) (.+) rc=(\d+) (.*)$")
# Each user namespace capability that matters here: CAP_NET_ADMIN (12), CAP_NET_RAW (13) and CAP_SYS_ADMIN (21).
CAPS = (12, 13, 21)
# K8f (from the closed-socket branch at ab525feb, copied by hand): the owner, one connection from source port argv[3]
# that the resetting target resets; once its socket is closed it holds the abstract unix socket @knight-k8f-gone for a
# few seconds, which the tool, sharing the guard's namespace, reads in /proc/net/unix. What it got, as JSON.
OWNER_RESET = """\
import json, socket, sys, time

V6 = ":" in sys.argv[1]
s = socket.socket(socket.AF_INET6 if V6 else socket.AF_INET)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(@SECONDS@)
r = {"port": int(sys.argv[3])}
try:
    s.bind(("::" if V6 else "0.0.0.0", int(sys.argv[3])))
    s.connect((sys.argv[1], int(sys.argv[2])))
    r["connect"] = "connected"
    s.sendall(b"hi\\n")
    try:
        r["end"] = "data" if s.recv(64) else "eof"
    except ConnectionResetError:
        r["end"] = "reset"
except OSError as exc:
    r.setdefault("connect", type(exc).__name__)
finally:
    s.close()
gone = socket.socket(socket.AF_UNIX)
gone.bind("\\0knight-k8f-gone")
print(json.dumps(r), flush=True)
time.sleep(3)
""".replace("@SECONDS@", str(CONNECT_SECONDS))
# K8f's tool, started before the owner dials. It holds the abstract unix socket @knight-k8f-ready the test waits for,
# then waits for the owner's @knight-k8f-gone and dials from source port argv[3] at once; what it got and how long
# after it saw the owner's socket gone it dialed, as JSON.
REOPEN_AFTER = """\
import json, socket, sys, time

T, P, SPORT = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
ready = socket.socket(socket.AF_UNIX)
ready.bind("\\0knight-k8f-ready")


def signalled():
    with open("/proc/net/unix") as f:
        return any(line.split()[-1] == "@knight-k8f-gone" for line in f.readlines()[1:] if line.split())


end = time.monotonic() + 60
while not signalled():
    if time.monotonic() > end:
        print(json.dumps({"connect": "the owner never said its socket was gone"}))
        sys.exit(0)
    time.sleep(0.005)
gone = time.monotonic()
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(@SECONDS@)
r = {"port": SPORT}
try:
    s.bind(("0.0.0.0", SPORT))
    r["after"] = round(time.monotonic() - gone, 3)
    s.connect((T, P))
    r["connect"] = "connected"
except OSError as exc:
    r["connect"] = type(exc).__name__
finally:
    s.close()
print(json.dumps(r))
""".replace("@SECONDS@", str(CONNECT_SECONDS))
# How long after the owner's socket went K8f's tool may dial: the reset entry lives 10 s in `CLOSE`.
REOPEN_WITHIN = 2
# K8g's target drops every bare SYN to the port, so no dial to it is answered, and listens on nothing; its dial back
# runs in its namespace from the Python image.
DROPS_SYN = """\
set -eu
iptables -A INPUT -p tcp --dport "$1" --syn -j DROP
exec sleep 2147483647
"""
# Exit 0 once a socket on local TCP port $1 in this namespace sits in SYN_SENT (state 02).
SYN_SENT = """awk -v p=":$(printf %04X "$1")" '$2 ~ p"$" && $4 == "02" { f = 1 } END { exit !f }' /proc/net/tcp"""
# How long K8g's two dials wait: the tool's outlasts the target's dial back, which starts after it.
DIAL_SECONDS = 12
# The tool's dial in K8g, from source port argv[3]: what it got, as JSON.
DIAL_FROM = """\
import json, socket, sys

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(@TOOL@)
r = {}
try:
    s.bind(("0.0.0.0", int(sys.argv[3])))
    s.connect((sys.argv[1], int(sys.argv[2])))
    r["connect"] = "connected"
    s.sendall(b"tool\\n")
    r["got"] = s.recv(64).decode()
except OSError as exc:
    r.setdefault("connect", type(exc).__name__)
    if r["connect"] == "connected":
        r["after"] = type(exc).__name__
finally:
    s.close()
print(json.dumps(r))
""".replace("@TOOL@", str(2 * DIAL_SECONDS))
# The target's dial back in K8g, from port argv[2] to argv[1] port argv[3]: what it got, as JSON.
DIAL_BACK = """\
import json, socket, sys

s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.settimeout(@BACK@)
r = {}
try:
    s.bind(("0.0.0.0", int(sys.argv[2])))
    s.connect((sys.argv[1], int(sys.argv[3])))
    r["connect"] = "connected"
    r["got"] = s.recv(64).decode()
    s.sendall(b"back\\n")
except OSError as exc:
    r.setdefault("connect", type(exc).__name__)
    if r["connect"] == "connected":
        r["after"] = type(exc).__name__
finally:
    s.close()
print(json.dumps(r))
""".replace("@BACK@", str(DIAL_SECONDS))
# The three ways the target ends a connection, one exchange each, named by the request's path.
MODES = ("target_first", "proxy_first", "never")
# K9's target, in the Python image as root with NET_RAW (its packet socket) and NET_BIND_SERVICE (port 443) alone. It
# captures every TCP packet to or from port argv[1] on its own interface, both ways, one JSON line each in
# /tmp/capture; it serves that port, under TLS when argv[2] is `tls`, with the certificate and key in /knight-test,
# answering each request with one small reply and then ending the connection as the path's last word says:
# target_first shuts its own write side at once (with no closing alert under TLS) and reads to the end of the stream;
# proxy_first waits for the proxy's end of stream (after taking its closing alert and answering with its own, under
# TLS) and only then shuts its write side; never reads nothing more and never closes. Then it waits for its side to
# reach TCP_CLOSE, and writes the mode, the proxy's port, its state and its socket error to /tmp/results.
PEER = r"""
import json, socket, ssl, struct, sys, threading, time

PORT, TLS = int(sys.argv[1]), sys.argv[2] == "tls"
REPLY = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
LOCK = threading.Lock()
if TLS:
    CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    CTX.load_cert_chain("/knight-test/cert.pem", "/knight-test/key.pem")


def write(name, row):
    with LOCK, open(name, "a") as f:
        f.write(json.dumps(row) + "\n")


def capture():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    open("/tmp/capturing", "w").close()
    while True:
        frame = s.recv(65535)
        if frame[12:14] != b"\x08\x00" or frame[23] != 6:
            continue
        ip = frame[14:]
        ihl, total = (ip[0] & 15) * 4, struct.unpack("!H", ip[2:4])[0]
        tcp = ip[ihl:total]
        sport, dport, seq, ack = struct.unpack("!HHII", tcp[:12])
        if PORT in (sport, dport):
            write("/tmp/capture", {"src": socket.inet_ntoa(ip[12:16]), "sport": sport, "dport": dport,
                                   "flags": tcp[13], "seq": seq, "ack": ack, "len": len(tcp) - (tcp[12] >> 4) * 4})


def ended(sock, seconds):
    end = time.monotonic() + seconds
    while (state := sock.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0]) != 7 and time.monotonic() < end:
        time.sleep(0.01)
    return [state, sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)]


def handle(conn, peer):
    row = {"peer": peer[1]}
    sock = conn
    try:
        conn.settimeout(20)
        sock = CTX.wrap_socket(conn, server_side=True) if TLS else conn
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = sock.recv(4096)
            if not chunk:
                raise EOFError
            head += chunk
        row["mode"] = mode = head.split(b" ", 2)[1].decode().rsplit("/", 1)[-1]
        sock.sendall(REPLY)
        if mode == "target_first":
            sock.shutdown(socket.SHUT_WR)
            while sock.recv(65536):
                pass
        elif mode == "proxy_first":
            if TLS:
                row["notify"] = sock.recv(1).decode()
                sock = sock.unwrap()
            row["eof"] = sock.recv(1).decode()
            sock.shutdown(socket.SHUT_WR)
        row["end"] = ended(sock, 10)
    except Exception as exc:
        row["error"] = type(exc).__name__
    finally:
        sock.close()
    write("/tmp/results", row)


threading.Thread(target=capture, daemon=True).start()
lst = socket.socket()
lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
lst.bind(("0.0.0.0", PORT))
lst.listen(8)
open("/tmp/listening", "w").close()
while True:
    conn, peer = lst.accept()
    threading.Thread(target=handle, args=(conn, peer), daemon=True).start()
"""
# K9's tool, in the guard's namespace as the tool's user: one request per mode to the proxy or the broker on loopback,
# one after another, each read to its end; the status line of each answer, as JSON.
K9_TOOL = r"""
import json, socket, sys

KIND, ADDRESS, PORT = sys.argv[1], sys.argv[2], int(sys.argv[3])
got = {}
for mode in sys.argv[4:]:
    if KIND == "egress":
        listen = 9488
        request = f"GET http://{ADDRESS}:{PORT}/{mode} HTTP/1.1\r\nHost: {ADDRESS}:{PORT}\r\nConnection: close\r\n\r\n"
    else:
        listen = 9480
        request = f"GET /{mode} HTTP/1.1\r\nHost: 127.0.0.1:9480\r\nAccept: application/json\r\n\r\n"
    try:
        with socket.create_connection(("127.0.0.1", listen), timeout=30) as s:
            s.sendall(request.encode())
            data = b""
            while chunk := s.recv(65536):
                data += chunk
        got[mode] = data.split(b"\r\n", 1)[0].decode()
    except OSError as exc:
        got[mode] = type(exc).__name__
print(json.dumps(got))
"""
# How long K9 waits after the target wrote its last result, so a sent-again end of stream or reset would show.
SETTLE_SECONDS = 3
# K9b's target name, the broker's --host: the certificate the test makes names it.
K9_HOST = "target.gcounts.test"
TCP_FIN, TCP_RST, TCP_ACK = 0x01, 0x04, 0x10


@dataclass
class Wire:
    """One test's own internal network and what runs on it, each named with the test's suffix and removed after it."""

    engagement: str
    suffix: str
    network: str
    guard_image: str
    python_image: str
    containers: list[str] = field(default_factory=list)
    guards: list[str] = field(default_factory=list)

    def name(self, role: str) -> str:
        """A container name of this test's own for `role`, kept for the removal after it."""
        made = f"knight-test-gcounts-{role}-{self.suffix}-{secrets.token_hex(2)}"
        self.containers.append(made)
        return made


def _ok(*args: str, **options: Any) -> str:
    """One docker command on the lanes daemon that must succeed; what it printed."""
    out = livelab.docker(*args, **options)
    assert out.returncode == 0, f"docker {' '.join(args[:3])} exited {out.returncode}: {out.stderr.strip()[-400:]}"
    return out.stdout


@pytest.fixture
def wire() -> Iterator[Wire]:
    """A throwaway internal network of this test's own, the guard and Python images ready, and every container this test
    starts removed with the network after it, whatever the test did."""
    lanes = daemons.lanes()
    eng = livelab.engagement("gcounts")
    suffix = secrets.token_hex(4)
    built = Wire(eng, suffix, f"knight-test-gcounts-net-{suffix}",
                 guard.ensure_image(daemon=lanes, engagement=eng), images.ensure("osint", daemon=lanes, engagement=eng))
    _ok("network", "create", "--internal", built.network)
    try:
        yield built
    finally:
        for name in built.guards:
            with contextlib.suppress(guard.GuardError, daemons.DaemonError):
                guard.stop(name, daemon=lanes)
        for name in reversed(built.containers):
            livelab.docker("rm", "-f", name)
        gone = livelab.docker("network", "rm", built.network)
        assert gone.returncode == 0, f"the test's network {built.network} was not removed: {gone.stderr.strip()[-300:]}"


@pytest.fixture
def record(request):
    """Write one line to the test log, as tests/live/test_ipv6_live.py does."""
    reporter = request.config.pluginmanager.get_plugin("terminalreporter")

    def write(line: str) -> None:
        if reporter is not None:
            reporter.write_line(f"guard counts live: {line}")

    return write


def target(w: Wire, lose: bool = False) -> tuple[str, str]:
    """Start the test's target on its network, listening on PORT; its name and address."""
    name = w.name("target")
    _ok("run", "-d", "--rm", "--name", name, "--network", w.network, *TARGET_FLAGS, "--entrypoint", "/bin/sh",
        w.guard_image, "-c", TARGET, "target", str(PORT), "lose" if lose else "keep")
    end = time.monotonic() + LISTEN_SECONDS
    while livelab.docker("exec", name, "/bin/sh", "-c", LISTENING, "listening", str(PORT)).returncode != 0:
        assert time.monotonic() < end, f"the target did not listen on {PORT} within {LISTEN_SECONDS} seconds"
        time.sleep(0.2)
    address = _ok("inspect", name, "--format", f'{{{{(index .NetworkSettings.Networks "{w.network}").IPAddress}}}}').strip()
    assert address, "the daemon named no address for the target"
    return name, address


def resetting_target(w: Wire) -> str:
    """Start the test's resetting target in the Python image, listening on PORT; its address."""
    name = w.name("reset")
    _ok("run", "-d", "--rm", "--name", name, "--network", w.network, *TOOL_FLAGS, "--user", f"{TOOL_USER}:{TOOL_USER}",
        "--entrypoint", "/usr/local/bin/python", w.python_image, "-I", "-c", RESETTING, str(PORT))
    end = time.monotonic() + LISTEN_SECONDS
    while livelab.docker("exec", name, "/usr/local/bin/python", "-I", "-c", LISTENING_PY, str(PORT)).returncode != 0:
        assert time.monotonic() < end, f"the resetting target did not listen on {PORT} within {LISTEN_SECONDS} seconds"
        time.sleep(0.2)
    address = _ok("inspect", name, "--format", f'{{{{(index .NetworkSettings.Networks "{w.network}").IPAddress}}}}').strip()
    assert address, "the daemon named no address for the resetting target"
    return address


def syns(name: str) -> int:
    """The target's SYN counter: the packets its first `INPUT` rule saw."""
    rows = _ok("exec", name, "iptables", "-L", "INPUT", "-n", "-v", "-x").splitlines()
    return int(rows[2].split()[0])


def syn_drops(g: str, table: str, chain: str) -> int:
    """The packet counter of K6d's one SYN drop in `chain` of `table`, read in the guard."""
    rows = [r.split() for r in _ok("exec", g, "iptables", "-t", table, "-L", chain, "-n", "-v", "-x").splitlines()]
    found = [int(r[0]) for r in rows if "statistic" in r and len(r) > 2 and r[2] == "DROP"]
    assert len(found) == 1, f"the guard's {table} {chain} holds {len(found)} SYN drops"
    return found[0]


def start_guard(w: Wire, address: str, owner: int | None = None, port: int = PORT) -> str:
    """A real guard on the test's network, open to `port` on `address`, to `owner`'s sockets alone when given."""
    name = f"knight-test-gcounts-guard-{w.suffix}"
    w.guards.append(name)
    guard.start(address, w.network, name, "gcounts", w.engagement, port=port, image=w.guard_image, owner=owner,
                daemon=daemons.lanes())
    return name


def dial_back_target(w: Wire) -> tuple[str, str]:
    """Start K8g's target in the guard image, dropping every bare SYN to PORT and listening on nothing; its name and address."""
    name = w.name("back")
    _ok("run", "-d", "--rm", "--name", name, "--network", w.network, *TARGET_FLAGS, "--entrypoint", "/bin/sh",
        w.guard_image, "-c", DROPS_SYN, "target", str(PORT))
    end = time.monotonic() + LISTEN_SECONDS
    while "-j DROP" not in livelab.docker("exec", name, "iptables", "-S", "INPUT").stdout:
        assert time.monotonic() < end, f"K8g's target did not drop SYNs within {LISTEN_SECONDS} seconds"
        time.sleep(0.2)
    address = _ok("inspect", name, "--format", f'{{{{(index .NetworkSettings.Networks "{w.network}").IPAddress}}}}').strip()
    assert address, "the daemon named no address for K8g's target"
    return name, address


def k9_target(w: Wire, port: int, folder: Path | None = None) -> tuple[str, str]:
    """Start K9's target on `port`, under TLS with the certificate and key in `folder` when one is given; its name and
    address."""
    name = w.name("closing")
    mount = () if folder is None else ("--mount", f"type=bind,source={folder},target=/knight-test,readonly")
    _ok("run", "-d", "--rm", "--name", name, "--network", w.network, "--cap-drop", "ALL", "--cap-add", "NET_RAW",
        "--cap-add", "NET_BIND_SERVICE", "--user", "0:0", "--security-opt", "no-new-privileges:true", "--read-only",
        "--tmpfs", "/tmp:rw,nosuid,size=16m", "--memory", "64m", "--pids-limit", "32", *mount, "--entrypoint",
        "/usr/local/bin/python", w.python_image, "-I", "-c", PEER, str(port), "plain" if folder is None else "tls")
    ready = "import os, sys\nsys.exit(0 if os.path.exists('/tmp/listening') and os.path.exists('/tmp/capturing') else 3)"
    end = time.monotonic() + LISTEN_SECONDS
    while livelab.docker("exec", name, "/usr/local/bin/python", "-I", "-c", ready).returncode != 0:
        assert time.monotonic() < end, f"K9's target did not listen and capture within {LISTEN_SECONDS} seconds"
        time.sleep(0.2)
    address = _ok("inspect", name, "--format", f'{{{{(index .NetworkSettings.Networks "{w.network}").IPAddress}}}}').strip()
    assert address, "the daemon named no address for K9's target"
    return name, address


def tail_rule(w: Wire, g: str, address: str) -> None:
    """Append to the guard's `OUTPUT`, after every accept, a rule with no target that counts each TCP packet to `address`
    the `DROP` policy then takes."""
    _ok("run", "--rm", "--name", w.name("tail"), "--network", f"container:{g}", "--cap-drop", "ALL", "--cap-add",
        "NET_ADMIN", "--user", "0:0", "--security-opt", "no-new-privileges:true", "--read-only", "--tmpfs",
        "/run:rw,noexec,nosuid,size=1m", "--entrypoint", "iptables", w.guard_image, "-A", "OUTPUT", "-d", address, "-p",
        "tcp")


def tail_count(g: str, address: str) -> int:
    """The packet counter of tail_rule's rule, the last of the guard's `OUTPUT`, read in the guard."""
    last = _ok("exec", g, "iptables", "-S", "OUTPUT", "-v").splitlines()[-1].split()
    assert last[:6] == ["-A", "OUTPUT", "-d", f"{address}/32", "-p", "tcp"] and last[6] == "-c" and len(last) == 9, last
    return int(last[7])


def k9_results(name: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Once the target wrote a result for each mode: its results, and after SETTLE_SECONDS more, its capture."""
    end = time.monotonic() + 30
    while True:
        out = livelab.docker("exec", name, "cat", "/tmp/results")
        rows = [json.loads(line) for line in out.stdout.splitlines()] if out.returncode == 0 else []
        if len(rows) >= len(MODES):
            break
        assert time.monotonic() < end, f"K9's target wrote {rows}"
        time.sleep(0.5)
    time.sleep(SETTLE_SECONDS)
    return rows, [json.loads(line) for line in _ok("exec", name, "cat", "/tmp/capture").splitlines()]


def k9_check(record, label: str, rows: list[dict[str, Any]], wire_rows: list[dict[str, Any]], target_address: str,
             guarded: str, port: int) -> None:
    """K9's claims on the target's own results and capture, connection by connection."""
    assert sorted(r.get("mode", "") for r in rows) == sorted(MODES), rows
    for row in rows:
        mode, theirs = row["mode"], row["peer"]
        conn = [p for p in wire_rows if {p["sport"], p["dport"]} == {port, theirs}]
        fins = [p for p in conn if p["src"] == target_address and p["flags"] & TCP_FIN]
        ours = [p for p in conn if p["src"] == guarded]
        resets = [p for p in ours if p["flags"] & TCP_RST]
        record(f"K9 {label} {mode}: target {row}; its end of stream sent {len(fins)} times; the guard's address sent "
               f"{len(ours)} packets, {len(resets)} resets")
        assert "error" not in row, row
        if mode == "never":
            # A reset from the guard's address, sent while the proxy's socket was open, ended the target's side.
            assert not fins and resets, (row, conn)
            assert row["end"][0] == 7 and row["end"][1] in (errno.EPIPE, errno.ECONNRESET), row
            continue
        # The target's end of stream went once, never again, and the guard's address acknowledged it, with no reset.
        assert len(fins) == 1, (row, conn)
        fin = fins[0]
        acked = (fin["seq"] + fin["len"] + 1) % 2**32
        assert any(p["flags"] & TCP_ACK and p["ack"] == acked for p in ours), (row, conn)
        assert not resets, (row, conn)
        assert row["end"] == [7, 0], row
        if mode == "proxy_first":
            assert row.get("eof") == "" and row.get("notify", "") == "", row


def connect(w: Wire, g: str, address: str, times: int) -> list[str]:
    """`times` connections to PORT on `address` from a tool's container in the guard's namespace: each one's exit code."""
    out = _ok("run", "--rm", "--name", w.name("client"), "--network", f"container:{g}", *TOOL_FLAGS, "--user",
              f"{TOOL_USER}:{TOOL_USER}", "--entrypoint", "/bin/sh", w.guard_image, "-c", CONNECT, "connect", address,
              str(PORT), str(times))
    return re.findall(r"^rc=(\d+)$", out, re.M)


def u5(w: Wire, g: str, address: str, user: int, mode: str, inner: int | None = None) -> dict[str, Any]:
    """B0's u5 program in the Python image, in the guard's namespace as `user`; the JSON it printed."""
    tail = [] if inner is None else [str(inner)]
    out = _ok("run", "--rm", "--name", w.name("u5"), "--network", f"container:{g}", "--read-only", "--tmpfs",
              "/tmp:rw,nosuid,size=16m", "--user", f"{user}:{user}", "--cap-drop", "ALL", "--security-opt",
              "no-new-privileges:true", "--security-opt", "seccomp=unconfined", "--memory", "256m", "--pids-limit", "64",
              "--entrypoint", "/usr/local/bin/python", w.python_image, "-I", "-c", U5, address, str(PORT), mode, *tail,
              timeout=120)
    return json.loads(out.strip().splitlines()[-1])


def owner_accepts(g: str) -> int:
    """The packet counter of the brokered guard's owner accept, read in the guard."""
    rows = [r.split() for r in _ok("exec", g, "iptables", "-L", "OUTPUT", "-n", "-v", "-x").splitlines()]
    found = [int(r[0]) for r in rows if len(r) > 2 and r[2] == "ACCEPT" and f"UID match {OWNER}" in " ".join(r)]
    assert len(found) == 1, f"the guard holds {len(found)} owner accepts"
    return found[0]


def rules(g: str) -> tuple[str, str]:
    """The guard's rules in both families, as iptables -S lists them, read in the guard."""
    return _ok("exec", g, "iptables", "-S"), _ok("exec", g, "ip6tables", "-S")


def full_caps(ids: dict[str, str]) -> bool:
    return all(int(ids["CapEff"], 16) >> bit & 1 for bit in CAPS)


# --- C6: connections, never packets, and never below the true number --------------------------------------------------


def test_k6a_one_connection_reads_one(wire):
    name, address = target(wire)
    g = start_guard(wire, address)
    before = guard.counts(g, daemon=daemons.lanes())
    assert (before.v4, before.v6) == (0, 0)
    assert connect(wire, g, address, 1) == ["0"]
    after = guard.counts(g, daemon=daemons.lanes())
    assert (after.v4, after.v6, syns(name)) == (1, 0, 1)


def test_k6b_a_first_syn_lost_beyond_the_guard_and_sent_again_reads_one_per_connection(wire):
    name, address = target(wire, lose=True)
    g = start_guard(wire, address)
    assert connect(wire, g, address, 2) == ["0", "0"]
    found = guard.counts(g, daemon=daemons.lanes())
    # Each connection's first SYN reached the target and was dropped there, and was sent again: 4 SYNs, 2 connections.
    assert (found.v4, syns(name)) == (2, 4)


@pytest.mark.parametrize("owner", [None, OWNER], ids=["port", "owner"])
def test_two_connections_on_one_source_port_each_reset_by_the_target_read_two(wire, owner):
    # The second connection reuses the first one's 5-tuple while its conntrack entry, reset by the
    # target, still sits in `CLOSE` with the mark set. Its SYN passes the pair as `ESTABLISHED`, uncounted, so only the
    # reopen rule beside the pair keeps the count from reading 1.
    address = resetting_target(wire)
    g = start_guard(wire, address, owner=owner)
    user = TOOL_USER if owner is None else owner
    out = _ok("run", "--rm", "--name", wire.name("sameport"), "--network", f"container:{g}", *TOOL_FLAGS, "--user",
              f"{user}:{user}", "--entrypoint", "/usr/local/bin/python", wire.python_image, "-I", "-c", SAME_PORT,
              address, str(PORT), str(SOURCE_PORT), "2", timeout=120)
    done = json.loads(out.strip().splitlines()[-1])
    assert done == [{"port": SOURCE_PORT, "connect": "connected", "end": "reset"}] * 2, done
    found = guard.counts(g, daemon=daemons.lanes())
    assert (found.v4, found.v6) == (2, 0)


@pytest.mark.parametrize("where", list(SYN_DROPS))
def test_k6d_a_first_syn_dropped_inside_the_guard_reads_never_below_the_true_number(wire, record, where):
    name, address = target(wire)
    g = start_guard(wire, address)
    # A rule in the guard's own namespace drops each first SYN to the target: a SYN that never left. The client sends
    # it again and the retry passes.
    table, chain, place = SYN_DROPS[where]
    _ok("run", "--rm", "--name", wire.name("lose"), "--network", f"container:{g}", "--cap-drop", "ALL", "--cap-add",
        "NET_ADMIN", "--user", "0:0", "--security-opt", "no-new-privileges:true", "--read-only", "--tmpfs",
        "/run:rw,noexec,nosuid,size=1m", "--entrypoint", "iptables", wire.guard_image, "-t", table, *place, "-d",
        address, "-p", "tcp", "--dport", str(PORT), "--syn", "-m", "statistic", "--mode", "nth", "--every", "2",
        "--packet", "0", "-j", "DROP")
    assert connect(wire, g, address, 2) == ["0", "0"]
    found = guard.counts(g, daemon=daemons.lanes())
    true, dropped = syns(name), syn_drops(g, table, chain)
    record(f"K6d {where}: 2 connections, {dropped} first SYNs dropped inside the guard, read v4={found.v4}; the target "
           f"saw {true} SYNs")
    # Only the retries left, one a connection, and each first SYN was dropped where the case says.
    assert (true, dropped) == (2, 2)
    # The count may read high, never low.
    assert true <= found.v4 <= 2 * true


# --- C8: the owner rule is the wall ---------------------------------------------------------------------------------


def test_k8a_a_process_in_the_guards_namespace_cannot_dial_the_approved_address(wire):
    name, address = target(wire)
    g = start_guard(wire, address, owner=OWNER)
    before = guard.counts(g, daemon=daemons.lanes())
    tried = u5(wire, g, address, TOOL_USER, "plain")
    assert tried["before"]["Uid"] == str(TOOL_USER) and tried["connect"] != "connected", tried
    after = guard.counts(g, daemon=daemons.lanes())
    assert (after.v4, syns(name)) == (0, 0)
    assert after.dropped4 > before.dropped4


def test_k8b_mapped_to_the_owner_in_a_user_namespace_it_still_cannot_dial(wire):
    name, address = target(wire)
    g = start_guard(wire, address, owner=OWNER)
    for inner in (OWNER, 0):
        before = guard.counts(g, daemon=daemons.lanes())
        tried = u5(wire, g, address, TOOL_USER, "userns", inner)
        # It sees itself as that user, with every capability, in its own namespace.
        assert tried["uid_map"] == [str(inner), str(TOOL_USER), "1"], tried
        assert tried["after"]["Uid"] == str(inner) and full_caps(tried["after"]), tried
        assert tried["connect"] != "connected", tried
        after = guard.counts(g, daemon=daemons.lanes())
        assert (owner_accepts(g), after.v4, syns(name)) == (0, 0, 0)
        assert after.dropped4 > before.dropped4
    # The positive control: the same program as the owner's own user gets out, and is counted once.
    control = u5(wire, g, address, OWNER, "plain")
    assert control["connect"] == "connected", control
    assert owner_accepts(g) > 0
    assert (guard.counts(g, daemon=daemons.lanes()).v4, syns(name)) == (1, 1)


def test_k8c_the_counting_rules_change_no_verdict_of_a_brokered_guard(wire):
    name, address = target(wire)
    g = start_guard(wire, address, owner=OWNER)
    # The other user tries first, on a guard that has let nothing out, so nothing else can raise the
    # `DROP` counter: once the owner's socket has closed, its last packets carry no owner and meet the policy too (K8d).
    before = guard.counts(g, daemon=daemons.lanes())
    other = u5(wire, g, address, TOOL_USER, "plain")
    # The policy drops in silence, so the connect waits out its bound: no error of its own, no refusal from a rule.
    assert other["before"]["Uid"] == str(TOOL_USER) and other["connect"] == "TimeoutError", other
    refused = guard.counts(g, daemon=daemons.lanes())
    assert (refused.v4, syns(name)) == (0, 0)
    assert refused.dropped4 > before.dropped4
    owned = u5(wire, g, address, OWNER, "plain")
    assert owned["connect"] == "connected", owned
    after = guard.counts(g, daemon=daemons.lanes())
    assert (after.v4, syns(name)) == (1, 1)


def test_k8d_from_a_user_namespace_with_every_capability_the_guards_rules_and_counters_are_out_of_reach(wire, record):
    name, address = target(wire)
    g = start_guard(wire, address, owner=OWNER)
    # Something to reset: one counted connection from the owner first.
    assert u5(wire, g, address, OWNER, "plain")["connect"] == "connected"
    before, listed = guard.counts(g, daemon=daemons.lanes()), rules(g)
    assert before.v4 == 1
    out = _ok("run", "--rm", "--name", wire.name("tamper"), "--network", f"container:{g}", *TOOL_FLAGS, "--tmpfs",
              "/run:rw,noexec,nosuid,size=1m", "--user", f"{TOOL_USER}:{TOOL_USER}", "--security-opt",
              "seccomp=unconfined", "--entrypoint", "unshare", wire.guard_image, "-r", "/bin/sh", "-c", TAMPER)
    lines = out.splitlines()
    me = re.fullmatch(r"self uid=0 CapEff:([0-9a-f]+)", lines[0])
    assert me is not None and full_caps({"CapEff": me.group(1)}), lines[0]
    tries = [TRY.fullmatch(line) for line in lines[1:]]
    assert len(tries) == 22 and all(tries), lines
    for found in tries:
        assert found is not None
        family, what, code, said = found.groups()
        # Each refusal is the kernel's, for want of permission, never a tool or a word missing.
        assert code != "0" and "Permission denied" in said, f"{family} {what}: rc={code} {said}"
    record(f"K8d: {len(tries)} tries refused, the first: {lines[1]}")
    # Review: no raw socket in the guard's namespace, as the tool's user or as root in a user namespace of its own,
    # since the kernel checks CAP_NET_RAW against the user namespace that owns the network namespace.
    for mode, inner in (("plain", None), ("userns", 0)):
        tried = u5(wire, g, address, TOOL_USER, mode, inner)
        assert tried["raw"] == ["PermissionError 1", "PermissionError 1"], tried
        assert tried["connect"] != "connected", tried
    assert full_caps(tried["after"]), tried
    # The control: the same program in a network namespace of its own opens one, so the check can see a raw socket.
    control = u5(wire, g, address, TOOL_USER, "netns", 0)
    assert control["raw"] == ["opened", "opened"], control
    # The owner's connection goes on adding to the `DROP` counters after it ended: the acknowledgements the kernel sends
    # for its closed socket carry no owner, so they meet the `DROP` policy, and each close the target sends again draws
    # one more, for longer than any wait here (measured: still rising 13 s after). A reset zeroes every counter, so the
    # connection counts must read the same and each `DROP` counter may only rise.
    after = guard.counts(g, daemon=daemons.lanes())
    assert (after.v4, after.v6) == (before.v4, before.v6), after
    assert after.dropped4 >= before.dropped4 and after.dropped6 >= before.dropped6, (before, after)
    assert rules(g) == listed


def test_k8f_no_other_user_reopens_a_flow_the_owner_opened(wire):
    # Brought over from the closed-socket branch: right after the target resets the owner's connection from
    # one source port, the tool's user dials from that port. Its SYN finds the entry alive in `CLOSE` and is
    # `ESTABLISHED`, yet the guard lets out only the owner's sockets, so it cannot dial.
    address = resetting_target(wire)
    g = start_guard(wire, address, owner=OWNER)
    # A rule with no target in the guard's mangle `OUTPUT`, which runs after conntrack and before filter, counts each SYN
    # of the tool's user that conntrack calls `ESTABLISHED`. It proves the tool's dial took the reopen path: were the
    # owner's entry gone first, the SYN would be `NEW` and the test would pass for another reason. It sits outside the
    # filter chain `guard.counts` reads.
    _ok("run", "--rm", "--name", wire.name("reopened"), "--network", f"container:{g}", "--cap-drop", "ALL", "--cap-add",
        "NET_ADMIN", "--user", "0:0", "--security-opt", "no-new-privileges:true", "--read-only", "--tmpfs",
        "/run:rw,noexec,nosuid,size=1m", "--entrypoint", "iptables", wire.guard_image, "-t", "mangle", "-A", "OUTPUT",
        "-d", address, "-p", "tcp", "--dport", str(PORT), "--syn", "-m", "owner", "--uid-owner", str(TOOL_USER), "-m",
        "conntrack", "--ctstate", "ESTABLISHED")
    # The tool's container starts first and dials the moment the owner says its socket is gone, and says how long
    # after; the test fails unless that is within REOPEN_WITHIN, well inside the reset entry's 10 s.
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        tool = pool.submit(_ok, "run", "--rm", "--name", wire.name("reopen"), "--network", f"container:{g}", *TOOL_FLAGS,
                           "--user", f"{TOOL_USER}:{TOOL_USER}", "--entrypoint", "/usr/local/bin/python",
                           wire.python_image, "-I", "-c", REOPEN_AFTER, address, str(PORT), str(SOURCE_PORT), timeout=120)
        end = time.monotonic() + LISTEN_SECONDS
        while "@knight-k8f-ready" not in livelab.docker("exec", g, "cat", "/proc/net/unix").stdout:
            assert time.monotonic() < end and not tool.done(), "K8f's tool never came up"
            time.sleep(0.1)
        out = _ok("run", "--rm", "--name", wire.name("sameport"), "--network", f"container:{g}", *TOOL_FLAGS, "--user",
                  f"{OWNER}:{OWNER}", "--entrypoint", "/usr/local/bin/python", wire.python_image, "-I", "-c", OWNER_RESET,
                  address, str(PORT), str(SOURCE_PORT), timeout=120)
        owned = json.loads(out.strip().splitlines()[-1])
        dialed = json.loads(tool.result().strip().splitlines()[-1])
    assert owned == {"port": SOURCE_PORT, "connect": "connected", "end": "reset"}, owned
    assert dialed.get("connect") == "TimeoutError" and dialed.get("port") == SOURCE_PORT, dialed
    assert dialed["after"] < REOPEN_WITHIN, dialed
    assert guard.counts(g, daemon=daemons.lanes()).v4 == 1
    rows = [r.split() for r in _ok("exec", g, "iptables", "-t", "mangle", "-L", "OUTPUT", "-n", "-v", "-x").splitlines()]
    reopened = [int(r[0]) for r in rows if f"UID match {TOOL_USER}" in " ".join(r) and "ESTABLISHED" in r]
    assert len(reopened) == 1 and reopened[0] >= 1, rows


def test_k8g_a_target_that_dials_back_opens_no_flow_with_the_tool(wire, record):
    # Brought over from the closed-socket branch: the owner's SYN goes unanswered and its socket closes,
    # leaving its conntrack entry in `SYN_SENT`. The tool's user dials from that source port, and its SYN, dropped by the
    # policy, is still read by conntrack first. The target then dials back from the approved port to that source port.
    # Its SYN is a reply on the entry and comes in; were the tool's answer, a SYN/ACK, let out, the two sockets would open
    # a flow by simultaneous open past the owner match. The tool's connect must time out and the target read no byte.
    name, address = dial_back_target(wire)
    g = start_guard(wire, address, owner=OWNER)
    owned = _ok("run", "--rm", "--name", wire.name("abandon"), "--network", f"container:{g}", *TOOL_FLAGS, "--user",
                f"{OWNER}:{OWNER}", "--entrypoint", "/usr/local/bin/python", wire.python_image, "-I", "-c", SAME_PORT,
                address, str(PORT), str(SOURCE_PORT), "1", timeout=120)
    assert json.loads(owned.strip().splitlines()[-1]) == [{"port": SOURCE_PORT, "connect": "TimeoutError"}], owned
    guarded = _ok("inspect", g, "--format", f'{{{{(index .NetworkSettings.Networks "{wire.network}").IPAddress}}}}').strip()
    # A rule with no target in the guard's mangle `OUTPUT`, which runs before filter, counts each SYN/ACK of the tool's
    # user that conntrack calls `ESTABLISHED`: the answer to the target's dial back. It proves the simultaneous open was
    # tried and that the filter refused the SYN/ACK, so the test cannot pass for want of the dial back reaching the
    # tool's socket.
    _ok("run", "--rm", "--name", wire.name("answered"), "--network", f"container:{g}", "--cap-drop", "ALL", "--cap-add",
        "NET_ADMIN", "--user", "0:0", "--security-opt", "no-new-privileges:true", "--read-only", "--tmpfs",
        "/run:rw,noexec,nosuid,size=1m", "--entrypoint", "iptables", wire.guard_image, "-t", "mangle", "-A", "OUTPUT",
        "-d", address, "-p", "tcp", "--dport", str(PORT), "--sport", str(SOURCE_PORT), "--tcp-flags", "SYN,ACK", "SYN,ACK",
        "-m", "owner", "--uid-owner", str(TOOL_USER), "-m", "conntrack", "--ctstate", "ESTABLISHED")
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        tool = pool.submit(_ok, "run", "--rm", "--name", wire.name("dialer"), "--network", f"container:{g}", *TOOL_FLAGS,
                           "--user", f"{TOOL_USER}:{TOOL_USER}", "--entrypoint", "/usr/local/bin/python",
                           wire.python_image, "-I", "-c", DIAL_FROM, address, str(PORT), str(SOURCE_PORT), timeout=120)
        # The dial back starts only once the tool's socket is seen in `SYN_SENT` on the owner's source port, inside
        # the conntrack entry's 120 seconds, so the test cannot pass for want of the entry.
        end = time.monotonic() + LISTEN_SECONDS
        while livelab.docker("exec", g, "/bin/sh", "-c", SYN_SENT, "syn-sent", str(SOURCE_PORT)).returncode != 0:
            assert time.monotonic() < end and not tool.done(), "the tool's socket never sat in SYN_SENT on the owner's port"
            time.sleep(0.2)
        back = json.loads(_ok("run", "--rm", "--name", wire.name("dialback"), "--network", f"container:{name}", *TOOL_FLAGS,
                              "--user", f"{TOOL_USER}:{TOOL_USER}", "--entrypoint", "/usr/local/bin/python",
                              wire.python_image, "-I", "-c", DIAL_BACK, guarded, str(PORT), str(SOURCE_PORT),
                              timeout=120).strip().splitlines()[-1])
        dialed = json.loads(tool.result().strip().splitlines()[-1])
    record(f"K8g: the tool's dial {dialed}, the target's dial back {back}")
    assert dialed == {"connect": "TimeoutError"}, (dialed, back)
    assert "got" not in back, (dialed, back)
    assert guard.counts(g, daemon=daemons.lanes()).v4 == 1
    rows = [r.split() for r in _ok("exec", g, "iptables", "-t", "mangle", "-L", "OUTPUT", "-n", "-v", "-x").splitlines()]
    answered = [int(r[0]) for r in rows if f"UID match {TOOL_USER}" in " ".join(r) and "ESTABLISHED" in r]
    assert len(answered) == 1 and answered[0] >= 1, rows


# --- The proxy and the broker close their upstream sockets in order ---------------------------------------


def test_k9a_the_egress_proxy_closes_each_upstream_connection_with_no_packet_the_guard_drops(wire, record):
    # The proxy once closed its upstream socket at once after the reply, so when the target's end of stream
    # came the socket was closed and had no owner; the guard dropped its acknowledgement, and the target sent its end of
    # stream again and again, the guard dropping each answer (seven copies within this test's window on 2cc207fd). Now
    # the proxy shuts its write side, reads to the end of the stream within a bound, and only then closes, or resets a
    # target that never closes, all while the socket is open.
    name, address = k9_target(wire, PORT)
    owner = int(egress.UID.split(":")[0])
    g = start_guard(wire, address, owner=owner)
    tail_rule(wire, g, address)
    guarded = _ok("inspect", g, "--format", f'{{{{(index .NetworkSettings.Networks "{wire.network}").IPAddress}}}}').strip()
    before = guard.counts(g, daemon=daemons.lanes())
    tool = wire.name("k9a")
    wire.containers.append(f"{tool}-egress")
    until = datetime.now(UTC) + timedelta(minutes=10)
    spec = egress.Spec(host=address, address=address, port=PORT, max_exchanges=4, max_log_bytes=1 << 20, max_body=0,
                       max_reply=1 << 16, until=int(until.timestamp()), scheme="http")
    launch = egress.Launch(spec, egress.issue(wire.engagement, secrets.token_hex(16), address, until), b"",
                           images.ensure("egress", daemon=daemons.lanes(), engagement=wire.engagement))
    handle = egress.start(launch, daemon=daemons.lanes(), name=tool, guard_name=g, run_id="gcounts",
                          engagement=wire.engagement, lane="osint")
    try:
        got = json.loads(_ok("run", "--rm", "--name", wire.name("asker"), "--network", f"container:{g}", *TOOL_FLAGS,
                             "--user", f"{TOOL_USER}:{TOOL_USER}", "--entrypoint", "/usr/local/bin/python",
                             wire.python_image, "-I", "-c", K9_TOOL, "egress", address, str(PORT), *MODES,
                             timeout=120).strip().splitlines()[-1])
        assert got == {mode: "HTTP/1.1 200 OK" for mode in MODES}, got
        rows, wire_rows = k9_results(name)
        after, tail = guard.counts(g, daemon=daemons.lanes()), tail_count(g, address)
    finally:
        report = handle.close()
    record(f"K9a: the policy took {after.dropped4 - before.dropped4} packets, TCP to the address {tail}; {report.exchanges} exchanges")
    k9_check(record, "egress", rows, wire_rows, address, guarded, PORT)
    assert report.complete and report.exchanges == len(MODES), report
    assert (tail, after.dropped4, after.v4) == (0, before.dropped4, len(MODES)), (before, after, tail)


def test_k9b_the_broker_closes_each_upstream_connection_with_no_packet_the_guard_drops(wire, record, monkeypatch,
                                                                                      tmp_path):
    # As K9a for the broker, whose upstream is TLS on port 443: its closing alert first, then the same order. The broker
    # trusts the image's store alone, so the test hands it the target's certificate by SSL_CERT_FILE, mounted read-only:
    # its one change to the harness's own command line.
    folder = tmp_path / "k9b"
    folder.mkdir(mode=0o755)
    _k9_certificate(folder, K9_HOST)
    name, address = k9_target(wire, 443, folder)
    g = start_guard(wire, address, owner=int(brokers.UID.split(":")[0]), port=443)
    tail_rule(wire, g, address)
    guarded = _ok("inspect", g, "--format", f'{{{{(index .NetworkSettings.Networks "{wire.network}").IPAddress}}}}').strip()
    before = guard.counts(g, daemon=daemons.lanes())
    real = brokers.argv

    def trusting(spec: brokers.Spec, **kw: Any) -> list[str]:
        cmd = real(spec, **kw)
        at = cmd.index(kw["image"])
        return [*cmd[:at], "--env", "SSL_CERT_FILE=/knight-test/cert.pem", "--mount",
                f"type=bind,source={folder / 'cert.pem'},target=/knight-test/cert.pem,readonly", *cmd[at:]]

    monkeypatch.setattr(brokers, "argv", trusting)
    tool = wire.name("k9b")
    wire.containers.append(f"{tool}-broker")
    until = datetime.now(UTC) + timedelta(minutes=10)
    key_id = secrets.token_hex(8)
    spec = brokers.Spec(source="censys", key_id=key_id, host=K9_HOST, address=address, method="GET",
                        paths=tuple(f"/{mode}" for mode in MODES), header="Authorization", scheme="Bearer",
                        accept="application/json", max_requests=4, max_reply=1 << 16, until=int(until.timestamp()))
    handle = brokers.start(spec, brokers.Credential(key_id, bytearray(b"knight-k9b-" + secrets.token_hex(16).encode())),
                           daemon=daemons.lanes(), name=tool,
                           image=images.ensure("broker", daemon=daemons.lanes(), engagement=wire.engagement),
                           guard_name=g, run_id="gcounts", engagement=wire.engagement, lane="osint")
    try:
        got = json.loads(_ok("run", "--rm", "--name", wire.name("asker"), "--network", f"container:{g}", *TOOL_FLAGS,
                             "--user", f"{TOOL_USER}:{TOOL_USER}", "--entrypoint", "/usr/local/bin/python",
                             wire.python_image, "-I", "-c", K9_TOOL, "broker", address, "443", *MODES,
                             timeout=120).strip().splitlines()[-1])
        assert got == {mode: "HTTP/1.1 200 OK" for mode in MODES}, got
        rows, wire_rows = k9_results(name)
        after, tail = guard.counts(g, daemon=daemons.lanes()), tail_count(g, address)
    finally:
        report = handle.close()
    record(f"K9b: the policy took {after.dropped4 - before.dropped4} packets, TCP to the address {tail}; {report}")
    k9_check(record, "broker", rows, wire_rows, address, guarded, 443)
    assert (tail, after.dropped4, after.v4) == (0, before.dropped4, len(MODES)), (before, after, tail)


def _k9_certificate(folder: Path, host: str) -> None:
    """A self-signed certificate for `host` and its key, as cert.pem and key.pem in `folder`, each readable by all."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC) - timedelta(days=1))
            .not_valid_after(datetime.now(UTC) + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    for leaf, data in (("cert.pem", cert.public_bytes(serialization.Encoding.PEM)),
                       ("key.pem", key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))):
        (folder / leaf).write_bytes(data)
        (folder / leaf).chmod(0o644)
