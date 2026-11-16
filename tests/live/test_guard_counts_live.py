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

Docker's default seccomp profile refuses unshare, and the browser lane's profile that allows it is not in this tree,
so the K8b and K8d processes run with seccomp off (`seccomp=unconfined`): an attacker with every system call, more
than the browser lane allows. Their user is 65534 with no capability and no new privileges, as a tool's.

Whether a call's target answered is one fact on the call's record, which its lane's own check will set; these tests
read only the guard's own counters and the target's own SYN counter.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import shutil
import time
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import Any

import pytest

import livelab
# The debut tools in each live lab test's home.
from livelab import lab_tools  # noqa: F401
from knight import daemons, guard, images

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


def start_guard(w: Wire, address: str, owner: int | None = None) -> str:
    """A real guard on the test's network, open to PORT on `address`, to `owner`'s sockets alone when given."""
    name = f"knight-test-gcounts-guard-{w.suffix}"
    w.guards.append(name)
    guard.start(address, w.network, name, "gcounts", w.engagement, port=PORT, image=w.guard_image, owner=owner,
                daemon=daemons.lanes())
    return name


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
