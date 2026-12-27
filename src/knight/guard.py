"""The egress guard: one firewall per container, open to one address.

Before a tool starts, the harness starts a guard container on the right
network and gives it the address the gate approved, and the one TCP port
the call may reach there when it has one: for a one-port profile (catalog
`single_port`) the port its typed input names, and for an osint source
443, the only port Knight's fetcher dials. The guard sets its firewall to
drop everything except loopback and that address, or that address and
port, writes its ready file, and waits. The harness learns the guard is
ready from the exit code of `guard.sh ready`, which it runs in the guard
with docker exec, and reads no guard output at all; the guard starts with
`--log-driver none`, so Docker keeps no log of it either. The tool then runs inside the guard's network namespace
(`--network container:<guard>`) with no capabilities, so it cannot change
the rules, and every packet it sends to any other address is dropped.

Every packet the tool sends therefore leaves from the guard's own address on
the call's network, its source address. Once the guard is up, and before
the call commits, container.Docker.run asks the daemon, never the guard, for
that address (source_address): one docker inspect bounded in time by what
the call's budget before its commit leaves, whose answer is read whole, its
length checked after the read, and kept only as an address ipaddress reads,
in the family of the address the guard opened. The commit records it (commit.entry_data), so the Joust can
match a sensor's alert to the step that sent it. An address the daemon does
not give is recorded as null with one of a few fixed reasons, and the call
goes on; nothing the daemon said reaches the record.

A name lookup gets a guard of its own, a resolve guard (`resolve=True`):
it opens only Docker's embedded resolver at 127.0.0.11, and only on an
internal network, which the guard checks with the daemon before it starts.
There Docker answers the lab's names itself and forwards nothing from the
host; on a network with outside access it would forward a name it cannot
answer from the daemon's own namespace, past every rule the guard sets. The
lookup's container runs inside that guard as a tool runs inside its own.

A guard is named for its container, `<name>-guard`, and a call's containers
are named for the call: knight-<call id>-<attempt> for the tool and
knight-<call id>-<attempt>-resolve for a name lookup, the call id being the
one run.execute mints for each attempt. A guard started for a call carries
the same `knight.call`, `knight.attempt` and `knight.deadline` labels as its
container (call_labels), beside the run, engagement, lane and role labels,
so every container of one call, guards included, is found by that call's id.

A guard started for a call is also told when to give up (`until`, passed
to guard.sh as `--until` and the epoch second): 120 seconds after the
call's hard deadline for a tool's guard, never past the window end, and for
a name lookup's guard 120 seconds after the latest its lookup can end. From
ready until then the script reads the clock every five seconds; at that
time it drops all traffic, as on a halt, and exits, and `--rm` removes it.
A tool left running in its namespace by a harness that died, or by a kill
its daemon did not confirm, so has no path out from that time on, whether
or not anything removes it. That drop is the safety argument for releasing
such a call's slot five minutes after its hard deadline while the in-image
wrapper that would kill the tool itself is not built (the release stays
off, `DEADLINE_RELEASE` in src/knight/reconcile.py, until the live guard
test in tests/test_guard.py passes on the lab job; see docs/engineering/known-gaps.md). The
deadline is read against the wall clock each time, so a sleep of the host
does not stretch it, as it would one long relative sleep. A guard started
for no call waits for good as before; an osint fetcher's guard is started
for its call, and carries the call's deadline.

Every docker command of a guard's start, the readiness loop included, waits
for the smaller of its own limit and what is left of the call's budget
before its commit, when the caller passes that budget's `step`
(commit.Deadline). A budget that runs out while the guard comes up removes
the guard before the error goes on.

On a halt the harness tells every guard of the engagement, on every daemon
the halt sweeps (audit.py) but knight-re, where no guard runs, to drop all
traffic before it kills the containers, so packets stop even before the tool
process dies. The drops run side by side for at most DROP_SECONDS on a
daemon, and the kill follows whatever is left, so it starts within a fixed
time of the halt however many guards there are.

Every function that runs docker takes the daemon it works on (daemons.py),
so a guard starts, stops and drops on the daemon its tool runs on.

Since 3.7a PR2 knight-egress carries IPv6 beside IPv4 where the daemon gives
it: ensure_egress_network creates it with --ipv6 and no IPv6 subnet, so
Docker picks a unique local address (ULA) /64, and makes again with --ipv6
one made IPv4 only before 3.7a PR2 that no container uses. A daemon that
refuses --ipv6 in its own words for a network it will not give IPv6
(daemons.IPV6_REFUSED: no IPv6 pool, IPv6 not supported or off) gets the
network IPv4 only with the label FALLBACK_LABEL, and the IPv4 calls run on
it as before. Any other failed create leaves the network missing and
raises, so the next call asks for --ipv6 again; Docker Desktop's words in
its IPv4 only mode were never captured, so whether they fall back is not
known (docs/engineering/known-gaps.md). A network with that label is never removed or
replaced, so the screen of a call and its guard meet the same network and
subnet, and no call removes and creates it again. An operator whose daemon
later gives IPv6 removes the network while no run uses it, and the next call
creates it with both families. Knight reads the families a call may use from
the network's subnets (container.Backend.egress_subnets), never from how it
asked for them, so a network left IPv4 only gives no IPv6 call a path.

Every address guard counts the connections it lets out, with a
connmark-once pair right before each accept and a reopen rule beside it for
a TCP connection opened again on the 5-tuple of one whose conntrack entry is
still alive (sandbox/guard/guard.sh), and `guard.sh counts` prints one line of those
counters. counts reads that line with one
bounded docker exec into a Counts of whole numbers, and raises GuardError on
a failed exec or a line it cannot read whole, so a count it could not read is
never taken for 0. A browser map's relay call reads it before its guard's
drop (container's relay counts), and the run record holds it to the
relay's own count of the connections it dialled (run.relay_facts,
guard_disagrees). A plain browse's call reads it too, before
the guard's removal (container.counts_browse), and its run record and call
entry set it beside the number of requests the browser's own record holds
(run.browse_guard_facts); the reconcile that compares the counts
with what every other call recorded is not built. The counters say only
how many connections the guard let out and how many packets its `DROP` policy
took; whether a call's target answered is one fact on the call's record,
which its lane's own check will set, and nothing here sets it.
"""

from __future__ import annotations

import ipaddress
import json
import re
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from knight import daemons, images, observe, parse

LAB_NETWORK = "knight-lab"
EGRESS_NETWORK = "knight-egress"
# The label on a knight-egress made IPv4 only because the daemon refused --ipv6; ensure_egress_network keeps any network
# that carries the key, whatever its value.
FALLBACK_LABEL = ("knight.egress", "ipv4-only")
READY_SECONDS = 15
# How long one `guard.sh ready` probe may take inside a starting guard; the docker inspect beside it takes READY_SECONDS.
READY_PROBE_SECONDS = 5
# How long one docker command of a guard's start or removal may take on the daemon, unless _docker is given another
# limit: the docker run, the network check before a resolve guard, the egress network's inspect and create, and the
# `rm -f`. The readiness checks take READY_PROBE_SECONDS and READY_SECONDS.
START_SECONDS = 60
# Docker's resolver inside every container on a user-defined network, and the port a lookup asks it on.
EMBEDDED_RESOLVER = "127.0.0.11"
DNS_PORT = 53
# The largest user id iptables' owner match takes; guard.sh refuses any above it.
MAX_OWNER = 4294967294
# How long the docker inspect that reads a guard's own address may take, and the longest answer Knight keeps from it:
# the answer is read whole and a longer one is refused after the read.
SOURCE_SECONDS = 5
MAX_SOURCE_ANSWER = 65536
# The start of every reason source_address gives for an address it could not read; each reason is fixed words.
SOURCE_UNREAD = "the guard's own address could not be read"
# How long a halt's guard drops may take on one daemon before its kill goes ahead, and how many run at once.
DROP_SECONDS = 5.0
DROP_WORKERS = 16
# How long one `guard.sh counts` may take inside a running guard, and the start of every reason counts gives for a
# count it could not read. The line is `counts v4=<n> v6=<n> dropped4=<n> dropped6=<n> cb4=<n> cb6=<n>` and a newline,
# each <n> a whole number in ASCII digits with no leading zero and at most 20 digits, which holds every 64-bit counter.
# cb4 and cb6 are the callback leg's counts, read apart from the target leg. Its longest form is COUNTS_MAX characters;
# a longer answer is refused after the read, before it is parsed.
COUNTS_SECONDS = 5
COUNTS_UNREAD = "cannot read the connection counts of egress guard"
_WHOLE = "(0|[1-9][0-9]{0,19})"
COUNTS_LINE = re.compile(f"counts v4={_WHOLE} v6={_WHOLE} dropped4={_WHOLE} dropped6={_WHOLE} cb4={_WHOLE} cb6={_WHOLE}\n")
COUNTS_MAX = len("counts v4= v6= dropped4= dropped6= cb4= cb6=\n") + 6 * 20
# A name Docker gives a container: docker exec reads a word that starts with a dash as one of its own options.
CONTAINER_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*")


class GuardError(Exception):
    """The guard image could not be built, a guard did not come up, or a guard may not have been removed."""


def left_of(exc: BaseException) -> str | None:
    """The sentence start put on the exception that left it (`guard_left`), naming a guard that failed to start and may
    still stand, its removal not confirmed, or None. Its own name,
    since a RouteError's `left` is a yes or no. Any exception may carry it: a GuardError, the call's budget running out
    (commit.BudgetSpent), a daemon's error or an interrupt."""
    said = getattr(exc, "guard_left", None)
    return said if isinstance(said, str) and said else None


def words_with_left(exc: BaseException) -> str:
    """The refusal's words for an exception a guard's start raised: its own, and the guard left standing, when one is."""
    left = left_of(exc)
    return f"{exc}; {left}" if left else str(exc)


def image_tag(root: Path | None = None) -> str:
    """Tagged by the hash of its folder, so a changed guard is always rebuilt (images.py)."""
    return images.tag("guard", root)


def ensure_image(*, daemon: daemons.Daemon, engagement: str | None = None, bound: str | None = None) -> str:
    """The guard's image tag; `bound` is as for images.ready, and a moved folder raises images.SourceMoved itself."""
    try:
        return images.ensure("guard", daemon=daemon, engagement=engagement, bound=bound)
    except (images.SourceMoved, images.BuildCut):
        # A moved folder and a build the window cut keep their own classes.
        raise
    except images.ImageError as exc:
        raise GuardError(f"cannot build the egress guard: {exc}") from exc


def ensure_egress_network(*, daemon: daemons.Daemon) -> None:
    """Make knight-egress exist on `daemon`, carrying IPv6 beside IPv4 when the daemon gives it.

    A missing network is created with --ipv6 and no IPv6 subnet, so Docker picks a unique local address (ULA) /64; when
    the daemon refuses that in its own words for a network it will not give IPv6 (daemons.IPV6_REFUSED), it is created
    IPv4 only with FALLBACK_LABEL (see the module docstring). Any other failed --ipv6 create is read once more, since
    another run may have made the network meanwhile, and kept when it now exists; when it is still missing it raises a
    GuardError in the daemon's words, and the next call asks for --ipv6 again. A network that carries IPv4 only, has no
    container on it and no FALLBACK_LABEL is removed and read once more before it is created again; one in use, one
    with the label, or one whose inspect Knight cannot read, is left as it is. An IPv4 only create that fails after the
    daemon's refusal of IPv6 leaves the network missing for the caller to meet: a guard's docker run fails there, and
    container.Docker.egress_subnets refuses.
    """
    env = daemon.env()
    found = _egress_found(daemon, env)
    if found == "replace":
        # Refused when a container joined the network meanwhile, which keeps it IPv4 only, or when another run removed
        # it first; the read that follows says which.
        _docker(daemon.argv("network", "rm", EGRESS_NETWORK), env, f"cannot make {EGRESS_NETWORK!r} again with IPv6", "docker network rm")
        found = _egress_found(daemon, env)
    if found != "missing":
        return
    what = f"cannot create {EGRESS_NETWORK!r}"
    proc = _docker(daemon.argv("network", "create", "--ipv6", EGRESS_NETWORK), env, what, "docker network create")
    if proc.returncode == 0:
        return
    said = (proc.stderr or "").strip() or (proc.stdout or "").strip()
    if any(daemons.IPV6_REFUSED.search(line) for line in said.splitlines()):
        _docker(daemon.argv("network", "create", "--label", "=".join(FALLBACK_LABEL), EGRESS_NETWORK), env, what, "docker network create")
        return
    # Refused because another run made the network first, it is that run's; anything else is no reason to give up IPv6.
    if _egress_found(daemon, env) != "missing":
        return
    raise GuardError(f"{what}: {parse.clean(said) or f'docker network create exited with {proc.returncode}'}")


def egress_fallback(*, daemon: daemons.Daemon) -> bool:
    """Whether knight-egress on `daemon` carries FALLBACK_LABEL's key, whatever its value, as ensure_egress_network keeps
    it. Labels Knight cannot read count as none; a network the daemon will not show raises GuardError."""
    proc = _docker(daemon.argv("network", "inspect", EGRESS_NETWORK, "--format", "{{json .}}"), daemon.env(), f"cannot read the labels of {EGRESS_NETWORK!r}", "docker network inspect")
    if proc.returncode != 0:
        said = (proc.stderr or "").strip() or (proc.stdout or "").strip()
        raise GuardError(f"cannot read the labels of {EGRESS_NETWORK!r}: {parse.clean(said) or f'docker network inspect exited with {proc.returncode}'}")
    try:
        shown = json.loads(proc.stdout)
    except ValueError:
        return False
    labels = shown.get("Labels") if isinstance(shown, dict) else None
    return isinstance(labels, dict) and FALLBACK_LABEL[0] in labels


def _egress_found(daemon: daemons.Daemon, env: dict[str, str]) -> str:
    """What the daemon shows of knight-egress: `missing`, `replace` for a network that says it carries no IPv6, has no
    container on it and no FALLBACK_LABEL, or `keep` for any other, one Knight cannot read included."""
    proc = _docker(daemon.argv("network", "inspect", EGRESS_NETWORK, "--format", "{{json .}}"), env, f"cannot tell whether {EGRESS_NETWORK!r} exists", "docker network inspect")
    if proc.returncode != 0:
        return "missing"
    try:
        shown = json.loads(proc.stdout)
    except ValueError:
        return "keep"
    if not isinstance(shown, dict):
        return "keep"
    ipam, enabled, attached, labels = shown.get("IPAM"), shown.get("EnableIPv6"), shown.get("Containers"), shown.get("Labels")
    config = ipam.get("Config") if isinstance(ipam, dict) else None
    if type(enabled) is not bool or not isinstance(config, list | None) or not isinstance(attached, dict | None) or not isinstance(labels, dict | None):
        return "keep"
    if enabled or attached or FALLBACK_LABEL[0] in (labels or {}) or any(_ipv6_subnet(entry) for entry in config or []):
        return "keep"
    return "replace"


def _ipv6_subnet(entry: object) -> bool:
    if not isinstance(entry, dict) or not isinstance(entry.get("Subnet"), str):
        return False
    try:
        return ipaddress.ip_network(entry["Subnet"], strict=False).version == 6
    except ValueError:
        return False


def call_labels(call_id: str | None, attempt: int | None, deadline: datetime | None) -> list[str]:
    """The docker labels that name a container's call: knight.call, knight.attempt and knight.deadline, or none.

    A container started for a call carries all three, the deadline in UTC to the second and empty while the call has
    none; one started for no call carries none of them. The tool, the name lookup and both their guards get the same
    three, and so do an osint fetcher and its guard, so a sweep by call finds every container of one call.
    """
    if call_id is None:
        return []
    until = deadline.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if deadline is not None else ""
    return ["--label", f"knight.call={call_id}", "--label", f"knight.attempt={attempt}", "--label", f"knight.deadline={until}"]


# Two forms one_literal names once ipaddress has refused a text: dotted parts as the C library
# reads them and Python does not (decimal, octal or hexadecimal, any count of them, empty ones too), and a name as a
# resolver would take it. Both are ASCII only, as [0-9] and [A-Za-z] are.
_C_LIBRARY_QUAD = re.compile(r"(?:[0-9]+|0[xX][0-9a-fA-F]*|)(?:\.(?:[0-9]+|0[xX][0-9a-fA-F]*|))*")
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]*[A-Za-z0-9_])?"
_NAME = re.compile(rf"(?=.*[A-Za-z]){_LABEL}(?:\.{_LABEL})*\.?")
_LITERAL = "the guard opens one address literal"
# The IPv6 prefixes whose addresses carry another host's IPv4 address, which a translator on the path reaches: the
# gate's translated_ranges (policy/gate.rego), NAT64 64:ff9b::/96 and 64:ff9b:1::/48, 6to4 2002::/16, Teredo
# 2001::/32 and IPv4-compatible ::/96. As in the gate's translated(), ::/127 is left out of the last: :: is the
# unspecified address, refused on its own, and ::1 is loopback, which passes.
_CARRIES = tuple(ipaddress.ip_network(n) for n in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::/96"))
_CARRIES_NOT = ipaddress.ip_network("::/127")
# SIIT's IPv4-translated form (RFC 2765 section 2.1), which the gate's list leaves out and ipaddress's ipv4_mapped does
# not read: a translator takes ::ffff:0:a.b.c.d to the IPv4 host a.b.c.d. Other
# forms that carry an IPv4 address, an ISATAP interface identifier or a network-specific NAT64 prefix (RFC 6052), are
# not refused here; docs/engineering/known-gaps.md says so.
_TRANSLATED_V4 = ipaddress.ip_network("::ffff:0:0:0/96")
# The IPv4 side of 6to4, the relay anycast block the gate never connects to (policy/gate.rego): a rule open to an
# address in it lets protocol 41 out to a relay, which takes it on to an IPv6 host the rule does not name.
_RELAY_ANYCAST = ipaddress.ip_network("192.88.99.0/24")


def one_literal(address: object) -> str:
    """The canonical text of `address` when it is exactly one address literal the guard may open; a GuardError by name otherwise.

    The guard opens one host. So `address` must be a str, taken as it is with nothing stripped,
    that ipaddress reads as one IPv4 or IPv6 address. Each other form is refused with its own reason, before any
    docker command: a whole number or packed bytes, which ipaddress would also read; an empty value; a zone id, which
    names an interface of the host and means nothing in the guard's own namespace, judged before the text checks that
    follow so a zone holding '-', ',', a space or '/' is named as a zone; a prefix or mask, /32 and /128 included; a
    comma or space list; a range; a dotted form the C library reads and Python does not; a malformed IPv6 address; a
    name, which the guard never resolves; any other character outside a literal; an IPv4-mapped address
    (::ffff:0:0/96) in any spelling, which the gate reads as IPv4 and the kernel sends as IPv4, while an ip6tables rule
    would name it as IPv6; an IPv6 address in one of the translated ranges the gate names (NAT64, 6to4, Teredo or
    IPv4-compatible, _CARRIES), which a translator on the path would take to the IPv4 host it carries, as the gate's own
    translated rule says, and one in SIIT's IPv4-translated form (::ffff:0:0:0/96, _TRANSLATED_V4) for the same reason; a 6to4 relay anycast address (192.88.99.0/24, _RELAY_ANYCAST), whose traffic goes through a relay to an
    IPv6 host the rule does not name; the unspecified addresses 0.0.0.0 and ::; a multicast address (224.0.0.0/4,
    ff00::/8); and the limited broadcast address 255.255.255.255. Each of the last two is one literal that reaches many
    hosts. Last, an IPv6 address written with a dotted IPv4 tail, a spelling the guard takes only in hex, is told to
    write it in hex only when it is none of those forms, so its hex form would pass; a dotted spelling of a mapped, a
    carried, the unspecified or a multicast address gets that form's own reason. Loopback passes, Docker's resolver
    127.0.0.11 among it, though ::1 written as ::0.0.0.1 is told to write it in hex. The text returned is ipaddress's
    one spelling, the only one guard.sh accepts.
    """
    if type(address) is not str:
        if isinstance(address, int):
            raise GuardError(f"{_LITERAL} written as text, and {address!r} is a whole number")
        if isinstance(address, (bytes, bytearray)):
            raise GuardError(f"{_LITERAL} written as text, and {address!r} is packed bytes")
        raise GuardError(f"{_LITERAL} written as text, and {address!r} is a {type(address).__name__}")
    if address == "":
        raise GuardError(f"{_LITERAL}, and its address is empty")
    # First of the text checks, so a zone holding a '-', a ',', a space or a '/' is named as the zone it is.
    if "%" in address:
        raise GuardError(f"{_LITERAL}, and {address!r} carries a zone id, which names an interface of the host and means nothing in the guard's own namespace")
    if "/" in address:
        raise GuardError(f"{_LITERAL}, and {address!r} carries a prefix or mask, which names a network; /32 and /128 are refused too")
    if "," in address:
        raise GuardError(f"{_LITERAL}, and {address!r} is a comma list")
    if len(address.split()) > 1:
        raise GuardError(f"{_LITERAL}, and {address!r} is a list separated by spaces")
    low, dash, high = address.partition("-")
    if dash and high and _parses(low):
        raise GuardError(f"{_LITERAL}, and {address!r} is a range")
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        if _C_LIBRARY_QUAD.fullmatch(address):
            raise GuardError(f"{_LITERAL}, and {address!r} is not a dotted quad of four decimal parts from 0 to 255 written without a leading zero") from None
        if ":" in address and not address.strip("0123456789abcdefABCDEF:."):
            raise GuardError(f"{_LITERAL}, and {address!r} is not an IPv6 address of at most eight groups of one to four hexadecimal digits with at most one ::") from None
        if _NAME.fullmatch(address):
            raise GuardError(f"{_LITERAL}, and {address!r} is a name, which the guard never resolves") from None
        raise GuardError(f"{_LITERAL}, and {address!r} holds a character outside an address literal") from None
    if getattr(parsed, "ipv4_mapped", None) is not None:
        raise GuardError(f"{_LITERAL}, and {address!r} is an IPv4 address inside an IPv6 one")
    if parsed.version == 6 and any(parsed in net for net in _CARRIES) and parsed not in _CARRIES_NOT:
        raise GuardError(f"{_LITERAL}, and {address!r} is an IPv6 address that carries another host's IPv4 address (NAT64, 6to4, Teredo or IPv4-compatible)")
    if parsed.version == 6 and parsed in _TRANSLATED_V4:
        raise GuardError(f"{_LITERAL}, and {address!r} is an IPv6 address that carries another host's IPv4 address (SIIT's IPv4-translated form, ::ffff:0:0:0/96)")
    if parsed in _RELAY_ANYCAST:
        raise GuardError(f"{_LITERAL}, and {address!r} is a 6to4 relay anycast address (192.88.99.0/24), whose traffic goes through a relay to an IPv6 host the rule does not name")
    if parsed.is_unspecified:
        raise GuardError(f"{_LITERAL}, and {address!r} is the unspecified address, which stands for every address")
    if parsed.is_multicast:
        raise GuardError(f"{_LITERAL} to one host, and {address!r} is a multicast address, which reaches many")
    if parsed == ipaddress.IPv4Address("255.255.255.255"):
        raise GuardError(f"{_LITERAL} to one host, and {address!r} is the limited broadcast address, which reaches every host on the link")
    # After every named form, so a dotted spelling of one gets that form's reason, and only a spelling whose hex form
    # would pass is told to write it in hex.
    if ":" in address and "." in address:
        raise GuardError(f"{_LITERAL}, and {address!r} is written with a dotted IPv4 tail; write it in hex")
    return str(parsed)


def _parses(text: str) -> bool:
    """Whether ipaddress reads `text` as one address."""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def start(
    address: str,
    network: str,
    name: str,
    run_id: str,
    engagement: str,
    lane: str = "",
    port: int | None = None,
    image: str | None = None,
    network_ready: bool = False,
    *,
    daemon: daemons.Daemon,
    resolve: bool = False,
    call_id: str | None = None,
    attempt: int | None = None,
    deadline: datetime | None = None,
    until: datetime | None = None,
    step: Callable[[float], float] | None = None,
    owner: int | None = None,
    callback: str | None = None,
    callback_port: int | None = None,
    oast: bool = False,
) -> str:
    """Start a guard open only to `address`, and only to TCP `port` there when one is given; return its name once its firewall is in place.

    `image` is the guard image the caller already made ready, and `network_ready` says the caller already made
    the egress network exist. Without them start does both itself. `daemon` is the daemon the guard's tool will
    run on. With `resolve`, the guard is a name lookup's: `address` must be Docker's resolver, EMBEDDED_RESOLVER,
    with no port, and `network` an internal one, which the daemon is asked before the guard starts. `call_id`,
    `attempt` and `deadline` label the guard with the call it guards (call_labels); container.check_isolation has
    checked their shape. With `until` the guard drops all traffic and exits at that time (guard.sh --until), and
    `step`, given a docker command's own limit, returns how long it may wait, raising once the call's budget is spent.
    With `owner`, a user id, only that user's sockets may open a connection to `address` (guard.sh --owner): the
    guard of a brokered call, whose tool shares the namespace with the broker that alone dials out. It needs `port`.

    `address` is exactly one address literal (one_literal), checked before any docker command, and only its canonical
    text reaches the guard: anything else, a range, a list, a name or a multicast address among them, is a GuardError
    that names its form. With `callback`, the guard opens one second address, Knight's out-of-band application security
    testing (OAST) listener, on TCP `callback_port` alone (guard.sh --callback): the OAST leg. `callback` is held to
    the same one_literal rule as `address`, in the same family, and `oast` must be set, which the caller sets only for
    a call whose profile the catalog lists under oast; a callback on a call that is not one is a GuardError. It is its
    own named argument, checked by the same rule; it is never a list in `address`.
    """
    limit = step or _own
    address = one_literal(address)
    if resolve:
        if port is not None:
            raise GuardError("a resolve guard opens Docker's resolver alone and takes no port")
        if address != EMBEDDED_RESOLVER:
            raise GuardError(f"a resolve guard opens only Docker's resolver {EMBEDDED_RESOLVER!r}, not {address!r}")
    elif port is not None and (type(port) is not int or not 1 <= port <= 65535):
        raise GuardError(f"egress port {port!r} is not a whole number from 1 to 65535")
    if owner is not None:
        if resolve:
            raise GuardError("a resolve guard takes no owner")
        if port is None:
            raise GuardError("a guard lets one user alone out only to one port; an owner needs the port")
        # User 0 is root, which a tool in the namespace may run as, so it is never the one user let out (guard.sh).
        if type(owner) is not int or not 1 <= owner <= MAX_OWNER:
            raise GuardError(f"guard owner {owner!r} is not a whole number from 1 to {MAX_OWNER}")
    if callback is not None:
        # Knight's listener is a second guard address only for a call the catalog lists under oast; the caller, which
        # reads the catalog, sets oast. The reason is fixed words, naming no target or operator.
        if not oast:
            raise GuardError("a callback opens Knight's out-of-band listener only for a call whose profile the catalog lists under oast")
        if resolve:
            raise GuardError("a resolve guard opens Docker's resolver alone and takes no callback")
        callback = one_literal(callback)
        if type(callback_port) is not int or not 1 <= callback_port <= 65535:
            raise GuardError(f"callback port {callback_port!r} is not a whole number from 1 to 65535")
        if ipaddress.ip_address(callback).version != ipaddress.ip_address(address).version:
            raise GuardError("a guard opens its callback address in the family of its target")
    elif callback_port is not None:
        raise GuardError("a callback port is opened only with the callback address it opens")
    env = daemon.env()
    tag = image or ensure_image(daemon=daemon)
    if network == EGRESS_NETWORK and not network_ready:
        ensure_egress_network(daemon=daemon)
    if resolve:
        _internal(network, daemon=daemon, seconds=limit(START_SECONDS))
    argv = daemon.argv(
        "run", "-d", "--rm", "--log-driver", "none", "--name", name,
        "--label", f"knight.run={run_id}",
        "--label", f"knight.engagement={engagement}",
        "--label", "knight.role=guard",
        "--label", f"knight.lane={lane}",
        *call_labels(call_id, attempt, deadline),
        "--network", network,
        "--cap-drop", "ALL", "--cap-add", "NET_ADMIN", "--cap-add", "NET_RAW",
        "--security-opt", "no-new-privileges:true",
        "--read-only", "--tmpfs", "/run:rw,noexec,nosuid,size=1m",
        "--memory", "32m", "--pids-limit", "16",
        tag, *(["resolve"] if resolve else []), address, *([str(port)] if port is not None else []),
        *(["--owner", str(owner)] if owner is not None else []),
        *(["--callback", callback, "--callback-port", str(callback_port)] if callback is not None else []),
        *(["--until", str(int(until.timestamp()))] if until is not None else []),
    )
    seconds = limit(START_SECONDS)
    try:
        # A call bound to this thread (observe.bind, knightd's pump) is named with its guard start in flight.
        with observe.in_flight("guard start"):
            proc = _docker(argv, env, "egress guard did not start", "docker run", seconds)
            if proc.returncode != 0:
                raise GuardError(f"egress guard did not start: {proc.stderr.strip()}")
            _ready(name, daemon=daemon, env=env, limit=limit)
    except BaseException as exc:
        # A guard whose docker run timed out or failed may still have been created and started by the daemon, and
        # one that never said ready, or whose call's budget ran out while it came up, may still run: each stands open
        # to its address with no tool behind it. An interrupt, a stop signal or a closed terminal while it comes up is
        # caught too, so it is removed on the way out as cli.py says. A removal not confirmed is named on
        # the exception that goes out (`guard_left`).
        try:
            stop(name, daemon=daemon)
        except (GuardError, daemons.DaemonError) as unremoved:
            # On whatever goes out, a budget run out or an interrupt as much as a GuardError.
            exc.guard_left = f"the guard {name} did not start and may still stand: {unremoved}"  # type: ignore[attr-defined]
        raise
    return name


def _own(seconds: float) -> float:
    """A docker command's own limit, for a guard started with no call budget to take it from."""
    return seconds


def _ready(name: str, *, daemon: daemons.Daemon, env: dict[str, str], limit: Callable[[float], float] = _own) -> None:
    """Wait until `guard.sh ready` exits 0 in the guard; a GuardError when it exits first, never gets there, or its daemon stops answering.

    Only exit codes are read: the probe's, and the docker inspect that tells a guard still starting from one that is
    gone. No guard output is read, so no guard needs a container log. Each docker command here is bounded too:
    READY_SECONDS bounds only the loop between them, and the call has its claim and its start by now, so a daemon
    that hangs on one must end the call with a record, not hold it. `limit` cuts the loop and each command to what is
    left of the call's budget.
    """
    probe = daemon.argv("exec", name, "/bin/sh", "/usr/local/bin/guard.sh", "ready")
    deadline = time.monotonic() + limit(READY_SECONDS)
    while time.monotonic() < deadline:
        if _docker(probe, env, "egress guard did not report ready", "docker exec", limit(READY_PROBE_SECONDS)).returncode == 0:
            return
        if _docker(daemon.argv("inspect", name), env, "egress guard did not report ready", "docker inspect", limit(READY_SECONDS)).returncode != 0:
            raise GuardError("egress guard exited before its firewall was ready; container logs are off, so docs/maintenance.md says how to run the guard by hand")
        time.sleep(0.1)
    raise GuardError("egress guard did not report ready")


def source_address(name: str, network: str, toward: str, *, daemon: daemons.Daemon, seconds: float = SOURCE_SECONDS) -> str:
    """The address the guard `name` has on `network`, in the family of `toward`, the address it opened: the source
    address of every packet its tool sends, as the daemon reports it, in ipaddress's one spelling.

    Read once the guard is up, with one docker inspect through _docker bounded by `seconds` (SOURCE_SECONDS, or
    less when the call's budget before its commit leaves less). Its answer is read whole and its length checked after
    the read: one longer than MAX_SOURCE_ANSWER characters is refused before it is parsed. It starts, stops and
    changes nothing; its one read is the docker inspect above. A `toward` that is an IPv4-mapped address counts as
    IPv4. The guard refuses such an address (one_literal), so this branch reads only a `toward` the caller gave.
    Raises GuardError in fixed words when the address cannot be read: no text the
    daemon gave, and none of `toward`, is ever in it, so the reason can be recorded beside a null address.
    """
    try:
        opened = ipaddress.ip_address(toward)
    except ValueError:
        raise GuardError(f"{SOURCE_UNREAD}: the address the guard opened is not an IP address") from None
    family = 4 if opened.version == 4 or getattr(opened, "ipv4_mapped", None) is not None else 6
    try:
        argv = daemon.argv("inspect", "--type", "container", "--format", "{{json .NetworkSettings.Networks}}", name)
        proc = _docker(argv, daemon.env(), SOURCE_UNREAD, "docker inspect", seconds)
    except (GuardError, daemons.DaemonError):
        raise GuardError(f"{SOURCE_UNREAD}: docker inspect did not answer in time or could not run") from None
    if proc.returncode != 0:
        raise GuardError(f"{SOURCE_UNREAD}: docker inspect exited with {proc.returncode}")
    if len(proc.stdout) > MAX_SOURCE_ANSWER:
        raise GuardError(f"{SOURCE_UNREAD}: the daemon's answer is longer than {MAX_SOURCE_ANSWER} characters")
    try:
        networks = json.loads(proc.stdout)
    except (ValueError, RecursionError):
        networks = None
    if not isinstance(networks, dict):
        raise GuardError(f"{SOURCE_UNREAD}: the daemon's answer is not a JSON object of networks")
    shown = networks.get(network)
    said = shown.get("IPAddress" if family == 4 else "GlobalIPv6Address") if isinstance(shown, dict) else None
    if said is None or said == "":
        raise GuardError(f"{SOURCE_UNREAD}: the daemon names no address of that family for the guard on its network")
    try:
        if not isinstance(said, str):
            raise ValueError(said)
        found = ipaddress.ip_address(said)
    except ValueError:
        raise GuardError(f"{SOURCE_UNREAD}: the daemon names an address Knight cannot read") from None
    # A zone is free text the daemon chose, and an address of the other family is no source of this call.
    if found.version != family or getattr(found, "scope_id", None):
        raise GuardError(f"{SOURCE_UNREAD}: the daemon names an address Knight cannot read")
    return str(found)


@dataclass(frozen=True)
class Counts:
    """What `guard.sh counts` read in one guard, each a whole number.

    v4 and v6 are the target connections the guard let out in each family, the packet counters of its counting pair's first rule
    and of its reopen rule added, 0 in the family it opens no address in. A resolve guard opens no address and holds no counting rule, so
    guard.sh counts reads 0 in both families for its rule set alone; any other guard with no counting rule is unread. dropped4 and dropped6 are the packets each family's `OUTPUT` `DROP` policy took.
    cb4 and cb6 are the callback connections the guard let out to Knight's listener in each family, counted the same way on
    the callback leg's own connmark bit, 0 where the guard opens no callback.
    """

    v4: int
    v6: int
    dropped4: int
    dropped6: int
    cb4: int
    cb6: int


def counts(name: str, *, daemon: daemons.Daemon, seconds: float = COUNTS_SECONDS) -> Counts:
    """The guard `name`'s counts, read with one `guard.sh counts` by docker exec bounded by `seconds` (COUNTS_SECONDS).

    It starts, stops and changes nothing: guard.sh counts only lists the firewall's counters. The one line it prints
    must match COUNTS_LINE whole, a trailing newline included, or it is refused. A name that is not a container name,
    a docker command line that cannot be found or run, an exec that does not finish in time or exits other than 0, and
    a line that is missing, malformed, or carries a missing, extra, negative or non-numeric field each raise GuardError
    in COUNTS_UNREAD's words, with the last line the guard or the daemon wrote on standard error, cleaned, when the
    exec failed. No failure is ever read as a count of 0.
    """
    what = f"{COUNTS_UNREAD} {name}"
    if not CONTAINER_NAME.fullmatch(name):
        raise GuardError(f"{COUNTS_UNREAD}: {name!r} is not a container name")
    try:
        argv = daemon.argv("exec", name, "/bin/sh", "/usr/local/bin/guard.sh", "counts")
    except daemons.DaemonError as exc:
        raise GuardError(f"{what}: {exc}") from exc
    proc = _docker(argv, daemon.env(), what, "docker exec", seconds)
    if proc.returncode != 0:
        lines = (proc.stderr or "").strip().splitlines()
        raise GuardError(f"{what}: {parse.clean(lines[-1] if lines else '') or f'docker exec exited with {proc.returncode}'}")
    found = COUNTS_LINE.fullmatch(proc.stdout) if len(proc.stdout) <= COUNTS_MAX else None
    if found is None:
        raise GuardError(f"{what}: guard.sh counts printed no line of the form `counts v4=<n> v6=<n> dropped4=<n> dropped6=<n> cb4=<n> cb6=<n>`")
    v4, v6, dropped4, dropped6, cb4, cb6 = (int(n) for n in found.groups())
    return Counts(v4=v4, v6=v6, dropped4=dropped4, dropped6=dropped6, cb4=cb4, cb6=cb6)


def _internal(network: str, *, daemon: daemons.Daemon, seconds: float = START_SECONDS) -> None:
    """Refuse unless the daemon says `network` is internal, the one kind where its resolver forwards nothing from the host.

    Docker dials a server it read from the host's resolv.conf from its own namespace, past the guard, except on an
    internal network (Moby 25.0.5 and later, the CVE-2024-29018 fix). A forward to a server set with Docker's `dns`
    option leaves from the container's namespace even there, and the resolve guard's DROP policy stops it.
    """
    proc = _docker(daemon.argv("network", "inspect", network, "--format", "{{.Internal}}"), daemon.env(), f"cannot tell whether {network!r} is an internal network", "docker network inspect", seconds)
    if proc.returncode != 0:
        lines = proc.stderr.strip().splitlines()
        raise GuardError(f"cannot tell whether {network!r} is an internal network: {parse.clean(lines[-1] if lines else '') or f'docker network inspect exited with {proc.returncode}'}")
    if proc.stdout.strip() != "true":
        raise GuardError(f"Docker's resolver alone is offered only on an internal network, where Docker forwards nothing; {network!r} is not internal, so Docker would forward names from outside the guard")


def _docker(argv: list[str], env: dict[str, str], what: str, command: str, seconds: float = START_SECONDS) -> subprocess.CompletedProcess[str]:
    """Run one docker command of a guard within `seconds`; a hang or a command line that cannot run is a GuardError.

    Every docker command of a guard's start and removal comes here: the run, the readiness checks, the networks it
    needs and the `rm -f`; so does the docker exec of a counts read. The docker ps that checks a failed `rm -f`, and a halt's guard drop, go through
    daemons.running and daemons.failure, bounded there.
    A GuardError before the tool starts is turned into a refusal with a record. One from an `rm -f` after it that
    docker ps does not show gone (stop) is turned by Docker.run into container.UnstoppedError, a failure on the
    harness's side whose record keeps the call's start open, since the tool may have run and the guard may still
    stand; a call stopped before its tool started stays a refusal, with the guard named. Either way a daemon that
    stalls here never escapes a call after its claim and its start.
    """
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=seconds, check=False, env=env)
    except subprocess.TimeoutExpired as exc:
        raise GuardError(f"{what}: {command} did not finish in {seconds:g} seconds") from exc
    except OSError as exc:
        raise GuardError(f"{what}: {exc}") from exc


def stop(name: str, *, daemon: daemons.Daemon) -> None:
    """Remove a guard. A GuardError when Knight cannot confirm it is gone: the guard may still stand, and the call says so.

    An `rm -f` that did not exit 0 in time is checked with one bounded docker ps for the name, as container.Docker
    checks a kill by name: a guard started with `--rm` whose process ended may be on its way out already, and its
    removal then fails for that alone. A guard still listed, a listing cut at the cap, or a docker ps that fails
    leaves the removal unconfirmed.
    """
    what = f"egress guard {name} may not have been removed"
    try:
        with observe.in_flight("guard drop"):
            code = _docker(daemon.argv("rm", "-f", name), daemon.env(), what, "docker rm").returncode
    except GuardError as exc:
        failed = exc
    else:
        if code == 0:
            return
        failed = GuardError(f"{what}: docker rm exited with {code}")
    try:
        # The pattern takes the name with or without the leading slash Docker stores it with.
        listed = daemons.running(daemon, "--filter", f"name=^/?{name}$")
    except daemons.DaemonError as exc:
        raise GuardError(f"{failed}, and {exc}") from failed
    if listed or listed.more:
        raise GuardError(f"{failed}, and docker ps still lists it") from failed
    try:
        # One made and not yet started, as after a docker run that ran out of time, is about to start, as
        # the relay's kill asks it (relaycall._kill).
        made = daemons.created(daemon, "--filter", f"name=^/?{name}$")
    except daemons.DaemonError as exc:
        raise GuardError(f"{failed}, and {exc}") from failed
    if made or made.more:
        raise GuardError(f"{failed}, and docker ps lists it created, about to start") from failed


def drop_all(engagement: str, *, daemon: daemons.Daemon) -> list[str]:
    """Tell every guard of the engagement on `daemon` to drop all traffic. Returns the guards told.

    Raises daemons.DaemonError when no docker command line can be found or the daemon does not answer, so a halt
    can say it did not reach that daemon's guards instead of reading it as one with none, and
    daemons.UnconfirmedError when a guard that still runs did not drop its traffic, or did not answer within
    DROP_SECONDS. The ids reach `docker exec` only because they are shaped like container ids (daemons.running);
    exec is given no `--`.
    """
    where = f"the Docker daemon {daemon.name} at {daemon.host}"
    filters = ("--filter", f"label=knight.engagement={engagement}", "--filter", "label=knight.role=guard")
    ids = daemons.running(daemon, *filters)
    answers = _drops(daemon, ids)
    dropped = [cid for cid in ids if cid in answers and answers[cid] is None]
    failed = {cid: why for cid in ids if (why := answers.get(cid)) is not None}
    late = [cid for cid in ids if cid not in answers]
    still = list(failed)
    if failed and not late:
        # A guard removed meanwhile, because its tool finished, needs no drop: only one that still runs is an error.
        # Past DROP_SECONDS no daemon is asked again: the kill comes next.
        try:
            listing = daemons.running(daemon, *filters)
            left, cut = set(listing), listing.more
        except daemons.DaemonError:
            left, cut = set(failed), False
        # While a listing is cut at the cap, a guard missing from it may still run.
        still = [cid for cid in failed if cid in left or cut]
    said = []
    if still:
        said.append(f"did not drop all traffic on the guards {daemons.named(still)}: {failed[still[0]]}")
    if late:
        # The kill that follows lists every container of the engagement, guards included, and kills these too.
        said.append(f"did not answer the drop of {len(late)} guards within {DROP_SECONDS:g} seconds, so the kill went ahead without them")
    if ids.more:
        # A dropped guard stays listed, so listing again would show the same ones; the kill that follows lists and
        # kills every container of the engagement, guards included, up to daemons.ROUNDS times.
        said.append(f"{daemons.cut(ids, 'guards')}; it told the {len(dropped)} it read to drop all traffic")
    if said:
        raise daemons.UnconfirmedError(f"{where} {'; '.join(said)}", dropped, [*still, *late])
    return dropped


def drop_one(name: str, *, daemon: daemons.Daemon) -> str | None:
    """Tell one call's own guard, the running guard named `name`, to drop all traffic, as drop_all tells each guard of
    an engagement, and no other guard: None once it confirmed the drop, else why Knight cannot say it did. The call's
    backend asks it before the guard's removal when something beside the call's tool may still run in its network
    (container.Docker._guard_end). docker ps reads a name filter as a regular expression, so the name is escaped whole
    and matches itself alone, and the id reaches `docker exec` only because it is shaped like a container id."""
    try:
        ids = daemons.running(daemon, "--filter", f"name=^/?{re.escape(name)}$", "--filter", "label=knight.role=guard")
    except daemons.DaemonError as exc:
        return str(exc)
    if ids.more:
        return f"docker ps's reply was cut, so it cannot show {name} is one guard"
    if len(ids) != 1:
        return f"docker ps lists {len(ids)} running guards named {name}"
    try:
        answers = _drops(daemon, list(ids))
    except RuntimeError as exc:
        # The host gave no thread for the drop: one never asked is one not confirmed.
        return f"its drop could not start: {exc}"
    return answers.get(ids[0], f"its drop did not answer within {DROP_SECONDS:g} seconds")


def _drops(daemon: daemons.Daemon, ids: list[str]) -> dict[str, str | None]:
    """Tell each guard in `ids` to drop all traffic, DROP_WORKERS at a time, for at most DROP_SECONDS in all.

    Returns each answer that came in time: None for a drop that exited 0, else why it failed. A guard missing from it
    was not told, or did not answer, in time. Each drop runs on a daemon thread of its own, bounded by
    daemons.failure, so one still running past DROP_SECONDS holds neither the kill nor the exit.
    """
    answers: dict[str, str | None] = {}
    pending = list(reversed(ids))
    lock = threading.Lock()
    deadline = time.monotonic() + DROP_SECONDS

    def work() -> None:
        while time.monotonic() < deadline:
            with lock:
                if not pending:
                    return
                cid = pending.pop()
            try:
                why = daemons.failure(daemon, "exec", cid, "/bin/sh", "/usr/local/bin/guard.sh", "drop")
            except daemons.DaemonError as exc:
                # The docker command line went missing mid halt: that guard's drop failed, and is said.
                why = str(exc)
            with lock:
                answers[cid] = why

    workers = [threading.Thread(target=work, daemon=True) for _ in range(min(DROP_WORKERS, len(ids)))]
    started = []
    for w in workers:
        try:
            w.start()
        except RuntimeError:
            break
        started.append(w)
    if not started:
        # The host gives no thread: the guards are told from here, one after the other, for as long.
        work()
    for w in started:
        w.join(max(0.0, deadline - time.monotonic()))
    with lock:
        return dict(answers)
