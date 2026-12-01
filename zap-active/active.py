#!/usr/bin/python3
"""Knight's ZAP active scan, run inside the hardened active ZAP image.

It scans one origin the way zap/baseline.py does: the in-scope name on one
port, which a hosts file handed to Java resolves to the one address the gate
approved. The egress guard drops traffic to any other address and drops DNS,
and ZAP's own scope (a context holding only this origin, in protected mode)
keeps the spider and the active scanner on it too.

The scan is ZAP's spider, its passive scanner, and then its active scanner
with one named policy from POLICIES and nothing else: every active rule is
turned off, the policy's rules are turned on in a scan policy of Knight's
own, and the rules ZAP reports as on are read back and compared before the
active scan starts. The active scanner only changes the query string of GET
requests the spider found or a seed named; it never sends POST data, never adds a query
parameter, never changes headers, cookies or the URL path, and never sends a
form the spider would have had to POST. Requests are held to the scope's
rate by a ZAP rate limit rule; if ZAP will not take the rule, nothing is
scanned. This script writes no attack text of its own: what is sent is what
the pinned rule sends.

An IPv4-mapped --host (::ffff:a.b.c.d), in any case, with or without the
one trailing dot the gate takes off, is read first as its IPv4 address, as
Knight reads it (knight_host); the bracketed spelling, which the gate
refuses, is read the same way. A --host that is still an IPv6 literal,
bracketed or bare, a zone id included, is refused before ZAP starts
(IPV6_LITERAL says why) until Knight's ZAP image takes IPv6; a name
reaches an IPv6 host.

The image keeps ZAP's oast add-on, the out-of-band callback one, because
ascanrules will not load without it, and this script holds it inert. ZAP
starts with the callback listener on loopback and no oast service for scan
rules. Before the first request to the target, the kernel's socket tables
must show no listener on an address that is not loopback, ZAP must answer
that scan rules have no service, and its statistics must be kept in memory.
After the scan, the socket tables are read again and must still show no
such listener, and oast's own counters must show no payload issued and no
interaction seen, or the report is withheld. Any failed check fails the
call with no report.

Run as `active.py --self-check` and nothing else, it is the image build's
load check: it starts ZAP as a scan does, with no target and, in the
Dockerfile, no network, and fails unless ZAP lists every rule id of every
policy in POLICIES among the active rules it loaded. It removes its folder,
ZAP's home and log among them, before it ends.

For an OAST call, and only then, ZAP raises no alert of its own for the
callback rule: its callback handler listens on loopback, and the address the
rule plants is Knight's listener, so the callback never reaches ZAP. What the
scan sent is therefore read back from ZAP's own message history after the
scan, through the loopback API, with no new request to the target
(callback_probes). One record is kept for each query value the active scan
itself changed to the whole of http://<listener>:<port>/<token>, the
listener and port this call's own and the token in its one shape: the
method, the URL without its query, the parameter's name and the token. A
value the target's own pages already carried is not one the scan changed, so
a link the target planted makes no record. The read is capped by count and
by size, and a cap passed fails the call with no report.

Output: ZAP's traditional JSON report on stdout and nothing else, holding
only the alerts of the policy's rules: the passive alerts are the baseline's
to report. An OAST call's report also holds, under knightCallbackProbes, the
records of what it sent. A one-line JSON summary (the policy, its rules, spider and active
scan progress, URLs seen, seeds named, passive scan backlog, and how many
alerts of other rules were left out) goes to stderr, which Knight stores as evidence
too. ZAP's own log goes to a file in /tmp and only its last lines reach
stderr, and only when the scan fails.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ZAP_JAR = "/zap/zap-2.17.0.jar"
JAVA = "/usr/bin/java"
HEAP = "-Xmx1g"
USER_AGENT = "knight-zap (authorized security test)"
MAX_SPIDER_MINUTES = 5
MAX_SCAN_MINUTES = 10
MAX_DEPTH = 10
MAX_RATE = 10  # requests a second, whatever the scope allows
START_SECONDS = 240  # ZAP's start on one CPU
PASSIVE_SECONDS = 300  # the passive scanner's backlog after the scans stop
MAX_REPORT = 16 * 1024 * 1024
SKIP_RULES = (10116,)  # passive rules that describe ZAP itself
HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
# Each policy names the active rule ids it turns on, from the pinned ascanrules release; no others run. scan() enables
# exactly POLICIES[a.policy], so a call runs one family and no other; no call runs both.
# lab-1: SQL injection (rule 40018), the one rule family the first lab target is scanned with.
# lab-oast-1: server-side request forgery (rule 40046), the callback call's rule, which plants Knight's listener
# address in the target's requests so an out-of-band callback confirms the finding. Its own policy; only an OAST call
# (one that names Knight's listener) runs it, and it runs 40046 alone.
POLICIES = {"lab-1": ("40018",), "lab-oast-1": ("40046",)}
OAST_POLICY = "lab-oast-1"  # the one policy an OAST call runs, and the one no plain active scan may use
# The active image carries ascanrulesBeta for one released rule: server-side request forgery, 40046. A
# policy may turn on a beta-quality rule only if it is in this set; the load check refuses the build when a policy names
# any other beta rule the add-on loads (beta_rule_problems), so the add-on that entered for one rule turns on no other.
ACTIVE_BETA_RULES = frozenset({"40046"})
POLICY_NAME = "knight"  # the scan policy Knight makes in ZAP for this run
# A seed: a path on the scanned origin with its query, one the call names (the seeds input of
# profiles/web/zap.active.yaml, checked first by src/knight/profile.py SEED, the same rule). It spells no scheme, host
# or port and holds no // and no . or .. segment, so appended to the origin it names a page of that origin alone. A query is the
# point: the active scanner tests only query strings, so each seed holds at least one name=value pair.
SEED = re.compile(r"(?![^?]*//)(?![^?]*/\.\.?[/?])/[A-Za-z0-9._~/-]{0,150}\?[A-Za-z0-9._~-]{1,40}=[A-Za-z0-9._~-]{1,40}(&[A-Za-z0-9._~-]{1,40}=[A-Za-z0-9._~-]{1,40}){0,7}")
MAX_SEEDS = 5
MAX_SEED_CHARS = 200
SEED_RULE = (f"--seeds must be at most {MAX_SEEDS} different paths, comma separated, each at most {MAX_SEED_CHARS} characters: a /, a "
             "path of letters, digits and . _ ~ / - with no // and no . or .. segment, then ? and name=value pairs joined by &, "
             "each name and value 1 to 40 of "
             "letters, digits and . _ ~ -")
TARGET_QUERY = 1  # ZAP's injectable targets are bits: 1 the query string, 2 POST data, 4 the URL path, 8 headers, 16 cookies
# The kernel's TCP socket tables for this container's network namespace, read before the first request to the target.
PROC_NET = ("/proc/net/tcp", "/proc/net/tcp6")
LISTEN = "0A"  # a socket's state in those tables: 0A is LISTEN
PROC_FIELD = re.compile(r"([0-9A-Fa-f]{8}|[0-9A-Fa-f]{32}):([0-9A-Fa-f]{4})")
OAST_COUNTERS = "stats.oast"  # the prefix of oast's counters: payloadsGenerated and interactions, per service
COUNT = re.compile(r"[0-9]{1,18}")
# The out-of-band application security testing (OAST) call. When --oast-listener names Knight's
# callback listener on the lab network, the start line points oast at it and the inert checks invert toward it; without
# it the run is a normal active scan and oast stays fully inert. The listener shares the lab network knight-lab, so
# there is no separate callback network; the per-call guard and the gate keep a call to its target and this listener.
OAST_LISTENER_HOST = "knight-oast.lab.test"  # Knight's callback listener, a name on the lab network knight-lab
OAST_SERVICE = "Callback"  # ZAP's oast self-hosted callback service, turned on and pointed at the listener for an OAST call
OAST_CALLBACK_COUNTER = "stats.oast.callback."  # the counters of that service, the only oast counters an OAST call may raise
# The private ranges a lab listener address may sit in; the gate proves the exact listener identity per call, and this
# is the build's coarse keep-out, so a documentation or public address never passes as a lab listener.
OAST_LAB_RANGES = (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
                   ipaddress.ip_network("192.168.0.0/16"), ipaddress.ip_network("fc00::/7"))
# Public out-of-band servers the build check must refuse: BOAST and interactsh instances, a delegated host, and public
# addresses, none of them Knight's listener. The audit fails the build if any of these ever passes oast_address_ok.
OAST_PUBLIC_SERVERS = ("oast.pro", "oast.fun", "oast.site", "interact.sh", "boast.me", "192.0.2.1", "203.0.113.9")
# What an OAST call records of what it sent (callback_probes): the key its records sit under in the report, beside
# ZAP's own keys and never among ZAP's alerts, and the token's one shape, a lowercase UUID of 8-4-4-4-12 hexadecimal
# characters joined by hyphens, the shape ZAP's callback service plants.
PROBES_KEY = "knightCallbackProbes"
PROBE_TOKEN = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# Every run of text in a token's shape, the ones that overlap an earlier one too, so the set of them is exactly the
# tokens a search of the text would find (callback_probes, the baseline).
HELD_TOKEN = re.compile(f"(?=({PROBE_TOKEN.pattern}))")
# The caps on the read of ZAP's message history, each failing the call closed when passed: the most messages the
# history may hold, the most the active scan may have sent, the messages asked for in one answer, and the most request
# and reply text read over all answers. Each answer is held to MAX_REPORT besides, as every answer is (Zap.call).
HISTORY_MAX_MESSAGES = 20000
HISTORY_MAX_SENT = 10000
HISTORY_PAGE = 100
HISTORY_MAX_BYTES = 256 * 1024 * 1024
# The most query fields read from one request line; a request with more is not read past them, so it makes no record.
HISTORY_MAX_FIELDS = 256
SELF_CHECK = "--self-check"  # the build's load check (zap-active/Dockerfile), asked for alone
NO_PERF_DATA = "-XX:-UsePerfData"
# The wrapper's own words, on stderr and in the summary, for a scan whose ZAP did not stop on its shutdown call.
TEARDOWN = "the scanner did not stop cleanly after the scan"
# The reason a --host that is an IPv6 literal is refused before ZAP starts, until Knight's ZAP image takes IPv6.
IPV6_LITERAL = "--host is an IPv6 literal, which Knight refuses before ZAP starts: ZAP 2.17.0's spider and accessUrl escape a literal's brackets (http://%5B::1%5D:8000/), and its network add-on then cannot reach the host, so Knight refuses the literal; reach an IPv6 host by a name; row Z6L closes this"


class ScanError(Exception):
    """The scan cannot go on; the message says why."""


def gate_spelling(host: str) -> str:
    """The host as the gate compares it (policy/gate.rego canonical): lower case, with one trailing dot taken off."""
    host = host.lower()
    return host[:-1] if host.endswith(".") else host


def knight_host(host: str) -> str:
    """The host as Knight reads it: an IPv4-mapped IPv6 address (::ffff:a.b.c.d), bare, in any case, with or without
    the one trailing dot the gate takes off, as its IPv4 address, and any other text as given.

    It is the reading of src/knight/run.py call_family and policy/gate.rego call_family, which make such a target
    family 4 and hand it on as written. The bracketed spelling is read the same way, though the gate refuses a
    bracketed target, so no call through Knight brings one here. 6to4, Network Address Translation from IPv6 to IPv4
    (NAT64) and Teredo addresses carry an IPv4 address too, but the gate reads them as translated ranges, so they are
    left as given, as is an address with a zone, which Knight refuses as free text, and a bracket left open. The IPv6
    literal refusal in check sees what this leaves.
    """
    bare = gate_spelling(host)
    bare = bare[1:-1] if bare.startswith("[") and bare.endswith("]") else bare
    try:
        ip = ipaddress.ip_address(bare)
    except ValueError:
        return host
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None and not ip.scope_id:
        return str(ip.ipv4_mapped)
    return host


def oast_address_ok(addr: str) -> bool:
    """Whether `addr` is an oast callback or remote address a Knight run may name: a loopback address (inert), Knight's
    listener name, or a lab-network address. A public BOAST or interactsh server, a delegated instance, or any other
    public or documentation address is not. The per-call gate proves the exact listener identity before any packet
    leaves; this is the active image's coarse keep-out, so no image is tagged whose wrapper could point oast off the lab.
    """
    if addr == OAST_LISTENER_HOST:
        return True
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return True
    return any(ip.version == net.version and ip in net for net in OAST_LAB_RANGES)


def oast_build_check() -> list[str]:
    """The active image's oast keep-out, checked at build time by self_check: every address the wrapper would point
    oast at must be loopback (inert) or Knight's listener, and no public BOAST or interactsh server may pass. A
    problem here fails the build, so no image is tagged whose wrapper would name a public OAST server (binding 3)."""
    problems = []
    for allowed in ("127.0.0.1", "::1", OAST_LISTENER_HOST):
        if not oast_address_ok(allowed):
            problems.append(f"the oast build check refuses {allowed}, which is loopback or Knight's listener")
    for public in OAST_PUBLIC_SERVERS:
        if oast_address_ok(public):
            problems.append(f"the oast build check allows the public OAST server {public}")
    return problems


def oast_target(a: argparse.Namespace) -> tuple[str, int | None] | None:
    """The OAST listener for this call, or None when the call is a normal active scan with oast held inert. When
    --oast-listener is given, its address and port (when ZAP needs it) point oast at Knight's listener."""
    if a.oast_listener is None:
        return None
    return (a.oast_listener, a.oast_port)


def args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="zap-active")
    p.add_argument("--address", required=True)
    # Read first as Knight reads it, so the context, the spider, the scan and the rate rule all name the IPv4 address.
    p.add_argument("--host", required=True, type=knight_host)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--scheme", choices=("http", "https"), required=True)
    p.add_argument("--spider-minutes", type=int, required=True)
    p.add_argument("--max-depth", type=int, required=True)
    p.add_argument("--rate", type=int, required=True, help="requests per second, at most")
    p.add_argument("--scan-minutes", type=int, required=True, help="the active scan's limit")
    p.add_argument("--policy", choices=sorted(POLICIES), required=True)
    p.add_argument("--seeds", default="", help="paths with their query on this origin, comma separated, opened before the spider")
    # An OAST call: --oast-listener carries Knight's callback listener address (the gate passes the
    # recorded listener address), and --oast-port its port when ZAP needs it. The real harness wiring is a later
    # commit; its presence alone flips oast from inert to pointed at the listener.
    p.add_argument("--oast-listener", default=None, help="Knight's OAST callback listener address; its presence makes this an OAST call")
    p.add_argument("--oast-port", type=int, default=None, help="the port Knight's OAST callback listener binds")
    return p.parse_args(argv)


def seeds(a: argparse.Namespace) -> list[str]:
    """The seeds --seeds names, in its order; none for an empty value. Anything else is refused in fixed words, which
    quote none of it."""
    if a.seeds == "":
        return []
    found = a.seeds.split(",")
    if (len(found) > MAX_SEEDS or len(set(found)) != len(found)
            or not all(len(s) <= MAX_SEED_CHARS and SEED.fullmatch(s) for s in found)):
        raise ScanError(SEED_RULE)
    return found


def check(a: argparse.Namespace) -> None:
    """Every argument in range and in its one allowed form, before anything starts."""
    try:
        ipaddress.ip_address(a.address)
    except ValueError:
        raise ScanError("--address must be an IP address") from None
    host = a.host.lower()
    # An IPv6 literal is refused as one in the gate's spelling too, so one trailing dot does not change the reason.
    try:
        literal = ipaddress.ip_address(gate_spelling(host).strip("[]"))
    except ValueError:
        pass
    else:
        if literal.version == 6:
            raise ScanError(IPV6_LITERAL)
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if not HOSTNAME.fullmatch(host):
            raise ScanError("--host must be a DNS name or an IP address") from None
    if (not 1 <= a.port <= 65535 or not 1 <= a.spider_minutes <= MAX_SPIDER_MINUTES or not 1 <= a.max_depth <= MAX_DEPTH
            or not 1 <= a.rate <= 10000 or not 1 <= a.scan_minutes <= MAX_SCAN_MINUTES):
        raise ScanError(f"out of range: port 1 to 65535, spider minutes 1 to {MAX_SPIDER_MINUTES}, depth 1 to {MAX_DEPTH}, rate 1 to 10000, scan minutes 1 to {MAX_SCAN_MINUTES}")
    if a.policy not in POLICIES:
        raise ScanError(f"--policy must be one of {', '.join(sorted(POLICIES))}")
    seed_urls(a, seeds(a))
    if a.oast_listener is not None and not oast_address_ok(a.oast_listener):
        raise ScanError(f"--oast-listener {a.oast_listener!r:.80} is not loopback or Knight's listener; a public OAST server is refused")
    # The call's own typed inputs choose the policy, and the two must agree: an OAST call (one that names
    # Knight's listener) runs the callback policy, a plain active scan runs anything but it. A callback call with a
    # plain policy, or a plain call with the callback policy, is refused here, before any scan starts, per policy.
    if a.oast_listener is not None and a.policy != OAST_POLICY:
        raise ScanError(f"an OAST call runs the callback policy {OAST_POLICY}, not {a.policy}")
    if a.oast_listener is None and a.policy == OAST_POLICY:
        raise ScanError(f"the callback policy {OAST_POLICY} runs only for an OAST call (one that names Knight's listener); a plain active scan may not use it")


def bare_host(a: argparse.Namespace) -> str:
    """The host in lower case, an IPv6 address without the brackets a URL puts around it."""
    return a.host.lower().strip("[]")


def url_host(a: argparse.Namespace) -> str:
    """The host as a URL spells it: lower case, an IPv6 address in brackets."""
    host = bare_host(a)
    try:
        return f"[{host}]" if ipaddress.ip_address(host).version == 6 else host
    except ValueError:
        return host


def default_port(a: argparse.Namespace) -> bool:
    return a.port == (443 if a.scheme == "https" else 80)


def origin(a: argparse.Namespace) -> str:
    return f"{a.scheme}://{url_host(a)}" + ("" if default_port(a) else f":{a.port}")


def scope_regex(a: argparse.Namespace) -> str:
    """This origin and nothing else, with or without its default port spelled out."""
    port = f"(:{a.port})?" if default_port(a) else f":{a.port}"
    return f"^{a.scheme}://{re.escape(url_host(a))}{port}([/?#].*)?$"


def seed_urls(a: argparse.Namespace, found: list[str]) -> list[str]:
    """The URL ZAP opens for each seed in `found` (seeds(a)): this origin, then the seed. Every one is held to the scope
    pattern before any is opened, so a seed that would leave the origin stops the call before ZAP sends anything."""
    urls = [origin(a) + seed for seed in found]
    if not all(re.fullmatch(scope_regex(a), u) for u in urls):
        raise ScanError("a seed does not stay on the scanned origin; nothing was scanned")
    return urls


def hosts_file(a: argparse.Namespace, folder: str) -> str:
    """Java resolves names from this file alone: the in-scope name to the approved address, and this container's own name."""
    lines = [f"127.0.0.1 localhost {socket.gethostname()}"]
    if HOSTNAME.fullmatch(a.host.lower()):
        lines.append(f"{a.address} {a.host.lower()}")
    path = os.path.join(folder, "hosts")
    with open(path, "w", encoding="ascii") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Zap:
    """ZAP's API on the loopback address, with a key made for this run."""

    def __init__(self, port: int, key: str) -> None:
        self.base = f"http://127.0.0.1:{port}"
        self.key = key

    def call(self, kind: str, component: str, name: str, timeout: float = 30, **params: object) -> object:
        query = urllib.parse.urlencode({k: str(v) for k, v in params.items()})
        url = f"{self.base}/{'OTHER' if kind == 'other' else 'JSON'}/{component}/{kind}/{name}/" + (f"?{query}" if query else "")
        req = urllib.request.Request(url, headers={"X-ZAP-API-Key": self.key})
        # The API is on loopback only; no proxy may stand in between.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_REPORT + 1)
        if len(body) > MAX_REPORT:
            raise ScanError("ZAP's answer is larger than the report cap")
        return body if kind == "other" else json.loads(body)

    def action(self, component: str, name: str, **params: object) -> object:
        try:
            out = self.call("action", component, name, **params)
        except urllib.error.HTTPError as exc:
            raise ScanError(f"ZAP refused {component}/{name}: HTTP {exc.code}") from None
        # Actions answer {"Result": "OK"}, or a value of their own such as a context or scan id.
        if isinstance(out, dict) and "Result" in out and out["Result"] != "OK":
            raise ScanError(f"ZAP answered {component}/{name} with {str(out)[:200]}")
        return out

    def view(self, component: str, name: str, **params: object) -> object:
        return self.call("view", component, name, **params)


def wait_up(zap: Zap, proc: subprocess.Popen) -> None:
    deadline = time.monotonic() + START_SECONDS
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise ScanError(f"ZAP exited with {proc.returncode} before its API answered")
        try:
            zap.view("core", "version", timeout=5)
            return
        except (OSError, ValueError):
            time.sleep(1)
    raise ScanError(f"ZAP's API did not answer in {START_SECONDS} seconds")


def started_id(started: object, what: str) -> str:
    scan_id = started.get("scan") if isinstance(started, dict) else None
    if not isinstance(scan_id, str) or not scan_id.isdigit():
        raise ScanError(f"ZAP did not start the {what}: {str(started)[:200]}")
    return scan_id


def wait_for(zap: Zap, component: str, scan_id: str, seconds: int) -> tuple[int, bool]:
    """Poll a spider or active scan until it is done or `seconds` pass; one past its limit is stopped."""
    deadline = time.monotonic() + seconds
    progress = 0
    while time.monotonic() < deadline:
        progress = int(zap.view(component, "status", scanId=scan_id).get("status", 0))
        if progress >= 100:
            break
        time.sleep(2)
    stopped = progress < 100
    if stopped:
        zap.action(component, "stop", scanId=scan_id)
    return progress, stopped


def enabled_rules(zap: Zap) -> set[str]:
    """The active rule ids ZAP reports as on in Knight's scan policy."""
    listed = zap.view("ascan", "scanners", scanPolicyName=POLICY_NAME).get("scanners")
    return {str(s.get("id")) for s in listed or [] if str(s.get("enabled")).lower() == "true"}


def rules_loaded(zap: Zap) -> list[str]:
    """Every rule id of every policy in POLICIES, once ZAP lists each among the active rules it loaded.

    A count of rules proves nothing: an add-on that loaded without one rule a policy names still lists dozens. Each
    rule a policy names that ZAP does not list is named, with its policy, in the ScanError.
    """
    answer = zap.view("ascan", "scanners")
    listed = answer.get("scanners") if isinstance(answer, dict) else None
    if not isinstance(listed, list) or not all(isinstance(s, dict) and isinstance(s.get("id"), (str, int)) for s in listed):
        raise ScanError("ZAP's answer to ascan/view/scanners is not a list of active rules with ids")
    have = {str(s["id"]) for s in listed}
    gaps = [f"{rule} (policy {name})" for name, rules in sorted(POLICIES.items()) for rule in rules if rule not in have]
    if gaps:
        raise ScanError(f"ZAP has loaded {len(have)} active rules, and not {', '.join(gaps)}; a policy naming a rule ZAP has not loaded cannot run")
    return sorted({rule for rules in POLICIES.values() for rule in rules})


def beta_rules_held_to_one(zap: Zap) -> None:
    """The beta rule add-on entered the active image for one rule, and this holds it there at build time.

    ZAP tags each loaded active scan rule with its quality (release, beta, alpha). Of the beta-quality rules ZAP loaded,
    only those in ACTIVE_BETA_RULES may be named by a policy, so a policy that names any other rule the beta add-on
    loads fails the build here, before any image is tagged. ACTIVE_BETA_RULES must itself be loaded and beta, so a typo
    or a rule that is no longer beta is caught too. A scanners answer ZAP will not give the right shape refuses.
    """
    answer = zap.view("ascan", "scanners")
    listed = answer.get("scanners") if isinstance(answer, dict) else None
    if not isinstance(listed, list) or not all(isinstance(s, dict) and isinstance(s.get("id"), (str, int)) for s in listed):
        raise ScanError("ZAP's answer to ascan/view/scanners is not a list of active rules with ids")
    beta_loaded = {str(s["id"]) for s in listed if str(s.get("quality")).lower() == "beta"}
    not_beta = sorted(r for r in ACTIVE_BETA_RULES if r not in beta_loaded)
    if not_beta:
        raise ScanError(f"ACTIVE_BETA_RULES names {', '.join(not_beta)}, which ZAP did not load as a beta rule; the beta rule add-on cannot be held to a rule it does not carry")
    used = {rule for rules in POLICIES.values() for rule in rules}
    stray = sorted((used & beta_loaded) - ACTIVE_BETA_RULES)
    if stray:
        raise ScanError(f"a policy names beta rule(s) {', '.join(stray)}, which ACTIVE_BETA_RULES does not admit; the beta add-on entered for {', '.join(sorted(ACTIVE_BETA_RULES))} alone")


def proc_address(field: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, int]:
    """A local address of /proc/net/tcp or tcp6 and its port: hexadecimal words, each in the host's byte order."""
    m = PROC_FIELD.fullmatch(field)
    if not m:
        raise ValueError(f"not a socket table address: {field[:60]}")
    words = m.group(1)
    raw = b"".join(int(words[i:i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(words), 8))
    return ipaddress.ip_address(raw), int(m.group(2), 16)


def loopback(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """127.0.0.0/8, ::1, and an IPv4 loopback address mapped into IPv6 (::ffff:127.0.0.0/104); never 0.0.0.0 or ::."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def _is_allowed_listener(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, allow: str | None) -> bool:
    """Whether a non-loopback listener on `addr` is Knight's OAST listener at `allow` (an address), which an OAST call
    lets through where a normal run lets through nothing but loopback."""
    if allow is None:
        return False
    try:
        allowed = ipaddress.ip_address(allow)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if isinstance(allowed, ipaddress.IPv6Address) and allowed.ipv4_mapped is not None:
        allowed = allowed.ipv4_mapped
    return addr == allowed


def stray_listeners(tables: tuple[str, ...], outcome: str = "nothing was scanned", allow: str | None = None) -> list[str]:
    """Each TCP listener in this container on an address that is not loopback and, for an OAST call, not Knight's
    listener at `allow`; a table that cannot be read refuses, and its message ends with `outcome`, what the refusal
    leaves undone."""
    stray = []
    for path in tables:
        try:
            with open(path, encoding="ascii") as fh:
                lines = fh.read().splitlines()
        except (OSError, ValueError):
            raise ScanError(f"cannot read the socket table {path}, so no listener is shown to be on loopback; {outcome}") from None
        if not lines or lines[0].split()[:2] != ["sl", "local_address"]:
            raise ScanError(f"cannot read the socket table {path}: it has no header line; {outcome}")
        for line in lines[1:]:
            fields = line.split()
            if len(fields) < 4:
                raise ScanError(f"cannot read the socket table {path}: a row holds {len(fields)} fields; {outcome}")
            if fields[3] != LISTEN:
                continue
            try:
                addr, port = proc_address(fields[1])
            except ValueError:
                raise ScanError(f"cannot read the socket table {path}: a listener's address reads {fields[1][:60]!r}; {outcome}") from None
            if not loopback(addr) and not _is_allowed_listener(addr, allow):
                stray.append(f"{addr} port {port}")
    return stray


def held_inert(zap: Zap, oast: tuple[str, int | None] | None = None) -> None:
    """Before the first request to the target: oast listens on loopback alone and scan rules have no oast service.

    ZAP was started with the callback listener on 127.0.0.1 and no service; this reads back what came of it, and that
    ZAP keeps its counters in memory, so an empty answer from the read of them after the scan (no_payload) means no
    counter moved, not that counting was off. For an OAST call these checks invert toward Knight's listener: the only
    non-loopback listener allowed is Knight's listener, and scan rules must name Knight's self-hosted callback service
    rather than none.
    """
    listener = oast[0] if oast is not None else None
    stray = stray_listeners(PROC_NET, allow=listener)
    if stray:
        raise ScanError(f"something in the container listens on {', '.join(stray[:5])}, an address that is not loopback; nothing was scanned")
    answer = zap.view("oast", "getActiveScanService")
    service = answer.get("getActiveScanService") if isinstance(answer, dict) else answer
    if oast is None:
        if not isinstance(answer, dict) or service != "":
            raise ScanError(f"oast's service for scan rules reads {service!r:.60}, where it must be empty; nothing was scanned")
    elif not isinstance(answer, dict) or service != OAST_SERVICE:
        raise ScanError(f"oast's service for scan rules reads {service!r:.60}, where it must be Knight's {OAST_SERVICE} service; nothing was scanned")
    answer = zap.view("stats", "optionInMemoryEnabled")
    memory = answer.get("InMemoryEnabled") if isinstance(answer, dict) else answer
    if not isinstance(answer, dict) or memory != "true":
        raise ScanError(f"ZAP's in-memory statistics are off ({memory!r:.60}), so oast's counters could not be read back; nothing was scanned")


def no_payload(zap: Zap, oast: tuple[str, int | None] | None = None) -> None:
    """After the scan, before the report: nothing in the container listens on an address that is not loopback, read
    again since a listener could open while the rules ran, and oast issued no payload and saw no interaction, by its
    own counters. For an OAST call these invert toward Knight's listener: the only non-loopback listener allowed is
    Knight's listener, and a counter above zero is allowed only for Knight's callback service; a counter above zero on
    any other service means a scan rule reached an oast server that is not Knight's listener."""
    listener = oast[0] if oast is not None else None
    stray = stray_listeners(PROC_NET, "the report is withheld", allow=listener)
    if stray:
        raise ScanError(f"after the scan, something in the container listens on {', '.join(stray[:5])}, an address that is not loopback; the report is withheld")
    counters = zap.view("stats", "stats", keyPrefix=OAST_COUNTERS)
    if not isinstance(counters, dict):
        raise ScanError("ZAP's oast counters are not a map of counts; the report is withheld")
    for name, value in sorted(counters.items()):
        if not isinstance(value, str) or not COUNT.fullmatch(value):
            raise ScanError(f"oast's counter {str(name)[:80]} reads {value!r:.60}, not a count; the report is withheld")
        if int(value) > 0:
            if oast is None:
                raise ScanError(f"oast counted {str(name)[:80]} at {value}: a scan rule used an oast service; the report is withheld")
            if not str(name).startswith(OAST_CALLBACK_COUNTER):
                raise ScanError(f"oast counted {str(name)[:80]} at {value}: a scan rule reached an oast server that is not Knight's listener; the report is withheld")


def scan(a: argparse.Namespace, zap: Zap) -> dict[str, object]:
    url = origin(a) + "/"
    rules = POLICIES[a.policy]
    # Protected mode: ZAP refuses anything that could harm a URL outside the context, and the context is this origin.
    zap.action("core", "setMode", mode="protect")
    made = zap.action("context", "newContext", contextName="knight")
    context_id = made.get("contextId") if isinstance(made, dict) else None
    if not isinstance(context_id, str) or not context_id.isdigit():
        raise ScanError(f"ZAP did not make the scan's context: {str(made)[:200]}")
    zap.action("context", "includeInContext", contextName="knight", regex=scope_regex(a))
    rate = min(a.rate, MAX_RATE)
    # The rule names the bare host, the one the origin and the scope pattern are built from, with no brackets.
    zap.action("network", "addRateLimitRule", description="knight scope rate", enabled="true", matchRegex="false", matchString=bare_host(a), requestsPerSecond=rate, groupBy="rule")
    kept = zap.view("network", "getRateLimitRules").get("getRateLimitRules")
    if not any(r.get("matchString") == bare_host(a) and r.get("requestsPerSecond") == rate and r.get("enabled") is True for r in kept or []):
        raise ScanError("ZAP did not keep the rate limit rule; nothing was scanned")
    # Each seed is opened once, by ZAP itself, before the spider starts: the URL is this origin with the seed's path and
    # query, so it is inside the context, and ZAP keeps it in its site tree, which the spider and the active scan of the
    # origin then cover. A seed changes where the scan starts, never what it may reach, its rate, its rules or its caps.
    for url_of_seed in seed_urls(a, seeds(a)):
        zap.action("core", "accessUrl", url=url_of_seed, followRedirects="false")
    # "ZAP is Out of Date" speaks about the scanner, not the target, so it never becomes a finding.
    zap.action("pscan", "disableScanners", ids=",".join(str(i) for i in SKIP_RULES))
    zap.action("spider", "setOptionMaxDepth", Integer=a.max_depth)
    zap.action("spider", "setOptionMaxDuration", Integer=a.spider_minutes)
    zap.action("spider", "setOptionThreadCount", Integer=2)
    # GET forms are followed; a form that would POST is never sent.
    zap.action("spider", "setOptionPostForm", Boolean="false")
    zap.action("spider", "setOptionParseRobotsTxt", Boolean="true")
    zap.action("spider", "setOptionParseSitemapXml", Boolean="true")
    spider_id = started_id(zap.action("spider", "scan", url=url, contextName="knight", recurse="true", subtreeOnly="false"), "spider")
    spider_progress, spider_stopped = wait_for(zap, "spider", spider_id, a.spider_minutes * 60 + 30)
    # The active scanner changes only the query string of what the spider found or a seed named, adds no parameter, sends no header
    # of its own and fetches no anti cross-site request forgery (CSRF) token, which would mean requests the policy did not name.
    zap.action("ascan", "setOptionTargetParamsInjectable", Integer=TARGET_QUERY)
    zap.action("ascan", "setOptionTargetParamsEnabledRPC", Integer=0)
    zap.action("ascan", "setOptionAddQueryParam", Boolean="false")
    zap.action("ascan", "setOptionScanHeadersAllRequests", Boolean="false")
    zap.action("ascan", "setOptionHandleAntiCSRFTokens", Boolean="false")
    zap.action("ascan", "setOptionInjectPluginIdInHeader", Boolean="false")
    zap.action("ascan", "setOptionThreadPerHost", Integer=1)
    zap.action("ascan", "setOptionMaxScanDurationInMins", Integer=a.scan_minutes)
    zap.action("ascan", "setOptionMaxRuleDurationInMins", Integer=a.scan_minutes)
    # Knight's own scan policy: every rule off, then the named policy's rules on, then read back.
    zap.action("ascan", "addScanPolicy", scanPolicyName=POLICY_NAME)
    zap.action("ascan", "disableAllScanners", scanPolicyName=POLICY_NAME)
    zap.action("ascan", "enableScanners", ids=",".join(rules), scanPolicyName=POLICY_NAME)
    on = enabled_rules(zap)
    if on != set(rules):
        raise ScanError(f"ZAP did not keep policy {a.policy} as asked: rules {sorted(on)} are on, and the policy names {sorted(rules)}; nothing was attacked")
    started = zap.action("ascan", "scan", url=url, recurse="true", contextId=context_id, scanPolicyName=POLICY_NAME, method="GET")
    scan_id = started_id(started, "active scan")
    scan_progress, scan_stopped = wait_for(zap, "ascan", scan_id, a.scan_minutes * 60 + 30)
    deadline = time.monotonic() + PASSIVE_SECONDS
    left = -1
    while time.monotonic() < deadline:
        left = int(zap.view("pscan", "recordsToScan").get("recordsToScan", 0))
        if left == 0:
            break
        time.sleep(2)
    seen = zap.view("core", "numberOfMessages", baseurl=origin(a)).get("numberOfMessages", "0")
    if not str(seen).isdigit() or int(seen) == 0:
        raise ScanError(f"{origin(a)} never answered; nothing to report")
    return {"kind": "zap_active_summary", "policy": a.policy, "rules": list(rules), "spider_progress": spider_progress,
            "spider_stopped_at_limit": spider_stopped, "scan_progress": scan_progress, "scan_stopped_at_limit": scan_stopped,
            "messages": int(seen), "passive_backlog": left, "rate": rate, "seeds": len(seeds(a))}


def policy_alerts(doc: object, rules: tuple[str, ...]) -> int:
    """Keep in ZAP's report only the alerts of the policy's rules, and return how many others it held.

    ZAP's passive scanner runs during the scan and raises its rules too; the baseline reports those, and a finding
    of a passive rule found first here would have no row of the active section of the criteria table to judge it.
    """
    sites = doc.get("site", []) if isinstance(doc, dict) and doc.get("@programName") == "ZAP" else None
    if not isinstance(sites, list) or not all(isinstance(s, dict) and isinstance(s.get("alerts", []), list) for s in sites):
        raise ScanError("ZAP's report is not its traditional JSON report")
    left = 0
    for site in sites:
        alerts = site.get("alerts", [])
        kept = [x for x in alerts if isinstance(x, dict) and str(x.get("pluginid")) in rules]
        left += len(alerts) - len(kept)
        if "alerts" in site:
            site["alerts"] = kept
    return left


def _sent_request(header: object, a: argparse.Namespace) -> tuple[str, str, list[tuple[str, str]]] | None:
    """The method, the URL without its query, and the query's fields of one request ZAP sent to this call's origin, read
    from its request line; None for a request line that is not one, or one to another origin."""
    if not isinstance(header, str):
        return None
    first = header.split("\r\n", 1)[0].split(" ")
    if len(first) != 3:
        return None
    method, url = first[0], first[1]
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
        fields = urllib.parse.parse_qsl(parts.query, keep_blank_values=True, max_num_fields=HISTORY_MAX_FIELDS)
    except ValueError:
        return None
    if parts.scheme != a.scheme or (parts.hostname or "") != bare_host(a) or (port or (443 if a.scheme == "https" else 80)) != a.port:
        return None
    return method, f"{origin(a)}{parts.path or '/'}", fields


def held_tokens(header: object) -> set[str] | None:
    """Every token-shaped run in the request line of one request ZAP sent, as the line stands and with its percent
    escapes undone once; None when there is no request line to read.

    The line is searched as raw text and never parsed, so no path, field count, field order or encoding the target or
    the scanner chose decides what is found: a token is held when a search of the line would find it. The escapes are
    undone once as well because that is the one decoding a value goes through before it is matched (_sent_request)."""
    if not isinstance(header, str):
        return None
    line = header.split("\r\n", 1)[0]
    if not line.strip():
        return None
    return {m.group(1) for text in (line, urllib.parse.unquote(line)) for m in HELD_TOKEN.finditer(text)}


def callback_probes(a: argparse.Namespace, zap: Zap, oast: tuple[str, int | None]) -> list[dict[str, str]]:
    """What this OAST call's active scan sent that planted Knight's listener, read from ZAP's own message history after
    the scan: one record for each query value the scan itself set to the whole of http://<listener>:<port>/<token>.

    Nothing is sent to the target: every read is a view of ZAP's loopback API. The active scan's own messages are the
    ones ZAP lists for its one scan (ascan messagesIds). Every other message, the spider's among them, is the baseline
    the scan built its requests from, and the baseline is the planted value itself: a token found
    anywhere in the request line of a request that is not the scan's own (held_tokens) is one the scan did not make,
    whatever path or parameter it sat at there. A link the target planted that names the listener and a token of the
    target's choosing was fetched by the spider first, so that token makes no record on any path, under any name, in
    any encoding. A token of the scan's own is new with each request, so no request before it holds one. A request that
    is not the scan's own and whose request line cannot be read fails the call closed: what it held cannot be told
    from what the scan sent. A record is made only when the value is exactly the address form, with this call's own
    listener and port and a token in its one shape. The rest of a record came from the target (the method, the URL
    without its query, the parameter's name), and is data for Knight's parser to type and cap. A history with more
    messages than HISTORY_MAX_MESSAGES, a scan with more than HISTORY_MAX_SENT, more than HISTORY_MAX_BYTES of request
    and reply text, an answer past MAX_REPORT, or an answer that is not in ZAP's shape raises ScanError, so the report
    is withheld and the call fails closed.
    """
    listener, port = oast
    scans = zap.view("ascan", "scans")
    listed = scans.get("scans") if isinstance(scans, dict) else None
    if not isinstance(listed, list) or len(listed) != 1 or not isinstance(listed[0], dict) or not str(listed[0].get("id", "")).isdigit():
        raise ScanError("ZAP does not list exactly one active scan, so what this scan sent cannot be read; the report is withheld")
    answer = zap.view("ascan", "messagesIds", scanId=str(listed[0]["id"]))
    ids = answer.get("messagesIds") if isinstance(answer, dict) else None
    if not isinstance(ids, list) or not all(isinstance(i, str) and i.isdigit() for i in ids):
        raise ScanError("ZAP's list of the active scan's messages is not a list of message ids; the report is withheld")
    if len(ids) > HISTORY_MAX_SENT:
        raise ScanError(f"the active scan sent more than {HISTORY_MAX_SENT} messages, past the cap on reading them back; the report is withheld")
    sent_ids = set(ids)
    counted = zap.view("core", "numberOfMessages", baseurl=origin(a))
    total = counted.get("numberOfMessages") if isinstance(counted, dict) else None
    if not isinstance(total, str) or not total.isdigit():
        raise ScanError("ZAP's count of its messages is not a count; the report is withheld")
    if int(total) > HISTORY_MAX_MESSAGES:
        raise ScanError(f"ZAP's history holds more than {HISTORY_MAX_MESSAGES} messages, past the cap on reading it back; the report is withheld")
    baseline: set[str] = set()
    sent: list[tuple[str, str, list[tuple[str, str]]]] = []
    read = 0
    # ZAP counts messages from 1. The loop ends at the count read above, so a history that grew meanwhile is not chased.
    for start in range(1, int(total) + 1, HISTORY_PAGE):
        page = zap.view("core", "messages", baseurl=origin(a), start=start, count=HISTORY_PAGE, timeout=120)
        messages = page.get("messages") if isinstance(page, dict) else None
        if not isinstance(messages, list) or len(messages) > HISTORY_PAGE:
            raise ScanError("ZAP's message history is not a list of at most the messages asked for; the report is withheld")
        for message in messages:
            if not isinstance(message, dict) or not isinstance(message.get("id"), str):
                raise ScanError("ZAP's message history holds a message that is not a mapping with an id; the report is withheld")
            read += sum(len(v) for v in message.values() if isinstance(v, str))
            if read > HISTORY_MAX_BYTES:
                raise ScanError(f"ZAP's message history is larger than {HISTORY_MAX_BYTES} bytes, past the cap on reading it back; the report is withheld")
            if message["id"] in sent_ids:
                request = _sent_request(message.get("requestHeader"), a)
                if request is not None:
                    sent.append(request)
                continue
            held = held_tokens(message.get("requestHeader"))
            if held is None:
                raise ScanError("ZAP's message history holds a request that is not the scan's own and has no request line to read, so what the target "
                                "planted cannot be told from what the scan sent; the report is withheld")
            baseline |= held
        if len(messages) < HISTORY_PAGE:
            break
    # The one form a planted value takes. With no port named, no value is this call's own form, so no record is made.
    try:
        host = f"[{listener}]" if ipaddress.ip_address(listener).version == 6 else listener
    except ValueError:
        host = listener
    prefix = f"http://{host}:{port}/"
    probes: set[tuple[str, str, str, str]] = set()
    if port is not None:
        for method, url, fields in sent:
            for name, value in fields:
                token = value[len(prefix):] if value.startswith(prefix) else ""
                if PROBE_TOKEN.fullmatch(token) and token not in baseline:
                    probes.add((method, url, name, token))
    return [{"method": method, "uri": url, "param": name, "token": token} for method, url, name, token in sorted(probes)]


def oast_config(oast: tuple[str, int | None] | None) -> list[str]:
    """oast's settings on ZAP's start line. Inert when `oast` is None, as every non-OAST run keeps it: oast, which
    ascanrules needs to load, keeps its callback listener on loopback and no service for scan rules. For an OAST call
    it points the callback at Knight's listener and turns on Knight's self-hosted callback service, while ZAP binds its
    own callback handler on loopback and Knight's listener on the lab network receives the callbacks (one
    network, no callback network of its own). A listener that is not loopback or Knight's listener is refused here, so
    the active image never builds a start line that names a public OAST server (binding 3)."""
    if oast is None:
        return ["-config", "oast.callback.localaddr=127.0.0.1", "-config", "oast.callback.remoteaddr=127.0.0.1",
                "-config", "oast.activeScanService=None"]
    listener, port = oast
    if not oast_address_ok(listener):
        raise ScanError(f"the OAST callback address {listener!r:.80} is not loopback or Knight's listener; a public OAST server is refused")
    out = ["-config", "oast.callback.localaddr=127.0.0.1", "-config", f"oast.callback.remoteaddr={listener}",
           "-config", f"oast.activeScanService={OAST_SERVICE}"]
    if port is not None:
        out += ["-config", f"oast.callback.port={port}"]
    return out


def zap_command(work: str, home: str, hosts: str, port: int, key: str, oast: tuple[str, int | None] | None = None) -> list[str]:
    """ZAP's start line, the same for a scan and for the build's load check; oast is held inert unless `oast` names
    Knight's listener for an OAST call."""
    return [
        JAVA, HEAP, f"-Djdk.net.hosts.file={hosts}", f"-Duser.home={home}", f"-Djava.io.tmpdir={work}",
        "-jar", ZAP_JAR, "-daemon", "-host", "127.0.0.1", "-port", str(port), "-dir", home, "-silent", "-nostdout",
        "-config", f"api.key={key}",
        "-config", "api.addrs.addr.name=127.0.0.1", "-config", "api.addrs.addr.regex=false",
        "-config", f"connection.defaultUserAgent={USER_AGENT}",
        "-config", "database.recoverylog=false",
    ] + oast_config(oast)


def self_check() -> int:
    """The image build's load check: ZAP started as a scan starts it, with no target, must list every policy's rules.

    The Dockerfile runs it with no network, after harden.py's checks of the files. Its folder, which holds ZAP's
    home, log and the hosts file, is removed before it returns, and a folder it cannot remove fails it too. It first
    runs the oast keep-out audit (oast_build_check), so an image whose wrapper would point oast at a public OAST
    server is never tagged (binding 3), before it starts ZAP.
    """
    problems = oast_build_check()
    if problems:
        for problem in problems:
            print(f"zap active: the oast build check failed: {problem}", file=sys.stderr)
        return 1
    work = tempfile.mkdtemp(prefix="zap-check-", dir="/tmp")
    try:
        rc = _load_check(work)
    finally:
        try:
            shutil.rmtree(work)
        except OSError as exc:
            print(f"zap active: cannot remove the load check's folder {work}: {exc}", file=sys.stderr)
            rc = 1
    return rc


def _load_check(work: str) -> int:
    home = os.path.join(work, "home")
    log_path = os.path.join(work, "zap.out")
    key = secrets.token_hex(24)
    port = free_port()
    hosts = os.path.join(work, "hosts")
    with open(hosts, "w", encoding="ascii") as fh:
        fh.write(f"127.0.0.1 localhost {socket.gethostname()}\n")
    cmd = zap_command(work, home, hosts, port, key)
    # Java keeps no performance data file, whose folder (/tmp/hsperfdata_<user>) it would leave in the image.
    cmd.insert(cmd.index(HEAP) + 1, NO_PERF_DATA)
    zap = Zap(port, key)
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            wait_up(zap, proc)
            rules = rules_loaded(zap)
            beta_rules_held_to_one(zap)
            print(f"zap active: ZAP has loaded every rule of every policy: {', '.join(rules)}", file=sys.stderr)
            return 0
        except (ScanError, OSError, ValueError) as exc:
            print(f"zap active: the load check failed: {str(exc)[:500]}", file=sys.stderr)
            with open(log_path, "rb") as fh:
                fh.seek(max(0, os.path.getsize(log_path) - 2048))
                sys.stderr.write(fh.read().decode("utf-8", "replace"))
            return 1
        finally:
            try:
                zap.action("core", "shutdown")
            # ZAP may already be gone.
            except Exception:  # noqa: BLE001
                pass
            # ZAP has stopped writing to the folder before it is removed.
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=30)


def main(argv: list[str] | None = None) -> int:
    a = args(argv)
    try:
        check(a)
    except ScanError as exc:
        print(exc, file=sys.stderr)
        return 2
    oast = oast_target(a)
    work = tempfile.mkdtemp(prefix="zap-", dir="/tmp")
    home = os.path.join(work, "home")
    log_path = os.path.join(work, "zap.out")
    key = secrets.token_hex(24)
    port = free_port()
    hosts = hosts_file(a, work)
    cmd = zap_command(work, home, hosts, port, key, oast)
    zap = Zap(port, key)
    clean = True
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            wait_up(zap, proc)
            held_inert(zap, oast)
            summary = scan(a, zap)
            no_payload(zap, oast)
            report = zap.call("other", "core", "jsonreport", timeout=120)
            doc = json.loads(report)
            summary["other_rule_alerts_left_out"] = policy_alerts(doc, POLICIES[a.policy])
            if oast is not None:
                # What the scan sent, read from ZAP's own history: the callback rule raises no alert ZAP could report.
                (rule,) = POLICIES[a.policy]
                probes = callback_probes(a, zap, oast)
                doc[PROBES_KEY] = {"pluginid": rule, "sent": probes}
                summary["callback_probes"] = len(probes)
            sys.stdout.buffer.write(json.dumps(doc, ensure_ascii=False).encode())
            sys.stdout.flush()
        # http.client.HTTPException: an answer cut short (IncompleteRead) or a malformed status or header line, which
        # urllib lets through since it wraps only OSError, and which is neither an OSError nor a ValueError.
        except (ScanError, OSError, ValueError, http.client.HTTPException) as exc:
            # The report is not shown whole, so the call fails by name, exit 3, and Knight parses nothing: a write
            # that failed part way can leave a fragment on stdout, which the exit keeps from being read as a report.
            print(f"zap active: {str(exc)[:500]}", file=sys.stderr)
            with open(log_path, "rb") as fh:
                fh.seek(max(0, os.path.getsize(log_path) - 2048))
                sys.stderr.write(fh.read().decode("utf-8", "replace"))
            return 3
        # A ZAP answer of a shape the wrapper does not read (a list where it reads a field, a null where it reads a
        # number) raises something that is none of the above. As zap/baseline.py does, name it and exit 3 rather than
        # leave main a traceback at exit 1, which carries no "zap active:" reason line and no tail of ZAP's log.
        except Exception as exc:  # noqa: BLE001 - every exit from here names the wrapper's own failure, never a report
            print(f"zap active: an answer the wrapper did not expect ({type(exc).__name__}: {str(exc)[:400]})", file=sys.stderr)
            with open(log_path, "rb") as fh:
                fh.seek(max(0, os.path.getsize(log_path) - 2048))
                sys.stderr.write(fh.read().decode("utf-8", "replace"))
            return 3
        finally:
            try:
                zap.action("core", "shutdown")
            # ZAP may already be gone.
            except Exception:  # noqa: BLE001
                pass
            # The same bound and shape as _load_check's: 30 s for the shutdown, then the kill and 30 s more.
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                clean = False
                proc.kill()
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    # ZAP still lives at the bound, and what ends it is the end of its container, which the harness
                    # removes once the call ends. The container's process 1, this wrapper or
                    # docker-init when the Docker daemon sets init, ends when this wrapper exits, and the kernel then
                    # ends every other process in the namespace. Measured on the built image without docker-init: a ZAP
                    # left alive at the wrapper's exit was gone from the host's process table within about 1.1 s, before
                    # `docker run` returned. This is the success path, where the report is already whole on stdout, so
                    # nothing a ZAP still alive holds open is the report; on the exit 3 report-failure path there is no
                    # report to protect and nothing is written to stdout.
                    pass
    # The report is whole on stdout before the teardown, so the call exits 0 and its findings parse as on any scan.
    # A ZAP that its shutdown did not stop is marked in the wrapper's own words, and never in ZAP's text.
    if not clean:
        print(f"zap active: {TEARDOWN}", file=sys.stderr)
        summary["teardown"] = TEARDOWN
    print(json.dumps(summary), file=sys.stderr)
    return 0


def entry(argv: list[str]) -> int:
    """The build's load check when `--self-check` is the one argument; a scan otherwise."""
    return self_check() if argv == [SELF_CHECK] else main(argv)


if __name__ == "__main__":
    sys.exit(entry(sys.argv[1:]))
