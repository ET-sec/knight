#!/usr/bin/python3
"""Knight's ZAP active scan, run inside the hardened active ZAP image.

It scans one origin the way containers/zap/baseline.py does: the in-scope name on one
port, which a hosts file handed to Java resolves to the one address the gate
approved. The egress guard drops traffic to any other address and drops DNS,
and ZAP's own scope (a context holding only this origin, in protected mode)
keeps the spider and the active scanner on it too.

The scan is ZAP's spider, its passive scanner, and then its active scanner
with one named policy from POLICIES and nothing else: every active rule is
turned off, the policy's rules are turned on in a scan policy of Knight's
own, and the rules ZAP reports as on are read back and compared before the
active scan starts. A rule that tests a value changes the query string of the GET
requests the spider found or a seed named and nothing else, and no scan submits a
form with POST. The rules that test no value send requests of their own, which the
comment on POLICIES lists by policy: known addresses, a header or a cookie
changed, TRACE and OPTIONS, and for three published flaws a POST. Requests are held to the scope's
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

With --plan api there is no spider and no seed. The definition the call pins by --definition-sha256
comes on stdin, from the in-image wrapper, and is read before ZAP starts (definition_requests, with its caps), checked
against the pin a third time, and dropped before ZAP takes its heap. Each request it names is built on this origin and
the scope entry's base path, held to the scope pattern, and put into ZAP once through sendRequest with redirects off.
The active scanner then runs on one node at a time, its own method and body, injecting into the query and a JSON or form body
alone; for GraphQL the query text and operation name are kept whole. After the scan the whole of ZAP's history is read
back, and a request to another origin, or with a method or path the call's methods word does not allow, withholds the
report and fails the call (history_check).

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

After the report comes one line more, the last of stdout: how many of the scan's checks got an answer,
{"knight-requests":{"asked":40,"unanswered":3}}, or null for the pair when nobody can say.
The checks are the requests the policy's rules sent. A request that failed got no answer, the spider's included, since
what a lost page held was never tested, and neither did one a gateway answered for its target with a status of GATEWAY.
A target that answered nothing at all fails the call with exit 4 and no report.

When the target refused some of them (BLOCKS), the pair says how many by status, a page refused before the attack
among them, and whether that was every answer the target gave, a 401 being an answer:
{"asked":40,"unanswered":0,"refused":{"403":40},"blocked":true}. A 500 to an attack is no refusal: it is what a rule looks for.

When every attack got one and the same reply and the page gives another to a harmless value, the pair ends with
"alike":"attacks": a filter that sends its own page with a 200 is seen by nothing else.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import itertools
import http.client
import ipaddress
import json
import math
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
from typing import NamedTuple

ZAP_JAR = "/zap/zap-2.17.1.jar"
JAVA = "/usr/bin/java"
HEAP = "-Xmx1g"
USER_AGENT = "knight-zap (authorized security test)"
MAX_SPIDER_MINUTES = 5
MAX_SCAN_MINUTES = 10
MAX_DEPTH = 10
MAX_RATE = 10000  # requests a second, the most a signed scope may name; the scan runs at the scope's own rate
START_SECONDS = 240  # ZAP's start on one CPU
PASSIVE_SECONDS = 300  # the passive scanner's backlog after the scans stop
MAX_REPORT = 16 * 1024 * 1024
SKIP_RULES = (10116,)  # passive rules that describe ZAP itself
HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
# Each policy names the active rule ids it turns on, from the pinned ascanrules and ascanrulesBeta releases; no others run.
# A call turns on exactly what policy_rules gives for its policy, so a call runs one family and no other, and its signature names the family.
# lab-1: SQL injection (rule 40018), the one rule family the first lab target is scanned with.
# lab-oast-1: server-side request forgery (rule 40046), the callback call's rule, which plants Knight's listener
# address in the target's requests so an out-of-band callback confirms the finding. Its own policy; only an OAST call
# (one that names Knight's listener) runs it, and it runs 40046 alone.
# look-paths: GETs for known addresses that should not answer: folder listings (0), Git (41) and Subversion (42) files, Java's
#   /WEB-INF/ (10045), backup names of each page (10095), cross domain files (20016), elmah.axd (40028), trace.axd (40029), .htaccess
#   (40032), .env (40034), a list of hidden files (40035) and Spring's health page (40042). They carry no attack text.
# look-replies: a page asked for again another way and compared: a relative path (10051), browser names (10104), its form
#   tokens (20012), TRACE and OPTIONS with Max-Forwards (40025), made up origins (40040), one cookie fewer (90027).
# files: a value that names a file: path traversal (6), the server's own source by inclusion (43) and by PHP's -s (20017).
# xss: script text in a value, reflected (40012) and stored (40016 writes a marker, 40017 finds it, 40014 tries script there).
#   What the stored check writes stays in the application.
# code: text a server might run: server side includes (40009), XSLT (90017), PHP and ASP (90019), shell commands (90020) and
#   the same by a fifteen second wait (90037), expression language (90025), templates (90035).
# query: text that changes a query: MongoDB operators (40033), XPath (90021).
# known-holes: five published flaws, each by its own request: Shellshock (10048), PHP-CGI (20018, by POST), Spring4Shell
#   (40045, by GET and POST), React2Shell (40048, by POST) and Heartbleed (20015), which opens at most three TLS connections of its
#   own to the target's port, outside ZAP's rate rule and its count.
# requests: the request itself misused: a form's POST sent as GET (10058), a doubled parameter (20014), a redirect elsewhere
#   (20019), a split header (40003), odd values (40008), a refused page by another path or header (40038), a changed cipher
#   text (90024), a cloud metadata address as the Host (90034).
# sql-time: SQL and MongoDB injection seen by a wait of fifteen seconds, held against one of a second: MySQL (40019),
#   Hypersonic (40020), Oracle (40021), PostgreSQL (40022), SQL Server (40027), MongoDB (90039, which asks MongoDB
#   for 15 thousandths of a second and waits for 15 seconds, so it finds no real one). Each wait holds a connection of the target's database.
# crash: a value meant to break a program that does not check it: 2,100 letters (30001), printf's %n and %s (30002), numbers too
#   large to hold (30003). A hit is an error page, and a weak program may stop. 40044 sends entities that unfold to a billion words,
#   only in place of a body that is XML or YAML, which no scan of Knight's sends today.
# remote-file: the address of a third party's page, www.google.com, as a value (7). A weak target fetches that page.
# methods: OPTIONS, then each method the server says it takes and ZAP calls insecure (90028): PUT and PATCH of a small new
#   file, WebDAV's COPY, LOCK, MKCOL, MOVE, PROPFIND, PROPPATCH and UNLOCK on the page itself, TRACE, and a CONNECT through the target to www.google.com.
#   At HIGH and INSANE it tries them all, asked or not. It never sends DELETE.
POLICIES = {
    "lab-1": ("40018",),
    "lab-oast-1": ("40046",),
    "look-paths": ("0", "41", "42", "10045", "10095", "20016", "40028", "40029", "40032", "40034", "40035", "40042"),
    "look-replies": ("10051", "10104", "20012", "40025", "40040", "90027"),
    "files": ("6", "43", "20017"),
    "xss": ("40012", "40014", "40016", "40017"),
    "code": ("40009", "90017", "90019", "90020", "90025", "90035", "90037"),
    "query": ("40033", "90021"),
    "known-holes": ("10048", "20015", "20018", "40045", "40048"),
    "requests": ("10058", "20014", "20019", "40003", "40008", "40038", "90024", "90034"),
    "sql-time": ("40019", "40020", "40021", "40022", "40027", "90039"),
    "crash": ("30001", "30002", "30003", "40044"),
    "remote-file": ("7",),
    "methods": ("90028",),
}
# The policies an api scan may run: those whose rules test a value and keep the request's own method or send a GET, so what the
# methods word allows is what goes. history_check withholds the report of a scan that sent anything else.
API_POLICIES = ("lab-1", "files", "xss", "code", "query", "requests", "sql-time", "crash", "remote-file")
# The two rules of those policies that ask for addresses of their own choosing, outside the definition and the base path the scope
# signs: a refused page by another path (40038) and the cloud metadata addresses (90034). The plain scan runs them, an api scan never.
API_LEFT_OUT = ("40038", "90034")
OAST_POLICY = "lab-oast-1"  # the one policy an OAST call runs, and the one no plain active scan may use
# The rules ZAP's maker ranks beta that a policy may turn on, each named here on purpose. The load check refuses the build
# when a policy names another beta rule the add-on loads, so a rule an update brings or ranks anew is never on by itself.
ACTIVE_BETA_RULES = frozenset({"41", "42", "43", "10051", "10095", "20012", "20014", "20016", "30003", "40025", "40033", "40038", "40040", "40046",
                               "90025", "90027", "90028", "90039"})
# Anti forgery tokens (20012) compares two GETs of a page at `LOW` and repeats the page's own POST above it, so it stands at `LOW`.
LOW_ONLY = ("20012",)
# How sure a rule must be, and how many requests it may send for each value, in ZAP's words. `DEFAULT` is ZAP's own choice, `MEDIUM`.
THRESHOLDS = ("DEFAULT", "LOW", "MEDIUM", "HIGH")
STRENGTHS = ("DEFAULT", "LOW", "MEDIUM", "HIGH", "INSANE")
POLICY_NAME = "knight"  # the scan policy Knight makes in ZAP for this run
# ZAP runs a rule for a whole site once, on the last folder page its walk of the site met, and these ask for their addresses
# beside that page: hidden files (40035), Spring's health page (40042) and React2Shell (40048). So on a site with folders none
# would ask at the root. scan() runs them on the root page by itself first, under a policy of their own.
ROOT_RULES = ("40035", "40042", "40048")
# The policies with a rule that asks for an address of its own or changes a header: its attack carries no value, so a refusal of
# any request of theirs counts, ZAP's analyser's few among them (gateway_replies).
BARE_POLICIES = ("look-paths", "look-replies", "known-holes", "requests", "methods")
ROOT_POLICY = "knight-root"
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
# Knight's own word in the report on how whole the scan was, the key the baseline's wrapper writes too: whether the passive
# scanner emptied its queue, what it had left when ZAP gave a count, and whether the spider or the attack scan was cut.
SCAN_KEY = "knightScan"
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
# How much of the scan got an answer. ZAP's network add-on adds one to `success` or to `failure` under this prefix for
# every request it sends (BaseHttpSender, network 0.33.0); a reply whose body broke off is a success to it.
SEND_COUNTERS = "stats.network.send"
# A finished rule's word in ascan/scanProgress; a skipped or waiting one has another. ZAP 2.17.1 says it of a rule its scan's
# time limit stopped too (seen on the built image, 14 of 26 checks sent), so a scan's time is held to the limit beside it (in_time).
RULE_DONE = "Complete"
# The statuses a proxy or a gateway answers with for a target that did not, held equal to knight.parse.GATEWAY by a test.
GATEWAY = frozenset({429, 502, 503, 504})
# The statuses of a block, held equal to knight.parse.BLOCKS by the same test.
BLOCKS = frozenset({401, 403, 407, 429, *range(500, 600)})
STORED_STATUS = re.compile(r"HTTP/[0-9](?:\.[0-9])? ([0-9]{3})(?: .*)?")
# History entries that hold no reply of the target's: the types ZAP gives a seed it never sent and a reply it made up,
# and the phrases it makes replies up with, both as containers/zap/baseline.py pins them.
NO_REPLY_TYPES = ("0", "19")
MADE_UP = ("HTTP/1.1 400 ZAP IO Error", "ZAP Error", "ZAP SSL Error")
COUNT_KEY = "knight-requests"
# The most time the count may take of the call's, all its reads of ZAP's history together: ZAP walks the history from its first
# entry for each page, and a report that is whole must not be lost to a count. Each profile's time limit has room for it.
COUNT_SECONDS = 60
UNREACHED_EXIT = 4
OVERSIZED = object()  # a history entry whose answer alone, read by itself, is larger than MAX_REPORT
SELF_CHECK = "--self-check"  # the build's load check (containers/zap-active/Dockerfile), asked for alone
NO_PERF_DATA = "-XX:-UsePerfData"
# The wrapper's own words, on stderr and in the summary, for a scan whose ZAP did not stop on its shutdown call.
TEARDOWN = "the scanner did not stop cleanly after the scan"
# The reason a --host that is an IPv6 literal is refused before ZAP starts, until Knight's ZAP image takes IPv6.
IPV6_LITERAL = "--host is an IPv6 literal, which Knight refuses before ZAP starts: ZAP 2.17.0's spider and accessUrl escape a literal's brackets (http://%5B::1%5D:8000/), and its network add-on then cannot reach the host, so Knight refuses the literal; reach an IPv6 host by a name; row Z6L closes this"


class ScanError(Exception):
    """The scan cannot go on; the message says why."""


class Unreached(ScanError):
    """The target answered nothing, so there is no report; the message says when. The wrapper exits UNREACHED_EXIT."""


class TooLarge(ScanError):
    """ZAP's answer is larger than MAX_REPORT."""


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


# The API definition reader. A zap.api call hands the wrapper one definition, OpenAPI 3 or a GraphQL
# introspection result, in JSON or YAML, as the file the owner listed in the signed scope by its SHA-256. The file is one
# an outsider may have written, so it is read here, inside the container, before ZAP starts, with the limits below,
# and nothing it says names where a request goes: every URL is this call's origin, then the scope entry's base path,
# then a path the definition names, held to the seed characters and to the scope pattern. A server list, an absolute
# link, a $ref to anything but this document, an anchor, an alias or a tag never reaches a request. What is read is
# counted; what is refused stops the call with nothing sent, in fixed words that quote nothing of the file.
MAX_DEFINITION_BYTES = 4 * 1024 * 1024
DEFINITION_DEPTH = 64  # nesting of objects and lists, in either format
DEFINITION_TOKENS = 200_000  # JSON's {, [ and , outside strings, counted before json reads the bytes
DEFINITION_EVENTS = 200_000  # YAML's parser events, counted as they come
REF_DEPTH = 32  # $ref links followed from one place
REF_NODES = 100_000  # values looked at while $ref links are followed, over the whole read
MAX_OPERATIONS_READ = 500
MAX_OPERATIONS_BUILT = 200
MAX_PARAMETERS = 64  # per operation
MAX_PROPERTIES = 32  # per body object
BODY_DEPTH = 4
# Values built for one body, every object, list and scalar counted: a $ref used at each level fans out, so the shape
# caps alone let one body reach 32 to the 4th values. Past it the operation is skipped. A null
# counts too, and so does each allOf part and each property entry the body's objects hold, valid
# name or not, against MAX_BODY_WORK, so one counted value cannot cost a walk of a whole large mapping.
MAX_BODY_VALUES = 1024
MAX_BODY_WORK = 16_384
MAX_PATH_CHARS = 1024
GRAPHQL_TYPES = 2000
GRAPHQL_FIELDS = 20_000
GRAPHQL_ARGUMENTS = 32  # per field
GRAPHQL_TYPE_DEPTH = 8  # GraphQL's non-null and list wrappers around one named type
API_KINDS = ("openapi", "graphql")
API_FORMATS = ("json", "yaml")
# Where the image holds 16 of the 17 Python files of the PyYAML release its pinned base ships, all but cyaml.py (containers/zap-active/Dockerfile
# copies them after the harden check, which strips the base's own copy, and pins each by SHA-256). read_yaml puts the
# folder first on the import path when it is there; a test host reads with the PyYAML its dev lock pins, the same release.
PYYAML = "/opt/knight/pyyaml"
# Each methods word adds to the one before it; GraphQL queries go as POST under read.
API_METHODS = {"read": ("GET", "HEAD"), "write": ("GET", "HEAD", "POST", "PUT", "PATCH"),
               "destructive": ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")}
API_VALUES = ("fixed", "examples")
SEGMENT = re.compile(r"[A-Za-z0-9._~-]{1,128}")
API_NAME = re.compile(r"[A-Za-z0-9._~-]{1,64}")
GRAPHQL_NAME = re.compile(r"[_A-Za-z][_0-9A-Za-z]{0,63}")
# An example value is sent under values: examples only in the form of its schema's type, and
# never as an address in any spelling a resolver reads, whatever type the definition gives it: a
# string, or a value of a type this reader does not know, is a short word of letters, digits, _ and - that is not localhost and
# not a hexadecimal number; an integer, a
# number or digits alone under any type is plain decimal and not an address number (address_number: 2130706433 is
# 127.0.0.1 to inet_aton, 169.16689662 is 169.254.169.254, 0 is 0.0.0.0); a boolean is true or false. A word of one
# label, such as metadata, cannot be told from a host name and is sent as a word.
SAFE_EXAMPLE = re.compile(r"[A-Za-z0-9_-]{1,64}")
SAFE_NUMBER = {"integer": re.compile(r"-?(0|[1-9][0-9]{0,17})"), "number": re.compile(r"-?(0|[1-9][0-9]{0,17})(\.[0-9]{1,17})?"),
               "boolean": re.compile(r"true|false")}
ADDRESS_WORD = re.compile(r"0[xX][0-9A-Fa-f]*")
# inet_aton reads a whole number n as the address n, so below 2**24 it is an address in 0.0.0.0/8, which no route
# reaches but 0 itself.
LOW_ADDRESSES = 1 << 24
POINTER_INDEX = re.compile(r"0|[1-9][0-9]{0,8}")
FIXED_WORDS = {"string": "knight", "integer": "1", "number": "1", "boolean": "true"}
GRAPHQL_FIXED = {"String": "knight", "ID": "knight", "Int": 1, "Float": 1, "Boolean": True}
YAML_NULL = frozenset({"", "~", "null", "Null", "NULL"})
YAML_TRUE = frozenset({"true", "True", "TRUE"})
YAML_FALSE = frozenset({"false", "False", "FALSE"})
YAML_INT = re.compile(r"-?(0|[1-9][0-9]{0,30})")
YAML_FLOAT = re.compile(r"-?(0|[1-9][0-9]{0,30})(\.[0-9]{1,30})?([eE][-+]?[0-9]{1,3})?")
DEFINITION_REFUSED = "the API definition is refused ({}); nothing was scanned"


class ApiRequest:
    """One request the definition names, built on this call's origin: its method, its URL, and its body and the body's
    type for a write, or None."""

    __slots__ = ("method", "url", "body", "content_type")

    def __init__(self, method: str, url: str, body: str | None = None, content_type: str | None = None) -> None:
        self.method, self.url, self.body, self.content_type = method, url, body, content_type

    def __repr__(self) -> str:
        return f"ApiRequest({self.method!r}, {self.url!r}, {self.body!r}, {self.content_type!r})"


def refused(why: str) -> ScanError:
    return ScanError(DEFINITION_REFUSED.format(why))


def _duplicate_free(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise refused("a key is repeated in one object")
        out[key] = value
    return out


def _no_constant(_name: str) -> object:
    raise refused("it holds NaN or Infinity, which JSON does not")


def read_json(data: bytes) -> object:
    """The document in `data`, read by Python's json after one pass over the bytes outside strings that refuses nesting
    past DEFINITION_DEPTH and more than DEFINITION_TOKENS of {, [ and ,, so a flood or a deep nest is refused before
    json builds anything (100,000 brackets raise RecursionError in json, probe P8). Repeated keys, NaN and Infinity,
    and bytes that are not UTF-8 are refused."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise refused("it is not UTF-8") from None
    depth = tokens = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            tokens += 1
            if depth > DEFINITION_DEPTH:
                raise refused(f"it nests deeper than {DEFINITION_DEPTH}")
        elif ch in "}]":
            depth -= 1
        elif ch == ",":
            tokens += 1
        if tokens > DEFINITION_TOKENS:
            raise refused(f"it holds more than {DEFINITION_TOKENS} values")
    try:
        return json.loads(text, object_pairs_hook=_duplicate_free, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        raise refused("it is not one JSON document") from None


def _yaml_scalar(value: str, plain: bool) -> object:
    """A YAML scalar as JSON's types alone: a quoted or block scalar is text; a plain one is null, true, false, a whole
    number or a decimal number in YAML 1.2's JSON spelling, and text otherwise, so 2026-12-02, yes and 0x1F stay text."""
    if not plain:
        return value
    if value in YAML_NULL:
        return None
    if value in YAML_TRUE:
        return True
    if value in YAML_FALSE:
        return False
    if YAML_INT.fullmatch(value):
        return int(value)
    if YAML_FLOAT.fullmatch(value):
        return float(value)
    return value


def read_yaml(data: bytes) -> object:
    """The document in `data`, built from PyYAML's pure Python parser events alone: no constructor and no resolver of
    PyYAML's runs, so nothing but JSON's types is ever made. An anchor, an alias, a tag, a tag directive, a merge key,
    a key that is not a scalar, a repeated key, a second document, nesting past DEFINITION_DEPTH and more than
    DEFINITION_EVENTS events refuse the file as they come, before the rest is read. Bytes that are not UTF-8, and
    anything PyYAML's reader or parser refuses, such as a control character, refuse it too."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise refused("it is not UTF-8") from None
    if os.path.isdir(PYYAML) and PYYAML not in sys.path:
        sys.path.insert(0, PYYAML)
    from yaml import events as ev
    from yaml.error import YAMLError
    from yaml.parser import Parser
    from yaml.reader import Reader
    from yaml.scanner import Scanner

    class Events(Reader, Scanner, Parser):
        def __init__(self, stream: str) -> None:
            Reader.__init__(self, stream)
            Scanner.__init__(self)
            Parser.__init__(self)

    # Each open collection is [container, key waiting for its value or None, keys seen]; a list has no keys.
    stack: list[list] = []
    root: list[object] = []
    documents = count = 0
    try:
        events = Events(text)
        while events.check_event():
            event = events.get_event()
            count += 1
            if count > DEFINITION_EVENTS:
                raise refused(f"it holds more than {DEFINITION_EVENTS} values")
            if isinstance(event, ev.AliasEvent) or getattr(event, "anchor", None) is not None:
                raise refused("it uses a YAML anchor or alias")
            if getattr(event, "tag", None) is not None:
                raise refused("it uses a YAML tag")
            if isinstance(event, ev.DocumentStartEvent):
                documents += 1
                if documents > 1 or event.tags:
                    raise refused("it is not one YAML document without directives")
                continue
            if isinstance(event, (ev.StreamStartEvent, ev.StreamEndEvent, ev.DocumentEndEvent)):
                continue
            if isinstance(event, (ev.MappingEndEvent, ev.SequenceEndEvent)):
                done = stack.pop()[0]
                value: object = done
            elif isinstance(event, ev.MappingStartEvent):
                stack.append([{}, None, set()])
                if len(stack) > DEFINITION_DEPTH:
                    raise refused(f"it nests deeper than {DEFINITION_DEPTH}")
                continue
            elif isinstance(event, ev.SequenceStartEvent):
                stack.append([[], None, None])
                if len(stack) > DEFINITION_DEPTH:
                    raise refused(f"it nests deeper than {DEFINITION_DEPTH}")
                continue
            elif isinstance(event, ev.ScalarEvent):
                plain = event.style is None
                top = stack[-1] if stack else None
                if top is not None and isinstance(top[0], dict) and top[1] is None:
                    # A key: its text as written, so 200 and "200" are one key, as JSON has them.
                    if plain and event.value == "<<":
                        raise refused("it uses a YAML merge key")
                    if event.value in top[2]:
                        raise refused("a key is repeated in one object")
                    top[1] = event.value
                    top[2].add(event.value)
                    continue
                value = _yaml_scalar(event.value, plain)
            else:
                raise refused("it holds a YAML event the reader does not read")
            if not stack:
                root.append(value)
                continue
            top = stack[-1]
            if isinstance(top[0], dict):
                if top[1] is None:
                    raise refused("a key is not text")
                top[0][top[1]] = value
                top[1] = None
            else:
                top[0].append(value)
    except YAMLError:
        raise refused("it is not one YAML document") from None
    except RecursionError:
        raise refused(f"it nests deeper than {DEFINITION_DEPTH}") from None
    if len(root) != 1:
        raise refused("it is not one YAML document")
    return root[0]


class _Refs:
    """Follows a document's own $ref links: a text starting #/ alone, read as a JSON pointer, at most REF_DEPTH from one
    place, at most REF_NODES values over the whole read, and never round a cycle."""

    def __init__(self, doc: object) -> None:
        self.doc = doc
        self.nodes = 0
        self.resolved = 0

    def check_all(self) -> None:
        """Refuse the document when any $ref in it, read or not, names anything but this document."""
        # Not counted against REF_NODES: the walk is bounded by DEFINITION_TOKENS and DEFINITION_EVENTS already.
        todo = [self.doc]
        while todo:
            node = todo.pop()
            if isinstance(node, dict):
                if "$ref" in node and not (isinstance(node["$ref"], str) and node["$ref"].startswith("#/")
                                           and "%" not in node["$ref"]):
                    raise refused("a $ref names something outside this document")
                todo.extend(node.values())
            elif isinstance(node, list):
                todo.extend(node)

    def _spend(self) -> None:
        self.nodes += 1
        if self.nodes > REF_NODES:
            raise refused(f"following its $ref links looks at more than {REF_NODES} values")

    def _pointer(self, ref: str) -> object:
        node = self.doc
        for raw in ref[2:].split("/"):
            part = raw.replace("~1", "/").replace("~0", "~")
            self._spend()
            if isinstance(node, dict) and part in node:
                node = node[part]
            elif isinstance(node, list) and POINTER_INDEX.fullmatch(part) and int(part) < len(node):
                node = node[int(part)]
            else:
                raise refused("a $ref names nothing in this document")
        return node

    def get(self, node: object) -> object:
        """`node` with its $ref links followed."""
        seen: list[str] = []
        while isinstance(node, dict) and "$ref" in node:
            ref = node["$ref"]
            if ref in seen:
                raise refused("its $ref links go round a cycle")
            seen.append(ref)
            if len(seen) > REF_DEPTH:
                raise refused(f"its $ref links go deeper than {REF_DEPTH}")
            node = self._pointer(ref)
            self.resolved += 1
        return node


def address_number(text: str) -> bool:
    """Whether plain decimal `text` may be read by a resolver as a usable IPv4 address: a whole number that is 0 or at
    least LOW_ADDRESSES, or a number with a fraction whose whole part is not 0 (inet_aton's a.b form) or whose value is
    0. A negative number no resolver reads as an address."""
    if text.startswith("-"):
        return False
    whole, _, fraction = text.partition(".")
    if not fraction:
        return int(whole) == 0 or int(whole) >= LOW_ADDRESSES
    return whole != "0" or int(fraction) == 0


def safe_example(kind: str, text: str) -> bool:
    """Whether example `text` may be sent for a value of JSON schema type `kind` (SAFE_EXAMPLE's comment)."""
    # Digits alone are a number whatever the definition calls the type: it may name one this reader does not know.
    if kind not in SAFE_NUMBER and text.isascii() and text.isdigit():
        kind = "integer"
    if kind in SAFE_NUMBER:
        return bool(SAFE_NUMBER[kind].fullmatch(text)) and (kind == "boolean" or not address_number(text))
    return bool(SAFE_EXAMPLE.fullmatch(text)) and not ADDRESS_WORD.fullmatch(text) and text.lower() != "localhost"


class _Plan:
    """What one read builds: the requests and the counts the summary reports. The counts name kinds of things and
    never quote the definition."""

    def __init__(self, methods: str, values: str, base: str, pattern: str) -> None:
        self.methods, self.values, self.base, self.pattern = methods, values, base, pattern
        self.requests: list[ApiRequest] = []
        self.counts = {"operations_read": 0, "operations_built": 0, "servers_named": 0, "refs_resolved": 0,
                       "examples_used": 0, "examples_refused": 0}
        self.skipped: dict[str, int] = {}

    def skip(self, why: str) -> None:
        self.skipped[why] = self.skipped.get(why, 0) + 1

    def add(self, request: ApiRequest) -> bool:
        """Keep `request` when the built cap allows; False when it is full."""
        if len(self.requests) >= MAX_OPERATIONS_BUILT:
            self.skip("over_built_cap")
            return False
        # Every URL is built from the origin and checked characters; this holds it to the scope pattern again.
        if not re.fullmatch(self.pattern, request.url):
            raise refused("a built request does not stay on the scanned origin")
        self.requests.append(request)
        self.counts["operations_built"] = len(self.requests)
        return True

    def value(self, kind: str, candidates: list[object]) -> str:
        """The text sent for one value of JSON schema type `kind`: under values fixed, Knight's word for the type; under
        examples, the first candidate (an example, a default, the first enum value) in the safe form of its type
        (safe_example), passing over each one that is not, and the fixed word when none is."""
        fixed = FIXED_WORDS.get(kind, "knight")
        if self.values != "examples":
            return fixed
        for candidate in candidates:
            if isinstance(candidate, bool):
                text = "true" if candidate else "false"
            elif isinstance(candidate, int):
                text = str(candidate)
            elif isinstance(candidate, float) and candidate == candidate and abs(candidate) != float("inf"):
                text = repr(candidate)
            elif isinstance(candidate, str):
                text = candidate
            else:
                continue
            if safe_example(kind, text):
                self.counts["examples_used"] += 1
                return text
            self.counts["examples_refused"] += 1
        return fixed

    def done(self) -> tuple[list[ApiRequest], dict[str, object]]:
        sent: dict[str, int] = {}
        for request in self.requests:
            sent[request.method] = sent.get(request.method, 0) + 1
        counts: dict[str, object] = dict(self.counts)
        counts["skipped"] = dict(sorted(self.skipped.items()))
        counts["sent_by_method"] = dict(sorted(sent.items()))
        return self.requests, counts


def _candidates(refs: _Refs, *nodes: object) -> list[object]:
    """The example, default and first enum value of each node in order, followed through $ref."""
    out: list[object] = []
    for node in nodes:
        node = refs.get(node)
        if not isinstance(node, dict):
            continue
        for key in ("example", "default"):
            if key in node:
                out.append(node[key])
        if isinstance(node.get("enum"), list) and node["enum"]:
            out.append(node["enum"][0])
    return out


def _schema_type(schema: object) -> str:
    kind = schema.get("type") if isinstance(schema, dict) else None
    if isinstance(kind, list):  # OpenAPI 3.1 allows a list, such as [string, "null"]
        kind = next((k for k in kind if k != "null"), None)
    return kind if isinstance(kind, str) else "string"


class _OverBodyCap(Exception):
    """A body past MAX_BODY_VALUES or MAX_BODY_WORK; _openapi_request skips its operation."""


def _spend(budget: list[int], which: int) -> None:
    """Spend one of a body's values (0) or of its work (1), raising _OverBodyCap past the cap."""
    budget[which] += 1
    if budget[which] > (MAX_BODY_VALUES, MAX_BODY_WORK)[which]:
        raise _OverBodyCap


def _body_value(plan: _Plan, refs: _Refs, schema: object, depth: int, budget: list[int]) -> object:
    """A value for a body built from its schema: an object of at most MAX_PROPERTIES properties whose names are in
    the API name set, a list of one item, or a scalar by plan.value. Past BODY_DEPTH a value is null. Each value, a
    null and a oneOf or anyOf choice among them, spends one of `budget`'s values, each allOf part and property entry
    looked at spends one of its work, and _OverBodyCap is raised when the body would pass either cap."""
    _spend(budget, 0)
    schema = refs.get(schema)
    if not isinstance(schema, dict) or depth > BODY_DEPTH:
        return None
    for key in ("oneOf", "anyOf"):
        if isinstance(schema.get(key), list) and schema[key]:
            return _body_value(plan, refs, schema[key][0], depth + 1, budget)
    kind = _schema_type(schema)
    properties: dict[str, object] = {}
    parts = schema.get("allOf") if isinstance(schema.get("allOf"), list) else []
    for part in itertools.chain((schema,), parts):  # read one by one, so a long list stops at the cap
        _spend(budget, 1)
        part = refs.get(part)
        if isinstance(part, dict) and isinstance(part.get("properties"), dict):
            kind = "object"
            for name, sub in part["properties"].items():
                _spend(budget, 1)
                properties[name] = sub
    if kind == "object":
        out: dict[str, object] = {}
        for name, sub in properties.items():
            if len(out) >= MAX_PROPERTIES:
                plan.skip("over_property_cap")
                break
            if not API_NAME.fullmatch(name):
                plan.skip("property_name")
                continue
            out[name] = _body_value(plan, refs, sub, depth + 1, budget)
        return out
    if kind == "array":
        return [_body_value(plan, refs, schema.get("items"), depth + 1, budget)]
    text = plan.value(kind, _candidates(refs, schema))
    if kind in ("integer", "number") and YAML_FLOAT.fullmatch(text):
        return int(text) if YAML_INT.fullmatch(text) else float(text)
    if kind == "boolean":
        return text == "true"
    return text


def _openapi_path(path: object) -> list[tuple[str, str]] | None:
    """The segments of a path the definition names, each ("literal", text) or ("param", name), or None when the path is
    not one Knight sends: not text, too long, not starting /, an empty, . or .. segment, a character outside the seed
    set (so no scheme, host, @, %, \\, ? or #), or a template that is not a whole segment."""
    if not isinstance(path, str) or not path.startswith("/") or len(path) > MAX_PATH_CHARS:
        return None
    parts = path[1:].split("/")
    trailing = len(parts) > 1 and parts[-1] == ""
    if trailing:
        parts = parts[:-1]  # one trailing slash, kept on the URL as the definition names it
    if parts == [""]:
        return None if trailing else []  # // is an empty segment, never the root
    out: list[tuple[str, str]] = []
    for part in parts:
        if part.startswith("{") and part.endswith("}") and API_NAME.fullmatch(part[1:-1]):
            out.append(("param", part[1:-1]))
        elif SEGMENT.fullmatch(part) and part not in (".", ".."):
            out.append(("literal", part))
        else:
            return None
    return out + [("literal", "")] if trailing else out


def _count_servers(node: object) -> int:
    return 1 if isinstance(node, dict) and "servers" in node else 0


def openapi_requests(doc: object, plan: _Plan, refs: _Refs) -> None:
    if not isinstance(doc, dict) or "swagger" in doc or not (isinstance(doc.get("openapi"), str) and doc["openapi"].startswith("3.")):
        raise refused("it is not an OpenAPI 3 document; Swagger 2.0 is not read")
    plan.counts["servers_named"] = _count_servers(doc)
    allowed = API_METHODS[plan.methods]
    paths = doc.get("paths")
    if not isinstance(paths, dict):
        raise refused("it holds no paths object")
    for path, item in paths.items():
        item = refs.get(item)
        if not isinstance(item, dict):
            plan.skip("path_item")
            continue
        plan.counts["servers_named"] += _count_servers(item)
        segments = _openapi_path(path)
        shared = item.get("parameters") if isinstance(item.get("parameters"), list) else []
        for verb in ("get", "head", "post", "put", "patch", "delete", "options", "trace"):
            if verb not in item:
                continue
            if plan.counts["operations_read"] >= MAX_OPERATIONS_READ:
                plan.skip("over_read_cap")
                continue
            plan.counts["operations_read"] += 1
            operation = refs.get(item[verb])
            plan.counts["servers_named"] += _count_servers(operation)
            method = verb.upper()
            if method not in API_METHODS["destructive"]:
                plan.skip("method_never_sent")
                continue
            if method not in allowed:
                plan.skip("method_not_allowed")
                continue
            if segments is None:
                plan.skip("path")
                continue
            if not isinstance(operation, dict):
                plan.skip("operation")
                continue
            request = _openapi_request(plan, refs, method, segments, shared, operation)
            if request is not None and not plan.add(request):
                return


def _openapi_request(plan: _Plan, refs: _Refs, method: str, segments: list[tuple[str, str]], shared: list[object],
                     operation: dict[str, object]) -> ApiRequest | None:
    own = operation.get("parameters") if isinstance(operation.get("parameters"), list) else []
    by_key: dict[tuple[str, str], dict[str, object]] = {}
    for raw in [*shared, *own]:  # an operation's own parameter replaces the path item's of one name and place
        param = refs.get(raw)
        if isinstance(param, dict) and isinstance(param.get("name"), str) and isinstance(param.get("in"), str):
            by_key[(param["in"], param["name"])] = param
    if len(by_key) > MAX_PARAMETERS:
        plan.skip("over_parameter_cap")
        return None
    filled: dict[str, str] = {}
    query: list[tuple[str, str]] = []
    for (place, name), param in by_key.items():
        if place in ("header", "cookie"):
            plan.skip("header_or_cookie_parameter")
            continue
        if not API_NAME.fullmatch(name):
            if place == "path":
                plan.skip("path_parameter_name")
                return None
            plan.skip("parameter_name")
            continue
        schema = refs.get(param.get("schema"))
        text = plan.value(_schema_type(schema), _candidates(refs, param, schema))
        if place == "path":
            filled[name] = text
        elif place == "query":
            query.append((name, text))
        else:
            plan.skip("parameter_place")
    parts = []
    for kind, text in segments:
        if kind == "param" and text not in filled:
            plan.skip("path_parameter_missing")
            return None
        parts.append(filled[text] if kind == "param" else text)
    url = plan.base + "/" + "/".join(parts)
    if query:
        url += "?" + "&".join(f"{n}={v}" for n, v in query)
    if method not in ("POST", "PUT", "PATCH"):
        return ApiRequest(method, url)
    body = refs.get(operation.get("requestBody"))
    content = refs.get(body.get("content")) if isinstance(body, dict) else None
    if not isinstance(content, dict):
        return ApiRequest(method, url, "", None)
    for media, form in (("application/json", False), ("application/x-www-form-urlencoded", True)):
        entry = refs.get(content.get(media))
        if isinstance(entry, dict):
            try:
                value = _body_value(plan, refs, entry.get("schema"), 1, [0, 0])
            except _OverBodyCap:
                plan.skip("over_body_cap")
                return None
            if not form:
                return ApiRequest(method, url, json.dumps(value, separators=(",", ":")), media)
            if not isinstance(value, dict):
                plan.skip("form_body")
                return None
            fields = [(k, v) for k, v in value.items() if isinstance(v, (str, int, float)) and not isinstance(v, bool)]
            return ApiRequest(method, url, "&".join(f"{k}={v}" for k, v in fields), media)
    plan.skip("body_type")
    return None


def _graphql_type(ref: object, depth: int = 0) -> tuple[str, str, str] | None:
    """A field's or argument's type as (its GraphQL spelling, the named type's kind, the named type's name), or None
    for one that is not GraphQL's non-null and list wrappers, at most GRAPHQL_TYPE_DEPTH, round one named type."""
    if not isinstance(ref, dict) or depth > GRAPHQL_TYPE_DEPTH:
        return None
    kind = ref.get("kind")
    if kind in ("NON_NULL", "LIST"):
        inner = _graphql_type(ref.get("ofType"), depth + 1)
        if inner is None:
            return None
        return (f"{inner[0]}!" if kind == "NON_NULL" else f"[{inner[0]}]"), inner[1], inner[2]
    name = ref.get("name")
    if isinstance(kind, str) and isinstance(name, str) and GRAPHQL_NAME.fullmatch(name):
        return name, kind, name
    return None


def graphql_requests(doc: object, plan: _Plan) -> None:
    data = doc.get("data") if isinstance(doc, dict) and isinstance(doc.get("data"), dict) else doc
    schema = data.get("__schema") if isinstance(data, dict) else None
    if not isinstance(schema, dict) or not isinstance(schema.get("types"), list):
        raise refused("it is not a GraphQL introspection result")
    if len(schema["types"]) > GRAPHQL_TYPES:
        raise refused(f"it holds more than {GRAPHQL_TYPES} types")
    types: dict[str, dict[str, object]] = {}
    fields_seen = 0
    for named in schema["types"]:
        if isinstance(named, dict) and isinstance(named.get("name"), str) and GRAPHQL_NAME.fullmatch(named["name"]):
            if named.get("fields") is not None and not isinstance(named.get("fields"), list):
                raise refused("a type's fields is not a list")
            fields = named.get("fields") or []
            fields_seen += len(fields)
            if fields_seen > GRAPHQL_FIELDS:
                raise refused(f"it holds more than {GRAPHQL_FIELDS} fields")
            types[named["name"]] = named
    roots = [("query", schema.get("queryType"))]
    if plan.methods != "read":
        roots.append(("mutation", schema.get("mutationType")))
    elif isinstance(schema.get("mutationType"), dict):
        plan.skip("mutation_not_allowed")
    for operation, root in roots:
        root_type = types.get(root.get("name")) if isinstance(root, dict) and isinstance(root.get("name"), str) else None
        if root_type is None:
            continue
        for field in root_type.get("fields") or []:
            if plan.counts["operations_read"] >= MAX_OPERATIONS_READ:
                plan.skip("over_read_cap")
                return
            plan.counts["operations_read"] += 1
            request = _graphql_request(plan, types, operation, field, len(plan.requests))
            if request is not None and not plan.add(request):
                return


def _graphql_request(plan: _Plan, types: dict[str, dict[str, object]], operation: str, field: object, n: int) -> ApiRequest | None:
    if not isinstance(field, dict) or not isinstance(field.get("name"), str) or not GRAPHQL_NAME.fullmatch(field["name"]):
        plan.skip("field_name")
        return None
    args = field.get("args") if isinstance(field.get("args"), list) else []
    if len(args) > GRAPHQL_ARGUMENTS:
        plan.skip("over_argument_cap")
        return None
    declared: list[str] = []
    passed: list[str] = []
    variables: dict[str, object] = {}
    for arg in args:
        spelled = _graphql_type(arg.get("type")) if isinstance(arg, dict) else None
        name = arg.get("name") if isinstance(arg, dict) else None
        required = spelled is not None and spelled[0].endswith("!")
        # An argument Knight cannot fill (an input object, a name or type it does not read, an enum under fixed) is
        # left out when it may be, and the field is skipped when it is required. GraphQL takes one value for a list.
        value = None
        if spelled is not None and isinstance(name, str) and GRAPHQL_NAME.fullmatch(name) and spelled[1] in ("SCALAR", "ENUM"):
            value = _graphql_value(plan, types, spelled, arg)
        if value is None:
            plan.skip("argument")
            if required or spelled is None:
                return None
            continue
        declared.append(f"${name}: {spelled[0]}")
        passed.append(f"{name}: ${name}")
        variables[name] = value
    returned = _graphql_type(field.get("type"))
    if returned is None:
        plan.skip("field_type")
        return None
    selection = ""
    if returned[1] in ("OBJECT", "INTERFACE"):
        inner = types.get(returned[2], {})
        names = [f["name"] for f in (inner.get("fields") or []) if isinstance(f, dict) and isinstance(f.get("name"), str)
                 and GRAPHQL_NAME.fullmatch(f["name"]) and (_graphql_type(f.get("type")) or ("", "", ""))[1] in ("SCALAR", "ENUM")
                 and not f.get("args")]
        selection = " { " + " ".join(names[:MAX_PROPERTIES] or ["__typename"]) + " }"
    elif returned[1] not in ("SCALAR", "ENUM"):
        selection = " { __typename }"  # a type of several object types, whose fields differ
    op_name = f"knight_{'q' if operation == 'query' else 'm'}{n}"
    head = f"{operation} {op_name}" + (f"({', '.join(declared)})" if declared else "")
    call = field["name"] + (f"({', '.join(passed)})" if passed else "")
    body = {"query": f"{head} {{ {call}{selection} }}", "operationName": op_name, "variables": variables}
    return ApiRequest("POST", plan.base, json.dumps(body, separators=(",", ":")), "application/json")


def _graphql_value(plan: _Plan, types: dict[str, dict[str, object]], spelled: tuple[str, str, str], arg: dict[str, object]) -> object:
    """A variable's value. A scalar takes Knight's fixed word for its type, or under examples a safe default value. An
    enum has no fixed word: under examples it takes a safe default or its first value, and under fixed it is left out
    (None)."""
    default = arg.get("defaultValue")
    candidates: list[object] = [default.strip('"')] if isinstance(default, str) else []
    if spelled[1] == "ENUM":
        if plan.values != "examples":
            return None
        listed = types.get(spelled[2], {}).get("enumValues")
        names = [v["name"] for v in (listed if isinstance(listed, list) else [])
                 if isinstance(v, dict) and isinstance(v.get("name"), str) and GRAPHQL_NAME.fullmatch(v["name"])]
        return plan.value("string", [*candidates, *names[:1]]) if names else None
    fixed = GRAPHQL_FIXED.get(spelled[2], "knight")
    kind = {"Int": "integer", "Float": "number", "Boolean": "boolean"}.get(spelled[2], "string")
    text = plan.value(kind, candidates)
    if kind == "string":
        return text
    if kind == "boolean":
        return text == "true" if text in ("true", "false") else fixed
    if kind == "integer":
        return int(text) if YAML_INT.fullmatch(text) else fixed
    return float(text) if YAML_FLOAT.fullmatch(text) else fixed


def definition_requests(data: bytes, kind: str, fmt: str, base_path: str, methods: str, values: str, base: str,
                        pattern: str) -> tuple[list[ApiRequest], dict[str, object]]:
    """The requests one API definition names, built on this call's origin, and the counts for the summary.

    `base` is the origin and the scope entry's base path (origin(a) + base_path, with no trailing slash for OpenAPI;
    GraphQL's endpoint whole); `pattern` is scope_regex(a), which every URL is held to. A refusal raises ScanError in
    DEFINITION_REFUSED's words, before any request is built."""
    if kind not in API_KINDS or fmt not in API_FORMATS or methods not in API_METHODS or values not in API_VALUES:
        raise refused("the call names a kind, format, methods or values word the reader does not know")
    if len(data) > MAX_DEFINITION_BYTES:
        raise refused(f"it is larger than {MAX_DEFINITION_BYTES} bytes")
    doc = read_json(data) if fmt == "json" else read_yaml(data)
    refs = _Refs(doc)
    refs.check_all()
    plan = _Plan(methods, values, base.rstrip("/") if kind == "openapi" else base, pattern)
    if kind == "openapi":
        openapi_requests(doc, plan, refs)
    else:
        graphql_requests(doc, plan)
    plan.counts["refs_resolved"] = refs.resolved
    return plan.done()


def args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="zap-active")
    p.add_argument("--address", required=True)
    # Read first as Knight reads it, so the context, the spider, the scan and the rate rule all name the IPv4 address.
    p.add_argument("--host", required=True, type=knight_host)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--scheme", choices=("http", "https"), required=True)
    # A full scan names its spider's limits; an api scan runs no spider and names none (check).
    p.add_argument("--spider-minutes", type=int, default=None)
    p.add_argument("--max-depth", type=int, default=None)
    p.add_argument("--rate", type=int, required=True, help="requests per second, at most")
    p.add_argument("--scan-minutes", type=int, required=True, help="the active scan's limit")
    p.add_argument("--policy", choices=sorted(POLICIES), required=True)
    p.add_argument("--threshold", choices=THRESHOLDS, default="DEFAULT", help="how sure a rule of the policy must be to raise an alert")
    p.add_argument("--strength", choices=STRENGTHS, default="DEFAULT", help="how many requests a rule of the policy may send for a value")
    p.add_argument("--seeds", default="", help="paths with their query on this origin, comma separated, opened before the spider")
    # An OAST call: --oast-listener carries Knight's callback listener address (the gate passes the
    # recorded listener address), and --oast-port its port when ZAP needs it. The real harness wiring is a later
    # commit; its presence alone flips oast from inert to pointed at the listener.
    p.add_argument("--oast-listener", default=None, help="Knight's OAST callback listener address; its presence makes this an OAST call")
    p.add_argument("--oast-port", type=int, default=None, help="the port Knight's OAST callback listener binds")
    # The api plan: the definition comes on stdin, pinned by --definition-sha256, and the scope entry the
    # harness picked names its kind, format and base path; the call's typed inputs name its methods and values words.
    p.add_argument("--plan", choices=("full", "api"), default="full", help="full: spider, seeds and active scan; api: the requests a definition names")
    p.add_argument("--definition-sha256", default=None)
    p.add_argument("--api-kind", choices=API_KINDS, default=None)
    p.add_argument("--api-format", choices=API_FORMATS, default=None)
    p.add_argument("--api-base-path", default=None)
    p.add_argument("--api-methods", choices=tuple(API_METHODS), default=None)
    p.add_argument("--api-values", choices=API_VALUES, default=None)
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
    api_given = [n for n in ("definition_sha256", "api_kind", "api_format", "api_base_path", "api_methods", "api_values") if getattr(a, n) is not None]
    if a.plan == "api":
        check_api(a)
    elif a.spider_minutes is None or a.max_depth is None:
        raise ScanError("a full scan names --spider-minutes and --max-depth")
    elif api_given:
        raise ScanError("a full scan takes no api argument; --plan api names them")
    if (not 1 <= a.port <= 65535 or (a.plan == "full" and (not 1 <= a.spider_minutes <= MAX_SPIDER_MINUTES or not 1 <= a.max_depth <= MAX_DEPTH))
            or not 1 <= a.rate <= MAX_RATE or not 1 <= a.scan_minutes <= MAX_SCAN_MINUTES):
        raise ScanError(f"out of range: port 1 to 65535, spider minutes 1 to {MAX_SPIDER_MINUTES}, depth 1 to {MAX_DEPTH}, rate 1 to {MAX_RATE}, scan minutes 1 to {MAX_SCAN_MINUTES}")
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


def check_api(a: argparse.Namespace) -> None:
    """The api plan's own arguments, each in its one form, and none of the full plan's: no spider, no seed, no OAST."""
    if a.definition_sha256 is None or not SHA256_HEX.fullmatch(a.definition_sha256):
        raise ScanError("an api scan names its definition by its SHA-256 (--definition-sha256), 64 lower case hex digits")
    for name, flag in (("api_kind", "kind"), ("api_format", "format"), ("api_methods", "methods"), ("api_values", "values")):
        if getattr(a, name) is None:
            raise ScanError(f"an api scan names its definition's {flag} (--{name.replace('_', '-')})")
    if a.api_base_path is None or len(a.api_base_path) > 256 or not BASE_PATH.fullmatch(a.api_base_path):
        raise ScanError("an api scan names a base path of the scope's closed set: a /, then segments of letters, digits and . _ ~ -, none . or ..")
    if a.spider_minutes is not None or a.max_depth is not None:
        raise ScanError("an api scan runs no spider; it takes no --spider-minutes or --max-depth")
    if a.seeds:
        raise ScanError("an api scan opens no seed; the definition names its requests")
    if a.oast_listener is not None or a.oast_port is not None:
        raise ScanError("an api scan is not an OAST call")
    if a.policy == OAST_POLICY:
        raise ScanError(f"an api scan runs a plain policy, never the callback policy {OAST_POLICY}")
    if a.policy not in API_POLICIES:
        raise ScanError(f"an api scan runs one of {', '.join(API_POLICIES)}; policy {a.policy} asks for addresses or methods the definition does not name")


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

    # The names before / are positional only, so a ZAP parameter called name, as addExcludedParam takes, goes in params.
    def call(self, kind: str, component: str, name: str, /, timeout: float = 30, **params: object) -> object:
        query = urllib.parse.urlencode({k: str(v) for k, v in params.items()})
        url = f"{self.base}/{'OTHER' if kind == 'other' else 'JSON'}/{component}/{kind}/{name}/" + (f"?{query}" if query else "")
        req = urllib.request.Request(url, headers={"X-ZAP-API-Key": self.key})
        # The API is on loopback only; no proxy may stand in between.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_REPORT + 1)
        if len(body) > MAX_REPORT:
            raise TooLarge("ZAP's answer is larger than the report cap")
        return body if kind == "other" else json.loads(body)

    def action(self, component: str, name: str, /, **params: object) -> object:
        try:
            out = self.call("action", component, name, **params)
        except urllib.error.HTTPError as exc:
            raise ScanError(f"ZAP refused {component}/{name}: HTTP {exc.code}") from None
        # Actions answer {"Result": "OK"}, or a value of their own such as a context or scan id.
        if isinstance(out, dict) and "Result" in out and out["Result"] != "OK":
            raise ScanError(f"ZAP answered {component}/{name} with {str(out)[:200]}")
        return out

    def view(self, component: str, name: str, /, **params: object) -> object:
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


def scan_said(summary: dict[str, object]) -> dict[str, object]:
    """What SCAN_KEY holds for a scan with this summary. An api scan runs no spider, so none was cut."""
    left = summary["passive_backlog"]
    return {"passive_whole": left == 0, **({"passive_left": left} if isinstance(left, int) and left >= 0 else {}),
            "spider_cut": summary.get("spider_stopped_at_limit") is True, "attack_cut": summary["scan_stopped_at_limit"] is True}


def enabled_rules(zap: Zap, name: str = POLICY_NAME) -> dict[str, tuple[str, str]]:
    """The active rules ZAP reports as on in Knight's scan policy `name`, each with its threshold and its strength."""
    listed = zap.view("ascan", "scanners", scanPolicyName=name).get("scanners")
    return {str(s.get("id")): (str(s.get("alertThreshold", "DEFAULT")).upper(), str(s.get("attackStrength", "DEFAULT")).upper())
            for s in listed or [] if str(s.get("enabled")).lower() == "true"}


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
    """The beta rule add-on may run the rules ACTIVE_BETA_RULES names and no other, and this holds it there at build time.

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
        raise ScanError(f"a policy names beta rule(s) {', '.join(stray)}, which ACTIVE_BETA_RULES does not admit; it admits {', '.join(sorted(ACTIVE_BETA_RULES, key=int))} alone")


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


def scope_zap(a: argparse.Namespace, zap: Zap) -> tuple[str, int]:
    """Hold ZAP to this origin before it sends anything: protected mode, one context of this origin, and the scope's rate
    as a rate limit rule ZAP must keep. Returns the context's id and the rate."""
    # Protected mode: ZAP refuses anything that could harm a URL outside the context, and the context is this origin.
    zap.action("core", "setMode", mode="protect")
    made = zap.action("context", "newContext", contextName="knight")
    context_id = made.get("contextId") if isinstance(made, dict) else None
    if not isinstance(context_id, str) or not context_id.isdigit():
        raise ScanError(f"ZAP did not make the scan's context: {str(made)[:200]}")
    zap.action("context", "includeInContext", contextName="knight", regex=scope_regex(a))
    rate = a.rate
    # The rule names the bare host, the one the origin and the scope pattern are built from, with no brackets.
    zap.action("network", "addRateLimitRule", description="knight scope rate", enabled="true", matchRegex="false", matchString=bare_host(a), requestsPerSecond=rate, groupBy="rule")
    kept = zap.view("network", "getRateLimitRules").get("getRateLimitRules")
    if not any(r.get("matchString") == bare_host(a) and r.get("requestsPerSecond") == rate and r.get("enabled") is True for r in kept or []):
        raise ScanError("ZAP did not keep the rate limit rule; nothing was scanned")
    return context_id, rate


def policy_rules(a: argparse.Namespace) -> tuple[str, ...]:
    """The rules this call may turn on: its policy's, less the two an api scan leaves out."""
    return tuple(rule for rule in POLICIES[a.policy] if a.api_kind is None or rule not in API_LEFT_OUT)


def scan_policy(a: argparse.Namespace, zap: Zap, name: str = POLICY_NAME, alone: tuple[str, ...] | None = None) -> tuple[str, ...]:
    """A scan policy of Knight's own, `name`: every rule off, then the named policy's rules on, or those of them in `alone`,
    then read back."""
    rules = tuple(rule for rule in policy_rules(a) if alone is None or rule in alone)
    zap.action("ascan", "addScanPolicy", scanPolicyName=name)
    zap.action("ascan", "disableAllScanners", scanPolicyName=name)
    zap.action("ascan", "enableScanners", ids=",".join(rules), scanPolicyName=name)
    want = {rule: ("LOW" if rule in LOW_ONLY else a.threshold, a.strength) for rule in rules}
    for rule, (threshold, strength) in want.items():
        if threshold != "DEFAULT":
            zap.action("ascan", "setScannerAlertThreshold", id=rule, alertThreshold=threshold, scanPolicyName=name)
        if strength != "DEFAULT":
            zap.action("ascan", "setScannerAttackStrength", id=rule, attackStrength=strength, scanPolicyName=name)
    on = enabled_rules(zap, name)
    if set(on) != set(rules):
        raise ScanError(f"ZAP did not keep policy {a.policy} as asked: rules {sorted(on)} are on, and the policy names {sorted(rules)}; nothing was attacked")
    if on != want:
        wrong = sorted(rule for rule in want if on[rule] != want[rule])
        raise ScanError(f"ZAP did not keep the threshold or the strength of {', '.join(wrong)} as asked; nothing was attacked")
    return rules


def passive_backlog(zap: Zap) -> int:
    """Wait up to PASSIVE_SECONDS for the passive scanner's backlog to empty; what is left, or -1 when it was never read."""
    deadline = time.monotonic() + PASSIVE_SECONDS
    left = -1
    while time.monotonic() < deadline:
        left = int(zap.view("pscan", "recordsToScan").get("recordsToScan", 0))
        if left == 0:
            break
        time.sleep(2)
    return left


def sends(zap: Zap) -> tuple[int, int] | None:
    """How many requests ZAP has sent so far that got an answer, and how many that got none, by its own counters. A counter
    ZAP has not made yet is 0; None when what it says is not two counts."""
    counters = zap.view("stats", "stats", keyPrefix=SEND_COUNTERS)
    if not isinstance(counters, dict):
        return None
    values = [counters.get(f"{SEND_COUNTERS}.{word}", "0") for word in ("success", "failure")]
    if not all(isinstance(v, str) and COUNT.fullmatch(v) for v in values):
        return None
    return int(values[0]), int(values[1])


def rule_requests(zap: Zap, scan_id: str, rules: tuple[str, ...]) -> tuple[int, bool] | None:
    """The requests the policy's rules sent and got an answer to in one active scan, since ZAP counts one for a rule once its
    reply is in, and whether every rule ran to its end. None when ZAP's list does not hold each rule with a count."""
    answer = zap.view("ascan", "scanProgress", scanId=scan_id)
    listed = answer.get("scanProgress") if isinstance(answer, dict) else None
    # One entry names the host and the next holds its rules, each as name, id, quality, status, time, requests, alerts.
    entries = [entry.get("HostProcess") for entry in listed if isinstance(entry, dict)] if isinstance(listed, list) else []
    rows = [plugin.get("Plugin") for held in entries if isinstance(held, list) for plugin in held if isinstance(plugin, dict)]
    if not all(isinstance(row, list) and len(row) >= 6 and isinstance(row[5], str) and COUNT.fullmatch(row[5]) for row in rows):
        return None
    kept = [row for row in rows if row[1] in rules]
    if {row[1] for row in kept} != set(rules):
        return None
    return sum(int(row[5]) for row in kept), all(row[3] == RULE_DONE for row in kept)


def reply_status(message: object) -> int | None:
    """The status of a history entry's reply when one came over the network; None for one ZAP never asked for or made up."""
    head = message.get("responseHeader") if isinstance(message, dict) else None
    line = head.split("\n", 1)[0].rstrip("\r") if isinstance(head, str) else ""
    status = STORED_STATUS.fullmatch(line)
    if status is None or str(message.get("type")) in NO_REPLY_TYPES or any(phrase in line for phrase in MADE_UP):
        return None
    return int(status.group(1))


def time_left(deadline: float) -> float:
    """The seconds one more read of the count's may take; ScanError once `deadline` has passed."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise ScanError("the count's time is up")
    return left


def history_page(a: argparse.Namespace, zap: Zap, start: int, count: int, deadline: float) -> list[object]:
    """A page of the origin's messages, each with its bodies. A page larger than MAX_REPORT is read again one message at a
    time, and a message that large by itself stands as OVERSIZED: no gateway's page is. ScanError once `deadline` has passed."""
    try:
        page = zap.view("core", "messages", baseurl=origin(a), start=start, count=count, timeout=time_left(deadline))
    except TooLarge:
        return [OVERSIZED] if count == 1 else [m for at in range(start, start + count) for m in history_page(a, zap, at, 1, deadline)]
    messages = page.get("messages") if isinstance(page, dict) else None
    if not isinstance(messages, list) or len(messages) > count:
        raise ScanError("ZAP's message history is not a list of at most the messages asked for")
    return messages


# A run of digits, or an id of eight and more: a filter's page names the incident, and no two pages would be alike.
VARIES = re.compile(r"[0-9A-Fa-f][0-9A-Fa-f-]{7,}|[0-9]+")
MAX_FORM = 65536


def forms(status: int, place: str, body: str, asked: list[str], by: str) -> set[str]:
    """The hashes one reply is known by: its status, the place it sends to and the start of its body, once as it came and once with
    what was asked for replaced by `by`, since many a page prints that. Only a whole word of the page goes, and never what follows a
    `<`: the path /p would take `</p>` out of its own page's replies alone, /a the start of /about, and the value 1 the end of `<h1`.
    Two replies are the same when they share a hash."""
    text = f"{place}\n{body[:MAX_FORM]}"
    said = {form for word in asked if word for form in (word, urllib.parse.quote(word), urllib.parse.quote(word, safe=""), urllib.parse.quote_plus(word))}
    whole = [("(?<![0-9A-Za-z])" if one[0].isalnum() else "(?<!<)") + re.escape(one) + ("(?![0-9A-Za-z])" if one[-1].isalnum() else "")
             for one in sorted(said | {html.escape(form) for form in said}, key=lambda form: (-len(form), form))]
    bare = re.sub("|".join(whole), lambda _found: by, text) if whole else text
    return {hashlib.sha256(f"{status} {VARIES.sub('#', one)}".encode("utf-8", "surrogatepass")).hexdigest() for one in (text, bare)}


# A value with a character outside this set is one a filter may stop. ZAP's rules send harmless ones too: the page's own value, and
# sums such as 3-2 and 2/2 (seen in the recorded scan of the built image).
HARMLESS = re.compile(r"[A-Za-z0-9._~/+-]*")


def values_sent(message: dict[str, object]) -> tuple[str, list[str]] | None:
    """The method and address of one request of ZAP's, and every value its query and its body carry; None for one nobody can read."""
    header, body = message.get("requestHeader"), message.get("requestBody")
    first = header.split("\r\n", 1)[0].split(" ") if isinstance(header, str) else []
    if len(first) != 3:
        return None
    try:
        parts = urllib.parse.urlsplit(first[1])
        found = [v for _name, v in urllib.parse.parse_qsl(parts.query, keep_blank_values=True, max_num_fields=HISTORY_MAX_FIELDS)]
        left: list[object] = [json.loads(body)] if isinstance(body, str) and body.lstrip()[:1] in ("{", "[") else []
        while left:
            one = left.pop()
            if isinstance(one, (dict, list)):
                left.extend(one.values() if isinstance(one, dict) else one)
            else:
                found.append(str(one))
        if isinstance(body, str) and body and body.lstrip()[:1] not in ("{", "["):
            found += [v for _name, v in urllib.parse.parse_qsl(body, keep_blank_values=True, max_num_fields=HISTORY_MAX_FIELDS)]
    except (ValueError, RecursionError):
        return None
    return f"{first[0]} {parts.path or '/'}", found


def address_forms(message: dict[str, object]) -> list[str]:
    """The address of one request as a page may print it: whole, from its path on, its path alone, and the first two decoded."""
    url = str(message.get("requestHeader")).split("\r\n", 1)[0].split(" ")[1]
    parts = urllib.parse.urlsplit(url)
    whole = [url, f"{parts.path}?{parts.query}" if parts.query else parts.path]
    return [*whole, *(urllib.parse.unquote_plus(one) for one in whole), parts.path]


def attacks_alike(before: list[tuple[str, list[str], set[str]]], scan: list[tuple[str, list[str], set[str]]]) -> bool:
    """Whether every attack got one and the same reply, and it is none that an address gives a value it has, or a harmless one the
    scan sent. A search that finds nothing answers both alike, so it is no filter; with no harmless value to hold beside them nobody
    can say. ZAP's analyser asks for addresses the site never named, so those are left out. So is an attack of punctuation alone, such
    as one quote mark: a page that prints it cannot be told from one that holds it, and the rules always send longer ones."""
    given: dict[str, set[str]] = {}
    own: set[str] = set()
    for place, values, reply in before:
        given.setdefault(place, set()).update(values)
        own |= reply
    attacks: list[set[str]] = []
    harmless = 0
    for place, values, reply in scan:
        if place not in given:
            continue
        new = [v for v in values if v not in given[place]]
        if all(HARMLESS.fullmatch(v) for v in new):
            own |= reply
            harmless += bool(new)
        elif any(re.search("[0-9A-Za-z]", v) for v in new):
            attacks.append(reply)
    return len(attacks) > 1 and harmless > 0 and bool(set.intersection(*attacks) - own)


class Behind(NamedTuple):
    """What ZAP's history says of the replies that were not the target's plain word (gateway_replies)."""

    before: int  # requests before the active scans a gateway answered
    during: int  # and requests of the rules'
    turned: int  # requests before the active scans the target itself refused by status
    refused: dict[str, int]  # every refusal by status, a gateway's among them
    blocked: bool  # whether each answer of the target's own to the rules was a refusal, or each it gave at all when they sent nothing
    alike: bool = False  # whether every attack got one and the same reply (attacks_alike)


def fitted(refused: dict[int, int], most: int) -> dict[int, int]:
    """`refused` held to `most` in all, the commonest status first: ZAP lists its analyser's few requests as the scan's too."""
    kept: dict[int, int] = {}
    for status, n in sorted(refused.items(), key=lambda held: (-held[1], held[0])):
        if (n := min(n, most - sum(kept.values()))) > 0:
            kept[status] = n
    return kept


def carries_a_value(message: dict[str, object]) -> bool:
    """Whether a request of the scans' can be a rule's: it has a query or a body. ZAP's analyser asks for made-up addresses and for the
    bare origin, with neither (seen in the recorded scan of the built image), and what it drew says nothing of the attacks."""
    first = str(message.get("requestHeader")).split("\r\n", 1)[0].split(" ")
    return bool(message.get("requestBody")) or (len(first) == 3 and "?" in first[1])


def refused_said(before: dict[int, int], scan: dict[int, int], during: int, answered: int) -> dict[str, int]:
    """The refusals before the active scans and those of the rules' `answered` requests, `during` of them a gateway's, by status."""
    gateways = fitted({s: n for s, n in scan.items() if s in GATEWAY}, during)
    own = fitted({s: n for s, n in scan.items() if s not in GATEWAY}, answered - during)
    return {str(s): before.get(s, 0) + gateways.get(s, 0) + own.get(s, 0) for s in sorted({*before, *gateways, *own})}


def gateway_replies(a: argparse.Namespace, zap: Zap, scan_ids: list[str], answered: int) -> Behind | None:
    """How many replies a gateway gave in the target's place: to the requests before the active scans `scan_ids`, and to the
    `answered` requests of their rules; and how many of either were refused, by status.
    Read back from ZAP's own history with no new request to the target. It decides no more
    than a count, so a history past its caps or COUNT_SECONDS, or one out of ZAP's shape, gives None and never fails the scan.

    ZAP leaves an image out of what it lists, by the path's ending or the reply's type, and still counts its request. So when
    every reply listed of the scans' was a gateway's, the rest count as a gateway's too, and when none is listed nobody can say."""
    deadline = time.monotonic() + COUNT_SECONDS
    try:
        sent: set[str] = set()
        for scan_id in scan_ids:
            answer = zap.view("ascan", "messagesIds", scanId=scan_id, timeout=time_left(deadline))
            ids = answer.get("messagesIds") if isinstance(answer, dict) else None
            if not isinstance(ids, list) or not all(isinstance(i, str) for i in ids):
                return None
            sent.update(ids)
        counted = zap.view("core", "numberOfMessages", baseurl=origin(a), timeout=time_left(deadline))
        total = counted.get("numberOfMessages") if isinstance(counted, dict) else None
        if not isinstance(total, str) or not COUNT.fullmatch(total) or int(total) > HISTORY_MAX_MESSAGES:
            return None
        before = during = own = plain = read = 0  # plain: answers to an attack that were no refusal
        answers = 0  # to the requests before the scans, a gateway's left out
        refused: dict[bool, dict[int, int]] = {True: {}, False: {}}  # by whether the request was the scans'
        replies: dict[bool, list[tuple[str, list[str], set[str]]]] = {True: [], False: []}
        late = False  # past half of the count's time no reply is compared any more, so the comparison costs no scan its count
        for start in range(1, int(total) + 1, HISTORY_PAGE):
            for message in history_page(a, zap, start, min(HISTORY_PAGE, int(total) + 1 - start), deadline):
                if message is OVERSIZED:
                    own += 1
                    plain += 1
                    answers += 1  # no block page is that large
                    continue
                read += sum(len(v) for v in message.values() if isinstance(v, str)) if isinstance(message, dict) else 0
                if read > HISTORY_MAX_BYTES:
                    return None
                status = reply_status(message)
                if status is None:
                    continue
                scans = message["id"] in sent
                if status in GATEWAY:
                    during += scans
                    before += not scans
                else:
                    own += scans
                    answers += not scans
                # An application that fails on an attack answered it: a rule looks for that very error.
                failed_on_it = scans and status >= 500 and status not in GATEWAY
                plain += scans and (status not in BLOCKS or failed_on_it) and (a.policy in BARE_POLICIES or carries_a_value(message))
                if status in BLOCKS and not failed_on_it and (not scans or a.policy in BARE_POLICIES or carries_a_value(message)):
                    refused[scans][status] = refused[scans].get(status, 0) + 1
                late = late or time.monotonic() > deadline - COUNT_SECONDS / 2
                sent_so = values_sent(message) if not late else None
                if sent_so is not None:
                    head = [line.partition(":") for line in str(message.get("responseHeader")).split("\r\n")[1:]]
                    where = next((value.strip() for name, _colon, value in head if name.strip().lower() == "location"), "")
                    replies[scans].append((*sent_so, set() if failed_on_it else forms(status, where, str(message.get("responseBody")), [*sent_so[1], *address_forms(message)], "/")))
        if own == 0 and during == 0 and sent and answered:
            return None
        # ZAP lists its analyser's few requests as the scan's too and counts them for no rule, so a gateway can have answered
        # more of the scan's requests than the rules sent. The rules' own are never counted twice.
        # Refused as well, those few would fill the place of an attack the target answered. So one plain answer to an attack takes one
        # off the refusals, a gateway's and the target's own alike, and such a scan is never called blocked.
        held = int(plain > 0)
        during = answered if own == 0 and during else min(during, max(0, answered - held))
        said = refused_said(refused[False], refused[True], during, answered - held)
        turned = sum(n for status, n in refused[False].items() if status not in GATEWAY)
        # The attacks speak when one was answered, and the pages before them when none was sent.
        blocked = sum(n for code, n in said.items() if code != "401" and int(code) not in GATEWAY) == (answered - during + turned if answered else answers)
        return Behind(before, during, turned, said, bool(said) and blocked, not late and attacks_alike(replies[False], replies[True]))
    except (ScanError, OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
        return None


def clocks() -> tuple[float, float]:
    """The steady clock and the wall clock. ZAP goes by the wall clock, which can jump."""
    return time.monotonic(), time.time()


def in_time(minutes: float, began: tuple[float, float], stopped: bool) -> bool:
    """Whether a spider or an active scan that began at `began` (`clocks`, read before ZAP was asked) ended by itself: the wrapper
    did not stop it, and by neither clock did it last the `minutes` after which ZAP stops it.

    ZAP stops an active scan at its limit and calls it finished. It stops a spider only a whole minute past its limit (spider
    add-on 0.20.0, read in its source), so the wrapper's own stop, half a minute past the limit, comes first, and the clocks
    are a second guard there: they matter only when the wall clock jumped."""
    return not stopped and all(now - then < minutes * 60 for now, then in zip(clocks(), began, strict=True))


def ask_target(a: argparse.Namespace, zap: Zap, start: tuple[int, int] | None, name: str, **params: object) -> None:
    """One request of the wrapper's own list, sent through ZAP. ZAP answers one that got no reply with an error of its own, so a
    target that has answered nothing yet raises Unreached here, and any other refusal of ZAP's its ScanError."""
    try:
        zap.action("core", name, followRedirects="false", **params)
    except ScanError:
        now = sends(zap)
        if start is not None and now is not None and now[1] > start[1]:
            reached(a, start, now)
        raise


def reached(a: argparse.Namespace, start: tuple[int, int] | None, middle: tuple[int, int] | None) -> None:
    """Before the active scan: the target answered at least one request since `start`, or there is nothing to attack."""
    if start is not None and middle is not None and middle[0] <= start[0]:
        raise Unreached(f"{origin(a)} answered none of the {middle[1] - start[1]} requests sent before the active scan; nothing was attacked, no report")


def requests_pair(a: argparse.Namespace, zap: Zap, readings: tuple[tuple[int, int] | None, tuple[int, int] | None],
                  scans: list[tuple[str, tuple[str, ...]]], in_full: bool) -> dict[str, object] | None:
    """The scan's checks and how many of them got no answer, or None when ZAP's own numbers do not say. `readings` are
    the send counters at the start and before the active scan; the third is read here, once all is sent. `scans` are the active
    scans, each with the rules its own policy held, since the root page's scan holds fewer than the policy the call names. A spider or a scan its
    time limit stopped, and a node the deadline left out (`in_full` false), left checks nobody can count, so they give None. So
    does a read ZAP does not answer: the scan has its report by then, and loses it to no count.

    A target that answered the spider and then nothing raises Unreached: no reply at all since `middle`, and a request of the
    scan's that failed. One lost request on a site with nothing to test is no such thing."""
    start, middle = readings
    try:
        end = sends(zap)
        ran = [rule_requests(zap, scan_id, rules) for scan_id, rules in scans]
    except (ScanError, OSError, ValueError, http.client.HTTPException):
        return None
    if start is None or middle is None or end is None or None in ran:
        return None
    answered = sum(one[0] for one in ran if one is not None)
    if answered == 0 and end[0] == middle[0] and end[1] > middle[1]:
        raise Unreached(f"{origin(a)} answered before the active scan and none of its {end[1] - middle[1]} requests since; no report")
    failed = end[1] - start[1]
    if not in_full or failed < 0 or not all(one[1] for one in ran if one is not None):
        return None
    behind = gateway_replies(a, zap, [scan_id for scan_id, _rules in scans], answered)
    if behind is None:
        return None
    # A page the target refused before the attack held parameters nobody saw, so it is one check, as a page that was lost is.
    return {"asked": answered + failed + behind.before + behind.turned, "unanswered": failed + behind.before + behind.during,
            **({"refused": behind.refused, "blocked": behind.blocked} if behind.refused else {}),
            **({"alike": "attacks"} if behind.alike and not behind.blocked else {})}


# --- the api plan ---------------------------------------------------------------------------------------------------

API_TARGET = 3  # injectable: 1 the query string and 2 POST data, the JSON body's values among them
API_RPC = 4  # the one remote procedure call (RPC) kind ZAP reads in a body: JSON alone (ZAP's default, 191, is every kind; probe P3)
JSON_PARAM_TYPE = "37"  # ZAP 2.17.0's excluded-parameter type for a JSON body field (probe P2)
GRAPHQL_KEPT = ("^query$", "^operationName$")  # a GraphQL body's operation text and name, kept whole by the scan
BASE_PATH = re.compile(r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?")
SHA256_HEX = re.compile(r"[0-9a-f]{64}")


def read_definition(a: argparse.Namespace, stream: object) -> tuple[list[ApiRequest], dict[str, object]]:
    """The requests the definition on `stream` names. The wrapper hands the one input member on stdin after checking
    it against its pin; it is read here up to MAX_DEFINITION_BYTES plus one and checked against --definition-sha256 a
    third time, so a fault in the wrapper or the harness cannot hand ZAP another file."""
    data = stream.read(MAX_DEFINITION_BYTES + 1)  # type: ignore[attr-defined]
    if len(data) > MAX_DEFINITION_BYTES:
        raise refused(f"it is larger than {MAX_DEFINITION_BYTES} bytes")
    if hashlib.sha256(data).hexdigest() != a.definition_sha256:
        raise refused("the file on stdin is not the one the call pins by its SHA-256")
    base = origin(a) + a.api_base_path
    return definition_requests(data, a.api_kind, a.api_format, a.api_base_path, a.api_methods, a.api_values, base, scope_regex(a))


def raw_request(a: argparse.Namespace, request: ApiRequest) -> str:
    """One built request as ZAP's sendRequest takes it: the request line with the whole URL, the origin's Host, Knight's
    user agent, and for a body its type and length. Every part is Knight's own or held to the seed characters."""
    host = url_host(a) + ("" if default_port(a) else f":{a.port}")
    head = f"{request.method} {request.url} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\n"
    if request.body is None:
        return head + "\r\n"
    if request.content_type is not None:
        head += f"Content-Type: {request.content_type}\r\n"
    return head + f"Content-Length: {len(request.body.encode())}\r\n\r\n" + request.body


def allowed_sent(a: argparse.Namespace) -> frozenset[tuple[str, str | None]]:
    """What the scan may have sent, as (method, path) with None for any path on the origin: the methods word's methods,
    and for GraphQL POST to its endpoint alone; ZAP's analyser sends GETs on the origin, so GET is always allowed."""
    allowed: set[tuple[str, str | None]] = {(m, None) for m in API_METHODS[a.api_methods]}
    if a.api_kind == "graphql":
        allowed.add(("POST", a.api_base_path))
    return frozenset(allowed)


def history_check(a: argparse.Namespace, zap: Zap) -> int:
    """Read every message in ZAP's history after the scan, from its loopback API with no new request to the target,
    and fail the call with no report when one leaves this origin or uses a method, or a path for GraphQL's POST, the
    call did not allow. ZAP's method filter does not confine a scan (probe P3), so this is the check that what went is
    what the methods word allows. It holds a request to the origin and not to the base path: ZAP itself asks for a page that is not
    there beside each address, one step above it, so a scan of the base path itself asks outside it. Capped by count and size as callback_probes reads; a cap passed fails closed too.
    Returns how many messages were read."""
    allowed = allowed_sent(a)
    counted = zap.view("core", "numberOfMessages")
    total = counted.get("numberOfMessages") if isinstance(counted, dict) else None
    if not isinstance(total, str) or not total.isdigit():
        raise ScanError("ZAP's count of its messages is not a count; the report is withheld")
    if int(total) > HISTORY_MAX_MESSAGES:
        raise ScanError(f"ZAP's history holds more than {HISTORY_MAX_MESSAGES} messages, past the cap on reading it back; the report is withheld")
    pattern = re.compile(scope_regex(a))
    read = seen = 0
    for start in range(1, int(total) + 1, HISTORY_PAGE):
        page = zap.view("core", "messages", start=start, count=HISTORY_PAGE, timeout=120)
        messages = page.get("messages") if isinstance(page, dict) else None
        if not isinstance(messages, list) or len(messages) > HISTORY_PAGE:
            raise ScanError("ZAP's message history is not a list of at most the messages asked for; the report is withheld")
        for message in messages:
            header = message.get("requestHeader") if isinstance(message, dict) else None
            if not isinstance(header, str):
                raise ScanError("ZAP's message history holds a message with no request to read; the report is withheld")
            read += sum(len(v) for v in message.values() if isinstance(v, str))
            if read > HISTORY_MAX_BYTES:
                raise ScanError(f"ZAP's message history is larger than {HISTORY_MAX_BYTES} bytes, past the cap on reading it back; the report is withheld")
            line = header.split("\r\n", 1)[0].split(" ")
            if len(line) != 3 or not pattern.fullmatch(line[1]):
                raise ScanError("ZAP's history holds a request that is not to the scanned origin; the report is withheld")
            path = urllib.parse.urlsplit(line[1]).path
            if (line[0], None) not in allowed and (line[0], path) not in allowed:
                raise ScanError(f"ZAP's history holds a {line[0][:16]!r} request the call's methods word does not allow; the report is withheld")
            seen += 1
        if len(messages) < HISTORY_PAGE:
            break
    # A page shorter than asked before the count is reached ends the loop early, so a short read fails closed: what
    # was not read was never held to the origin or the methods word.
    if seen != int(total):
        raise ScanError("ZAP's history was not read whole; the report is withheld")
    return seen


def keep_graphql_text(zap: Zap) -> None:
    """For GraphQL, ZAP's excluded parameters keep a body's query and operationName whole, so the scan changes only the
    variables; each name is anchored, as ZAP reads them as patterns, and read back exactly, or nothing is attacked."""
    for name in GRAPHQL_KEPT:
        zap.action("ascan", "addExcludedParam", name=name, type=JSON_PARAM_TYPE, url="")
    listed = zap.view("ascan", "excludedParams")
    rows = listed.get("excludedParams") if isinstance(listed, dict) else None
    kept = {(r.get("parameter"), (r.get("type") or {}).get("id")) for r in rows or [] if isinstance(r, dict) and isinstance(r.get("type"), dict)}
    if not all((name, JSON_PARAM_TYPE) in kept for name in GRAPHQL_KEPT):
        raise ScanError("ZAP did not keep the GraphQL query and operation name out of the scan; nothing was attacked")


def scan_api(a: argparse.Namespace, zap: Zap, requests: list[ApiRequest], counts: dict[str, object]) -> dict[str, object]:
    """Scan the requests the definition names. Each enters ZAP through sendRequest, once, with redirects off, on this
    origin; no spider runs and no seed is opened. The active scan then runs on one node at a time (recurse false, the
    node's own method and body), which kept the attack on that node in probe P10, and the history is read after."""
    context_id, rate = scope_zap(a, zap)
    start = sends(zap)
    zap.action("pscan", "disableScanners", ids=",".join(str(i) for i in SKIP_RULES))
    pattern = re.compile(scope_regex(a))
    for request in requests:
        if not pattern.fullmatch(request.url):
            raise ScanError("a built request does not stay on the scanned origin; nothing was scanned")
        ask_target(a, zap, start, "sendRequest", request=raw_request(a, request))
    middle = sends(zap)
    reached(a, start, middle)
    zap.action("ascan", "setOptionTargetParamsInjectable", Integer=API_TARGET)
    zap.action("ascan", "setOptionTargetParamsEnabledRPC", Integer=API_RPC)
    zap.action("ascan", "setOptionAddQueryParam", Boolean="false")
    zap.action("ascan", "setOptionScanHeadersAllRequests", Boolean="false")
    zap.action("ascan", "setOptionHandleAntiCSRFTokens", Boolean="false")
    zap.action("ascan", "setOptionInjectPluginIdInHeader", Boolean="false")
    zap.action("ascan", "setOptionThreadPerHost", Integer=1)
    zap.action("ascan", "setOptionMaxScanDurationInMins", Integer=a.scan_minutes)
    zap.action("ascan", "setOptionMaxRuleDurationInMins", Integer=a.scan_minutes)
    if a.api_kind == "graphql":
        keep_graphql_text(zap)
    rules = scan_policy(a, zap)
    deadline = time.monotonic() + a.scan_minutes * 60
    scanned = stopped = 0
    scan_ids: list[str] = []
    in_full = True
    nodes = list(dict.fromkeys((r.method, r.url, r.body) for r in requests))
    for method, url, body in nodes:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        extra = {"postData": body} if body else {}
        began = clocks()
        started = zap.action("ascan", "scan", url=url, recurse="false", contextId=context_id, scanPolicyName=POLICY_NAME, method=method, **extra)
        scan_ids.append(started_id(started, "active scan"))
        _, at_limit = wait_for(zap, "ascan", scan_ids[-1], int(left) + 30)
        scanned += 1
        stopped += int(at_limit)
        in_full = in_full and in_time(a.scan_minutes, began, at_limit)
    cut = scanned < len(nodes) or not in_full
    left_over = passive_backlog(zap)
    messages = history_check(a, zap)
    if messages == 0:
        raise ScanError(f"{origin(a)} never answered; nothing to report")
    pair = requests_pair(a, zap, (start, middle), [(scan_id, rules) for scan_id in scan_ids], not cut)
    return {"kind": "zap_api_summary", "requests": pair, "policy": a.policy, "threshold": a.threshold, "strength": a.strength, "rules": list(rules), "api_kind": a.api_kind, "methods": a.api_methods,
            "values": a.api_values, **counts, "nodes": len(nodes), "nodes_scanned": scanned, "nodes_stopped_at_limit": stopped,
            "scan_stopped_at_limit": cut,
            "messages": messages, "passive_backlog": left_over, "rate": rate}


def scan(a: argparse.Namespace, zap: Zap) -> dict[str, object]:
    url = origin(a) + "/"
    context_id, rate = scope_zap(a, zap)
    start = sends(zap)
    # Each seed is opened once, by ZAP itself, before the spider starts: the URL is this origin with the seed's path and
    # query, so it is inside the context, and ZAP keeps it in its site tree, which the spider and the active scan of the
    # origin then cover. A seed changes where the scan starts, never what it may reach, its rate, its rules or its caps.
    for url_of_seed in seed_urls(a, seeds(a)):
        ask_target(a, zap, start, "accessUrl", url=url_of_seed)
    # "ZAP is Out of Date" speaks about the scanner, not the target, so it never becomes a finding.
    zap.action("pscan", "disableScanners", ids=",".join(str(i) for i in SKIP_RULES))
    zap.action("spider", "setOptionMaxDepth", Integer=a.max_depth)
    zap.action("spider", "setOptionMaxDuration", Integer=a.spider_minutes)
    zap.action("spider", "setOptionThreadCount", Integer=2)
    # GET forms are followed; a form that would POST is never sent.
    zap.action("spider", "setOptionPostForm", Boolean="false")
    zap.action("spider", "setOptionParseRobotsTxt", Boolean="true")
    zap.action("spider", "setOptionParseSitemapXml", Boolean="true")
    began = clocks()
    spider_id = started_id(zap.action("spider", "scan", url=url, contextName="knight", recurse="true", subtreeOnly="false"), "spider")
    spider_progress, spider_stopped = wait_for(zap, "spider", spider_id, a.spider_minutes * 60 + 30)
    # ZAP says 100 of a spider or a scan its own time limit ended, so the clocks decide too, for the count and the report alike.
    spider_stopped = not in_time(a.spider_minutes + 1, began, spider_stopped)
    middle = sends(zap)
    reached(a, start, middle)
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
    # A rule's limit is as long as the scan's, so the scan is cut first and says so; a shorter one would skip a rule in silence.
    zap.action("ascan", "setOptionMaxRuleDurationInMins", Integer=a.scan_minutes)
    rules = scan_policy(a, zap)
    at_root = [rule for rule in rules if rule in ROOT_RULES]
    left, scan_progress, scan_stopped, root_cut = float(a.scan_minutes * 60), 0, True, False
    scans: list[tuple[str, tuple[str, ...]]] = []
    if at_root:
        held = scan_policy(a, zap, ROOT_POLICY, ROOT_RULES)
        began = clocks()
        started = zap.action("ascan", "scan", url=url, recurse="false", contextId=context_id, scanPolicyName=ROOT_POLICY, method="GET")
        scans.append((started_id(started, "active scan of the root page"), held))
        _, root_cut = wait_for(zap, "ascan", scans[-1][0], a.scan_minutes * 60 + 30)
        root_cut = not in_time(a.scan_minutes, began, root_cut)
        # What the root page took comes out of the call's scan minutes. ZAP counts a scan's length in whole minutes, so it is given
        # the rest rounded up, and wait_for holds the seconds. With none left the scan stands as stopped at its limit.
        left -= time.monotonic() - began[0]
        if left > 0:
            zap.action("ascan", "setOptionMaxScanDurationInMins", Integer=math.ceil(left / 60))
    if left > 0:
        began = clocks()
        started = zap.action("ascan", "scan", url=url, recurse="true", contextId=context_id, scanPolicyName=POLICY_NAME, method="GET")
        scans.append((started_id(started, "active scan"), rules))
        scan_progress, scan_stopped = wait_for(zap, "ascan", scans[-1][0], int(left) + 30)
        scan_stopped = root_cut or not in_time(left / 60, began, scan_stopped)
    backlog = passive_backlog(zap)
    seen = zap.view("core", "numberOfMessages", baseurl=origin(a)).get("numberOfMessages", "0")
    if not str(seen).isdigit() or int(seen) == 0:
        raise ScanError(f"{origin(a)} never answered; nothing to report")
    pair = requests_pair(a, zap, (start, middle), scans, not spider_stopped and not scan_stopped)
    return {"kind": "zap_active_summary", "requests": pair, "policy": a.policy, "threshold": a.threshold, "strength": a.strength, "rules": list(rules), "root_rules": at_root, "spider_progress": spider_progress,
            "spider_stopped_at_limit": spider_stopped, "scan_progress": scan_progress, "scan_stopped_at_limit": scan_stopped,
            "messages": int(seen), "passive_backlog": backlog, "rate": rate, "seeds": len(seeds(a))}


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
        # The api plan reads its definition before ZAP starts, so the document is gone before ZAP's heap is taken, and a
        # refused definition starts nothing. ZAP itself runs with stdin on /dev/null and never sees the file.
        api = read_definition(a, sys.stdin.buffer) if a.plan == "api" else None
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
            summary = scan(a, zap) if api is None else scan_api(a, zap, *api)
            no_payload(zap, oast)
            report = zap.call("other", "core", "jsonreport", timeout=120)
            doc = json.loads(report)
            summary["other_rule_alerts_left_out"] = policy_alerts(doc, policy_rules(a))
            if SCAN_KEY in doc:
                raise ScanError(f"ZAP's report already holds {SCAN_KEY}")
            doc[SCAN_KEY] = scan_said(summary)
            if oast is not None:
                # What the scan sent, read from ZAP's own history: the callback rule raises no alert ZAP could report.
                (rule,) = POLICIES[a.policy]
                probes = callback_probes(a, zap, oast)
                doc[PROBES_KEY] = {"pluginid": rule, "sent": probes}
                summary["callback_probes"] = len(probes)
            # The count is written last, so nothing a target sent can stand in its place: the parser reads the last line alone.
            line = json.dumps({COUNT_KEY: summary["requests"]}, separators=(",", ":"))
            sys.stdout.buffer.write(json.dumps(doc, ensure_ascii=False).encode() + f"\n{line}\n".encode())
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
            return UNREACHED_EXIT if isinstance(exc, Unreached) else 3
        # A ZAP answer of a shape the wrapper does not read (a list where it reads a field, a null where it reads a
        # number) raises something that is none of the above. As containers/zap/baseline.py does, name it and exit 3 rather than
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
