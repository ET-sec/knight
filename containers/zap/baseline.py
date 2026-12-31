#!/usr/bin/python3
"""Knight's ZAP baseline scan, run inside the hardened ZAP image.

It scans one origin: the in-scope name on one port, which a hosts file
handed to Java resolves to the one address the gate approved. The egress
guard drops traffic to any other address and drops DNS, and ZAP's own scope
(a context holding only this origin, in protected mode) keeps the spider on
it too.

The scan is ZAP's spider plus its passive scanner. The spider never submits
a form with POST, the image holds no active scan rules, and this script
never calls the active scanner. Requests are held to the scope's rate by a
ZAP rate limit rule; if ZAP will not take the rule, nothing is scanned.
Before ZAP starts, the wrapper sends one GET / of its own, outside ZAP's rate
rule, and it reaches the target even when ZAP will not take the rule.

A scan that reached nothing exits 4, with no report, and two positive signals
decide it. Before ZAP starts, the wrapper sends one GET of its own to the
approved address and port, and the target must answer it with an HTTP status
line, whatever its status. At the end, ZAP's history for the origin must hold
at least one reply the spider sent and the target answered, judged by its
history type. ZAP also stores a seed entry it never sends and a reply it makes
up itself for every request that failed, so the count of its messages proves
nothing. Every other entry is counted by kind in the summary and fails nothing.

Output: ZAP's traditional JSON report on stdout and nothing else. A one-line
JSON summary (the wrapper's own request and its answer, spider progress, the
history entries by kind, passive scan backlog) goes to stderr, which Knight
stores as evidence too. ZAP's own log goes to a file in /tmp and only its
last lines reach stderr, and only when the scan fails. Exit 2 is an argument
out of range, 3 a scan error, and 4 a scan that reached nothing. The report
keeps every alert and carries one key of Knight's own, knightScan: whether the
passive scanner emptied its queue before PASSIVE_UNTIL, how many records it
had left when ZAP gave a count, and whether the spider was cut at its limit,
so a scan that was not whole never reads as whole.

After the report comes one line more, the last of stdout: how many requests ZAP
sent and how many of them got no answer,
{"knight-requests":{"asked":40,"unanswered":3}}, or null for the pair when
nobody can say. A reply with a status of GATEWAY is a gateway's word for a
target that gave none, so it counts as no answer.

When the target refused some of them (BLOCKS), the pair says how many by status
and whether that was every reply the target gave; a 401 is
an answer there, since a login that turns a request down sends one:
{"asked":40,"unanswered":3,"refused":{"403":37,"503":3},"blocked":true}.
When every address got one and the same reply, the pair ends with
"alike":"pages": a filter that sends its own page with a
200 or a 404, or everybody to a sign-in, is seen by nothing else.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import http.client
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ZAP_JAR = "/zap/zap-2.17.1.jar"
JAVA = "/usr/bin/java"
HEAP = "-Xmx1g"
USER_AGENT = "knight-zap (authorized security test)"
MAX_MINUTES = 10
MAX_DEPTH = 10
MAX_RATE = 10000  # requests a second, the most a signed scope may name; the scan runs at the scope's own rate
START_SECONDS = 240  # ZAP's start on one CPU
# The passive scanner's queue is waited for until END_SECONDS before the profile's own limit (profiles/web/zap.baseline.yaml
# timeout_seconds), counted from the wrapper's start; the last END_SECONDS stay for the history, the report and ZAP's end.
PROFILE_SECONDS = 1500
END_SECONDS = 240
PASSIVE_UNTIL = PROFILE_SECONDS - END_SECONDS
# A spider that ran to within this many seconds of its own time limit is cut, though ZAP, which stops it there, says 100.
SPIDER_SLACK = 5
# Knight's own key in ZAP's report: whether the passive scan was whole, how many records it had left when ZAP gave a
# count, and whether the spider was cut at its limit. Whole numbers and true or false alone (parse.zap_scan_v1 reads it).
SCAN_KEY = "knightScan"
MAX_REPORT = 16 * 1024 * 1024
SKIP_RULES = (10116,)  # passive rules that describe ZAP itself
# Every passive rule the image's add-ons bring, by ZAP's own number, less SKIP_RULES. The scan turns every
# rule off, turns these on and reads the list back, so a rule an add-on update adds, drops or renames stops the scan
# before the first request of ZAP's, and a report never comes from fewer rules than these.
PASSIVE_RULES = (
    # pscanrules, with 10003 from retire and 50003 from pscan
    2, 3, 10003, 10009, 10010, 10011, 10015, 10017, 10019, 10020, 10021, 10023, 10024, 10025, 10027, 10028, 10029, 10030,
    10031, 10032, 10033, 10034, 10035, 10036, 10037, 10038, 10039, 10040, 10041, 10042, 10043, 10044, 10050, 10052, 10054,
    10055, 10056, 10057, 10061, 10062, 10096, 10097, 10098, 10105, 10108, 10109, 10115, 10202, 20020, 50003, 90001, 90002,
    90003, 90011, 90022, 90033,
)
RULES_ON = 56  # PASSIVE_RULES, of the 86 passive rules ZAP's add-ons for 2.17 hold
# How sure a rule must be before it raises an alert, in ZAP's words. `LOW` reports weaker signs too.
THRESHOLDS = ("DEFAULT", "LOW", "MEDIUM", "HIGH")
HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
# The wrapper's own GET: the connection, the handshake and the status line, all within it. It is above ZAP's own
# connection timeout, 20 seconds for a read (E0 case G measured an rtt of about 20 s before ZAP's made-up reply), so a
# target slow to answer that ZAP would reach is not called unreached here.
REACH_SECONDS = 25
MAX_STATUS_LINE = 1024
# The wrapper's own GET counts as answered when the reply begins with an HTTP/1.x status line, whatever its status.
OWN_STATUS = re.compile(rb"HTTP/1\.[0-9] [0-9]{3}(?=[ \r\n]|$)")
MESSAGE_PAGE = 10  # messages a page of core/messages, kept small since each one carries its body
MAX_MESSAGES = 500
MAX_UNKNOWN = 20  # unknown history entries the summary names by type and status line; every one is counted
# The reply phrases ZAP writes itself for a request it could not send, found by a search of every .jar and .zap file
# in the image built from ZAP 2.17.0 (knight-zap:1bf9cd0f9679f17c, 2026-11-15). The baseline drives the spider and
# never ZAP's proxy, so only the first reaches its history today; all three are pinned, so none passes as the target's.
MADE_UP = (
    # The spider's SpiderTask: spider-release-0.20.0.zap!org/zaproxy/addon/spider/SpiderTask.class and
    # zap-2.17.0.jar!org/zaproxy/zap/spider/SpiderTask.class.
    "HTTP/1.1 400 ZAP IO Error",
    # The proxy path: zap-2.17.0.jar!org/parosproxy/paros/core/proxy/ProxyThread.class and
    # network-beta-0.33.0.zap!org/zaproxy/addon/network/internal/server/http/handlers/HttpSenderHandler.class.
    "ZAP Error",
    # The proxy path: zap-2.17.0.jar!org/parosproxy/paros/core/proxy/ProxyThread.class.
    "ZAP SSL Error",
)
# History types, the constants of zap-2.17.0.jar!org/parosproxy/paros/model/HistoryReference.class, read from the jar
# on 2026-11-15. Live scans of seven targets stored every reply a target sent as TYPE_SPIDER, the seed entry ZAP never
# sends as TYPE_TEMPORARY, and the replies ZAP made up after a read timeout as TYPE_SPIDER_TEMPORARY, with a timestamp.
TYPE_TEMPORARY = 0
TYPE_SPIDER_TEMPORARY = 19
# The types of a request ZAP sent for this scan. The baseline drives the spider alone, so only the spider's counts.
SENT_TYPES = {"TYPE_SPIDER": 2}
STORED_STATUS = re.compile(r"HTTP/[0-9](?:\.[0-9])? ([0-9]{3})(?: .*)?")
# How much of the scan got an answer. ZAP's network add-on adds one to `success` or to `failure` under this prefix for
# every request it sends (BaseHttpSender, network 0.33.0); a reply whose body broke off is a success to it.
SEND_COUNTERS = "stats.network.send"
COUNT = re.compile(r"[0-9]{1,18}")
# The statuses a proxy or a gateway answers with for a target that did not, held equal to knight.parse.GATEWAY by a test.
GATEWAY = frozenset({429, 502, 503, 504})
# The statuses of a block, held equal to knight.parse.BLOCKS by the same test.
BLOCKS = frozenset({401, 403, 407, 429, *range(500, 600)})
DISCOVERY = frozenset({"/", "/robots.txt", "/sitemap.xml"})  # what the spider asks for on every site
GATEWAY_MESSAGES = 20000  # the most entries read for a gateway's status alone; past them nobody can say
GATEWAY_PAGE = 100  # and how many a page: ZAP walks its history from the first entry for each page
# The most time that read may take of the call's: a report that is whole must not be lost to a count. The profile's time limit
# has room for it.
COUNT_SECONDS = 60
COUNT_KEY = "knight-requests"
KINDS = ("positive", "never_sent", "made_up_after_failure", "made_up", "unknown", "oversized")
OVERSIZED = object()  # an entry whose answer alone, read by itself, is larger than MAX_REPORT, so it is never judged


class ScanError(Exception):
    """The scan cannot go on; the message says why."""


class Unreached(ScanError):
    """The scan reached nothing, so there is no report; the message says why. The wrapper exits 4."""


class TooLarge(ScanError):
    """ZAP's answer is larger than MAX_REPORT."""


def args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="zap")
    p.add_argument("--address", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--scheme", choices=("http", "https"), required=True)
    p.add_argument("--spider-minutes", type=int, required=True)
    p.add_argument("--max-depth", type=int, required=True)
    p.add_argument("--rate", type=int, required=True, help="requests per second, at most")
    p.add_argument("--threshold", choices=THRESHOLDS, default="DEFAULT", help="how sure a passive rule must be to raise an alert")
    return p.parse_args(argv)


def check(a: argparse.Namespace) -> None:
    """Every argument in range and in its one allowed form, before anything starts."""
    try:
        ipaddress.ip_address(a.address)
    except ValueError:
        raise ScanError("--address must be an IP address") from None
    host = a.host.lower()
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if not HOSTNAME.fullmatch(host):
            raise ScanError("--host must be a DNS name or an IP address") from None
    if not 1 <= a.port <= 65535 or not 1 <= a.spider_minutes <= MAX_MINUTES or not 1 <= a.max_depth <= MAX_DEPTH or not 1 <= a.rate <= MAX_RATE:
        raise ScanError(f"out of range: port 1 to 65535, spider minutes 1 to {MAX_MINUTES}, depth 1 to {MAX_DEPTH}, rate 1 to {MAX_RATE}")


def url_host(a: argparse.Namespace) -> str:
    """The host as a URL spells it: lower case, an IPv6 address in brackets."""
    host = a.host.lower().strip("[]")
    try:
        return f"[{host}]" if ipaddress.ip_address(host).version == 6 else host
    except ValueError:
        return host


def default_port(a: argparse.Namespace) -> bool:
    return a.port == (443 if a.scheme == "https" else 80)


def host_header(a: argparse.Namespace) -> str:
    """The origin's own Host header: its name as the URL writes it, with the port only when it is not the scheme's default."""
    return url_host(a) + ("" if default_port(a) else f":{a.port}")


def origin(a: argparse.Namespace) -> str:
    return f"{a.scheme}://{host_header(a)}"


def address_port(a: argparse.Namespace) -> str:
    """The approved address and port, the one place the scan may reach."""
    return f"[{a.address}]:{a.port}" if ":" in a.address else f"{a.address}:{a.port}"


def unreached(a: argparse.Namespace) -> str:
    return f"{origin(a)} ({address_port(a)}) sent no HTTP response: the scan reached nothing, so there is no report"


def tls_context() -> ssl.SSLContext:
    """Transport Layer Security (TLS) with no certificate check, as ZAP's own requests: certificate trust is not the scan's job."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


def time_left(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError
    return left


def first_line(sock: socket.socket, deadline: float) -> bytes:
    """The reply's first line, read until a line end, MAX_STATUS_LINE bytes, the end of the connection or the deadline."""
    data = b""
    while b"\n" not in data and len(data) < MAX_STATUS_LINE:
        sock.settimeout(time_left(deadline))
        chunk = sock.recv(MAX_STATUS_LINE - len(data))
        if not chunk:
            break
        data += chunk
    return data.split(b"\n", 1)[0]


def no_reply(exc: BaseException) -> str:
    if isinstance(exc, ConnectionRefusedError):
        return "the connection was refused"
    if isinstance(exc, TimeoutError):
        return f"no reply within {REACH_SECONDS} seconds"
    if isinstance(exc, ConnectionResetError):
        return "the connection was reset"
    if isinstance(exc, ssl.SSLError):
        return f"the TLS handshake failed: {exc.reason or exc}"[:200]
    return f"{type(exc).__name__}: {exc}"[:200]


def reach(a: argparse.Namespace) -> dict[str, str]:
    """The first positive check, before ZAP starts: one GET / of the wrapper's own, through http.client, to --address
    on --port alone, with the origin's own Host header. For https it speaks TLS to the address with the origin's name
    as Server Name Indication (SNI). The name is never looked up, so the request leaves for the approved address,
    through the same egress guard as every request ZAP sends. The answer names the request and either the status line
    the target sent or why none came; the summary carries it as the call's evidence."""
    own = {"method": "GET", "url": origin(a) + "/", "to": address_port(a)}
    deadline = time.monotonic() + REACH_SECONDS
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((a.address, a.port), timeout=REACH_SECONDS)
        if a.scheme == "https":
            sock.settimeout(time_left(deadline))
            sock = tls_context().wrap_socket(sock, server_hostname=a.host.lower().strip("[]"))
        conn = http.client.HTTPConnection(a.address, a.port, timeout=REACH_SECONDS)
        conn.sock = sock
        conn.putrequest("GET", "/", skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_header(a))
        conn.putheader("User-Agent", USER_AGENT)
        conn.putheader("Connection", "close")
        conn.endheaders()
        # The status line is read here, not by http.client, so a reply whose headers http.client would refuse still counts.
        line = first_line(sock, deadline)
    except (OSError, http.client.HTTPException) as exc:
        own["no_response"] = no_reply(exc)
        return own
    finally:
        if sock is not None:
            sock.close()
    if not OWN_STATUS.match(line):
        own["no_response"] = "the reply does not begin with an HTTP status line" if line else "the connection closed with no reply"
        return own
    own["status_line"] = line.rstrip(b"\r").decode("ascii", "replace")[:200]
    return own


def stored_status(message: object) -> str:
    head = message.get("responseHeader") if isinstance(message, dict) else None
    return head.split("\n", 1)[0].rstrip("\r") if isinstance(head, str) else ""


def history_type(message: object) -> int | None:
    kind = message.get("type") if isinstance(message, dict) else None
    return int(kind) if isinstance(kind, str) and re.fullmatch(r"[0-9]{1,9}", kind) else None


def judge(message: object) -> str:
    """One entry of ZAP's history for the origin, by kind. It is "positive", a reply the target sent, only when its type
    is in SENT_TYPES, its status line carries a code from 100 to 599 and none of the phrases in MADE_UP, and its
    timestamp is not zero. Otherwise it is "never_sent" (TYPE_TEMPORARY), "made_up_after_failure"
    (TYPE_SPIDER_TEMPORARY), "made_up" (a phrase in MADE_UP, on any other type) or "unknown"."""
    kind = history_type(message)
    line = stored_status(message)
    if kind == TYPE_TEMPORARY:
        return "never_sent"
    if kind == TYPE_SPIDER_TEMPORARY:
        return "made_up_after_failure"
    if any(phrase in line for phrase in MADE_UP):
        return "made_up"
    status = STORED_STATUS.fullmatch(line)
    stamp = message.get("timestamp") if isinstance(message, dict) else None
    sent_at = isinstance(stamp, str) and re.fullmatch(r"[0-9]{1,20}", stamp) is not None and int(stamp) > 0
    if kind in SENT_TYPES.values() and status is not None and 100 <= int(status.group(1)) <= 599 and sent_at:
        return "positive"
    return "unknown"


def messages(a: argparse.Namespace, zap: Zap, start: int, count: int, timeout: float = 30) -> list[object]:
    answer = zap.view("core", "messages", baseurl=origin(a), start=start, count=count, timeout=timeout)
    page = answer.get("messages") if isinstance(answer, dict) else None
    if not isinstance(page, list):
        raise ScanError("ZAP's list of the origin's messages is not a list")
    return page[:count]


def window(a: argparse.Namespace, zap: Zap, start: int, count: int) -> list[object]:
    """A page of the origin's messages. Each message comes with its bodies, so a page can be larger than MAX_REPORT
    with no report near it; that page is read again one message at a time, and a message larger than MAX_REPORT by
    itself stands as OVERSIZED, so the size of what the target sent never fails the scan."""
    try:
        return messages(a, zap, start, count)
    except TooLarge:
        pass
    page: list[object] = []
    for at in range(start, start + count):
        try:
            one = messages(a, zap, at, 1)
        except TooLarge:
            one = [OVERSIZED]
        if not one:
            break
        page.extend(one)
    return page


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


def counts_kept(zap: Zap) -> bool:
    """Whether ZAP says it keeps its counters. With them off every one would read as 0."""
    answer = zap.view("stats", "optionInMemoryEnabled")
    return isinstance(answer, dict) and answer.get("InMemoryEnabled") == "true"


def gateway_page(a: argparse.Namespace, zap: Zap, start: int, count: int, deadline: float) -> list[object]:
    """A page of the origin's messages for that read, as `window` reads one; ScanError once `deadline` has passed."""
    left = deadline - time.monotonic()
    if left <= 0:
        raise ScanError("the count's time is up")
    try:
        return messages(a, zap, start, count, timeout=left)
    except TooLarge:
        if count == 1:
            return [OVERSIZED]
    page: list[object] = []
    for at in range(start, start + count):
        one = gateway_page(a, zap, at, 1, deadline)
        if not one:
            break
        page.extend(one)
    return page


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


def all_alike(replies: dict[str, set[str]], moved: set[str]) -> bool:
    """Whether every address asked for got one and the same reply, the home page and one more at least; or, when the home page sends its
    visitor elsewhere, whether every discovery file is sent to that same place: what is read there is another page, and the site
    behind it was not. `replies` holds each address's hashes (forms), none for one that got no whole answer, and `moved` those sent on."""
    if "/" not in replies or len(replies) < 2:
        return False
    first = [reply for path, reply in replies.items() if path in DISCOVERY]
    return bool(set.intersection(*replies.values())) or (len(first) > 1 and moved >= replies.keys() & DISCOVERY and bool(set.intersection(*first)))


def reply_kept(message: dict[str, object], status: int) -> tuple[str, set[str], bool] | None:
    """The address one reply of ZAP's history answered, the hashes the reply is known by, and whether it sends its reader on."""
    first = str(message.get("requestHeader")).split("\r\n", 1)[0].split(" ")
    try:
        parts = urllib.parse.urlsplit(first[1] if len(first) == 3 else "")
    except ValueError:
        return None
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    head = [line.partition(":") for line in str(message.get("responseHeader")).split("\r\n")[1:]]
    where = next((value.strip() for name, _colon, value in head if name.strip().lower() == "location"), "")
    return path, forms(status, where, str(message.get("responseBody")), [path], "/"), bool(300 <= status <= 399 and where)


def gateway_replies(a: argparse.Namespace, zap: Zap, answered: int) -> tuple[int, dict[str, int], bool] | None:
    """How many of the `answered` requests a gateway answered in the target's place, by the statuses in ZAP's history for the
    origin; how many the target or the gateway refused, by status; and whether every address got one and the same reply (all_alike).
    An entry too large to read by itself is taken for the target's own: no gateway's page is that large. None when the
    history holds more than GATEWAY_MESSAGES entries. ZAP leaves an image out of what it lists, by the path's ending or the
    reply's type, and still counts its request, so when every reply listed was a gateway's the rest count as a gateway's too."""
    deadline = time.monotonic() + COUNT_SECONDS
    found = own = read = 0
    refused: dict[str, int] = {}
    replies: dict[str, set[str]] = {}
    moved: set[str] = set()
    late = False  # past half of the count's time no reply is compared any more, so the comparison costs no scan its count
    while read < GATEWAY_MESSAGES:
        page = gateway_page(a, zap, 1 + read, GATEWAY_PAGE, deadline)
        for message in page:
            line = None if message is OVERSIZED or judge(message) != "positive" else STORED_STATUS.fullmatch(stored_status(message))
            status = int(line.group(1)) if line is not None else None
            found += status in GATEWAY
            own += message is OVERSIZED or (status is not None and status not in GATEWAY)
            if status in BLOCKS:
                refused[str(status)] = refused.get(str(status), 0) + 1
            late = late or time.monotonic() > deadline - COUNT_SECONDS / 2
            kept = reply_kept(message, status) if status is not None and isinstance(message, dict) and not late else None
            if kept is not None:
                replies[kept[0]] = kept[1]
                moved |= {kept[0]} if kept[2] else set()
            elif message is OVERSIZED:
                replies["oversized"] = set()  # no block page is that large, so not every reply was one
        read += len(page)
        if len(page) < GATEWAY_PAGE:
            return answered if found and not own else found, dict(sorted(refused.items())), not late and all_alike(replies, moved)
    return None


def requests_pair(a: argparse.Namespace, zap: Zap, start: tuple[int, int] | None, whole: bool) -> dict[str, object] | None:
    """Every request ZAP sent since `start` and how many of them got no answer, or None when ZAP's own numbers do not say, or
    when the spider was stopped at its time limit (`whole` false) and left pages nobody can count. It decides no more than a
    count, so it never fails a scan that has its report."""
    try:
        end = sends(zap)
        if start is None or end is None or not whole or not counts_kept(zap):
            return None
        answered, failed = end[0] - start[0], end[1] - start[1]
        told = gateway_replies(a, zap, answered)
    except (ScanError, OSError, ValueError, http.client.HTTPException):
        return None
    if answered < 0 or failed < 0 or told is None:
        return None
    behind, refused, alike = told
    if max(behind, sum(refused.values())) > answered:
        return None
    blocked = sum(n for code, n in refused.items() if code != "401" and int(code) not in GATEWAY) == answered - behind
    return {"asked": answered + failed, "unanswered": failed + behind, **({"refused": refused, "blocked": blocked} if refused else {}),
            **({"alike": "pages"} if alike and not (refused and blocked) and not failed else {})}


def replies(a: argparse.Namespace, zap: Zap, summary: dict[str, object]) -> None:
    """The second positive check, at the end: the origin's messages, read a page at a time from 1, since ZAP's
    core/messages counts from 1, and at most MAX_MESSAGES of them, must hold at least one positive reply. Every
    other entry is counted by its kind, and an unknown one is named by its type and status line, so a shape ZAP has
    not shown before is a number in the summary and fails nothing. An entry too large to read by itself is counted as
    oversized and never judged."""
    held: dict[str, object] = {"read": 0, **{k: 0 for k in KINDS}, "unknown_entries": []}
    summary["history"] = held
    read = 0
    unknown: list[dict[str, str]] = []
    while read < MAX_MESSAGES:
        count = min(MESSAGE_PAGE, MAX_MESSAGES - read)
        page = window(a, zap, 1 + read, count)
        for message in page:
            kind = "oversized" if message is OVERSIZED else judge(message)
            held[kind] = int(str(held[kind])) + 1
            if kind == "unknown" and len(unknown) < MAX_UNKNOWN:
                given = message.get("type") if isinstance(message, dict) else None
                unknown.append({"type": str(given)[:20], "status_line": stored_status(message)[:120]})
            read += 1
        held.update(read=read, unknown_entries=unknown)
        if len(page) < count:
            break
    if held["positive"] == 0:
        named = ", ".join(f"{k} {held[k]}" for k in KINDS[1:])
        raise Unreached(f"{origin(a)} ({address_port(a)}): ZAP's history holds no reply the target sent ({read} read: {named}): "
                        "the scan reached nothing; no report")


def scope_regex(a: argparse.Namespace) -> str:
    """This origin and nothing else, with or without its default port spelled out."""
    port = f"(:{a.port})?" if default_port(a) else f":{a.port}"
    return f"^{a.scheme}://{re.escape(url_host(a))}{port}([/?#].*)?$"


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
            raise TooLarge("ZAP's answer is larger than the report cap")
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


def set_rules(a: argparse.Namespace, zap: Zap, summary: dict[str, object]) -> None:
    """Turn on PASSIVE_RULES and no other rule, each at the call's threshold, and read the list back from ZAP. A list that
    differs by one rule or one threshold ends the scan."""
    zap.action("pscan", "disableAllScanners")
    zap.action("pscan", "enableScanners", ids=",".join(str(i) for i in PASSIVE_RULES))
    if a.threshold != "DEFAULT":
        for rule in PASSIVE_RULES:
            zap.action("pscan", "setScannerAlertThreshold", id=rule, alertThreshold=a.threshold)
    listed = zap.view("pscan", "scanners")
    rules = listed.get("scanners") if isinstance(listed, dict) else None
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        raise ScanError("ZAP's list of passive rules is not a list; nothing was scanned")
    on = {str(r.get("id")): r.get("alertThreshold") for r in rules if r.get("enabled") == "true"}
    asked = {str(i): a.threshold for i in PASSIVE_RULES}
    if on != asked:
        wrong = sorted(i for i in set(on) | set(asked) if on.get(i) != asked.get(i))
        raise ScanError(f"ZAP did not turn on the passive rules as asked ({', '.join(wrong[:20])}); nothing was scanned")
    summary.update(passive_rules=RULES_ON, threshold=a.threshold)


def scan(a: argparse.Namespace, zap: Zap, summary: dict[str, object], begun: float | None = None) -> None:
    """The scan, with what it learns written into `summary` as it goes, so a scan that fails still says how far it got."""
    url = origin(a) + "/"
    # Protected mode: ZAP refuses anything that could harm a URL outside the context, and the context is this origin.
    zap.action("core", "setMode", mode="protect")
    zap.action("context", "newContext", contextName="knight")
    zap.action("context", "includeInContext", contextName="knight", regex=scope_regex(a))
    rate = a.rate
    zap.action("network", "addRateLimitRule", description="knight scope rate", enabled="true", matchRegex="false", matchString=a.host.lower(), requestsPerSecond=rate, groupBy="rule")
    rules = zap.view("network", "getRateLimitRules").get("getRateLimitRules")
    if not any(r.get("matchString") == a.host.lower() and r.get("requestsPerSecond") == rate and r.get("enabled") is True for r in rules or []):
        raise ScanError("ZAP did not keep the rate limit rule; nothing was scanned")
    set_rules(a, zap, summary)
    zap.action("spider", "setOptionMaxDepth", Integer=a.max_depth)
    zap.action("spider", "setOptionMaxDuration", Integer=a.spider_minutes)
    zap.action("spider", "setOptionThreadCount", Integer=2)
    # GET forms are followed; a form that would POST is never sent, so the baseline changes nothing on the target.
    zap.action("spider", "setOptionPostForm", Boolean="false")
    zap.action("spider", "setOptionParseRobotsTxt", Boolean="true")
    zap.action("spider", "setOptionParseSitemapXml", Boolean="true")
    start = sends(zap)
    began = time.time()
    started = zap.action("spider", "scan", url=url, contextName="knight", recurse="true", subtreeOnly="false")
    scan_id = started.get("scan") if isinstance(started, dict) else None
    if not isinstance(scan_id, str) or not scan_id.isdigit():
        raise ScanError(f"ZAP did not start the spider: {str(started)[:200]}")
    spidered = time.monotonic()
    deadline = spidered + a.spider_minutes * 60 + 30
    progress = 0
    while time.monotonic() < deadline:
        progress = int(zap.view("spider", "status", scanId=scan_id).get("status", 0))
        if progress >= 100:
            break
        time.sleep(2)
    stopped = progress < 100 or time.monotonic() - spidered >= a.spider_minutes * 60 - SPIDER_SLACK
    if progress < 100:
        zap.action("spider", "stop", scanId=scan_id)
    # ZAP stops a spider itself only a whole minute past the limit (spider add-on 0.20.0, read in its source), so the stop above,
    # half a minute past it, comes first. ZAP goes by the wall clock, though: when that one jumped it can have stopped the spider
    # early, so the same clock, read from before ZAP was asked, is a second guard.
    whole = not stopped and time.time() - began < (a.spider_minutes + 1) * 60
    summary.update(spider_progress=progress, spider_stopped_at_limit=stopped, rate=rate)
    deadline = (time.monotonic() if begun is None else begun) + PASSIVE_UNTIL
    left = -1
    while time.monotonic() < deadline:
        said = zap.view("pscan", "recordsToScan").get("recordsToScan")
        if said is None:
            break  # no count is never an empty queue: left stays -1, unknown
        left = int(said)
        if left == 0:
            break
        time.sleep(2)
    summary["passive_backlog"] = left
    replies(a, zap, summary)
    summary["requests"] = requests_pair(a, zap, start, whole)


def failed(exc: BaseException, summary: dict[str, object], log_path: str) -> None:
    print(f"zap baseline: {str(exc)[:500]}", file=sys.stderr)
    print(json.dumps(summary), file=sys.stderr)
    with open(log_path, "rb") as fh:
        fh.seek(max(0, os.path.getsize(log_path) - 2048))
        sys.stderr.write(fh.read().decode("utf-8", "replace"))


def main(argv: list[str] | None = None) -> int:
    a = args(argv)
    try:
        check(a)
    except ScanError as exc:
        print(exc, file=sys.stderr)
        return 2
    # The first positive check comes before ZAP: a target that sends no HTTP response to the wrapper's own GET ends
    # the run here, and ZAP never starts.
    begun = time.monotonic()
    own = reach(a)
    summary: dict[str, object] = {"kind": "zap_baseline_summary", "own_request": own}
    if "status_line" not in own:
        print(f"zap baseline: {unreached(a)}", file=sys.stderr)
        print(json.dumps(summary), file=sys.stderr)
        return 4
    work = tempfile.mkdtemp(prefix="zap-", dir="/tmp")
    home = os.path.join(work, "home")
    log_path = os.path.join(work, "zap.out")
    key = secrets.token_hex(24)
    port = free_port()
    hosts = hosts_file(a, work)
    cmd = [
        JAVA, HEAP, f"-Djdk.net.hosts.file={hosts}", f"-Duser.home={home}", f"-Djava.io.tmpdir={work}",
        "-jar", ZAP_JAR, "-daemon", "-host", "127.0.0.1", "-port", str(port), "-dir", home, "-silent", "-nostdout",
        "-config", f"api.key={key}",
        "-config", "api.addrs.addr.name=127.0.0.1", "-config", "api.addrs.addr.regex=false",
        "-config", f"connection.defaultUserAgent={USER_AGENT}",
        "-config", "database.recoverylog=false",
    ]
    zap = Zap(port, key)
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            wait_up(zap, proc)
            scan(a, zap, summary, begun)
            report = zap.call("other", "core", "jsonreport", timeout=120)
            doc = json.loads(report)
            if not isinstance(doc, dict) or doc.get("@programName") != "ZAP":
                raise ScanError("ZAP's report is not its traditional JSON report")
            if SCAN_KEY in doc:
                raise ScanError(f"ZAP's report already holds {SCAN_KEY}")
            left = summary["passive_backlog"]
            said = {"passive_whole": left == 0, **({"passive_left": left} if isinstance(left, int) and left >= 0 else {}),
                    "spider_cut": summary["spider_stopped_at_limit"] is True}
            # ZAP's own bytes are kept as they came; Knight's key goes in before the object's last brace.
            report = report.rstrip()[:-1] + b"," + json.dumps(SCAN_KEY).encode() + b":" + json.dumps(said).encode() + b"}"
            # The count is written last, so nothing a target sent can stand in its place: the parser reads the last line alone.
            line = json.dumps({COUNT_KEY: summary["requests"]}, separators=(",", ":"))
            sys.stdout.buffer.write(report + f"\n{line}\n".encode())
            sys.stdout.flush()
            print(json.dumps(summary), file=sys.stderr)
            return 0
        except Unreached as exc:
            failed(exc, summary, log_path)
            return 4
        except (ScanError, OSError, ValueError) as exc:
            failed(exc, summary, log_path)
            return 3
        except Exception as exc:  # noqa: BLE001 - the own GET has reached the target, so every exit names it
            failed(ScanError(f"an answer the wrapper did not expect ({type(exc).__name__}: {exc})"), summary, log_path)
            return 3
        finally:
            try:
                zap.action("core", "shutdown")
            except Exception:  # noqa: BLE001 - ZAP may already be gone
                pass
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
