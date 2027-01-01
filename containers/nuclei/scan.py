#!/usr/local/bin/python
"""Knight's nuclei wrapper, the entrypoint of the nuclei image.

Knight's nuclei profiles hand this script ten flags, each exactly once and each as two arguments, in any order:

    --set       a template set the image holds, and any other name is refused
    --checks    which of the set's templates run: all, or those that call themselves low, medium, high or critical, that and up, or
                the ids of some of them joined by commas, each once; the services set takes no ids
    --sum       the SHA-256 that names those templates and their bytes, as Knight worked it out before the gate was asked
    --address   the IP address the gate approved, IPv4 or IPv6
    --target    the call's target, a host name or an IP address
    --port      the one port the call names, 1 to 65535
    --scheme    http or https, or tcp for the services set and no other
    --rate      the scope's requests a second per target, 1 to MAX_RATE
    --timeout   seconds nuclei waits on one request, 1 to MAX_TIMEOUT
    --wall      seconds the whole call has, the profile's own timeout_seconds

Each value is checked before anything runs. Any other argument, a flag given twice, a flag missing or a value off its
form ends the run with one fixed line on standard error that quotes no value, and exit status 2. So no nuclei flag but
the fixed ones below reaches nuclei from a call: not -dast or -fuzz, not -code, -headless or -file, not -ai, -ut,
-config, -o or the cloud dashboard.

The image holds one list of its templates, templates.lock, which the build held to each file. The script picks from it, works
the pick's own sum out again, and refuses a call whose --sum is another: what was approved is what runs. It copies the picked
templates, each held to its SHA-256, into a folder of its own and runs one fixed command over the folder, with no shell, nothing
on standard input and an environment of PATH, HOME and, for a target given by name, HOSTS_PATH alone:

    /opt/knight/bin/nuclei -duc -ni -nc -silent -jsonl -or -ot -hps -tlog <its own log> -sresp -srd <its own folder>
        -rsr <REPLY_BYTES> -t <the picked templates> -ud /opt/knight/templates/<set> -u <scheme>://<target>:<port> -dc
        -rl 1 -rld <a turn> -c 1 -bs 1 -timeout <timeout> -retries 0 -nmhe -H "User-Agent: knight-nuclei (authorized security test)"

The services set runs apart (spoken). Its checks open a connection to the call's one port, send a greeting or nothing and look at what
comes back, and a call runs those whose template names that port, or none. nuclei keeps no rate for such a check: no word of its network
code takes a turn of the limiter (v3.11.1, pkg/protocols/network/request.go). So the script starts nuclei once for each check, and waits
before each start as long as the connections it may open take at the signed rate. The target stands on that command line as host:port with
no scheme, which nuclei asks at that port whatever a template names (pkg/protocols/common/contextargs/contextargs.go UseNetworkPort). For a
template that names several ports it would first open one connection for each, all at that one port and in one instant, and log none, so
the copy it is handed names the call's port alone (at_one_port). Such an
answer has no status, so "codes" is null for the set, and what is counted is connections: one that was refused, or that nobody took,
is unanswered; one that opened is answered, though the service may say nothing.

The rate is kept request by request. nuclei's own -rl opens each second with that second's whole number of requests, so two loads could
fall into one second. Here -rl 1 gives one request a turn, and the turns (-rld) are two a second fewer than the signed rate, since nuclei keeps
one turn in hand while an answer is slow (interval). nuclei counts a
request and not the redirects it follows, so the templates that follow any run in a command of their own for each number of
redirects, whose turn is as long as the request and all of its redirects take at the signed rate. A template that would follow a redirect
to any host has a mark in the list and runs in a command with -fhr and -mr, which hold every request of it to the target's own host and
port and to the list's number of redirects (v3.11.1, pkg/protocols/http/http.go and httpclientpool/clientpool.go). nuclei takes http's
port 80 and https's 443 of one name for one place; the egress guard opens the call's one port and stops that step. A single request and its redirects
still go out one behind the other: at a signed rate below their number, a second can hold more than the rate, and the average holds.

nuclei gives each request the name of another browser unless it is told one name. -H gives every request the one name of
Knight's other clients, so the people who watch the target can tell a test they agreed to from an attack. -duc keeps nuclei from
asking for a newer nuclei or a template update, and -ni from starting an interactsh client. -dc keeps it from sending one
request for several templates, so each request in its log is one template's. -ud makes the set's folder nuclei's templates
directory, and sets nothing else: without -lfa, which no call can pass, nuclei opens a template's helper file, such as a wordlist,
only from under that directory or the user's home (v3.11.1, pkg/types/types.go GetValidAbsPath), and -duc keeps it from
installing or updating anything there. -or and -ot keep request and response pairs and the template's own bytes out of the JSON lines.

nuclei asks the target by its name, pinned to the address the gate approved:
the script writes the one line `<address> <target>` to a hosts file of its own, in a folder of its own under
the temporary directory, and hands nuclei that file's path in HOSTS_PATH, which nuclei's dialer reads before it asks
any resolver (fastdialer v0.5.14, fastdialer/metafiles/hostsfile.go; nuclei keeps the hosts file on). So the Host
header, a raw request's {{Hostname}} and the name the TLS handshake sends are the target's, and a request to the
target connects to the approved address alone; the egress guard holds every other. A target given as an IP address is
asked by the approved address itself, with no hosts file. The URL keeps the port even at 80 or 443 (Call.url says
why), so one Host header differs from Knight's other HTTP tools, which send the bare name at the scheme's own port: a
raw request marked unsafe, which no template of the set is, sends {{Hostname}} as nuclei renders it, the name and its port, while
nuclei's other requests drop :80 and :443.

A target that stops answering is counted, never taken for one with no match. By default nuclei drops a host after 30 errors in a
row, or after a single one it holds permanent, such as a refused connection, sends it nothing more and says nothing (v3.11.1,
-max-host-error; pkg/protocols/common/hosterrorscache/hosterrorscache.go). -nmhe turns that off, and the script keeps the watch
itself: -tlog has nuclei log each request it sent, as it is sent, with the error word none for one that got a reply
(pkg/output/output.go, JSONLogRequest). The script reads the log while nuclei writes it. After SILENT requests in a row with
no answer it stops nuclei, and so it does SPARE_SECONDS before the call's time is over. A request whose redirect led where nobody
answers, as from http to an https port the call may not reach, is logged as lost too, and the answer that sent it there stands nowhere. So
before the script calls an http target silent in a start whose templates follow redirects, it asks the front page once itself (answers), at
most MAX_LOOKS times a call: any status is no
silence, and the row begins anew. Such a request comes beside nuclei's, in the two a second its turns leave free (interval); below a rate of
four a second can hold one more. The summary counts those requests of its own as "looks". Every match made until then is kept,
the output says why the run was stopped, and each template it never reached is named. A reply whose body stops part way is logged as
answered, since nuclei writes its line once the headers are in. Nothing of the log itself is passed on.

What the target answered is told for the run as a whole, so that a target that looked at nothing can be told from one that matched
nothing. -sresp has nuclei store each request and reply in a folder of the script's own (v3.11.1, pkg/protocols/http/request.go dumpResponse), a file for each template,
and the script counts each reply's status and keeps a hash of its redirect's place and body, with the address it was asked for taken out.
A reply that has no status there is counted under "unnamed". The counts are null when no reply has one, and when there are more replies
than the requests can have drawn, as when a page prints the words nuclei puts before each. -hps has nuclei print, once it ends, which firewalls it took the
replies for (pkg/output/stats/stats.go): the script says that it named one, and never which, since its words there can be the target's. A file is read and removed once nuclei is at the next template, and -rsr bounds what nuclei reads of a reply, so the store
does not grow with the list; a store that cannot be read says nothing.

A filter need not refuse: it can give one page for every address with a 200, or send each to one sign-in. When every address but the front page got one and the
same reply, with a 2xx or a 3xx, and it is not the front page's, the last line says "one-page":true. No request is added, and no reply
or hash leaves the container. An application that draws its pages in the browser gives its front page for every address, so it is not
named, and nor is a filter that does; the words Knight gives a person never say blocked.

No value a template took out of an answer leaves the container but a version number. With -or no
answer's body is in a line, so an extractor's values, extracted-results, are the one way out for a key, a token or a
card number, whatever the template calls it. A value stays when it is a version, such as 8.2.6: two to four numbers of
one to four digits with dots between them, eleven digits at most, one fewer than the shortest card number. Every other
value is taken out and counted under knight-withheld. A line's keys are held to those nuclei's recorded lines have
(LINE_KEYS); any other, such as a later nuclei's response, is taken out with its value and counted under
knight-withheld-keys. A line with nothing to take out is passed on byte for byte. A line that
cannot be read is replaced by a fixed one that Knight's parser refuses, and with it the whole output, as it refused the
line itself.

Its standard output is nuclei's JSON lines and then the script's own, which Knight's harness judges:

    {"knight-not-reached":["<template id>", ...]}
    {"knight-summary":{"picked":4081,"reached":4081,"lost":0,"short":0,"over":false,"stopped":null,"firewall":false,
        "codes":{"<status>":<count>, ...}}}
    {"knight-requests":{"asked":5128,"unanswered":0}}

The first stands only when there is one to name. The second says how many templates were picked and how many nuclei came to, how
many of them lost a request, how many matched nothing and sent fewer requests than the list says, whether one sent more or was not
picked, why the script stopped the run ("silent" or "time") or null, whether nuclei named a firewall, and what the target answered;
"unnamed":<count> follows the counts only when some replies bore no status, and "looks":<count> when the script asked the front page itself. The third, the last of all
(parse.nuclei_requests), counts the whole call; for a log that is missing or holds a line off its form, it is
{"knight-requests":null}. "one-page":true follows the two counts only when it is so. A line that is neither a match nor nuclei's counts is
one the script cannot read.

Its exit status is nuclei's: a nuclei that exits other than 0 ends the run, with no summary, since the set did not run whole. An
output over MAX_OUTPUT bytes is not printed: the run ends with one fixed line and status 2.
"""

from __future__ import annotations

import hashlib
import ipaddress
import itertools
import json
import math
import mmap
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import NamedTuple

BINARY = "/opt/knight/bin/nuclei"
TEMPLATES = "/opt/knight/templates"
LIST = "/opt/knight/templates.lock"
PATH = "/usr/local/bin:/usr/bin:/bin"
SETS = ("detect", "default-logins", "file-read", "kev-verify", "services")
# The set whose checks speak no web request, and the word that stands for a scheme in its calls.
SERVICES = "services"
TCP = "tcp"
# How severe a template must call itself to run, that word and up; all runs those of no known severity too.
CHECKS = ("all", "low", "medium", "high", "critical")
SCHEMES = ("http", "https", TCP)
USER_AGENT = "knight-nuclei (authorized security test)"
FLAGS = ("set", "checks", "sum", "address", "target", "port", "scheme", "rate", "timeout", "wall")
MAX_RATE = 100000
MAX_TIMEOUT = 60
# The most seconds a call may have, and what the wrapper keeps of them for itself: it stops nuclei that long before the harness would
# end the container, so a run cut by time still gives its matches and says what it did not reach.
MAX_WALL = 86400
SPARE_SECONDS = 30
# So many requests in a row with no answer end the run: a target that fell silent would cost the wait of every request left.
SILENT = 20
# The most times a call the script asks the front page itself.
MAX_LOOKS = 400
# Between two looks at what nuclei has written while it runs.
LOOK_SECONDS = 0.2
MAX_OUTPUT = 16 * 1024 * 1024
# The one kind of value an extractor may take out of the container, and the most digits it may hold.
VERSION = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}")
VERSION_DIGITS = 11
# Every key of the lines nuclei v3.11.1 printed for Knight's templates (tests/fixtures/nuclei/).
LINE_KEYS = frozenset((
    "curl-command", "extracted-results", "extractor-name", "host", "info", "ip", "matched-at", "matcher-name", "matcher-status", "port",
    "scheme", "template", "template-id", "template-path", "template-url", "timestamp", "type", "url"))
UNREAD = '{"knight-unread-line":true}'
# The errors by which a connection was never opened, whatever was open before it.
NOT_TAKEN = re.compile(r"refused|unreachable|no route to host", re.IGNORECASE)
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
REFUSED = "nuclei-run: refused: "
SUMMARY = "knight-summary"
LISTED = re.compile(r"[a-z0-9-]+")
# Templates a call names by their ids.
IDS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(?:,[A-Za-z0-9][A-Za-z0-9._-]*)*")
HASH = re.compile(r"[0-9a-f]{64}")
PORT_LINE = re.compile(rb"^( +port: )[0-9][0-9, ]*(\r?)$", re.MULTILINE)
NOT_REACHED = "knight-not-reached"
# What stands before the redirects of a template in the list that would follow one to any host.
HELD = "held-"
# The most bytes nuclei reads of one reply of that set, unpacked (-rsr; 10 MB is its own bound): past it the reply is cut and
# the run goes on. It bounds what -sresp stores, the whole reply and a binary one as a hex dump of five times its size, so
# an honest site's replies to one template leave room in /tmp, which the profile gives (tmp_mb). A hostile one
# can still fill it, by headers or by a packed reply that breaks off, and the call then ends inconclusive or failed.
REPLY_BYTES = 2 * 1024 * 1024
# The most headings read in one file of stored requests and replies: far more than a template's requests and redirects can have, and a
# page that prints headings of its own by the million fills no memory.
MAX_HEADINGS = 100_000
# How a page may write an address's slashes: as sent, percent-encoded, in a script's text or in HTML.
SLASHES = ("/", "%2F", "%2f", "\\/", "&#x2F;", "&#x2f;", "&#47;")
# A heading of a stored request or reply, and the parts of a reply a page is known by.
STORED = re.compile(rb"^\[[A-Za-z0-9._-]{1,100}\] Dumped HTTP (request for|response(?: \(Truncated\))?) (\S+)\n\n", re.MULTILINE)
STATUS = re.compile(rb"HTTP/[0-9.]{1,3} ([1-5][0-9]{2})\b")
LOCATION = re.compile(rb"^location:[ \t]*([^\r\n]*)", re.MULTILINE | re.IGNORECASE)
# What -hps prints: a heading nuclei paints whatever -nc says, and a row for each status code.
_PAINT = rb"(?:\x1b\[[0-9;]*m)*"
COUNTS = re.compile(rb"\n" + _PAINT + rb"(?:Top Status Codes|Top Errors|WAF Detections):")
WALLED = re.compile(rb"\n" + _PAINT + rb"WAF Detections:")


class Refused(Exception):
    """A flag, a value or an output Knight does not allow, in fixed words that quote no value."""


class Template(NamedTuple):
    """One line of the image's list (templates.lock)."""
    path: str
    sum: str
    id: str
    severity: str
    requests: int
    hops: int
    # The fewest requests a run of it that matches nothing may send: fewer than `requests` for one that may end early.
    least: int
    # Whether it would follow a redirect to any host, so that nuclei is started with the flags that hold it to the target's own.
    held: bool
    # The ports a check of a service is for, or none for one that asks any; None for a web check.
    ports: tuple[int, ...] | None = None


class Call(NamedTuple):
    set: str
    checks: str
    sum: str
    address: str
    target: str
    port: int
    scheme: str
    rate: int
    timeout: int
    wall: int

    @property
    def by_name(self) -> bool:
        """Whether the target is a host name, which nuclei asks by, pinned to the address; an IP address target is
        asked by the approved address itself."""
        return _ip(self.target) is None

    @property
    def url(self) -> str:
        if self.scheme == TCP:
            return f"{self.target if self.by_name else f'[{self.address}]' if ':' in self.address else self.address}:{self.port}"
        if self.by_name:
            # The port stays even when it is the scheme's own: nuclei's URL reader (projectdiscovery utils v0.11.1,
            # url/parsers.go) takes a host with no dot and no port, such as a lab service's name, for a relative path.
            return f"{self.scheme}://{self.target}:{self.port}"
        host = f"[{self.address}]" if ":" in self.address else self.address
        return f"{self.scheme}://{host}:{self.port}"

    @property
    def hosts(self) -> str:
        """The one line of the hosts file nuclei's dialer reads for a target given by name: its approved address."""
        return f"{self.address} {self.target}\n"


def _whole(value: str, least: int, most: int, words: str) -> int:
    # isdigit is true for digits of other scripts, so the value is held to ASCII; a leading zero is refused so each
    # number has one spelling.
    if not (value.isascii() and value.isdigit()) or (len(value) > 1 and value[0] == "0") or not least <= int(value) <= most:
        raise Refused(words)
    return int(value)


def _ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if "%" in value or (ip.version == 4 and str(ip) != value):
        return None
    return ip


def _address(value: str) -> str:
    ip = _ip(value)
    if ip is None:
        raise Refused("the address is not an IP address")
    return ip.compressed


def _target(value: str) -> str:
    # A host name of letters, digits and dashes, or an IP address, written in lower case.
    words = "the target is not a host name or an IP address"
    lowered = value.lower()
    if ":" in lowered:
        ip = _ip(lowered)
        if ip is None or ip.version != 6:
            raise Refused(words)
        return ip.compressed
    labels = lowered.split(".")
    if not value.isascii() or len(lowered) > 253 or not all(LABEL.fullmatch(label) for label in labels):
        raise Refused(words)
    if labels[-1].isdigit():
        ip = _ip(lowered)
        if ip is None:
            raise Refused(words)
        return ip.compressed
    return lowered


def _given(argv: list[str]) -> dict[str, str]:
    words = "the flags are not the ten the profile passes, each once"
    if len(argv) != 2 * len(FLAGS):
        raise Refused(words)
    given: dict[str, str] = {}
    for flag, value in zip(argv[0::2], argv[1::2], strict=True):
        name = flag[2:] if flag.startswith("--") else ""
        if name not in FLAGS or name in given:
            raise Refused(words)
        given[name] = value
    return given


def parse_flags(argv: list[str]) -> Call:
    """The call these flags name, or Refused."""
    given = _given(argv)
    if given["set"] not in SETS:
        raise Refused("the set is not one the image holds")
    if given["checks"] not in CHECKS and (given["set"] == SERVICES or not IDS.fullmatch(given["checks"])):
        raise Refused("the checks are not all, low, medium, high or critical, nor ids of a set that takes them")
    if not HASH.fullmatch(given["sum"]):
        raise Refused("the list's sum is not a SHA-256")
    if given["scheme"] not in SCHEMES:
        raise Refused("the scheme is not http, https or tcp")
    if (given["scheme"] == TCP) != (given["set"] == SERVICES):
        raise Refused("tcp is the scheme of the services set alone")
    return Call(
        set=given["set"],
        checks=given["checks"],
        sum=given["sum"],
        address=_address(given["address"]),
        target=_target(given["target"]),
        port=_whole(given["port"], 1, 65535, "the port is not a whole number from 1 to 65535"),
        scheme=given["scheme"],
        rate=_whole(given["rate"], 1, MAX_RATE, f"the rate is not a whole number from 1 to {MAX_RATE}"),
        timeout=_whole(given["timeout"], 1, MAX_TIMEOUT, f"the timeout is not a whole number from 1 to {MAX_TIMEOUT}"),
        wall=_whole(given["wall"], 2 * SPARE_SECONDS, MAX_WALL, f"the wall is not a whole number from {2 * SPARE_SECONDS} to {MAX_WALL}"),
    )


def listed(name: str) -> list[Template]:
    """The templates of one set, in the order of the image's list, or Refused. The build held each to its file (screen/lay.go)."""
    found = []
    try:
        with open(LIST, encoding="ascii") as text:
            for line in text:
                cells = line.rstrip("\n").split("\t")
                if cells[0] == name:
                    least, _, most = cells[7].rpartition("-")
                    hops = cells[8].removeprefix(HELD)
                    found.append(Template(cells[1], cells[2], cells[3], cells[4], int(most), int(hops), int(least or most), hops != cells[8],
                                          None if name != SERVICES else () if cells[11] == "-" else tuple(int(port) for port in cells[11].split(","))))
    except (OSError, ValueError, IndexError):
        raise Refused("the image's list of templates cannot be read") from None
    if not found:
        raise Refused("the list names no template of the set")
    return found


def picked(templates: list[Template], checks: str, port: int = 0) -> list[Template]:
    """The templates a call runs: every one, or those that call themselves at least as severe as `checks`, or those alone whose ids it lists,
    each once and each of the set; of the services set those alone that are for the call's port, or for any."""
    templates = [one for one in templates if not one.ports or port in one.ports]
    if checks == "all":
        return templates
    if checks not in CHECKS:
        ids = checks.split(",")
        named = [one for one in templates if one.id in set(ids)]
        if len(named) != len(ids):
            raise Refused("the checks name a template the set does not hold, or one twice")
        return named
    return [one for one in templates if one.severity in CHECKS and CHECKS.index(one.severity) >= CHECKS.index(checks)]


def list_sum(templates: list[Template]) -> str:
    """What names one pick: the SHA-256 over each template's id and its file's own SHA-256, in the list's order. Knight works the
    same sum out before the gate is asked (nuclei_list.list_sum), so what was approved is what runs."""
    return hashlib.sha256("".join(f"{one.id} {one.sum}\n" for one in templates).encode("ascii")).hexdigest()


def laid(templates: list[Template], call: Call, folder: str) -> None:
    """Copy the picked templates into a folder of the wrapper's own, which nuclei runs whole, each held to its hash."""
    for one in templates:
        with open(os.path.join(TEMPLATES, call.set, one.path), "rb") as file:
            data = file.read()
        if hashlib.sha256(data).hexdigest() != one.sum:
            raise Refused("a template is not the one the list names")
        to = os.path.join(folder, one.path)
        os.makedirs(os.path.dirname(to), exist_ok=True)
        with open(to, "xb") as copy:
            copy.write(at_one_port(data, one, call) if call.set == SERVICES else data)


def at_one_port(data: bytes, one: Template, call: Call) -> bytes:
    """A check of a service with the call's port in the place of each port it names. The build's screen let in only templates whose every port
    stands on such a line (screen/service.go, onLines)."""
    data, n = PORT_LINE.subn(rb"\g<1>%d\g<2>" % call.port, data)
    if bool(n) != bool(one.ports):
        raise Refused("a check does not name its ports as the list does")
    return data


def interval(rate: int, hops: int) -> str:
    """How long nuclei waits between two requests, in its own words: one request a turn, never a second's worth at once. A turn is as long
    as the request and every redirect it may follow take, since nuclei counts the first alone. nuclei keeps one turn in hand while an
    answer is slow and then sends two at once, so turns at the full rate put one or two requests too many into a second: they are cut to
    two a second fewer than the rate, and to half of a rate under four."""
    return f"{math.ceil((1 + hops) * 1_000_000 / max(rate - 2, rate / 2))}us"


def command(call: Call, folder: str, log: str, replies: str, hops: int, held: bool = False) -> list[str]:
    """The one nuclei command line Knight runs for this call and one folder of its templates. With -fhr every request follows, and -mr is
    then the limit of each (options.MaxRedirects), so the folder of a held start has templates of one number of redirects alone."""
    return [BINARY, "-duc", "-ni", "-nc", "-silent", "-jsonl", "-or", "-ot", "-hps", "-tlog", log,
            "-sresp", "-srd", replies, "-rsr", str(REPLY_BYTES), "-t", folder,
            "-ud", f"{TEMPLATES}/{call.set}", "-u", call.url, "-dc",
            "-rl", "1", "-rld", interval(call.rate, hops), "-c", "1", "-bs", "1", "-timeout", str(call.timeout), "-retries", "0", "-nmhe",
            "-H", f"User-Agent: {USER_AGENT}", *(("-fhr", "-mr", str(hops)) if held else ())]


def greeting(call: Call, folder: str, log: str) -> list[str]:
    """The one nuclei command line for one check of a service. With -dc nuclei asks each host a check names, the target in the open and inside
    TLS, which it would else take for one address and ask once."""
    return [BINARY, "-duc", "-ni", "-nc", "-silent", "-jsonl", "-or", "-ot", "-tlog", log, "-t", folder, "-ud", f"{TEMPLATES}/{call.set}", "-u", call.url,
            "-dc", "-c", "1", "-bs", "1", "-timeout", str(call.timeout), "-retries", "0", "-nmhe"]


class Log:
    """nuclei's request log, read while it is written: how many requests each template sent, how many got no answer, and how many
    in a row at its end got none. A line that cannot be read makes the whole unreadable, since nobody can say what it left out."""

    def __init__(self, path: str, folder: str) -> None:
        self.path, self.folder = path, folder.rstrip("/") + "/"
        self.sent: dict[str, int] = {}
        self.lost: dict[str, int] = {}
        self.silent, self.last, self.error, self.sound = 0, "", "", True
        self._at, self._rest = 0, b""

    def read(self) -> None:
        try:
            with open(self.path, "rb") as log:
                log.seek(self._at)
                data = log.read()
        except FileNotFoundError:
            return
        self._at += len(data)
        *lines, self._rest = (self._rest + data).split(b"\n")
        for line in lines:
            try:
                said = json.loads(line)
                path, error = said["template"], said["error"]
                if not (isinstance(path, str) and isinstance(error, str) and path.startswith(self.folder)):
                    raise ValueError
            except (ValueError, KeyError, TypeError, RecursionError):
                self.sound = False
                continue
            self.last, self.error = path.removeprefix(self.folder), error
            self._heard(error == "none")

    def _heard(self, answered: bool) -> None:
        self.sent[self.last] = self.sent.get(self.last, 0) + 1
        if answered:
            self.silent = 0
        else:
            self.silent += 1
            self.lost[self.last] = self.lost.get(self.last, 0) + 1

    def ended(self) -> None:
        """Read what is left, once nuclei has ended; half a line at the end is one that cannot be read."""
        self.read()
        self.sound = self.sound and not self._rest


class Talk(Log):
    """nuclei's log of one check of a service. A connection that opened has a line with no error, and a second line, with one, when the
    service then said nothing: that is one talk and no lost one. An error that says nobody took the connection is a talk of its own."""

    _open = False

    def _heard(self, answered: bool) -> None:
        if answered or not self._open or NOT_TAKEN.search(self.error):
            super()._heard(answered)
        self._open = answered


def split(out: bytes) -> tuple[bytes, bytes]:
    """nuclei's standard output as its JSON lines and the counts it printed after them. What follows the lines and is not
    the counts stays with the lines, so Knight's parser refuses it."""
    at = 0
    while out.startswith(b"{", at):
        end = out.find(b"\n", at)
        if end < 0:
            return out, b""
        at = end + 1
    # A line that starts as a match does after the counts is one nobody can place, and an error's words there are the
    # target's to steer, so the whole stays with the lines and is refused.
    return (out[:at], out[at:]) if COUNTS.match(out, at) and b"\n{" not in out[at:] else (out, b"")


class Pages:
    """What the target answered, one reply at a time, so that a filter's one page for every address can be told. nuclei stores each
    template's requests and replies in a file of its own; a file is read and removed once nuclei is at another, so the store never
    grows with the list. None of a reply's text is kept, but its status and a hash."""

    def __init__(self, folder: str) -> None:
        self.folder = folder
        # How often the script asked the front page itself.
        self.looks = 0
        self.front: set[tuple[bytes, str]] = set()
        self.others: set[str] = set()
        # What every page but the front one has been known by so far; None before the first.
        self.alike: set[tuple[bytes, str]] | None = None
        self.missed = False
        self.codes: dict[str, int] = {}
        # The replies with no status, one at least for a file that could not be read.
        self.nameless = 0

    def read(self, ended: bool = False) -> None:
        try:
            files = sorted((path for path in Path(self.folder).rglob("*") if path.is_file()), key=lambda path: path.stat().st_mtime_ns)
            for file in files if ended else files[:-1]:
                with open(file, "rb") as stored:
                    file.unlink()
                    if not stored.seek(0, os.SEEK_END):
                        continue
                    # Read where it lies, one reply in memory at a time: a template of 1,300 requests has as many replies here.
                    with mmap.mmap(stored.fileno(), 0, access=mmap.ACCESS_READ) as text:
                        found = pages(text)
                for path, code, page in found:
                    if code:
                        self.codes[code] = self.codes.get(code, 0) + 1
                    else:
                        self.nameless += 1
                    self._add(path, page)
        except OSError:
            self.missed, self.nameless = True, self.nameless + 1

    def _add(self, path: str, page: set[tuple[bytes, str]]) -> None:
        if not page:
            self.missed = True
        elif path == "/":
            self.front |= page
        else:
            self.others.add(path)
            self.alike = page if self.alike is None else self.alike & page

    def one(self) -> bool:
        """Whether every address but the front page got one and the same reply, another than the front page's. Only for a
        reply that says something is there, a 2xx, or leads elsewhere, a 3xx: one 404 for every address a server does not hold is
        what an honest one gives. Nothing is said unless every reply was read, two addresses at least were asked for, and the front
        page was."""
        alike = self.alike or set()
        return (not self.missed and bool(self.front) and len(self.others) >= 2 and bool(alike)
                and not alike & self.front and min(alike)[0][:1] in (b"2", b"3"))


def pages(text: bytes | mmap.mmap) -> list[tuple[str, str, set[tuple[bytes, str]]]]:
    """Each reply in one stored file: the path it was asked for, its status, and what the page is known by: its status and a hash of its
    redirect's place and its body, once as they stand and once with the address it was asked for taken out. A page may print that
    address, and a gate may send every visitor to one that a template asks for too, so two pages are alike when they share either.
    Nothing to know the page by for a reply that was cut or has no empty line after its head, and no status for one that names none."""
    found: list[tuple[str, str, set[tuple[bytes, str]]]] = []
    heads = list(itertools.islice(STORED.finditer(text), MAX_HEADINGS + 1))
    if len(heads) > MAX_HEADINGS:
        return [("", "", set())]
    for n, head in enumerate(heads):
        if not head[1].startswith(b"response"):
            continue
        end = heads[n + 1].start() if n + 1 < len(heads) else len(text)
        path = urllib.parse.urlsplit(head[2].decode("utf-8", "replace")).path or "/"
        reply = text[head.end():end].removesuffix(b"\n")
        status = STATUS.match(reply)
        top, empty, body = reply.partition(b"\r\n\r\n")
        code = status[1].decode("ascii") if status else ""
        if status is None or not empty or len(body) >= REPLY_BYTES:
            found.append((path, code, set()))
            continue
        place = LOCATION.search(top)
        said = (place[1] if place else b"") + b"\n" + body
        known = {(status[1], hashlib.sha256(said).hexdigest())}
        if len(path) > 1:
            # The address reads as the front page's, however its slashes are written, and one with no slash before it as nothing.
            for slash in SLASHES:
                said = said.replace(path.replace("/", slash).encode(), slash.encode())
            said = said.replace(path[1:].encode(), b"")
            known.add((status[1], hashlib.sha256(said).hexdigest()))
        found.append((path, code, known))
    return found


def _once(pairs: list[tuple[str, object]]) -> dict[str, object]:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise ValueError("a key is given twice")
    return found


def _is_version(value: object) -> bool:
    return isinstance(value, str) and VERSION.fullmatch(value) is not None and sum(c.isdigit() for c in value) <= VERSION_DIGITS


def withheld(line: str) -> str:
    """One line of nuclei's with every extracted value but a version, and every key no recorded line has, taken out and
    counted; the line itself, byte for byte, when there is nothing to take out."""
    if not line.strip():
        return line
    try:
        said = json.loads(line, object_pairs_hook=_once)
    except (ValueError, RecursionError):
        return UNREAD
    if not isinstance(said, dict):
        return UNREAD
    unknown = [key for key in said if key not in LINE_KEYS]
    values = said.get("extracted-results")
    listed = values if isinstance(values, list) else [] if values is None else [values]
    # An empty text, what an extractor that found nothing gives, carries nothing out.
    kept = [value for value in listed if value == "" or _is_version(value)]
    if not unknown and (values is None or kept == values):
        return line
    for key in unknown:
        del said[key]
    if values is not None and kept != values:
        said["extracted-results"] = kept
        said["knight-withheld"] = len(listed) - len(kept)
    if unknown:
        said["knight-withheld-keys"] = len(unknown)
    return json.dumps(said, separators=(",", ":"))


class Run(NamedTuple):
    """What one start of nuclei gave: its lines, its counts, its exit status and why the wrapper stopped it, or None."""
    lines: bytes
    counts: bytes
    status: int
    stopped: str | None


def answers(call: Call) -> bool:
    """Whether the target answers a GET of its front page with any status, read from the first line alone and within one request's time. It
    follows nothing and keeps nothing."""
    name = call.target if call.by_name else f"[{call.address}]" if ":" in call.address else call.address
    ask = f"GET / HTTP/1.1\r\nHost: {name}:{call.port}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    ends, got = time.monotonic() + call.timeout, b""
    try:
        with socket.create_connection((call.address, call.port), timeout=call.timeout) as line:
            line.sendall(ask.encode("ascii"))
            while b"\n" not in got and len(got) < 1024 and time.monotonic() < ends:
                line.settimeout(max(0.01, ends - time.monotonic()))
                part = line.recv(1024 - len(got))
                if not part:
                    break
                got += part
    except (OSError, ValueError):
        return False
    return STATUS.match(got) is not None


def watched(argv: list[str], env: dict[str, str], own: str, log: Log, pages_: Pages, ends: float, front: Call | None = None) -> Run:
    """Run nuclei and read what it writes while it runs, so that a target gone silent, or the call's time, ends it early with every
    match it had made. What it had half written when it was stopped is left out. `front` is the call when its target can be asked for its
    front page before it is called silent."""
    out, err = os.path.join(own, "out"), os.path.join(own, "err")
    stopped = None
    with open(out, "xb") as to, open(err, "xb") as told:
        nuclei = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=to, stderr=told, env=env)
        try:
            while nuclei.poll() is None:
                time.sleep(LOOK_SECONDS)
                log.read()
                pages_.read()
                if log.silent >= SILENT and front is not None and pages_.looks < MAX_LOOKS:
                    pages_.looks += 1
                    if answers(front):
                        log.silent = 0
                if log.silent >= SILENT:
                    stopped = "silent"
                elif time.monotonic() >= ends:
                    stopped = "time"
                elif os.path.getsize(out) > MAX_OUTPUT:
                    raise Refused("the output is over the bound")
                if stopped:
                    break
        finally:
            if nuclei.poll() is None:
                nuclei.kill()
            status = nuclei.wait()
    log.ended()
    pages_.read(ended=True)
    if os.path.getsize(out) > MAX_OUTPUT:
        raise Refused("the output is over the bound")
    printed = Path(out).read_bytes()
    with open(err, "rb") as told_:
        told_.seek(max(0, os.path.getsize(err) - 4096))
        sys.stderr.write(told_.read().decode("utf-8", "replace"))
    if stopped:
        return Run(printed[:printed.rfind(b"\n") + 1], b"", 0, stopped)
    lines, counts = split(printed)
    return Run(lines + b"\n" if lines and not lines.endswith(b"\n") else lines, counts, status, None)


def matched(lines: bytes) -> set[str]:
    """The template ids of nuclei's own lines, read for the count alone; Knight's parser judges each line."""
    found = set()
    for line in lines.split(b"\n"):
        try:
            said = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(said, dict) and isinstance(said.get("template-id"), str):
            found.add(said["template-id"])
    return found


def told(picks: list[Template], logs: list[Log], lines: bytes, store: Pages, walled: bool, stopped: str | None) -> str:
    """The wrapper's own last lines: the templates it never reached, if any, what the run did, and the count of requests."""
    sound = all(log.sound for log in logs)
    sent = {path: n for log in logs for path, n in log.sent.items()}
    lost = {path for log in logs for path in log.lost}
    # The template the wrapper cut off may have had requests left, so it counts as never reached unless it had sent them all.
    cut = logs[-1].last if stopped and logs else ""
    hits = matched(lines)
    missing = [one_.id for one_ in picks if one_.path not in sent or (one_.path == cut and sent[cut] < one_.requests and one_.id not in hits)]
    # A template that stops at its first match sends fewer; one that matched nothing and sent fewer than the least it may did not run whole.
    short = [one_ for one_ in picks if one_.id not in missing and one_.id not in hits and sent[one_.path] < one_.least]
    asked, unanswered = sum(sent.values()), sum(n for log in logs for n in log.lost.values())
    over = any(sent.get(one_.path, 0) > one_.requests for one_ in picks) or bool(set(sent) - {one_.path for one_ in picks})
    requests = {"asked": asked, "unanswered": unanswered, **({"one-page": True} if store.one() and not unanswered and not stopped else {})}
    # A request draws one reply that leads nowhere, after as many redirects as its template follows. A page that prints the words nuclei
    # puts before a reply makes more of them, and then nobody can say which the target gave. One that prints a redirect alone can still
    # stay under the bound of a template that follows one, as a target that sends a real one does. A run that was stopped is
    # allowed one reply more, and is never whole.
    most, seen = asked + bool(stopped), sum(store.codes.values()) + store.nameless
    ends = seen - sum(n for code, n in store.codes.items() if code.startswith("3"))
    sane = ends <= most and seen <= most * (1 + max((one_.hops for one_ in picks), default=0))
    codes = dict(sorted(store.codes.items())) if sound and sane and asked > unanswered and store.codes else None
    # The answers with no status are told apart, so that nobody takes the counts for all of them. A followed redirect is counted too
    # and is no request of the log, so the sum alone could hide one.
    unnamed = max(store.nameless, asked - unanswered - sum(codes.values())) if codes else 0
    said: list[dict[str, object]] = [{NOT_REACHED: missing}] if missing and sound else []
    said.append({SUMMARY: {"picked": len(picks), "reached": len(picks) - len(missing) if sound else None, "lost": len(lost), "short": len(short),
                           "over": over, "stopped": stopped, "firewall": walled, "codes": codes, **({"unnamed": unnamed} if unnamed > 0 else {}),
                           **({"looks": store.looks} if store.looks else {})}})
    said.append({"knight-requests": requests if sound else None})
    return "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in said)


def main(argv: list[str]) -> int:
    try:
        call = parse_flags(argv)
        picks = picked(listed(call.set), call.checks, call.port)
        if not picks:
            raise Refused("the set holds no template that severe for that port" if call.set == SERVICES else "the set holds no template that severe")
        if list_sum(picks) != call.sum:
            raise Refused("the list is not the one the call was approved for")
        return ran(call, picks)
    except Refused as exc:
        sys.stderr.write(f"{REFUSED}{exc}\n")
    except OSError:
        # A temporary folder that cannot be written, or a nuclei that cannot start: one fixed line, quoting no value.
        sys.stderr.write(f"{REFUSED}the run could not start\n")
    return 2


def ran(call: Call, picks: list[Template]) -> int:
    env = {"PATH": PATH, "HOME": "/tmp"}
    ends = time.monotonic() + call.wall - SPARE_SECONDS
    lines, logs, stopped, walled = b"", [], None, False
    with tempfile.TemporaryDirectory(prefix="knight-nuclei-") as own:
        if call.by_name:
            hosts = os.path.join(own, "hosts")
            with open(hosts, "x", encoding="ascii") as names:
                names.write(call.hosts)
            env["HOSTS_PATH"] = hosts
        if call.set == SERVICES:
            return spoken(call, picks, own, env, ends)
        store = Pages(os.path.join(own, "replies"))
        # Those that follow a redirect run apart, at a slower turn, so the others lose nothing by them.
        for n, (hops, held) in enumerate(sorted({(one.hops, one.held) for one in picks})):
            part = os.path.join(own, str(n))
            folder = os.path.join(part, "templates")
            os.makedirs(folder)
            laid([one for one in picks if (one.hops, one.held) == (hops, held)], call, folder)
            log = Log(os.path.join(part, "log"), folder)
            # Silence goes on from one start to the next.
            log.silent = logs[-1].silent if logs else 0
            if n:
                time.sleep((1 + hops) / max(call.rate - 2, call.rate / 2))
            got = watched(command(call, folder, log.path, store.folder, hops, held), env, part, log, store, ends, call if call.scheme == "http" and hops else None)
            logs.append(log)
            lines += got.lines
            if len(lines) > MAX_OUTPUT:
                raise Refused("the output is over the bound")
            if got.status:
                # No summary, since the set did not run whole.
                sys.stdout.write(printed(lines) + told(picks, logs, lines, store, False, None).splitlines(keepends=True)[-1])
                sys.stdout.flush()
                return got.status
            stopped = got.stopped
            if stopped:
                break
            walled = walled or WALLED.search(got.counts) is not None
    sys.stdout.write(printed(lines) + told(picks, logs, lines, store, walled, stopped))
    sys.stdout.flush()
    return 0


def spoken(call: Call, picks: list[Template], own: str, env: dict[str, str], ends: float) -> int:
    """Run the checks of a service, one start of nuclei for each. Each start waits as long as the most connections of its check take at the
    signed rate; those of one check, two at most, go out one behind the other."""
    lines, logs, stopped, store = b"", [], None, Pages(os.path.join(own, "none"))
    for n, one in enumerate(picks):
        part = os.path.join(own, str(n))
        folder = os.path.join(part, "templates")
        os.makedirs(folder)
        laid([one], call, folder)
        log = Talk(os.path.join(part, "log"), folder)
        log.silent = logs[-1].silent if logs else 0
        if n:
            time.sleep(one.requests / call.rate)
        got = watched(greeting(call, folder, log.path), env, part, log, store, ends)
        # nuclei writes no line for a talk that opened and broke off before its last answer, and one for each that never opened.
        if not got.status and not got.stopped and log.sound:
            log.sent.setdefault(one.path, 1)
        logs.append(log)
        lines += got.lines
        if len(lines) > MAX_OUTPUT:
            raise Refused("the output is over the bound")
        if got.status:
            sys.stdout.write(printed(lines) + told(picks, logs, lines, store, False, None).splitlines(keepends=True)[-1])
            sys.stdout.flush()
            return got.status
        stopped = got.stopped
        if stopped:
            break
    sys.stdout.write(printed(lines) + told(picks, logs, lines, store, False, stopped))
    sys.stdout.flush()
    return 0


def printed(lines: bytes) -> str:
    # Split at line feeds alone, as the parser does: a JSON string may hold any other line break unescaped.
    return "\n".join(withheld(line) for line in lines.decode("utf-8", "replace").split("\n"))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
