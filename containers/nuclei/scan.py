#!/usr/local/bin/python
"""Knight's nuclei wrapper, the entrypoint of the nuclei image.

Knight's nuclei profiles hand this script seven flags, each exactly once and each as two arguments, in any order:

    --set       detect, default-logins or kev-verify: the one reviewed template set the call runs
    --address   the IP address the gate approved, IPv4 or IPv6
    --target    the call's target, a host name or an IP address
    --port      the one port the call names, 1 to 65535
    --scheme    http or https
    --rate      the scope's requests a second per target, 1 to MAX_RATE
    --timeout   seconds nuclei waits on one request, 1 to MAX_TIMEOUT

Each value is checked before anything runs. Any other argument, a flag given twice, a flag missing or a value off its
form ends the run with one fixed line on standard error that quotes no value, and exit status 2. So no nuclei flag but
the fixed ones below reaches nuclei from a call: not -dast or -fuzz, not -code, -headless or -file, not -ai, -ut,
-config, -o or the cloud dashboard.

Then the script runs one fixed command for each template of the set, one after another in the order of their paths, with
no shell, nothing on standard input and an environment of PATH, HOME and, for a target given by name, HOSTS_PATH alone:

    /opt/knight/bin/nuclei -duc -ni -nc -silent -jsonl -or -ot -hps -tlog <its own log>
        -t /opt/knight/templates/<set>/<template> -ud /opt/knight/templates/<set> -u <scheme>://<target>:<port>
        -rl <rate> -c 1 -bs 1 -timeout <timeout> -retries 0 -nmhe -H "User-Agent: knight-nuclei (authorized security test)"

and, for detect alone, -sresp -srd <a folder of its own> -rsr <REPLY_BYTES>, below.

nuclei gives each request the name of another browser unless it is told one name. -H gives every request the one name of
Knight's other clients, so the people who watch the target can tell a test they agreed to from an attack.

One template a command, so that the status codes nuclei counts are that template's own (below). PAUSE_SECONDS
pass between two commands: nuclei's rate limiter opens with a whole second's requests, so two runs with no gap between
them could pass the signed rate. -duc keeps nuclei from asking for a newer nuclei or a template update, and -ni from
starting an interactsh client. -t names a file of the image's own read-only copy of the reviewed templates vendored in
containers/nuclei/templates/ and screened in the build (screen/, with nuclei's own YAML reader), so nothing is fetched at run time.
-ud makes the set's folder nuclei's templates directory, and sets nothing else: without -lfa, which no call can pass, nuclei opens a
template's helper file, such as kev-verify's wordlist, only from under that directory or the user's home (v3.11.1,
pkg/types/types.go GetValidAbsPath), and -duc keeps it from installing or updating anything there. -or and -ot keep
request and response pairs and the template's own bytes out of the JSON lines.

nuclei asks the target by its name, pinned to the address the gate approved:
the script writes the one line `<address> <target>` to a hosts file of its own, in a folder of its own under
the temporary directory, and hands nuclei that file's path in HOSTS_PATH, which nuclei's dialer reads before it asks
any resolver (fastdialer v0.5.14, fastdialer/metafiles/hostsfile.go; nuclei keeps the hosts file on). So the Host
header, a raw request's {{Hostname}} and the name the TLS handshake sends are the target's, and a request to the
target connects to the approved address alone; the egress guard holds every other. A target given as an IP address is
asked by the approved address itself, with no hosts file. The URL keeps the port even at 80 or 443 (Call.url says
why), so one Host header differs from Knight's other HTTP tools, which send the bare name at the scheme's own port: a
raw request marked unsafe, kev-verify's, sends {{Hostname}} as nuclei renders it, the name and its port, while
nuclei's other requests drop :80 and :443.

A target that stops answering is counted, never taken for one with no match. By default nuclei drops
a host after 30 errors in a row, or after a single one it holds permanent, such as a refused connection, sends it
nothing more and says nothing (v3.11.1, -max-host-error; pkg/protocols/common/hosterrorscache/hosterrorscache.go).
-nmhe turns that off, so one refused connection never ends a template early and a match behind it is still found; the
set then sends no more than it sends a target that answers. That alone would still end a silent target's run with no
match, so -tlog has nuclei log each request it sent, with the error word none for one that got a reply
(pkg/output/output.go, JSONLogRequest), and the script counts the logs of all its runs: the requests sent, and those with
any other word. Nothing of a log itself is passed on. A reply whose body stops part way is logged as answered, since
nuclei writes its line once the headers are in.

What the target answered each template is kept too, so that a run with no match can be told from one the
target blocked. -hps has nuclei print, once it ends, how many replies it read of each status code (its six commonest), of
each error and of each firewall it recognised (pkg/output/stats/stats.go). A template's counts are given only when nuclei
printed status codes and nothing else, no error and no firewall, every request in that run's log has the error word none,
and the counts add up to the requests logged; anything else is null, which says only that the answers are not known. A
count is never a body, a header or an address, and nuclei's own words for an error, which a target can steer, are dropped.

A filter need not refuse: it can give one page for every address with a 200, or send each to one sign-in.
So for detect, whose templates ask for the front page and seven other addresses, -sresp has nuclei store each request and
reply in a folder of the script's own (v3.11.1, pkg/protocols/http/request.go dumpResponse), and the script keeps of each
reply its status and a hash of its redirect's place and body, with the set's addresses taken out. The folder is read and
removed after each template, and -rsr bounds what nuclei reads of a reply, so an honest site's big pages leave the disk its
room; a store that cannot be read says nothing. When every address but
the front page got one and the same reply, with a 2xx or a 3xx, and it is not the front page's, the last line says
"one-page":true. No request is added, and no reply or hash leaves the container. An application that draws its pages in the
browser gives its front page for every address, so it is not named, and nor is a filter that does; the words Knight gives a person never say blocked.

No value a template took out of an answer leaves the container but a version number. With -or no
answer's body is in a line, so an extractor's values, extracted-results, are the one way out for a key, a token or a
card number, whatever the template calls it. A value stays when it is a version, such as 8.2.6: two to four numbers of
one to four digits with dots between them, eleven digits at most, one fewer than the shortest card number. Every other
value is taken out and counted under knight-withheld. A line's keys are held to those nuclei's recorded lines have
(LINE_KEYS); any other, such as a later nuclei's response, is taken out with its value and counted under
knight-withheld-keys. A line with nothing to take out is passed on byte for byte. A line that
cannot be read is replaced by a fixed one that Knight's parser refuses, and with it the whole output, as it refused the
line itself.

Its standard output is nuclei's JSON lines and then two lines of the script's own, which Knight's harness judges:

    {"knight-summary":{"<template id>":{"<status>":<count>, ...}, "<template id>":null, ...}}
    {"knight-requests":{"asked":14,"unanswered":0}}

The first (parse.nuclei_summary) names each template of the set and what the target answered it. The second, the last of
all (parse.nuclei_state), counts the whole call; for a log that is missing, over MAX_OUTPUT bytes or holds a line off its
form, it is {"knight-requests":null}. "one-page":true follows the two counts only when it is so. A line that is neither a match nor nuclei's counts is one the script cannot read.

Its exit status is nuclei's: the first template whose nuclei exits other than 0 ends the run, with no summary, since the
set did not run whole. An output over MAX_OUTPUT bytes is not printed: the run ends with one fixed line and status 2. So
does a run past WALL_SECONDS in all, once subprocess.run has killed nuclei, with nothing nuclei printed passed on.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Iterable
from pathlib import Path
from typing import NamedTuple

BINARY = "/opt/knight/bin/nuclei"
TEMPLATES = "/opt/knight/templates"
PATH = "/usr/local/bin:/usr/bin:/bin"
SETS = ("detect", "default-logins", "kev-verify")
SCHEMES = ("http", "https")
USER_AGENT = "knight-nuclei (authorized security test)"
FLAGS = ("set", "address", "target", "port", "scheme", "rate", "timeout")
MAX_RATE = 100000
MAX_TIMEOUT = 60
# The whole run, past which the run ends; the profile's own timeout_seconds ends the container first.
WALL_SECONDS = 3600
MAX_OUTPUT = 16 * 1024 * 1024
# The one kind of value an extractor may take out of the container, and the most digits it may hold.
VERSION = re.compile(r"[0-9]{1,4}(?:\.[0-9]{1,4}){1,3}")
VERSION_DIGITS = 11
# Every key of the lines nuclei v3.11.1 printed for Knight's three sets (tests/fixtures/nuclei/).
LINE_KEYS = frozenset((
    "curl-command", "extracted-results", "extractor-name", "host", "info", "ip", "matched-at", "matcher-status", "meta", "port",
    "scheme", "template", "template-id", "template-path", "template-url", "timestamp", "type", "url"))
UNREAD = '{"knight-unread-line":true}'
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
REFUSED = "nuclei-run: refused: "
# Between two templates' commands, the window nuclei's rate limiter counts in: it opens each run with a full one.
PAUSE_SECONDS = 1
# The most bytes read of one run's request log: kev-verify's 1300 requests write well under a quarter of it.
MAX_LOG = 4 * 1024 * 1024
SUMMARY = "knight-summary"
TEMPLATE_ID = re.compile(r"id: ([A-Za-z0-9-]{1,64})")
# The one set whose templates ask for several addresses, the front page among them, so its replies can be compared.
PAGES_SET = "detect"
# The most bytes nuclei reads of one reply of that set, unpacked (-rsr; 10 MB is its own bound): past it the reply is cut and
# the run goes on. It bounds what -sresp stores, the whole reply and a binary one as a hex dump of five times its size, so
# an honest site's replies to a template's three requests leave room in /tmp, which the profile gives (tmp_mb). A hostile one
# can still fill it, by headers or by a packed reply that breaks off, and the call then ends inconclusive or failed.
REPLY_BYTES = 2 * 1024 * 1024
# The most bytes read of one file of stored requests and replies.
MAX_REPLIES = 8 * 1024 * 1024
# A template's addresses, as the reviewed set writes them.
ADDRESS = re.compile(r'^ +- "\{\{(?:Base|Root)URL\}\}(/[A-Za-z0-9._/-]+)"$', re.MULTILINE)
# How a page may write an address's slashes: as sent, percent-encoded, in a script's text or in HTML.
SLASHES = ("/", "%2F", "%2f", "\\/", "&#x2F;", "&#x2f;", "&#47;")
# A heading of a stored request or reply, and the parts of a reply a page is known by.
STORED = re.compile(rb"^\[[A-Za-z0-9-]{1,64}\] Dumped HTTP (request for|response(?: \(Truncated\))?) (\S+)\n\n", re.MULTILINE)
STATUS = re.compile(rb"HTTP/[0-9.]{1,3} ([1-5][0-9]{2})\b")
LOCATION = re.compile(rb"^location:[ \t]*([^\r\n]*)", re.MULTILINE | re.IGNORECASE)
# What -hps prints: a heading nuclei paints whatever -nc says, and a row for each status code.
_PAINT = rb"(?:\x1b\[[0-9;]*m)*"
COUNTS = re.compile(rb"\n" + _PAINT + rb"(?:Top Status Codes|Top Errors|WAF Detections):")
STATUSES = re.compile(rb"\n" + _PAINT + rb"Top Status Codes:" + _PAINT + rb"\n((?:  [1-5][0-9]{2}: [0-9]{1,9}\n){1,6})")


class Refused(Exception):
    """A flag, a value or an output Knight does not allow, in fixed words that quote no value."""


class Call(NamedTuple):
    set: str
    address: str
    target: str
    port: int
    scheme: str
    rate: int
    timeout: int

    @property
    def by_name(self) -> bool:
        """Whether the target is a host name, which nuclei asks by, pinned to the address; an IP address target is
        asked by the approved address itself."""
        return _ip(self.target) is None

    @property
    def url(self) -> str:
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
    words = "the flags are not the seven the profile passes, each once"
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
        raise Refused("the set is not one of the three the image holds")
    if given["scheme"] not in SCHEMES:
        raise Refused("the scheme is not http or https")
    return Call(
        set=given["set"],
        address=_address(given["address"]),
        target=_target(given["target"]),
        port=_whole(given["port"], 1, 65535, "the port is not a whole number from 1 to 65535"),
        scheme=given["scheme"],
        rate=_whole(given["rate"], 1, MAX_RATE, f"the rate is not a whole number from 1 to {MAX_RATE}"),
        timeout=_whole(given["timeout"], 1, MAX_TIMEOUT, f"the timeout is not a whole number from 1 to {MAX_TIMEOUT}"),
    )


def templates(call: Call) -> dict[str, str]:
    """The set's templates, id to file, in the order of their paths, or Refused."""
    found: dict[str, str] = {}
    files = sorted(str(path) for path in Path(TEMPLATES, call.set).rglob("*.yaml"))
    for file in files:
        with open(file, encoding="utf-8") as text:
            ids = [m[1] for m in map(TEMPLATE_ID.fullmatch, text.read().split("\n")) if m]
        if len(ids) == 1:
            found[ids[0]] = file
    if not files or len(found) != len(files):
        raise Refused("the set holds no template that names its one id")
    return found


def replies_folder(call: Call, log: str) -> str | None:
    """Where nuclei stores one run's requests and replies, beside its log; None for a set whose replies are not kept."""
    return f"{log}.replies" if call.set == PAGES_SET else None


def command(call: Call, template: str, log: str) -> list[str]:
    """The one nuclei command line Knight runs for this call and one template of its set."""
    folder = replies_folder(call, log)
    return [BINARY, "-duc", "-ni", "-nc", "-silent", "-jsonl", "-or", "-ot", "-hps", "-tlog", log,
            *(["-sresp", "-srd", folder, "-rsr", str(REPLY_BYTES)] if folder else []), "-t", template,
            "-ud", f"{TEMPLATES}/{call.set}", "-u", call.url,
            "-rl", str(call.rate), "-c", "1", "-bs", "1", "-timeout", str(call.timeout), "-retries", "0", "-nmhe",
            "-H", f"User-Agent: {USER_AGENT}"]


def counted(log: str) -> dict[str, int] | None:
    """How many requests nuclei's request log says it sent, and how many of them got no answer, those whose error word is
    not none; None for a log that cannot be read whole, since nobody can say what it left out."""
    asked = unanswered = 0
    try:
        if os.path.getsize(log) > MAX_OUTPUT:
            return None
        with open(log, "rb") as lines:
            for line in lines:
                said = json.loads(line)
                if not isinstance(said, dict) or not isinstance(said.get("error"), str):
                    return None
                asked += 1
                unanswered += said["error"] != "none"
    except (OSError, ValueError, RecursionError):
        return None
    return {"asked": asked, "unanswered": unanswered}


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


def answers(counts: bytes, log: bytes) -> dict[str, int] | None:
    """How many of the run's requests drew each status code, or None unless every request it logged was answered, with no
    error and no firewall's mark (the docstring's rule)."""
    said = STATUSES.fullmatch(counts)
    if said is None or len(log) > MAX_LOG:
        return None
    codes = {row[2:5].decode("ascii"): int(row[7:]) for row in said[1].splitlines()}
    try:
        sent = [json.loads(line) for line in log.splitlines()]
    except (ValueError, RecursionError):
        return None
    if any(type(request) is not dict or request.get("error") != "none" for request in sent):
        return None
    # Fewer codes than replies (nuclei prints six) or a reply that broke off leave the sum short, a code told twice too.
    return codes if sum(codes.values()) == len(sent) else None


def addresses(files: Iterable[str]) -> list[str]:
    """Every address but the front page that the templates `files` ask for, the longest first."""
    found = {address for file in files for address in ADDRESS.findall(Path(file).read_text(encoding="utf-8"))}
    return sorted(found, key=lambda address: (-len(address), address))


def pages(folder: str, asked: list[str]) -> list[tuple[str, tuple[bytes, str]]]:
    """Each reply nuclei stored in `folder`: the path it was asked for, and what the page is known by, its status and a
    hash of its redirect's place and its body, each with every address of `asked` taken out, since a page may print the one
    it was asked for or link to another. None of a reply's text is kept. A store that cannot be read, a file past MAX_REPLIES
    bytes, a reply cut at REPLY_BYTES or one with no empty line after its head gives no reply, so one_page says nothing."""
    found: list[tuple[str, tuple[bytes, str]]] = []
    texts = []
    try:
        for file in sorted(path for path in Path(folder).rglob("*") if path.is_file()):
            with open(file, "rb") as stored:
                texts.append(stored.read(MAX_REPLIES + 1))
    except OSError:
        return found
    for text in texts:
        heads = list(STORED.finditer(text)) if len(text) <= MAX_REPLIES else []
        for n, head in enumerate(heads):
            end = heads[n + 1].start() if n + 1 < len(heads) else len(text)
            path = urllib.parse.urlsplit(head[2].decode("utf-8", "replace")).path or "/"
            reply = text[head.end():end].removesuffix(b"\n")
            status = STATUS.match(reply)
            top, empty, body = reply.partition(b"\r\n\r\n")
            if not head[1].startswith(b"response") or status is None or not empty or len(body) >= REPLY_BYTES:
                continue
            place = LOCATION.search(top)
            said = (place[1] if place else b"") + b"\n" + body
            # Every address reads as the front page's, however its slashes are written, and one with no slash before it as
            # nothing.
            for address in asked:
                for slash in SLASHES:
                    said = said.replace(address.replace("/", slash).encode(), slash.encode())
                said = said.replace(address[1:].encode(), b"")
            found.append((path, (status[1], hashlib.sha256(said).hexdigest())))
    return found


def one_page(asked: int, found: list[tuple[str, tuple[bytes, str]]]) -> bool:
    """Whether every address but the front page got one and the same reply, another than the front page's.
    Only for a reply that says something is there, a 2xx, or leads elsewhere, a 3xx: one 404 for every address a
    server does not hold is what an honest one gives, and a block is counted by its status. Nothing is said unless each
    request the logs hold has its reply here, two addresses at least were asked for, and the front page was."""
    front = {page for path, page in found if path == "/"}
    others = {path: page for path, page in found if path != "/"}
    alike = {page for path, page in found if path != "/"}
    return (len(found) == asked and bool(front) and len(others) >= 2 and len(alike) == 1 and not alike & front
            and min(alike)[0][:1] in (b"2", b"3"))


def read_log(path: str) -> bytes:
    """The run's request log, at most one byte past MAX_LOG; none when nuclei wrote no file."""
    try:
        with open(path, "rb") as log:
            return log.read(MAX_LOG + 1)
    except FileNotFoundError:
        return b""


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


def main(argv: list[str]) -> int:
    try:
        call = parse_flags(argv)
    except Refused as exc:
        sys.stderr.write(f"{REFUSED}{exc}\n")
        return 2
    env = {"PATH": PATH, "HOME": "/tmp"}
    out, err, said, status = b"", b"", {}, 0
    replies: list[tuple[str, tuple[bytes, str]]] = []
    requests: dict[str, int] | None = {"asked": 0, "unanswered": 0}
    ends = time.monotonic() + WALL_SECONDS
    try:
        with tempfile.TemporaryDirectory(prefix="knight-nuclei-") as own:
            if call.by_name:
                hosts = os.path.join(own, "hosts")
                with open(hosts, "x", encoding="ascii") as names:
                    names.write(call.hosts)
                env["HOSTS_PATH"] = hosts
            files = templates(call)
            asked = addresses(files.values()) if call.set == PAGES_SET else []
            for n, (template, file) in enumerate(files.items()):
                if n:
                    time.sleep(PAUSE_SECONDS)
                log = os.path.join(own, f"{n}.log")
                done = subprocess.run(command(call, file, log), stdin=subprocess.DEVNULL, capture_output=True, env=env,
                                      timeout=max(1.0, ends - time.monotonic()), check=False)
                lines, counts = split(done.stdout)
                if lines and not lines.endswith(b"\n"):
                    lines += b"\n"
                sent = counted(log)
                requests = None if requests is None or sent is None else {word: requests[word] + sent[word] for word in requests}
                out, err, status = out + lines, (err + done.stderr)[-4096:], done.returncode
                if status or len(out) > MAX_OUTPUT:
                    break
                said[template] = answers(counts, read_log(log))
                if folder := replies_folder(call, log):
                    # Read and removed at once: the replies of all 14 requests together would fill /tmp, and nuclei's log and
                    # the call with it.
                    replies += pages(folder, asked)
                    shutil.rmtree(folder, ignore_errors=True)
    except Refused as exc:
        sys.stderr.write(f"{REFUSED}{exc}\n")
        return 2
    except subprocess.TimeoutExpired:
        # Uncaught, the traceback would print the command line, the call's values with it; the fixed line quotes none.
        sys.stderr.write(f"{REFUSED}the run passed its time bound\n")
        return 2
    except OSError:
        # A temporary folder that cannot be written, or a nuclei that cannot start: one fixed line, quoting no value.
        sys.stderr.write(f"{REFUSED}the run could not start\n")
        return 2
    if len(out) > MAX_OUTPUT:
        sys.stderr.write(f"{REFUSED}the output is over the bound\n")
        return 2
    # Split at line feeds alone, as the parser does: a JSON string may hold any other line break unescaped.
    printed = "\n".join(withheld(line) for line in out.decode("utf-8", "replace").split("\n"))
    if not status and requests is not None and requests["unanswered"] == 0 and one_page(requests["asked"], replies):
        requests = {**requests, "one-page": True}
    own_lines = [{"knight-requests": requests}] if status else [{SUMMARY: said}, {"knight-requests": requests}]
    sys.stdout.write(printed + "".join(json.dumps(line, separators=(",", ":")) + "\n" for line in own_lines))
    sys.stdout.flush()
    sys.stderr.write(err.decode("utf-8", "replace"))
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
