#!/usr/local/bin/python
"""Knight's ffuf wrapper, the entry point of the ffuf image: it guesses names on one page or below one folder.

Knight's profiles (profiles/web/ffuf.dir.yaml and profiles/web/ffuf.params.yaml) hand this script its flags, each at
most once and each as two arguments, in any order. Both profiles pass:

    --address        the IP address the gate approved, IPv4 or IPv6
    --target         the call's target, a host name or an IP address
    --port           the one port the call names, 1 to 65535
    --scheme         http or https
    --rate           the scope's requests a second per target, 1 to 10000
    --max-requests   the most requests the call may send, 1 to MAX_REQUESTS
    --find           dir or params
    --list           a word list by its name in LISTS
    --method         GET or HEAD
    --timeout        seconds one request may take, 1 to 30
    --seconds        seconds ffuf may run, 10 to 2700
    --ignore-body    on or off; on, and with HEAD, no body is read
    --match-status, --filter-status    a set of statuses by its name in MATCH_STATUS and FILTER_STATUS
    --match-mode, --filter-mode        and or or

and may pass a whole number of 1 or more for --match-size, --filter-size, --match-words, --filter-words,
--match-lines, --filter-lines, --match-slower and --filter-slower (milliseconds). dir also passes --base (the folder to
guess below), --extensions, --recursion (none, default or greedy), --depth and --raw (on or off; on, a word goes out as
the list writes it, off, as Go's client encodes it); params also passes --page.

Each value is checked before anything is sent. Any other argument, a flag given twice, a flag missing or a value off
its form ends the run with one fixed line on standard error that quotes no value.

Every request is this script's own. ffuf runs behind a small proxy on the loopback address, which takes one plain
request a connection for the call's own target, port and folder, writes it anew to the approved address and gives the
answer back. A request of any other form (another host, CONNECT, a body, a second Host line) ends the call, and the
target hears nothing of it. For https the script makes the connection itself and checks the certificate and its name
against BUNDLE; ffuf 2.3.0 checks no certificate. The proxy holds a mistaken ffuf. It does not hold a hostile one, which
shares this container and could open a connection of its own; Knight's egress guard holds both to the one approved
address and port.

Before the first request the script works out the most requests the call can send, requests_at_most, and refuses a call
that could pass --max-requests. The same number is held while the call runs.

ffuf decides by itself which answers mean that a page is there, and it goes on without a calibration when its own
fails. So this script calibrates. It asks for three nonsense names first. When an answer is missing, or the three share
nothing a real answer could be told from, or a gateway answers them in the target's place, ffuf never runs and the call
ends with NOT_CALIBRATED, so a finished call always means that the target itself answered. While ffuf runs, and
once after it, the script asks for one more nonsense name every CHECK_EVERY requests, and for the call's own folder or
page again; when either is answered in another way than before ffuf ran, the site has changed its answers (it blocks the
caller, say), and every word asked since the last good check counts as not asked. When that
folder or page gets the status nonsense does, it tells nothing, and the first two names that are answered in another way
than nonsense take its place: when neither still is, the site has changed. A server can refuse a name such as .git, or
send it elsewhere, by a rule of its own that outlasts a block, so a page that opens takes the place of either, and `unwatched` counts the words that
were answered before one opened: a site that answered every other name like nonsense then would have looked the same. After
ffuf it asks for three nonsense names of the same form (a leading dot, an ending such as .php) in every folder ffuf named a page in, and leaves out each result that is answered as they are.
What could not be judged is left out too, and counted.

A run that ended early never looks finished: for each folder the script compares the words answered with the words
given, and writes the number missing as `cut` and the reason as `why`.

ffuf runs once, with no shell, nothing on standard input, a fixed environment and an empty home folder of its own, so no
settings file reaches it. Its command line is built by command() from checked values alone. Its result file is a
stranger's text: it is read up to MAX_REPORT bytes, it only says which words matched, and each must be one the proxy
passed on. Every status, size and time in the document is the proxy's own measure.

The script prints one JSON object of the format knight-ffuf/1 and exits 0, or prints nothing on standard output, one
fixed line on standard error, and exits 2. Knight's parser, parse.ffuf_guess_v1, reads the object. Standard library
only.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import signal
import socket
import ssl
import stat
import string
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from collections import Counter
from typing import Any, NamedTuple
from urllib.parse import urljoin, urlsplit

BINARY = "/usr/local/bin/ffuf"
LIST_FOLDER = "/opt/knight/lists"
# The trust list an https run checks a certificate against, alone: the image copies config/authorization/cacert.pem
# here and checks it at build.
BUNDLE = "/opt/knight/cacert.pem"
TMP = "/tmp"
FORMAT = "knight-ffuf/1"
FAILED = 2
NOT_CALIBRATED = "not calibrated: "
# The statuses a gateway gives for a server that did not answer it, and a limit on the caller: parse.GATEWAY, kept equal by a test.
GATEWAY = frozenset({429, 502, 503, 504})

MAX_RATE = 10000
MAX_REQUESTS = 50000
MAX_TIMEOUT = 30
MIN_SECONDS, MAX_SECONDS = 10, 2700
# The longest a whole call may take, the requests before and after ffuf included. The profiles' timeout_seconds, 3660,
# is 60 s above it.
WALL_SECONDS = 3600
# Seconds ffuf gets past its own -maxtime, or once it is told to stop, to finish and write its file.
GRACE = 15
# The folders a recursion may go down into, whatever its depth: the bound that keeps requests_at_most a real number.
MAX_FOLDERS = 20
# Requests between two checks that nonsense is still answered as it was before ffuf ran.
CHECK_EVERY = 50
MAX_REPORT = 8 * 1024 * 1024
MAX_NOTICES = 256 * 1024
# The finds the document holds, and the longest address of one. Any other is counted under left_out. With these two and
# MAX_REDIRECT the widest document stays under what Knight's parser reads.
MAX_FOUND = 1500
MAX_URL = 1024
# The folder and form pairs the script asks nonsense for after ffuf, three requests each.
MAX_PLACES = 60
MAX_NUMBER = 2 ** 53
MAX_REDIRECT = 1000
MAX_TYPE = 200
# The most of a request's head the proxy reads, and of a header it hands to ffuf.
MAX_HEAD = 16 * 1024
MAX_HEADER = 2000
# ffuf reads at most this much of a body, and so does the client here (runner/simple.go, MAX_DOWNLOAD_SIZE).
MAX_BODY = 5 * 1024 * 1024
# Who asks, as every client of Knight's says it to the target; ffuf's own name for itself never leaves the container.
USER_AGENT = "knight-ffuf (authorized security test)"


class WordList(NamedTuple):
    """One word list of the image: its file, the SHA-256 it is held to before use, what it guesses, and whether its
    words hold %EXT%, the place an extension goes in (ffuf's -D)."""

    file: str
    sha256: str
    find: str
    placeholder: bool


# To add a list, put its file in lists/, add its row here and its name to the profile's list input.
LISTS = {
    "common": WordList("common.txt", "3675665dcec8588e6c4ad5f9f186f4006601f5ecafa4baafc37eb0c90fc39ba5", "dir", False),
    "pages": WordList("pages.txt", "5536ef4d80cdd526cd43ab6b076de918770ca934baeb3ba469c1721e76019b46", "dir", True),
    "parameters": WordList("parameters.txt", "80a10ca08baab7a9137e5952b0cf4507dd2f6fa9d21105360f1e1b35f3383715", "params", False),
}
MAX_LIST = 1024 * 1024
EXTENSIONS = ("asp", "aspx", "bak", "conf", "gz", "html", "js", "json", "jsp", "log", "old", "php", "sql", "tar", "txt",
              "xml", "yml", "zip")
MAX_EXTENSIONS = 6
MATCH_STATUS = {
    "usual": "200-299,301,302,307,401,403,405,500", "all": "all", "ok": "200-299", "redirect": "300-399",
    "denied": "401,403", "error": "500-599",
}
FILTER_STATUS = {
    "none": "", "ok": "200-299", "redirect": "300-399", "denied": "401,403", "missing": "404,410", "error": "500-599",
}
METHODS = ("GET", "HEAD")
MODES = ("and", "or")
RECURSIONS = ("none", "default", "greedy")
PORTS = {"http": 80, "https": 443}

SHARED = ("address", "target", "port", "scheme", "rate", "max-requests", "find", "list", "method", "timeout", "seconds",
          "ignore-body", "match-status", "filter-status", "match-mode", "filter-mode")
OWN = {"dir": ("base", "extensions", "recursion", "depth", "raw"), "params": ("page",)}
# Each whole number a call may add, by ffuf's own flag for it. ffuf's clock would hold the proxy's pauses too, so the two
# times have no flag: this script holds them against its own measure.
NUMBERS = {
    "match-size": "-ms", "filter-size": "-fs", "match-words": "-mw", "filter-words": "-fw",
    "match-lines": "-ml", "filter-lines": "-fl", "match-slower": "", "filter-slower": "",
}
BODY_NUMBERS = ("match-words", "filter-words", "match-lines", "filter-lines")

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
# A path on the call's own origin, as the profile's object_path input holds it: no scheme, host, fragment, percent
# sign, // or dot segment.
PATH = re.compile(r"(?![^?]*//)(?![^?]*/\.\.?(?:[/?]|$))/[A-Za-z0-9._~/-]{0,512}(?:\?[A-Za-z0-9._~=&-]{1,256})?")
# The words of a list ffuf is given, by what they are guessed for: visible characters, no percent sign, question mark,
# number sign or backslash, and for a folder no leading slash, no // and no dot segment. A line of any other form is left
# out and counted.
WORDS = {
    "dir": re.compile(r"(?!/)(?!.*//)(?!(?:.*/)?\.\.?(?:/|$))[A-Za-z0-9._~!$&'()*+,;=:@/\[\]\"<>^`{|}-]{1,128}"),
    "params": re.compile(r"[A-Za-z0-9._~\[\]-]{1,128}"),
}
# The characters Go's client writes as a percent sign and two digits when a path holds them, unless ffuf is told -raw.
# With one of them in a path it writes every character of the second line that way too.
ODD = "\"<>^`{|}"
ODD_BESIDE = "!'()*[]"
ENCODED = re.compile("|".join(f"%{ord(char):02X}" for char in ODD + ODD_BESIDE))
# ffuf puts a word in place of each of these wherever it finds one, in the URL and in every header.
KEYWORDS = ("FUZZ", "FFUFHASH")
ENDING = re.compile(r".+\.([a-z0-9]{1,8})")
# Go's words for a request that failed can quote what the server sent, so the notice that holds them is cut out before
# the rest of ffuf's notices is read.
QUOTING = re.compile(r"Encountered an error while executing autocalibration request: [^\n]*\n?")
SKIPPED = "Skipping strategy"
# How ffuf says it stopped early, and the word the document gives for it.
ENDS = (
    ("Maximum running time for entire process reached", "time"),
    ("Getting an unusual amount of 403 responses", "forbidden"),
    ("Receiving spurious errors", "errors"),
    ("Maximum running time for this job reached", "job_time"),
)


class Refused(Exception):
    """A flag or a run Knight does not allow, in fixed words that quote no value."""


class _Wrong(Exception):
    """A request the proxy does not take, by one closed word for the reason."""


class Call(NamedTuple):
    address: str
    target: str
    port: int
    scheme: str
    rate: int
    max_requests: int
    find: str
    words: str
    method: str
    timeout: int
    seconds: int
    ignore_body: bool
    match_status: str
    filter_status: str
    match_mode: str
    filter_mode: str
    numbers: dict[str, int]
    path: str
    extensions: tuple[str, ...]
    recursion: str
    depth: int
    raw: bool

    @property
    def authority(self) -> str:
        return f"{self.target}:{self.port}"

    @property
    def host(self) -> str:
        """The Host header the target gets: its name, and the port unless it is the scheme's own."""
        return self.target if self.port == PORTS[self.scheme] else self.authority

    @property
    def shown(self) -> str:
        """The origin ffuf is given. Always http, for an https target too, so that every request reaches the proxy in the
        clear and none as a CONNECT."""
        return f"http://{self.authority}"

    @property
    def said(self) -> str:
        """The target's real origin, as the document gives it."""
        return f"{self.scheme}://{self.authority}"

    @property
    def reads_body(self) -> bool:
        return self.method == "GET" and not self.ignore_body

    @property
    def ffuf_timeout(self) -> int:
        """Seconds ffuf waits for one answer: the proxy's pause, a check of two requests and the request itself."""
        return 3 * self.timeout + 10

    def around(self) -> tuple[str, str]:
        """What stands before and after the word in the path this call guesses at."""
        if self.find == "dir":
            return self.path, ""
        return self.path + ("&" if "?" in self.path else "?"), "=1"


def _whole(value: str, least: int, most: int, words: str) -> int:
    # isdigit is true for digits of other scripts, so the value is held to ASCII; a leading zero is refused so each
    # number has one spelling. The length comes first, since int() refuses a very long one in words of its own.
    if (not (value.isascii() and value.isdigit()) or len(value) > 16 or (len(value) > 1 and value[0] == "0")
            or not least <= int(value) <= most):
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
    # A host name of letters, digits and dashes, or an IP address; an IPv6 one goes in brackets. Written in lower case.
    words = "the target is not a host name or an IP address"
    lowered = value.lower()
    if ":" in lowered:
        ip = _ip(lowered)
        if ip is None or ip.version != 6:
            raise Refused(words)
        return f"[{ip.compressed}]"
    labels = lowered.split(".")
    if not value.isascii() or len(lowered) > 253 or not all(LABEL.fullmatch(label) for label in labels):
        raise Refused(words)
    if labels[-1].isdigit():
        ip = _ip(lowered)
        if ip is None:
            raise Refused(words)
        return ip.compressed
    return lowered


def _one_of(value: str, allowed: Any, words: str) -> str:
    if value not in allowed:
        raise Refused(words)
    return value


def _given(argv: list[str]) -> dict[str, str]:
    words = "the flags are not the ones the profile passes, each once"
    if len(argv) % 2:
        raise Refused(words)
    given: dict[str, str] = {}
    for flag, value in zip(argv[0::2], argv[1::2], strict=True):
        name = flag[2:] if flag.startswith("--") else ""
        if not name or name in given:
            raise Refused(words)
        given[name] = value
    needed = {*SHARED, *OWN.get(given.get("find", ""), ("",))}
    if not needed <= set(given) <= needed | set(NUMBERS):
        raise Refused(words)
    return given


def _path(value: str) -> str:
    if not PATH.fullmatch(value):
        raise Refused("the path is not a plain path on the call's own origin")
    if any(keyword in value for keyword in KEYWORDS):
        raise Refused("the path holds a word ffuf replaces")
    return value


def _extensions(value: str) -> tuple[str, ...]:
    if value == "none":
        return ()
    named = tuple(value.split(","))
    if len(named) > MAX_EXTENSIONS or len(set(named)) != len(named) or not all(one in EXTENSIONS for one in named):
        raise Refused(f"the extensions are not none, or 1 to {MAX_EXTENSIONS} different ones of the fixed set")
    return named


def parse_flags(argv: list[str]) -> Call:
    """The call these flags name, or Refused."""
    given = _given(argv)
    address = _address(given["address"])
    target = _target(given["target"])
    port = _whole(given["port"], 1, 65535, "the port is not a whole number from 1 to 65535")
    scheme = _one_of(given["scheme"], PORTS, "the scheme is not http or https")
    rate = _whole(given["rate"], 1, MAX_RATE, f"the rate is not a whole number from 1 to {MAX_RATE}")
    most = _whole(given["max-requests"], 1, MAX_REQUESTS,
                  f"the most requests is not a whole number from 1 to {MAX_REQUESTS}")
    find = given["find"]
    words = given["list"]
    if words not in LISTS or LISTS[words].find != find:
        raise Refused("the word list is not one this profile has")
    method = _one_of(given["method"], METHODS, "the method is not GET or HEAD")
    timeout = _whole(given["timeout"], 1, MAX_TIMEOUT, f"the timeout is not a whole number from 1 to {MAX_TIMEOUT}")
    seconds = _whole(given["seconds"], MIN_SECONDS, MAX_SECONDS,
                     f"the running time is not a whole number from {MIN_SECONDS} to {MAX_SECONDS}")
    ignore_body = _one_of(given["ignore-body"], ("on", "off"), "ignore-body is not on or off") == "on"
    match_status = _one_of(given["match-status"], MATCH_STATUS, "the statuses to match are not a set this script has")
    filter_status = _one_of(given["filter-status"], FILTER_STATUS, "the statuses to filter are not a set this script has")
    match_mode = _one_of(given["match-mode"], MODES, "the match mode is not and or or")
    filter_mode = _one_of(given["filter-mode"], MODES, "the filter mode is not and or or")
    numbers = {name: _whole(given[name], 1, MAX_NUMBER, "a size, count or time to match or filter is not a whole number of 1 or more")
               for name in NUMBERS if name in given}
    if (method == "HEAD" or ignore_body) and any(name in numbers for name in BODY_NUMBERS):
        raise Refused("words and lines are counted in the body, which this call does not read")
    extensions: tuple[str, ...] = ()
    recursion, depth, raw = "none", 1, False
    if find == "dir":
        path = _path(given["base"])
        if not path.endswith("/") or "?" in path:
            raise Refused("the folder to guess below does not end in / or has a query")
        extensions = _extensions(given["extensions"])
        if LISTS[words].placeholder and not extensions:
            raise Refused("this word list needs an extension to put in its words")
        recursion = _one_of(given["recursion"], RECURSIONS, "the recursion is not none, default or greedy")
        depth = _whole(given["depth"], 1, 3, "the depth is not a whole number from 1 to 3")
        if recursion == "none" and depth != 1:
            raise Refused("a depth above 1 needs a recursion")
        raw = _one_of(given["raw"], ("on", "off"), "raw is not on or off") == "on"
    else:
        path = _path(given["page"])
    return Call(address, target, port, scheme, rate, most, find, words, method, timeout, seconds, ignore_body,
                match_status, filter_status, match_mode, filter_mode, numbers, path, extensions, recursion, depth, raw)


def words_of(name: str) -> tuple[list[str], int]:
    """The words of a list and how many of its lines are left out for their form, once the file is the one the table
    names, or Refused."""
    row = LISTS[name]
    try:
        with open(os.path.join(LIST_FOLDER, row.file), "rb") as handle:
            data = handle.read(MAX_LIST + 1)
    except OSError:
        raise Refused("the word list could not be read") from None
    if len(data) > MAX_LIST or hashlib.sha256(data).hexdigest() != row.sha256:
        raise Refused("the word list is not the file its SHA-256 names")
    lines = [line for line in data.decode("utf-8", "replace").replace("\r\n", "\n").split("\n") if line]
    words = []
    for line in dict.fromkeys(lines):
        bare = line.replace("%EXT%", "x") if row.placeholder else line
        if WORDS[row.find].fullmatch(bare) and not any(keyword in line for keyword in KEYWORDS):
            words.append(line)
    if not words:
        raise Refused("the word list holds no word that can be guessed")
    return words, len(lines) - len(words)


def guesses(call: Call, words: list[str]) -> list[str]:
    """Every word ffuf puts in place of FUZZ for these words and this call's extensions, a word made twice included."""
    if LISTS[call.words].placeholder:
        return [word.replace("%EXT%", ext) for word in words for ext in (call.extensions if "%EXT%" in word else ("",))]
    return [word + ending for word in words for ending in ("", *("." + ext for ext in call.extensions))]


class Form(NamedTuple):
    """What a server may answer a whole group of names by: the folder inside the word, a leading dot, the ending, a
    closing slash and the characters of ODD in it."""

    inside: str = ""
    dot: bool = False
    ending: str = ""
    slash: bool = False
    odd: str = ""


PLAIN = Form()


def form_of(word: str) -> Form:
    bare = word.rstrip("/")
    inside, slash, name = bare.rpartition("/")
    ending = ENDING.fullmatch(name.lstrip("."))
    return Form(inside + slash, name.startswith("."), ending.group(1) if ending else "", word.endswith("/"),
                "".join(char for char in ODD if char in name))


def nonsense_words(form: Form = PLAIN) -> list[str]:
    """Three random names no server has, of three lengths, so a page that repeats the name shows by its size, each of
    the form given."""
    return [form.inside + ("." if form.dot else "") + secrets.choice(string.ascii_lowercase)
            + "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(length - 1))
            + form.odd + ("." + form.ending if form.ending else "") + ("/" if form.slash else "") for length in (9, 14, 21)]


def judging_at_most(call: Call, given: list[str]) -> int:
    """The most requests judge() can send: three names for each folder and form, each asked twice."""
    folders = 1 + (0 if call.recursion == "none" else MAX_FOLDERS)
    return 6 * min(MAX_PLACES, folders * len({form_of(word) for word in given}))


def requests_at_most(call: Call, given: list[str]) -> int:
    """The most requests this call can send, worked out before the first.

    A recursion goes down into MAX_FOLDERS folders at most, so ffuf asks every word in one folder more than that. One
    request in ten may be asked again after it failed, and ten more; a site that fails more often ends the run early.
    The rest is this script's own: the first three names, the call's own folder or page and ffuf's three names, the
    checks, each of one name and that folder or page, and what judge() asks. Each of its own may be asked twice.
    """
    pages = len(given) * (1 + (0 if call.recursion == "none" else MAX_FOLDERS))
    checks = pages // CHECK_EVERY + 2
    return 6 + 2 + 6 + pages + pages // 10 + 10 + 4 * checks + judging_at_most(call, given)


def spelled(path: str, raw: bool) -> str:
    """A path as ffuf sends it: as it stands with -raw, or when it holds no character of ODD."""
    if raw or not any(char in ODD for char in path):
        return path
    return "".join(f"%{ord(char):02X}" if char in ODD + ODD_BESIDE else char for char in path)


def unspelled(path: str) -> str:
    """The path one that spelled() encoded stands for. Any other percent sign stays, and no word holds one."""
    return ENCODED.sub(lambda found: chr(int(found[0][1:], 16)), path)


def command(call: Call, proxy_port: int, list_path: str, report: str, nonsense: list[str]) -> list[str]:
    """The one ffuf command line Knight runs for this call, through the proxy on this port."""
    before, after = call.around()
    argv = [BINARY, "-u", f"{call.shown}{before}FUZZ{after}", "-x", f"http://127.0.0.1:{proxy_port}", "-w", list_path,
            "-X", call.method, "-t", "1", "-rate", str(call.rate), "-timeout", str(call.ffuf_timeout),
            "-maxtime", str(call.seconds), "-noninteractive", "-s", "-se", "-sf", "-of", "json", "-o", report,
            "-mc", MATCH_STATUS[call.match_status], "-mmode", call.match_mode, "-fmode", call.filter_mode]
    if call.filter_status != "none":
        argv += ["-fc", FILTER_STATUS[call.filter_status]]
    for name, flag in NUMBERS.items():
        if name in call.numbers and flag:
            argv += [flag, str(call.numbers[name])]
    if call.extensions:
        placeholder = LISTS[call.words].placeholder
        argv += ["-e", ",".join(call.extensions if placeholder else ("." + ext for ext in call.extensions))]
        argv += ["-D"] if placeholder else []
    if call.recursion != "none":
        # Each folder gets a share of the time, so the first cannot use up what the ones below it need.
        argv += ["-recursion", "-recursion-depth", str(call.depth), "-recursion-strategy", call.recursion,
                 "-maxtime-job", str(max(MIN_SECONDS, call.seconds // (call.depth + 1)))]
    if not call.reads_body:
        # With HEAD ffuf would write every length as 0; told to leave the body, it takes the length the server gives.
        argv.append("-ignore-body")
    if call.raw:
        argv.append("-raw")
    # -acc alone sets nothing: the value of -ac is written over it, so both are passed.
    argv.append("-ac")
    for word in nonsense:
        argv += ["-acc", word]
    return argv


class Answer(NamedTuple):
    """What one reply measures, as ffuf measures it. `place` is its Location when it is a redirect, else empty."""

    status: int
    length: int
    words: int
    lines: int
    place: str


class Kind(NamedTuple):
    """What three nonsense answers share: their status and one measure, by its name and value."""

    status: int
    by: str
    value: Any


# Stands for the asked word in a shared Location. _measure takes it out of every Location a server sends.
MARK = "\x00"


def kind_of(asked: list[tuple[str, Answer]], reads_body: bool) -> Kind | None:
    """What the answers to the nonsense words share, or None when a real answer could not be told from them."""
    answers = [answer for _, answer in asked]
    status = answers[0].status
    if any(answer.status != status for answer in answers):
        return None
    if status in (404, 410):
        return Kind(status, "status", None)
    places = {unspelled(answer.place).replace(word, MARK) for word, answer in asked}
    if len(places) == 1 and answers[0].place:
        return Kind(status, "place", places.pop())
    if len({answer.length for answer in answers}) == 1:
        return Kind(status, "length", answers[0].length)
    if not reads_body:
        return Kind(status, "status", None)
    if len({(answer.words, answer.lines) for answer in answers}) == 1:
        return Kind(status, "both", (answers[0].words, answers[0].lines))
    if len({answer.words for answer in answers}) == 1:
        return Kind(status, "words", answers[0].words)
    if len({answer.lines for answer in answers}) == 1:
        return Kind(status, "lines", answers[0].lines)
    return None


def alike(kind: Kind, word: str, answer: Answer) -> bool:
    """Whether an answer to `word` is of the kind nonsense gets."""
    if answer.status != kind.status:
        return False
    if kind.by == "status":
        return True
    if kind.by == "place":
        return bool(kind.value.replace(MARK, word) == unspelled(answer.place))
    if kind.by == "both":
        return bool((answer.words, answer.lines) == kind.value)
    return bool({"length": answer.length, "words": answer.words, "lines": answer.lines}[kind.by] == kind.value)


class Reply(NamedTuple):
    answer: Answer
    ms: int
    content_type: str
    body: bytes


def tls_context() -> ssl.SSLContext:
    """The one TLS context of an https call: the pinned bundle alone, the chain and the name checked."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=BUNDLE)
    return context


class Client:
    """Every request that leaves for the target: one at a time, to the approved address, paced at the scope's rate,
    counted, and never past `limit`."""

    def __init__(self, call: Call, deadline: float, limit: int):
        self.call = call
        self.deadline = deadline
        self.limit = limit
        self.sent = 0
        self._last = 0.0
        self._context = tls_context() if call.scheme == "https" else None

    @property
    def spent(self) -> bool:
        return self.sent >= self.limit

    def ask(self, path: str, tries: int = 2) -> Reply | None:
        """The answer to one path, asked a second time when the first try failed, or None."""
        for _ in range(tries):
            if self.spent or time.monotonic() >= self.deadline:
                return None
            wait = self._last + 1.0 / self.call.rate - time.monotonic()
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            self.sent += 1
            try:
                return self._once(path)
            except (OSError, http.client.HTTPException, ValueError, zlib.error):
                continue
        return None

    def _once(self, path: str) -> Reply:
        call = self.call
        began = time.monotonic()
        sock = socket.create_connection((call.address, call.port), timeout=call.timeout)
        conn = http.client.HTTPConnection(call.address, call.port, timeout=call.timeout)
        late = threading.Event()
        try:
            if self._context is not None:
                sock = self._context.wrap_socket(sock, server_hostname=call.target.strip("[]"), do_handshake_on_connect=False)
            # The socket's timeout starts again with every byte, so a slow server could hold a request open. This one does
            # not, and the connection's own time is part of it. It keeps the socket itself, which the connection lets go of once the reply's head is read.
            limit = threading.Timer(max(0.0, began + call.timeout - time.monotonic()), self._cut, (sock, late))
            limit.daemon = True
            limit.start()
        except BaseException:
            sock.close()
            raise
        try:
            if isinstance(sock, ssl.SSLSocket):
                try:
                    sock.do_handshake()
                except ssl.SSLCertVerificationError:
                    raise Refused("the server's certificate does not check against the pinned bundle for the target's name") from None
            conn.sock = sock
            conn.putrequest(call.method, path, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", call.host)
            conn.putheader("User-Agent", USER_AGENT)
            if call.method == "GET":
                conn.putheader("Accept-Encoding", "gzip")
            conn.putheader("Connection", "close")
            conn.endheaders()
            asked = time.monotonic()
            response = conn.getresponse()
            ms = int((time.monotonic() - asked) * 1000)
            reply = self._measure(response, ms)
            if late.is_set():
                raise TimeoutError
            return reply
        finally:
            limit.cancel()
            conn.close()
            sock.close()

    @staticmethod
    def _cut(sock: socket.socket, late: threading.Event) -> None:
        late.set()
        try:
            # The plain socket's own shutdown: an SSLSocket's would drop its TLS state under the thread that reads it.
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except OSError:
            pass

    def _measure(self, response: http.client.HTTPResponse, ms: int) -> Reply:
        status = response.status
        if status < 200:
            raise ValueError
        said = response.getheader("Content-Length") or ""
        length = int(said) if said.isascii() and said.isdigit() and len(said) <= 15 else 0
        place = (response.getheader("Location") or "").replace(MARK, "") if 300 <= status <= 399 else ""
        kind = response.getheader("Content-Type") or ""
        if status in (204, 304):
            return Reply(Answer(status, 0, 0, 0, place), ms, kind, b"")
        unread = Reply(Answer(status, length, 0, 0, place), ms, kind, b"")
        if not self.call.reads_body or length > MAX_BODY:
            return unread
        body = response.read(MAX_BODY + 1)
        if len(body) < length:
            raise http.client.IncompleteRead(body)
        if (response.getheader("Content-Encoding") or "").lower() == "gzip":
            unread = unread._replace(answer=unread.answer._replace(length=0))
            body = zlib.decompressobj(wbits=31).decompress(body, MAX_BODY + 1)
        if len(body) > MAX_BODY:
            return unread
        return Reply(Answer(status, len(body), body.count(b" ") + 1, body.count(b"\n") + 1, place), ms, kind, body)

    def kind(self, before: str, after: str, form: Form = PLAIN) -> tuple[Kind | None, int]:
        """What three nonsense words of this form get between `before` and `after`, and how many were answered."""
        answered: list[tuple[str, Answer]] = []
        for word in nonsense_words(form):
            reply = self.ask(spelled(before + word + after, self.call.raw))
            if reply is None:
                return None, len(answered)
            answered.append((word, reply.answer))
        return kind_of(answered, self.call.reads_body), len(answered)


class Heard(NamedTuple):
    """One word the proxy passed on, and its answer, None when it got none."""

    before: str
    word: str
    path: str
    depth: int
    reply: Reply | None
    folder: bool


def _plain(value: str) -> str:
    return "".join(char for char in value if " " <= char <= "~")[:MAX_HEADER]


class Proxy:
    """What ffuf talks to: a proxy on the loopback address that takes one request a connection and passes on only what
    this call's own words make."""

    def __init__(self, call: Call, client: Client, first: Kind, given: set[str], nonsense: list[str], own: int | None = None):
        self.call = call
        self.client = client
        self.first = first
        self.given = given
        self.nonsense = set(nonsense)
        self.base, self.after = call.around()
        # Every folder a word may be asked in, with its depth, and those one was asked in.
        self.open = {self.base: 0}
        self.entered = {self.base}
        # The status of the call's own folder or page when the run began, None when nonsense gets the same one.
        self.own = own
        # Where the call's own folder or page tells nothing, the first names answered in another way than nonsense, two at most, each with
        # its path as ffuf sent it and whether it opened: a site that answers every name like nonsense is seen by them alone. And how many
        # words were answered before one opened.
        self.witnesses: list[tuple[str, str, bool]] = []
        self.unwatched = 0
        self.heard: dict[tuple[str, str], Heard] = {}
        # What was asked since nonsense was last answered as it was at the start.
        self.since: list[tuple[str, str]] = []
        # Why the proxy stopped ffuf before its end, and what is wrong with the call as a whole; each empty when nothing.
        self.why = ""
        self.wrong = ""
        self.stopped = threading.Event()
        self._closing = threading.Event()
        self._listener = socket.create_server(("127.0.0.1", 0), backlog=16)
        self._listener.settimeout(0.2)
        self.port = int(self._listener.getsockname()[1])
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._closing.set()
        self._thread.join()
        self._listener.close()

    def _stop(self, why: str) -> None:
        self.why = self.why or why
        self.stopped.set()

    def _serve(self) -> None:
        while not self._closing.is_set():
            try:
                conn, _ = self._listener.accept()
            except OSError:
                continue
            with conn:
                if self.stopped.is_set():
                    continue
                try:
                    conn.settimeout(5)
                    self._one(conn)
                except _Wrong as wrong:
                    self.wrong = f"ffuf asked for something this call does not allow ({wrong}); nothing it found is used"
                except Refused as refused:
                    self.wrong = str(refused)
                except OSError:
                    pass
            if self.wrong:
                self.stopped.set()
            elif len(self.since) >= CHECK_EVERY and not self.stopped.is_set():
                self._check()

    def _check(self) -> None:
        try:
            if self.client.spent:
                self._stop("requests")
            elif not self.same_as_before():
                self._stop("changed")
        except Refused as refused:
            self.wrong = str(refused)
            self.stopped.set()

    def same_as_before(self) -> bool:
        """Whether nonsense is still answered as it was before ffuf ran, and the call's own folder or page too, or a witness in
        its place, since a site can block by answering 404 to everything; if so, what was asked until now stands."""
        if self.own is not None:
            there = self.client.ask(self.call.path)
            if there is None or there.answer.status != self.own:
                return False
        elif self.witnesses and not self._witnessed():
            return False
        for word in nonsense_words()[:2]:
            reply = self.client.ask(self.base + word + self.after, tries=1)
            if reply is not None and alike(self.first, word, reply.answer):
                self.since.clear()
                return True
        return False

    def _tells(self, word: str, reply: Reply | None) -> bool:
        """Whether the target itself answered `word` in another way than it answers nonsense."""
        return reply is not None and reply.answer.status not in GATEWAY and not alike(self.first, word, reply.answer)

    def _witnessed(self) -> bool:
        """Whether a witness is still answered in another way than nonsense. One that is not is dropped, so a page that opened once
        ends no run while the other still stands."""
        while self.witnesses:
            sent, word, _opened = self.witnesses[0]
            if self._tells(word, self.client.ask(sent, tries=1)):
                return True
            self.witnesses.pop(0)
        return False

    def _watch(self, sent: str, word: str, reply: Reply) -> None:
        """Take a word's answer as a witness where one is wanted, and count the word while none of them opened. A parameter that nobody
        reads changes nothing on a page that opens, so there a block shows in nonsense itself and neither is needed."""
        if self.own is not None or (self.call.find == "params" and self.first.status < 400):
            return
        opened = [one for one in self.witnesses if one[2]]
        opens = 200 <= reply.answer.status < 300
        if self._tells(word, reply) and (opens or not opened):
            kept = opened if opens else self.witnesses
            self.witnesses = [*kept, (sent, word, opens)][:2]
        if not any(one[2] for one in self.witnesses):
            self.unwatched += 1

    def _head(self, conn: socket.socket) -> list[bytes]:
        data = b""
        while b"\r\n\r\n" not in data:
            if len(data) > MAX_HEAD:
                raise _Wrong("a head too long")
            chunk = conn.recv(65536)
            if not chunk:
                # ffuf opens a connection and leaves it when it is told to end; no request was made.
                raise ConnectionError
            data += chunk
        head, rest = data.split(b"\r\n\r\n", 1)
        if rest:
            raise _Wrong("a body")
        return head.split(b"\r\n")

    def _path(self, lines: list[bytes]) -> str:
        """The path of the one request form ffuf is started to send, or _Wrong."""
        parts = lines[0].split(b" ")
        if parts[0] == b"CONNECT":
            raise _Wrong("CONNECT")
        if len(parts) != 3 or parts[2] != b"HTTP/1.1" or any(not 0x21 <= c <= 0x7E for c in parts[1]):
            raise _Wrong("a request line off its form")
        if parts[0] != self.call.method.encode("ascii"):
            raise _Wrong("another method")
        headers = []
        for line in lines[1:]:
            name, colon, value = line.partition(b":")
            if not colon or not name or name.strip() != name or b"\n" in line or b"\r" in line:
                raise _Wrong("a header off its form")
            headers.append((name.lower(), value.strip()))
        if any(name in (b"content-length", b"transfer-encoding") for name, _ in headers):
            raise _Wrong("a body")
        origin = self.call.shown.encode("ascii")
        if (not parts[1].startswith(origin + b"/")
                or [value for name, value in headers if name == b"host"] != [self.call.authority.encode("ascii")]):
            raise _Wrong("another host")
        return parts[1][len(origin):].decode("ascii")

    def _place(self, path: str) -> tuple[str, str]:
        """The folder and the word a path is made of, or _Wrong. A path made in two ways is the one not yet asked."""
        ways = []
        if path.startswith(self.base) and path.endswith(self.after):
            end = len(path) - len(self.after)
            cuts = [len(self.base)] + [n + 1 for n in range(len(self.base), end) if path[n] == "/"]
            ways = [(path[:cut], path[cut:end]) for cut in cuts
                    if path[:cut] in self.open and (path[cut:end] in self.given or path[cut:end] in self.nonsense)]
        if not ways:
            raise _Wrong("a path none of the words make")
        return next((way for way in ways if way not in self.heard), ways[0])

    def _one(self, conn: socket.socket) -> None:
        # The path goes on byte for byte as ffuf sent it, `sent`; `path` is what it stands for.
        sent = self._path(self._head(conn))
        path = unspelled(sent)
        way = self._place(path)
        before, word = way
        if before not in self.entered:
            if len(self.entered) > MAX_FOLDERS:
                return self._stop("folders")
            self.entered.add(before)
        if self.client.spent:
            return self._stop("requests")
        reply = self.client.ask(sent, tries=1)
        place, folder = self._location(path, reply.answer.place if reply is not None else "")
        if word in self.given:
            depth = self.open[before]
            # Without its body, which only ffuf reads: a run of many words would hold every page of the site.
            kept = reply._replace(body=b"") if reply is not None else None
            self.heard[way] = Heard(before, word, path, depth, kept, folder)
            self.since.append(way)
            if reply is not None:
                self._watch(sent, word, reply)
            if self.call.recursion != "none" and depth < self.call.depth:
                self.open.setdefault(path + "/", depth + 1)
        if reply is not None:
            conn.sendall(self._written(reply, place))
        return None

    def _location(self, path: str, place: str) -> tuple[str, bool]:
        """A Location as ffuf gets it, and whether it is the asked path with a slash behind it. One on the target's own
        origin is written in the http form ffuf was given, a folder's as ffuf names it; any other is passed on as text."""
        call = self.call
        if not place:
            return "", False
        try:
            found = urlsplit(urljoin(f"{call.scheme}://{call.host}{path}", place))
            port = found.port or PORTS.get(found.scheme)
            name = f"[{found.hostname}]" if ":" in (found.hostname or "") else found.hostname
        except ValueError:
            return _plain(place), False
        if (found.scheme, name, port) != (call.scheme, call.target, call.port):
            return _plain(place), False
        there = unspelled(found.path) if unspelled(found.path) == path + "/" else found.path or "/"
        return _plain(call.shown + there + ("?" + found.query if found.query else "")), there == path + "/"

    def _written(self, reply: Reply, place: str) -> bytes:
        lines = [f"HTTP/1.1 {reply.answer.status} Answered", f"Content-Length: {reply.answer.length}", "Connection: close",
                 *([f"Content-Type: {_plain(reply.content_type)}"] if reply.content_type else []),
                 *([f"Location: {place}"] if place else [])]
        return "\r\n".join(lines).encode("ascii") + b"\r\n\r\n" + reply.body


def run_ffuf(argv: list[str], home: str, seconds: float, stopped: threading.Event) -> str:
    """Run ffuf in a process group of its own, for at most `seconds`, and give back what it wrote on standard error, up
    to MAX_NOTICES bytes. Once `stopped` is set it is told to end, which lets it write its file. Raises Refused when it
    cannot start or has to be killed."""
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                                env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": home,
                                     "XDG_CONFIG_HOME": os.path.join(home, "config")},
                                cwd=home, close_fds=True, start_new_session=True)
    except OSError:
        raise Refused("ffuf could not be started") from None
    assert proc.stderr is not None
    stream = proc.stderr
    kept = bytearray()

    def drain() -> None:
        # Read to the end, so ffuf never waits on a full pipe; only the first MAX_NOTICES bytes are kept.
        while chunk := stream.read1(65536):
            kept.extend(chunk[:MAX_NOTICES - len(kept)])

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    end = time.monotonic() + seconds
    told = False
    try:
        while proc.poll() is None:
            if stopped.is_set() and not told:
                told, end = True, min(end, time.monotonic() + GRACE)
                proc.terminate()
            if time.monotonic() >= end:
                raise Refused("ffuf ran past its time and was stopped; nothing it found is used")
            try:
                proc.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                pass
    finally:
        # The whole group, so nothing ffuf started outlives it, whether ffuf ended by itself or not.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        proc.wait()
        reader.join(timeout=5)
    return bytes(kept).decode("utf-8", "replace")


def ended(notices: str) -> str:
    """The word of ENDS for the limit ffuf says it met, or empty. Refused when it skipped its calibration."""
    said = QUOTING.sub("", notices)
    if SKIPPED in said:
        raise Refused("ffuf skipped its calibration; nothing it found is used")
    return next((word for words, word in ENDS if words in said), "")


def read_report(path: str) -> list[Any]:
    """The results in the file ffuf left, or Refused."""
    try:
        info = os.lstat(path)
        if not stat.S_ISREG(info.st_mode):
            raise Refused("ffuf left no result file")
        with open(path, "rb") as handle:
            data = handle.read(MAX_REPORT + 1)
    except OSError:
        raise Refused("ffuf left no result file") from None
    if len(data) > MAX_REPORT:
        raise Refused(f"ffuf's result file is larger than {MAX_REPORT} bytes; nothing in it is used")
    words = "ffuf's result file is not in the form it writes"
    try:
        doc = json.loads(data.decode("utf-8"))
    except (ValueError, RecursionError):
        raise Refused(words) from None
    if type(doc) is not dict or type(doc.get("results")) is not list:
        raise Refused(words)
    return list(doc["results"])


def matched(call: Call, proxy: Proxy, results: list[Any]) -> list[Heard]:
    """The words ffuf's file names, each with the proxy's own answer, or Refused when one is not a word it passed on."""
    rows: dict[tuple[str, str], Heard] = {}
    for result in results:
        if type(result) is not dict or type(result.get("input")) is not dict:
            raise Refused("ffuf's result file is not in the form it writes")
        word, url = result["input"].get("FUZZ"), result.get("url")
        if type(word) is not str or type(url) is not str:
            raise Refused("ffuf's result file is not in the form it writes")
        end = word + proxy.after
        way = (url[len(call.shown):len(url) - len(end)], word)
        if not url.startswith(call.shown) or not url.endswith(end) or way not in proxy.heard or proxy.heard[way].reply is None:
            raise Refused("ffuf's result file names a word or a URL it was not given")
        rows[way] = proxy.heard[way]
    return list(rows.values())


def missing(call: Call, proxy: Proxy, rows: list[Heard], lost: set[tuple[str, str]]) -> int:
    """How many words of every folder this run set out to guess in got no answer that stands: each folder it asked in,
    and each one its matches lead to."""
    folders = set(proxy.entered)
    if call.recursion != "none":
        folders |= {row.path + "/" for row in rows if row.depth < call.depth and (row.folder or call.recursion == "greedy")}
    stand = sum(1 for way, heard in proxy.heard.items() if heard.reply is not None and way not in lost)
    return len(folders) * len(proxy.given) - stand


def judge(call: Call, client: Client, rows: list[Heard], first: Kind) -> tuple[list[tuple[Heard, Reply]], dict[str, int]]:
    """The rows whose answer nonsense of the same form does not get in the same folder and that keep the call's two
    times, and the counts of the rest."""
    base, after = call.around()
    kinds: dict[tuple[str, Form], Kind | None] = {(base, PLAIN): first}
    places = Counter((row.before, form_of(row.word)) for row in rows)
    for place, _ in places.most_common():
        if place not in kinds:
            kinds[place] = client.kind(place[0], after, place[1])[0] if len(kinds) <= MAX_PLACES else None
    slower, faster = call.numbers.get("match-slower"), call.numbers.get("filter-slower")
    kept = []
    counts = {"alike": 0, "unjudged": 0, "by_time": 0}
    for row in rows:
        kind = kinds[(row.before, form_of(row.word))]
        assert row.reply is not None
        if kind is None:
            counts["unjudged"] += 1
        elif alike(kind, row.word, row.reply.answer):
            counts["alike"] += 1
        elif (slower is not None and row.reply.ms <= slower) or (faster is not None and row.reply.ms > faster):
            counts["by_time"] += 1
        else:
            kept.append((row, row.reply))
    return kept, counts


def guess(call: Call) -> dict[str, Any]:
    """The whole call: calibrate, run ffuf, judge what it found. The document, or Refused."""
    deadline = time.monotonic() + WALL_SECONDS
    words, unusable = words_of(call.words)
    given = guesses(call, words)
    most = requests_at_most(call, given)
    if most > call.max_requests:
        raise Refused(f"this call could send {most} requests, more than the {call.max_requests} it may; name fewer "
                      "extensions or no recursion, or let it send more")
    client = Client(call, deadline, most)
    before, after = call.around()
    first, answered = client.kind(before, after)
    if first is None:
        raise Refused(NOT_CALIBRATED + (
            "a request for a name no server has got no answer" if answered < 3 else
            "three names no server has got answers that share nothing, so a real page could not be told from them"))
    if first.status in GATEWAY:
        raise Refused(NOT_CALIBRATED + f"a gateway or a limit on the caller answered in the target's place, with status {first.status}")
    folder = tempfile.mkdtemp(prefix="ffuf-", dir=TMP)
    home, report, list_path = (os.path.join(folder, name) for name in ("home", "result.json", "words.txt"))
    os.makedirs(os.path.join(home, "config"))
    with open(list_path, "x", encoding="ascii") as handle:
        handle.write("\n".join(words) + "\n")
    nonsense = nonsense_words()
    there = client.ask(call.path)
    own = there.answer.status if there is not None and there.answer.status != first.status else None
    proxy = Proxy(call, client, first, set(given), nonsense, own)
    # What judge() and the last check need is kept back while ffuf runs.
    client.limit = most - judging_at_most(call, given) - 4
    proxy.start()
    notices = ""
    try:
        notices = run_ffuf(command(call, proxy.port, list_path, report, nonsense), home,
                           call.seconds + 2 * call.ffuf_timeout + GRACE, proxy.stopped)
    except Refused as refused:
        proxy.wrong = proxy.wrong or str(refused)
    finally:
        proxy.close()
    if proxy.wrong:
        raise Refused(proxy.wrong)
    end = ended(notices)
    rows = matched(call, proxy, read_report(report))
    client.limit = most
    changed = proxy.why == "changed" or (bool(proxy.since) and not proxy.same_as_before())
    lost = set(proxy.since) if changed else set()
    rows = [row for row in rows if (row.before, row.word) not in lost]
    cut = missing(call, proxy, rows, lost)
    why = ""
    if cut:
        silent = any(heard.reply is None for heard in proxy.heard.values())
        why = "changed" if changed else proxy.why or end or ("unanswered" if silent else "unasked")
    kept, counts = judge(call, client, rows, first)
    shown = [(row, reply) for row, reply in kept if len(call.said + row.path) <= MAX_URL][:MAX_FOUND]
    return {
        "format": FORMAT, "find": call.find, "origin": call.said, "path": call.path, "method": call.method,
        "list": call.words, "list_sha256": LISTS[call.words].sha256, "words": len(set(given)), "unusable": unusable,
        "calibrated": answered == 3, "requests_at_most": most, "requests_sent": client.sent,
        "folders": len(proxy.entered), "cut": cut, "why": why, **counts, "left_out": len(kept) - len(shown),
        "unwatched": proxy.unwatched,
        "found": [{
            "url": call.said + row.path, "word": row.word, "status": reply.answer.status, "length": reply.answer.length,
            "words": reply.answer.words, "lines": reply.answer.lines, "ms": reply.ms,
            "content_type": reply.content_type[:MAX_TYPE], "redirect": reply.answer.place[:MAX_REDIRECT],
            "redirect_cut": len(reply.answer.place) > MAX_REDIRECT,
        } for row, reply in shown],
    }


def main(argv: list[str]) -> int:
    try:
        document = guess(parse_flags(argv))
    except Refused as exc:
        words = str(exc)
        sys.stderr.write(words + "\n" if words.startswith(NOT_CALIBRATED) else f"guess: {words}\n")
        sys.stderr.flush()
        return FAILED
    sys.stdout.write(json.dumps(document, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
