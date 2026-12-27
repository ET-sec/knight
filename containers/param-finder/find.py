#!/usr/local/bin/python
"""Knight's parameter finder, run inside the param-finder image: the query parameter names one page honours and no link
shows, such as `?debug=`.

It asks for one page of one origin, over and over, with GET alone. The connection goes to the address the gate
approved, on one port, with the in-scope name sent as the Host header. It sends no cookie, no Authorization header and
no other credential, and records a redirect without following it. The egress guard drops traffic to any other address
anyway. A GET with `?delete=` can change data on a careless page, so the profile that will run this is exploit class,
signed for each call and for staging targets alone.

A guess is a name of the word list (names.txt) with a value of its own, random and never used twice. A reply is judged
by what is left once every value sent, and the name standing before it, is taken out, so a page that only repeats what
it was asked changes nothing. A group of names is held against a reply to as many random names, so a page that counts
or lists its parameters changes nothing either. How often the values stand in the reply is counted apart.

Every request but the first carries one more random name. Many caches leave a few known names, such as utm_source, out
of what tells two pages apart, and would file a guess of those alone under the plain page, for real users.

1. Does the page answer? It is asked as it is. Unless the answer is a 2xx, and random names leave its status alone, one
   of them and as many as a guess sends, nothing is tested, since a page that turns guesses away would read as clean.
2. Is the page steady? Three requests with random names. If their replies differ, the page changes by itself and nothing
   is tested.
3. Does a shared cache answer? The same random names twice, then, over a second later, since a cache may say only its
   Age, others. If a reply to a random name never sent before says it came from a cache, the cache ignores the query, so
   a guess could be stored for real users, and the run stops, here or at any later request. A cache that says nothing in
   its headers is not seen.
4. The guesses, GROUP names to a request. A group whose reply differs is halved until single names are left.
5. Each single name is asked twice more, with random names between. It counts when both replies are alike and differ
   from the page's own, and the one between does not.

It prints one JSON document, and only when the whole list was tried. A group that changed the page while neither half
of it did, or a name that did not hold up when asked again, is counted as unresolved. It gives the plain page's length
and its length with a random name, since a filter that answers with one page of its own, from the first request or from the
second, reads as a page with no such name. README.md lists what it misses.

It prints nothing, says why in one line on standard error that quotes nothing the page wrote, and exits non-zero when:
the list has another hash than NAMES_SHA256, or could not finish in the time allowed at the scope's rate, which is worked
out before the first request (REFUSED); the page does not answer, is not steady, is too large or comes from such a cache
(NOT_TESTED); or a
request went unanswered, the target said 429 or 503, the time ran out, or more than MAX_FOUND names or MAX_UNRESOLVED
groups turned up, which is what a filter in front of the page looks like (FAILED). Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

NAMES_FILE = Path(__file__).with_name("names.txt")
# SecLists 2026.2, Discovery/Web-Content/burp-parameter-names.txt, git blob 8c58297fcc630488a1dee352640030cc649c34a5.
NAMES_SHA256 = "91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f"
# A name zap.active's seeds can carry (src/knight/profile.py SEED), since that is where a person takes a name found here.
NAME = re.compile(r"[A-Za-z0-9._~-]{1,40}")
# The page, as profile.py OBJECT_PATH holds it: a path of the origin with an optional query, no //, no . or .. segment.
PAGE = re.compile(r"(?![^?]*//)(?![^?]*/\.\.?(?:[/?]|$))/[A-Za-z0-9._~/-]{0,512}(?:\?[A-Za-z0-9._~=&-]{1,256})?")
GROUP = 32
MAX_FOUND = 16
MAX_UNRESOLVED = 16
STEADY = 3
CACHE_WAIT = 1.5  # seconds between the first and the last question to a cache: Age counts whole ones
MAX_BODY = 512 * 1024  # bytes of one reply; a larger page is not tested
REQUEST_SECONDS = 20  # seconds one request may take, its connection, head and body together
DEADLINE_MARGIN = 30  # seconds the run ends before the profile's timeout
REFUSED, NOT_TESTED, FAILED = 2, 3, 4
USER_AGENT = "knight-param-finder (authorized security test)"
# The headers a cache answers in, and what in them says the reply was stored: the word hit, or a count or an age above 0.
CACHE_WORDS = ("x-cache", "x-cache-status", "x-cache-lookup", "x-proxy-cache", "x-varnish-cache", "x-drupal-cache", "x-litespeed-cache",
               "x-rack-cache", "cache-status", "cf-cache-status", "akamai-cache-status", "cdn-cache-status", "server-timing")
CACHE_COUNTS = ("age", "x-cache-hits")
HIT = re.compile(r"(?<![a-z])hit(?![a-z])", re.IGNORECASE)

Pair = tuple[str, str]


class Stop(Exception):
    """The run ends with nothing printed: an exit status and fixed words, which never quote the page."""

    def __init__(self, code: int, words: str) -> None:
        super().__init__(words)
        self.code = code


@dataclass(frozen=True)
class Reply:
    status: int
    ctype: str
    location: str
    body: bytes
    cached: bool


@dataclass(frozen=True)
class Shape:
    """What is left of a reply once the values sent, and the names before them, are taken out."""

    status: int
    ctype: str
    redirect: str
    length: int
    digest: str
    reflected: int  # how often the values sent stood in the reply, each time counted


def without(data: bytes, sent: list[Pair]) -> bytes:
    """`data` with each value sent taken out, and its name with it where the name stands right before it."""
    for name, value in sent:
        joined = rb"(?:%s(?:%%3D|&#61;|[^A-Za-z0-9]{1,8}))?%s" % (re.escape(name.encode()), value.encode())
        data = re.sub(joined, b"", data, flags=re.IGNORECASE)
    return data


def shape(reply: Reply, sent: list[Pair]) -> Shape:
    said = reply.body.lower() + b"\n" + reply.location.lower().encode("latin-1", "replace")
    body = without(reply.body, sent)
    return Shape(reply.status, reply.ctype, without(reply.location.encode("latin-1", "replace"), sent).decode("latin-1"), len(body),
                 hashlib.sha256(body).hexdigest(), sum(said.count(value.encode()) for _, value in sent))


CHANGES = ("status", "redirect", "type", "length", "body", "reflected")


def changed(page: Shape, guess: Shape) -> list[str]:
    """What a guess changed, as words of CHANGES in its order."""
    pairs = (("status", page.status, guess.status), ("redirect", page.redirect, guess.redirect), ("type", page.ctype, guess.ctype),
             ("length", page.length, guess.length), ("body", page.digest, guess.digest), ("reflected", page.reflected, guess.reflected))
    return [word for word, before, after in pairs if before != after]


def from_cache(headers: http.client.HTTPMessage) -> bool:
    if any(HIT.search(value) for name in CACHE_WORDS for value in headers.get_all(name, [])):
        return True
    return any(value.strip().isdecimal() and int(value.strip()[:9]) > 0 for name in CACHE_COUNTS for value in headers.get_all(name, []))


# --- one request ------------------------------------------------------------------------------------------------------


def _expire(held: list[socket.socket], expired: threading.Event) -> None:
    """A request's deadline, run by its watchdog: shut the socket, so a read waiting on it ends now."""
    expired.set()
    for sock in held:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def fetch(args: argparse.Namespace, target: str, seconds: float) -> Reply:
    """One GET of `target`, whole, within `seconds`. Raises OSError or HTTPException for a reply that did not come whole
    in that time, and Stop for one past MAX_BODY."""
    conn = http.client.HTTPConnection(args.address, args.port, timeout=seconds)
    expired = threading.Event()
    # The watchdog's own hold on the socket: http.client lets go of its one at the end of a head that says close.
    held: list[socket.socket] = []
    watchdog = threading.Timer(seconds, _expire, (held, expired))
    watchdog.start()
    try:
        conn.connect()
        held.append(conn.sock)
        if expired.is_set():  # it ran out in that very instant, with nothing held to shut
            raise TimeoutError("the reply did not come whole")
        conn.putrequest("GET", target, skip_host=True, skip_accept_encoding=True)
        host = f"[{args.host}]" if ":" in args.host else args.host  # an IPv6 target
        for name, value in (("Host", host if args.port == 80 else f"{host}:{args.port}"), ("User-Agent", USER_AGENT),
                            ("Accept", "*/*"), ("Accept-Encoding", "identity"), ("Connection", "close")):
            conn.putheader(name, value)
        conn.endheaders()
        response = conn.getresponse()
        body = response.read(MAX_BODY + 1)
        if len(body) > MAX_BODY:
            raise Stop(NOT_TESTED, f"not tested: the page is larger than {MAX_BODY} bytes")
        # A reply that closed short of its Content-Length gives a short read and no error: http.client still counts what it
        # owes. One the watchdog cut may look whole, so the event decides.
        if expired.is_set() or response.length:
            raise TimeoutError("the reply did not come whole")
        return Reply(response.status, response.headers.get_content_type(), response.getheader("Location") or "", body, from_cache(response.headers))
    finally:
        watchdog.cancel()
        conn.close()


# --- the run ----------------------------------------------------------------------------------------------------------


def halves(size: int) -> tuple[int, int]:
    return size // 2, size - size // 2


def group_sizes(count: int) -> set[int]:
    """Every size of group a list of `count` names can be asked in."""
    sizes: set[int] = set()
    todo = [GROUP] * (count >= GROUP) + [count % GROUP] * (count % GROUP > 0)
    while todo:
        size = todo.pop()
        if size not in sizes:
            sizes.add(size)
            todo += halves(size) if size > 1 else ()
    return sizes


def budget(count: int) -> int:
    """The most requests a list of `count` names can take. Each name found and each unresolved group is reached through at
    most two requests for each halving, and a single name takes three more. One past the two caps ends the run."""
    depth = max((size - 1).bit_length() for size in group_sizes(count) | {1})
    ends = MAX_FOUND + MAX_UNRESOLVED + 1
    return 1 + STEADY + 3 + -(-count // GROUP) + len(group_sizes(count) - {1}) + ends * (2 * depth + 3) + 1


@dataclass
class Finder:
    args: argparse.Namespace
    names: list[str]
    deadline: float
    requests: int = 0
    unresolved: int = 0
    last: float | None = None
    found: list[dict[str, object]] = field(default_factory=list)
    controls: dict[int, Shape] = field(default_factory=dict)

    def ask(self, sent: list[Pair], fresh: bool = True) -> Shape:
        """One request at the scope's rate, for the page with `sent` added. `fresh` says a random name in it was never
        sent before, so a reply from a cache says the cache ignores the query."""
        gap, now = 1.0 / self.args.rate, time.monotonic()
        if self.last is not None and now < self.last + gap:
            time.sleep(self.last + gap - now)
        self.last = now = time.monotonic()
        if now >= self.deadline:
            raise Stop(FAILED, "the list did not finish in the time allowed")
        self.requests += 1
        query = "&".join(f"{name}={value}" for name, value in sent)
        page = self.args.page
        target = f"{page}{'&' if '?' in page else '?'}{query}" if sent else page
        try:
            reply = fetch(self.args, target, min(REQUEST_SECONDS, self.deadline - now))
        except (OSError, http.client.HTTPException, ValueError) as exc:
            raise Stop(FAILED, "a request went unanswered") from exc
        if reply.status in (429, 503):
            raise Stop(FAILED, f"the target answered {reply.status}, so it is slowing or refusing the run")
        if fresh and reply.cached:
            raise Stop(NOT_TESTED, "not tested: a shared cache ignores the query")
        return shape(reply, sent)

    @staticmethod
    def value() -> str:
        return "k" + secrets.token_hex(6)

    def random(self, size: int) -> list[Pair]:
        """As many random names as a guess of `size` names sends, the one that keeps a cache's copy apart with them."""
        return [(self.value(), self.value()) for _ in range(size + 1)]

    def control(self) -> Shape:
        """The page with the random names of a guess of one, asked anew."""
        return self.ask(self.random(1))

    def like(self, size: int) -> Shape:
        """The page with the random names of a guess of `size`, asked once for each size. A page or a filter that refuses
        so many names, or so long an address, would refuse every guess of that size the same way."""
        if size not in self.controls:
            found = self.controls[size] = self.ask(self.random(size))
            if found.status != self.controls[1].status:
                raise Stop(NOT_TESTED, f"not tested: the page answers {self.controls[1].status}, and {found.status} to {size + 1} names at once")
        return self.controls[size]

    def guess(self, names: list[str]) -> Shape:
        return self.ask([(name, self.value()) for name in names] + self.random(0))

    def plain(self) -> Shape:
        """The page as it is, which has to answer."""
        page = self.ask([], fresh=False)
        if not 200 <= page.status <= 299:
            raise Stop(NOT_TESTED, f"not tested: the page itself answers {page.status}")
        return page

    def steady(self, plain: Shape) -> Shape:
        page = self.control()
        if page.status != plain.status:
            raise Stop(NOT_TESTED, f"not tested: the page answers {plain.status}, and {page.status} to any name it does not know")
        if any(self.control() != page for _ in range(STEADY - 1)):
            raise Stop(NOT_TESTED, "not tested: the page changes by itself")
        return page

    def cache(self) -> None:
        """The same random names twice, which gives a cache its chance to store the page, then, CACHE_WAIT later, others."""
        twice, began = self.random(1), time.monotonic()
        self.ask(twice)
        self.ask(twice, fresh=False)
        time.sleep(max(0.0, began + CACHE_WAIT - time.monotonic()))
        self.control()

    def unexplained(self) -> None:
        self.unresolved += 1
        if self.unresolved > MAX_UNRESOLVED:
            raise Stop(FAILED, f"more than {MAX_UNRESOLVED} groups changed the page and no single name did")

    def split(self, names: list[str]) -> None:
        """The names of a group that changed the page, down to single ones."""
        if len(names) == 1:
            self.confirm(names[0])
            return
        middle = halves(len(names))[0]
        parts = [part for part in (names[:middle], names[middle:]) if self.guess(part) != self.like(len(part))]
        if not parts:
            self.unexplained()
        for part in parts:
            self.split(part)

    def confirm(self, name: str) -> None:
        page = self.controls[1]
        first, between, second = self.guess([name]), self.control(), self.guess([name])
        if between != page:
            raise Stop(FAILED, "the page began to change by itself")
        if first != second or first == page:
            self.unexplained()
            return
        self.found.append({"name": name, "changed": changed(page, first), "status": first.status, "control_status": page.status,
                           "length": first.length, "control_length": page.length})
        if len(self.found) > MAX_FOUND:
            raise Stop(FAILED, f"more than {MAX_FOUND} names change the page, which is what a filter in front of it looks like")

    def run(self) -> dict[str, object]:
        plain = self.plain()
        page = self.controls[1] = self.steady(plain)
        self.cache()
        many = self.like(min(GROUP, len(self.names)))  # before the first guess, which it may show to be of no use
        strange = {*changed(plain, page), *changed(plain, many)}
        for at in range(0, len(self.names), GROUP):
            group = self.names[at:at + GROUP]
            if self.guess(group) != self.like(len(group)):
                self.split(group)
        if self.control() != page:
            raise Stop(FAILED, "the page began to change by itself")
        return {"scheme": self.args.scheme, "host": self.args.host, "port": self.args.port, "complete": True, "status": plain.status, "length": plain.length, "control_length": page.length,
                "random_name_changes": [word for word in CHANGES if word in strange], "names": len(self.names),
                "requests": self.requests, "unresolved": self.unresolved, "found": sorted(self.found, key=lambda one: str(one["name"]))}


# --- the command ------------------------------------------------------------------------------------------------------


def load_names() -> list[str]:
    data = NAMES_FILE.read_bytes()
    if hashlib.sha256(data).hexdigest() != NAMES_SHA256:
        raise Stop(REFUSED, "the word list is not the one this image was built for")
    return list(dict.fromkeys(name for name in data.decode("ascii").split("\n") if NAME.fullmatch(name)))


def page(value: str) -> str:
    if PAGE.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("not a page of the origin: a / path with an optional ? query")
    return value


def rate(value: str) -> float:
    number = float(value)
    if not 0 < number < float("inf"):
        raise argparse.ArgumentTypeError("a rate above 0")
    return number


def port(value: str) -> int:
    if re.fullmatch(r"[1-9][0-9]{0,4}", value) is None or int(value) > 65535:
        raise argparse.ArgumentTypeError("a port from 1 to 65535")
    return int(value)


def address(value: str) -> str:
    return str(ipaddress.ip_address(value))


def gate_spelling(target: str) -> str:
    """A target as the gate spells it, as containers/agent-probe/probe.py writes it: lower case, one trailing dot removed, an IP address
    in its one form, and an IPv4-mapped IPv6 address as its IPv4 address. The document names the host this way, which is the
    one spelling Knight's parser takes."""
    name = target.lower()
    name = name[:-1] if name.endswith(".") else name
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return name
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="find.py", allow_abbrev=False, description=__doc__.split("\n", 1)[0])
    p.add_argument("--address", type=address, required=True)
    p.add_argument("--host", type=gate_spelling, required=True)
    p.add_argument("--port", type=port, required=True)
    p.add_argument("--scheme", choices=("http",), required=True)
    p.add_argument("--page", type=page, required=True, help="the one page to ask, a path with an optional query")
    p.add_argument("--rate", type=rate, required=True, help="requests per second, at most")
    p.add_argument("--timeout", type=int, required=True, help="the profile's timeout in seconds")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        names = load_names()
        allowed, need = args.timeout - DEADLINE_MARGIN, budget(len(names)) / args.rate + CACHE_WAIT
        if need > allowed:
            raise Stop(REFUSED, f"{budget(len(names))} requests at {args.rate:g} a second need {need:.0f} seconds, and the run has {max(allowed, 0)}")
        report = Finder(args, names, time.monotonic() + allowed).run()
    except Stop as why:
        print(f"param-finder: {why}", file=sys.stderr)
        return why.code
    sys.stdout.write(json.dumps(report, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
