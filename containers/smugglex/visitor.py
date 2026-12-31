"""Is what a tool leaves in a site's cache kept apart from what the site's visitors get?

A tool that breaks requests on purpose can make a cache store a broken page. Knight gives every request of such a tool one word
of the run in the address, /?knightcb=<word>, so a cache that keys the whole address keeps that page where nobody else asks
for it. This module looks whether the cache does that, before the tool starts (`apart`), and looks at the page as a visitor gets
it, while the tool runs and after it (`left`). It opens no connection itself: the wrapper hands it the function that asks.

`apart` goes by what the cache itself says. A is asked for, kept, and asked for again; then five times over a new address B must be
new while A, asked for right after it, is still kept. So an entry that ran out is not taken for a cache that tells the two
apart, and one of several cache machines that holds the one page for every address gives itself away on the next B that meets
it. An answer with no cache header says nothing, and one with another status than the first is no answer. A cache that sends an
Age header with its copies alone reads as silent on the first one, so nothing is proven of it.

A cache that never says a word cannot be ruled out. `told_apart` looks for one by what it does: two addresses that get answers
of one Date, seconds apart, or one and the same body where the page writes a new one each time, come from one copy.

`settled` comes before a look at that page. A tool that hides a piece of a request may leave it on a connection the front end shares,
and the next request there gets a broken answer. Were that next one a look at the page, the look would plant what it looks for. So
new addresses of the run's are asked for first, until the site answers a few in a row as it did before the run.

`left` compares the visitor's page with the one of before the run. A word of the run in it, or a kept answer whose status, redirect or
media type is another than before, or that is empty where the page was not, is a page the run left there. The text of the page may
change by itself and counts for nothing. It sees the one machine that answers and the one kind of visitor it asks as (VISITOR), so a
copy kept for another language or another packing goes unseen. A page that gives no answer, that cannot be read, or that is of
another kind while no cache says that it kept it, is asked for again and then not looked at, and never clean.

containers/smugglex/ and containers/wcvs/ hold the same file, and a test holds the two equal. Standard library only.
"""

from __future__ import annotations

import re
import secrets
import socket
import time
import zlib
from collections.abc import Callable
from typing import NamedTuple

# The words a call ends with here (parse.SCAN_FAULTS holds them beside tlspipe.FAULTS).
PAGE_LEFT, CACHE_SHARED, NOT_LOOKED = "page_left", "cache_shared", "not_looked"
FAULTS = (PAGE_LEFT, CACHE_SHARED, NOT_LOOKED)
# What `apart` found: the cache keeps two addresses apart; no answer named a cache; the cache keeps no copy of this page; it keeps
# one, and did not show that it keeps two addresses apart; or the page was not answered, or not alike.
APART, SILENT, NOT_KEPT, UNPROVEN, UNANSWERED = "apart", "silent", "not_kept", "unproven", "unanswered"
# How many new addresses must each be new with the first one still kept right after it.
ROUNDS = 5
# How many new addresses in a row must be answered as before the run, of how many at most, before the page is looked at as a visitor
# gets it; and how often that page is asked for until an answer comes.
SETTLED, SETTLE_TRIES, LOOK_TRIES = 3, 10, 3
# What a browser says it takes, of what this module can read. A cache may keep a copy for each such line. No line claims a browser's name.
VISITOR = ("Accept: text/html,application/xhtml+xml,*/*;q=0.8", "Accept-Language: en-US,en;q=0.5", "Accept-Encoding: gzip, deflate")
MAX_RESPONSE_HEAD = 64 * 1024
# The largest page read, and the most bytes read of one answer: the page, and as much again for a transfer coding's marks.
MAX_PAGE = 2 * 1024 * 1024
MAX_ANSWER = 2 * MAX_PAGE
BUSTER = "knightcb"
CHUNK = re.compile(rb"[0-9A-Fa-f]{1,8}")
STATUS = re.compile(rb"HTTP/1\.[0-9] ([0-9]{3})(?=[ \r\n]|$)")
LENGTH = re.compile(rb"0|[1-9][0-9]{0,15}")
# The cache headers WCVS reads a hit from (utils.go analyzeCacheIndicator and checkCacheHit in 2.0.0) whose hit is a
# value holding hit or cached. x-iinfo, x-cache-hits and x-cc-via have rules of their own there and are left out.
INDICATORS = frozenset((
    "x-cache", "cf-cache-status", "x-drupal-cache", "x-varnish-cache", "akamai-cache-status", "server-timing", "x-nc",
    "x-hs-cf-cache-status", "x-proxy-cache", "x-cache-status", "x-cache-info", "x-rack-cache", "cdn_cache_status",
    "cache_status", "x-akamai-cache", "x-akamai-cache-remote", "x-cache-remote", "x-litespeed-cache", "x-kinsta-cache",
    "x-ac", "cache-status", "ki-cf-cache-status", "eo-cache-status", "x-77-cache", "x-cache-lookup"))
# For the deception check, which must never call a site clean by a header that is not a cache's: an application writes Server-Timing
# too, so of that one only a content delivery network's own metric counts. And the words by which a cache says that it kept a copy,
# though it asked the site again or gave an old one.
CDN_TIMING = re.compile(r"(?:^|,)\s*cdn-cache\b[^,]*")
# RFC 9211's word for an answer the cache stores as it passes it on.
STORED = re.compile(r";\s*stored\s*(?:;|,|$)")
KEPT_WORDS = re.compile(r"\b(?:stale|expired|updating|revalidated)\b")


def buster() -> str:
    """A cache buster value in the form WCVS writes one: cb and twelve digits, from secrets."""
    return "cb" + str(100000000000 + secrets.randbelow(900000000000))


def hit(headers: list[tuple[str, str]]) -> bool:
    """Whether a reply's headers say it came from the cache, read as WCVS reads them."""
    for name, value in headers:
        if name == "age" and value not in ("", "0"):
            return True
        if name in INDICATORS and ("hit" in value.lower() or "cached" in value.lower()):
            return True
    return False


def copy_kept(headers: list[tuple[str, str]]) -> bool | None:
    """Whether a reply's cache headers say that the cache kept a copy, for the deception check; None for a reply with none."""
    own = [(name, "".join(CDN_TIMING.findall(value.lower())) if name == "server-timing" else value.lower()) for name, value in headers]
    own = [(name, value) for name, value in own if name == "age" or (name in INDICATORS and (value or name != "server-timing"))]
    return hit(own) or any(name != "age" and KEPT_WORDS.search(value) for name, value in own) if own else None


def _unchunked(body: bytes) -> bytes | None:
    """A chunked body with its coding taken off, or None while it is not whole or is off its form."""
    out, at = bytearray(), 0
    while (end := body.find(b"\r\n", at)) >= 0:
        size = body[at:end].split(b";", 1)[0].strip()
        if not CHUNK.fullmatch(size):
            return None
        at, length = end + 2, int(size, 16)
        if length == 0:
            return bytes(out) if body[at:] == b"\r\n" or body.endswith(b"\r\n\r\n") else None
        if body[at + length:at + length + 2] != b"\r\n":
            return None
        out += body[at:at + length]
        at += length + 2
    return None


def _more(sock: socket.socket, data: bytearray, until: float) -> bool:
    """Read on into `data`; False once the peer has ended, and TimeoutError when the time is up."""
    left = until - time.monotonic()
    if left <= 0:
        raise TimeoutError
    sock.settimeout(left)
    chunk = sock.recv(65536)
    data += chunk
    return bool(chunk)


def _head_by(sock: socket.socket, until: float) -> tuple[bytes, bytes] | None:
    """A reply's head up to its blank line and the bytes read past it, all by `until`, or None when no HTTP/1 head came whole."""
    data = bytearray()
    while b"\r\n\r\n" not in data:
        if len(data) > MAX_RESPONSE_HEAD or not _more(sock, data, until):
            return None
    head, _, rest = bytes(data).partition(b"\r\n\r\n")
    return (head, rest) if head.startswith(b"HTTP/1.") and len(head) + 4 <= MAX_RESPONSE_HEAD else None


def _whole_answer(sock: socket.socket, until: float) -> tuple[bytes, bytes | None, bool] | None:
    """A reply's head, its body with the transfer coding taken off, and whether it came whole, all read by `until`. The body is None
    for one larger than MAX_PAGE, which is not read to its end, and for one that did not come whole; None when no
    HTTP/1 head came."""
    found = _head_by(sock, until)
    if found is None:
        return None
    head, rest = found
    fields = _headers(head)
    codings = [value.lower() for name, value in fields if name == "transfer-encoding"]
    lengths = {value for name, value in fields if name == "content-length"}
    if codings not in ([], ["chunked"]) or len(lengths) > 1 or any(not LENGTH.fullmatch(value.encode("latin-1")) for value in lengths):
        return head, None, False
    length = int(lengths.pop()) if lengths and not codings else None
    if length is not None and length > MAX_PAGE:
        return head, None, True
    body, going = bytearray(rest), True
    while True:
        if length is not None and len(body) >= length:
            return head, bytes(body[:length]), True
        if codings and (not going or body.endswith(b"\r\n\r\n")):
            plain = _unchunked(bytes(body))
            if plain is not None:
                return head, plain if len(plain) <= MAX_PAGE else None, True
        if not going:
            to_the_end = length is None and not codings
            return head, bytes(body) if to_the_end and len(body) <= MAX_PAGE else None, to_the_end
        if len(body) > MAX_ANSWER:
            return head, None, True
        try:
            going = _more(sock, body, until)
        except OSError:
            return head, None, False


def _headers(head: bytes) -> list[tuple[str, str]]:
    found = []
    for line in head.split(b"\r\n")[1:]:
        name, colon, value = line.partition(b":")
        if colon:
            found.append((name.strip().lower().decode("latin-1"), value.strip().decode("latin-1")))
    return found


class Look(NamedTuple):
    """One answer to one GET: its status, its headers and its body with the transfer coding off, or None when that did not come whole."""

    status: int
    headers: list[tuple[str, str]]
    body: bytes | None

    def header(self, name: str) -> str | None:
        return next((value for key, value in self.headers if key == name), None)


# Asks for the page at an address of the run's, or, with None, as a visitor does; None when no HTTP/1 answer came.
Ask = Callable[["str | None"], "Look | None"]


def look(head: bytes, body: bytes | None) -> Look | None:
    found = STATUS.match(head)
    return Look(int(found[1]), _headers(head), body) if found is not None else None


def apart(ask: Ask, draw: Callable[[], str], pause: Callable[[], None], pages: bool = True) -> str:
    """Whether the cache keeps two addresses of the run apart, one of the five words above. With `pages` every answer must be a page,
    a 2xx; without, only the one status throughout."""
    one = draw()
    first = ask(one)
    if first is None or (pages and not 200 <= first.status < 300):
        return UNANSWERED
    pause()

    def says(value: str) -> bool | None | str:
        found = ask(value)
        return UNANSWERED if found is None or found.status != first.status else copy_kept(found.headers)

    new, again = copy_kept(first.headers), says(one)
    if again == UNANSWERED:
        return UNANSWERED
    if new is None and again is None:
        return SILENT
    if new is not True and again is not True:
        return NOT_KEPT
    if new is not False:
        return UNPROVEN
    for _ in range(ROUNDS):
        for value, want in ((draw(), False), (one, True)):
            if (said := says(value)) is not want:
                return UNANSWERED if said == UNANSWERED else UNPROVEN
    return APART


def told_apart(ask: Ask, draw: Callable[[], str], pause: Callable[[], None]) -> str:
    """UNPROVEN when a cache that says nothing shows by what it does that it gives one copy to two addresses, and UNANSWERED when an
    asking got no answer, or one of another status than the others, so there is nothing to judge it by. SILENT says only that nothing showed it."""
    one, two = draw(), draw()
    first = ask(one)
    pause()
    second = ask(two)
    pause()
    third = ask(one)
    if first is None or second is None or third is None or not first.status == second.status == third.status:
        return UNANSWERED
    dates = [found.header("date") for found in (first, second, third)]
    if dates[0] is not None and dates[0] == dates[1]:
        return UNPROVEN
    # A page that is new each time shows a copy by its text. One that never changes shows nothing, and is no copy by that.
    fourth = ask(draw())
    if fourth is None or fourth.status != first.status:
        return UNANSWERED
    changes = third.body is not None and fourth.body != third.body
    return UNPROVEN if changes and first.body is not None and first.body == second.body else SILENT


def _text(found: Look) -> bytes | None:
    """What of an answer could hold a word of the run: its headers, and its body with gzip or deflate taken off. None for a body that did not
    come whole, does not open, opens to more than MAX_PAGE or is packed in a way this module cannot read: nothing was seen of it."""
    if (body := found.body) is None:
        return None
    packed = (found.header("content-encoding") or "identity").strip().lower()
    if body and packed != "identity":
        if packed not in ("gzip", "x-gzip", "deflate"):
            return None
        opened = zlib.decompressobj(15 if packed == "deflate" else 47)
        try:
            body = opened.decompress(body, MAX_PAGE)
        except zlib.error:
            return None
        if not opened.eof or opened.unused_data:  # what follows the first packed part was not looked at
            return None
    return "\n".join(f"{name}: {value}" for name, value in found.headers).encode("latin-1", "replace") + b"\n" + body


def readable(found: Look | None) -> bool:
    """Whether a page came that `left` could search. One that never does before the run would never do after it."""
    return found is not None and _text(found) is not None


def _kind(found: Look) -> tuple[int, str | None, str, bool]:
    """What of an answer stays the same when only a page's text changes: its status, its redirect, its media type, and whether it is empty.
    A redirect is read up to its query, which may repeat the word it was asked with or hold a value drawn for each visitor."""
    place = found.header("location")
    return found.status, place.partition("?")[0] if place else place, (found.header("content-type") or "").partition(";")[0].strip().lower(), found.body == b""


def settled(ask: Ask, draw: Callable[[], str], before: Look) -> bool:
    """Whether the site answers new addresses of the run's as it answered one `before` the run, SETTLED in a row."""
    alike = 0
    for _ in range(SETTLE_TRIES):
        now = ask(draw())
        alike = alike + 1 if now is not None and _kind(now) == _kind(before) else 0
        if alike == SETTLED:
            return True
    return False


def left(before: Look, look: Callable[[], Look | None], words: set[bytes], form: re.Pattern[bytes]) -> str | None:
    """PAGE_LEFT when the page a visitor gets, which `look` asks for, is one the run left there: it holds a word of `words`, which all
    have the form `form`, or the cache gave it and it is of another kind than `before`. None when a page came that can be read, holds no
    word and is of the kind of before. One of another kind that the cache calls new is asked for again, since the cache may have
    stored it just then, for this look, and the next visitor would get it. NOT_LOOKED when none of LOOK_TRIES answers was one of those."""
    for _ in range(LOOK_TRIES):
        if (now := look()) is None or (text := _text(now)) is None:
            continue
        other = _kind(now) != _kind(before)
        if not words.isdisjoint(form.findall(text)) or (other and copy_kept(now.headers)):
            return PAGE_LEFT
        if not other:
            return None
    return NOT_LOOKED


def ask_through(port: int, host: str, timeout: float) -> Ask:
    """Asks through a pipe on the loopback address at `port`, which holds the rate and the certificate."""

    def ask(value: str | None) -> Look | None:
        target, extra = ("/", VISITOR) if value is None else (f"/?{BUSTER}={value}", ())
        request = "\r\n".join([f"GET {target} HTTP/1.1", f"Host: {host}", *extra, "Connection: close", "", ""])
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=timeout) as sock:
                sock.sendall(request.encode("ascii"))
                found = _whole_answer(sock, time.monotonic() + timeout)
        except OSError:
            return None
        return look(found[0], found[1]) if found is not None else None

    return ask
