#!/usr/local/bin/python
"""Knight's same-host web crawler, run inside the hardened crawler image.

It crawls one origin: the address the gate approved, on one port, with the
in-scope name sent as the Host header. The egress guard already drops
traffic to any other address; this script also refuses to queue a URL for
any other scheme, host or port, so the crawl never even tries. A link that
names the in-scope name on the same scheme and port is this origin too: it is
asked for at the approved address, and the name is never looked up.

Scrapling does the fetching (its HTTP fetcher), the link following and the
backoff: AutoThrottle slows the crawl down when the site answers slowly and
on any answer outside 2xx, a redirect or a 404 included, and the crawl never
sends faster than the scope's rate.

Every response body is read through a cap: curl hands each decoded chunk to
`Body`, which keeps at most MAX_BODY bytes and stops the transfer past it, so
a compressed body that inflates to gigabytes ends one request, never the
crawl. That page is recorded with `truncated: true`, read up to the cap, and
its links are not followed. A page whose answer is still arriving when curl's
20 second request timeout fires is recorded the same way. A request that fails
for any other reason is not recorded, and the crawl goes on.

The crawl keeps its own deadline, a margin before the profile's timeout
(passed as --timeout, so the two cannot drift): past it, or after
MAX_TIMEOUTS timeouts in a row, it starts no new request, lets the one in
flight finish and prints its summary with what it has. A site that answers
one byte a second therefore ends a crawl early, never makes Knight kill it.
It ends the same way once its records have spent MAX_OUTPUT. A crawl that
stopped early says why in its summary's `stopped`: `deadline`, `timeouts` or
`output_cap`, or `page_budget` when it found links past --max-pages. A crawl
that asked for all it found has no such field.

Output is JSON Lines on stdout: one record per page that answered, a 429 or
503 that arrives in full getting none, then one summary record, and last, from
a crawl that reached its target, how many URLs it asked for and how many of
them got no answer, {"knight-requests":{"asked":40,"unanswered":3}}. A reply
with a status of GATEWAY is a gateway's word for a target that gave none, and
a page still arriving when its request timed out was not read, so neither is
an answer. A crawl that stopped early counts the URLs it had queued and never
sent, and one whose output cap was spent the pages it could not record. When
the target refused some by status (BLOCKS), the pair says how many of each and
whether that was every answer, a 401 left out, which a login sends too:
{"asked":40,"unanswered":3,"refused":{"403":37,"503":3},"blocked":true}.
When every address got one and the same reply, the pair ends with
"alike":"pages": a filter that sends its own page with a
200 or a 404, or everybody to a sign-in, is seen by nothing else. Only then,
and only while --max-pages has room, the crawl sends one GET more, for an
address nobody has, /knight- and twelve random hex characters, so the client
finds it in its log. The word is "anywhere" when that address got the same
reply too. The summary names it (stranger); it is no page and in no count.
Every value of a page is
capped here and again by Knight's parser, which treats the whole output as
untrusted. Logs go to stderr only.

The crawl reached its target when at least one seed (SEEDS, cut to the
--max-pages budget) got an HTTP status other than PUSHED_BACK's four, an error
included. The summary says so in its "reached" field. When no seed the crawl
sent got one, because each was pushed back, failed to connect, was reset or
timed out before a status line, the crawl exits NOT_REACHED after its summary,
and Knight records a failed call, never a crawl done with nothing seen, after
which the plan would not crawl that origin again. It exits so too when the home
page was pushed back and no page beside the seeds was recorded, whatever the
discovery files answered. The seeds go out one at a time, the
three discovery files before the home page, so the links robots.txt and
sitemap.xml name are queued before the home page's links can fill the request
budget. MAX_TIMEOUTS timeouts in a row stop the crawl only once every seed has
had its answer or its error, so a site that stalls on its discovery files
still has its home page asked for, at the cost of one more request timeout
(20 seconds at most). Only the deadline can stop the crawl before every seed
is sent.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import ipaddress
import json
import logging
import re
import secrets
import sys
import time
import urllib.parse
from urllib.parse import quote, urljoin, urlsplit


MAX_FIELD = 256
MAX_LIST = 64
MAX_LINKS = 256  # links read from one page
MAX_OUTPUT = 8 * 1024 * 1024  # bytes this crawler writes in all; it stops at the cap
MAX_RECORD = 2 * 1024 * 1024  # bytes of one page's record: past it the end of its form list is cut and it says truncated
MAX_BODY = 4 * 1024 * 1024  # decoded bytes kept from one response; past it the transfer stops
# What a curl write callback returns to stop the transfer (curl's CURL_WRITEFUNC_ERROR).
STOP = 0xFFFFFFFF
# curl's code for a request that ran past its timeout (CURLE_OPERATION_TIMEDOUT).
TIMED_OUT = 28
# Seconds the crawl keeps before the profile's timeout: one request timeout (20 s), the summary and exit, with room.
DEADLINE_MARGIN = 60
# Timeouts in a row that end the crawl: a site that stalls every request is not crawled for the whole budget.
MAX_TIMEOUTS = 3
COUNT_KEY = "knight-requests"
# The statuses a proxy or a gateway answers with for a target that did not, and those of a block, each held equal to
# knight.parse's set of that name by a test.
GATEWAY = frozenset({429, 502, 503, 504})
BLOCKS = frozenset({401, 403, 407, 429, *range(500, 600)})
# The exit code of a crawl whose seeds got no HTTP status, or none but these: it reached nothing, which is no clean
# crawl of 0 pages. A rate limiter answers 429 or 503, and a gateway 502, 503 or 504, before the application is asked.
NOT_REACHED = 4
PUSHED_BACK = GATEWAY
clock = time.monotonic


def deadline(timeout: int) -> int:
    """Seconds the crawl may run: the profile's timeout less DEADLINE_MARGIN, so Knight never has to kill it."""
    return timeout - DEADLINE_MARGIN
UNSAFE = re.compile(r"[\x00-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\u061c]")
# The discovery files first: with one request at a time, the links they list are queued before the
# home page's links can fill the request budget.
SEEDS = ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/")
DISCOVERY = frozenset(SEEDS)
# What curl_cffi's requote_uri leaves as it is, past letters, digits and -._~, when it percent-encodes a URL before
# sending it; it encodes every other character.
URL_SAFE = "!#$%&'()*+,/:;=?@[]~|"
# What requote_uri decodes from an escape before it encodes: a letter, a digit or -._~.
UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


# The shapes of a token and where a run of each begins: `SCRUBBED` and `SCRUBBED_STARTS` of parse.py, which this image does not hold.
_ESCAPED = r"(?<=%[0-9A-Fa-f]{2})|(?<=\\[bfnrt\"/])|(?<=\\x[0-9A-Fa-f]{2})|(?<=\\u[0-9A-Fa-f]{4})|(?<=\\U[0-9A-Fa-f]{8})"
_EDGE = rf"(?:(?<![A-Za-z0-9])|{_ESCAPED})"
_NOT_IN_GITHUBS = "".join(rf"(?<!ghs_[0-9]{{{n}}}_)" for n in range(1, 13))
_JWT_EDGE = rf"(?:(?<![A-Za-z0-9_])|(?:{_ESCAPED}|(?<=_){_NOT_IN_GITHUBS})(?=eyJ))"
TOKENS = {
    "jwt": (re.compile(_JWT_EDGE + r"ey[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,}){2,}"), re.compile(_JWT_EDGE + r"ey[A-Za-z0-9_-]*")),
    "aws_access_key_id": (re.compile(_EDGE + r"(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])"), None),
    "github_token": (re.compile(_EDGE + r"(?:gh[pousr]_[A-Za-z0-9]{36,255}(?![A-Za-z0-9])|github_pat_[A-Za-z0-9_]{22,255}(?![A-Za-z0-9_]))"), None),
    "github_app_token": (re.compile(_EDGE + r"ghs_[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,}){2,}"), re.compile(_EDGE + r"ghs_[A-Za-z0-9_-]*")),
    "slack_token": (re.compile(_EDGE + r"xox[abeprs]-[A-Za-z0-9-]{10,}"), re.compile(_EDGE + r"xox[abeprs]-[A-Za-z0-9-]*")),
}


def cut(text: str, limit: int) -> str:
    """The first `limit` characters of `text`, less the start of a token that goes on past them: the scrub knows a token
    by its whole shape, so the first part of one would stay in the record. parse.py's cut, once more:
    tests/test_crawler.py holds the two equal."""
    if len(text) <= limit:
        return text
    end = limit
    for shape, starts in TOKENS.values():
        # A token of a shape with no `starts` is at most 266 characters long, so no more of the text is read for it. For
        # the others each run of the shape's own characters is read once, from its first beginning.
        for run in (starts or shape).finditer(text, 0, len(text) if starts else limit + 300):
            if run.start() >= limit:
                break
            token = shape.match(text, run.start())
            if token and token.end() > limit:
                end = min(end, run.start())
                break
    # A token that ended before the limit can go on past the new end, where one of another shape begins inside it.
    return text[:end] if end == limit else cut(text[:limit], end)


def cap(value: object) -> str:
    """Control, format and separator characters out first. JSON escaping still grows a character outside ASCII, to 12
    bytes at most, so record() holds one page's record to MAX_RECORD."""
    return cut(UNSAFE.sub("", str(value or "")), MAX_FIELD)


def requote(path: str) -> str:
    """A path and query as curl_cffi 0.17.1's requote_uri sends them: an escaped letter, digit or -._~ decoded, then
    every character outside URL_SAFE encoded. A % followed by two letters or digits that are not hex makes it encode
    the path as given with % out of URL_SAFE instead, so every % becomes %25."""
    parts = path.split("%")
    for i in range(1, len(parts)):
        h = parts[i][:2]
        if len(h) == 2 and h.isalnum():
            try:
                c = chr(int(h, 16))
            except ValueError:
                return quote(path, safe=URL_SAFE.replace("%", ""))
            parts[i] = c + parts[i][2:] if c in UNRESERVED else f"%{parts[i]}"
        else:
            parts[i] = f"%{parts[i]}"
    return quote("".join(parts), safe=URL_SAFE)


def origin_path(url: str, scheme: str, address: str, port: int, name: str | None = None) -> str | None:
    """The path and query of a URL on this one origin, in the form curl sends them (requote), or None for any other
    place or a URL that does not parse. The origin's host is the approved address or `name`, the in-scope name."""
    try:
        parts = urlsplit(url)
        url_port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None
    if parts.scheme != scheme or parts.hostname is None or parts.username is not None or parts.password is not None:
        # Credentials in a link would let the page choose the crawler's Authorization header.
        return None
    if parts.hostname.strip("[]") not in (address, (name or address).lower()) or url_port != port:
        return None
    path = parts.path or "/"
    if path.startswith("//") or "\\" in path:
        return None
    try:
        # One form for seen, queued and every recorded path: the one curl sends, so printable ASCII. A page cut short
        # is recorded from on_error, which has only the URL as queued: a space or a letter outside ASCII there failed
        # the parser's path rule and refused the whole output, and an escape curl decodes or encodes again recorded
        # the page at another path than the server saw. The checks above run first, and requote never decodes a / or a backslash.
        return requote(path + (f"?{parts.query}" if parts.query else ""))
    except UnicodeEncodeError:  # a lone surrogate, which curl could not send either
        return None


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


def requests_pair(told: dict[str, int | None], left: set[str], alike: str | None = None) -> dict[str, object]:
    """The crawl's count: `told` holds each path whose request ended, with the status it got or None for none, and `left` the
    paths queued and never sent when the crawl stopped early. `alike` is the word for a crawl whose every reply was the same."""
    refused: dict[str, int] = {}
    for status in told.values():
        if status in BLOCKS:
            refused[str(status)] = refused.get(str(status), 0) + 1
    asked = told.keys() | left
    pair: dict[str, object] = {"asked": len(asked), "unanswered": len(asked) - sum(s is not None and s not in GATEWAY for s in told.values())}
    if refused:
        answers = [s for s in told.values() if s is not None and s not in GATEWAY]
        pair.update(refused=dict(sorted(refused.items())), blocked=all(s in BLOCKS and s != 401 for s in answers))
    if alike and not left and not pair.get("blocked"):
        pair["alike"] = alike
    return pair


class Body:
    """One response body, collected as curl decodes it. Past MAX_BODY it keeps the first MAX_BODY bytes and stops the transfer."""

    def __init__(self) -> None:
        self.data = bytearray()
        self.truncated = False

    def __call__(self, chunk: bytes) -> int:
        room = MAX_BODY - len(self.data)
        if len(chunk) > room:
            self.data += chunk[: max(room, 0)]
            self.truncated = True
            return STOP
        self.data += chunk
        return len(chunk)


def args() -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="crawl")
    p.add_argument("--address", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--scheme", choices=("http", "https"), required=True)
    p.add_argument("--max-pages", type=int, required=True)
    p.add_argument("--rate", type=float, required=True, help="requests per second, at most")
    p.add_argument("--timeout", type=int, required=True, help="the profile's timeout in seconds; the crawl stops DEADLINE_MARGIN before it")
    return p.parse_args()


def gate_spelling(target: str) -> str:
    """A target as the gate spells it, as containers/agent-probe/probe.py writes it: lower case, one trailing dot removed, an IP address
    in its one form, and an IPv4-mapped IPv6 address as its IPv4 address."""
    name = target.lower()
    name = name[:-1] if name.endswith(".") else name
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        return name
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def host_header(target: str, scheme: str, port: int) -> str:
    """The Host header: the target as the gate spells it, an IPv6 address in brackets, and the port when it is not the scheme's
    own. Knight's own findings.host_header writes the same, and a test holds the two together."""
    host = gate_spelling(target)
    host = f"[{host}]" if ":" in host else host
    return host if port == (443 if scheme == "https" else 80) else f"{host}:{port}"


def main() -> int:
    # Imported here so the origin check can be tested without Scrapling installed.
    from scrapling.fetchers import FetcherSession
    from scrapling.parser import Selector
    from scrapling.spiders import Request, Response, Spider

    a = args()
    if not 1 <= a.port <= 65535 or not 1 <= a.max_pages <= 500 or not 0 < a.rate <= 10000 or not 2 * DEADLINE_MARGIN <= a.timeout <= 86400:
        print(f"out of range: port must be 1 to 65535, max-pages 1 to 500, rate above 0 and at most 10000, timeout {2 * DEADLINE_MARGIN} to 86400", file=sys.stderr)
        return 2
    stop_at = clock() + deadline(a.timeout)
    timeouts = 0
    # The scope's rate is a ceiling for every tool; one crawler never needs more than 10 requests a second.
    a.rate = min(a.rate, 10.0)
    netloc = f"[{a.address}]:{a.port}" if ":" in a.address else f"{a.address}:{a.port}"
    origin = f"{a.scheme}://{netloc}"
    seen: set[str] = set()
    queued: set[str] = set()
    # The seeds this crawl sends, read before the output budget can set max_pages to 0.
    seeds = frozenset(SEEDS[: a.max_pages])
    # The seeds that have had their answer or their error: the timeouts stop waits for all of them.
    seeds_done: set[str] = set()
    # Each path whose request ended, with the status the target gave it, or None when it gave none or its page was not read.
    told: dict[str, int | None] = {}
    # Each path's reply as the hashes it is known by (forms), none for one that got no whole answer, and the paths sent elsewhere.
    replies: dict[str, set[str]] = {}
    moved: set[str] = set()
    # The address nobody has, once it is asked for, and what its reply is known by.
    stranger: str | None = None
    strangers: set[str] = set()
    pages = 0
    written = 0
    reached = False
    home_pushed_back = False
    full = False  # the output budget is spent
    stopped: str | None = None  # why the crawl stopped early
    left_out = False  # a link on this origin was past max_pages

    def same_origin(url: str) -> str | None:
        return origin_path(url, a.scheme, a.address, a.port, a.host)

    def local(value: object) -> str:
        """A link the page holds, as its path when it names this origin's own host: Knight's parser keeps no value that
        names a host. Any other link stays as the page wrote it."""
        text = str(value or "").strip()
        try:
            path = same_origin(urljoin(origin, text)) if urlsplit(text).netloc else None
        except ValueError:
            path = None
        return text if path is None else path

    def answered(url: str, status: int) -> None:
        """An HTTP status reached the crawl for this URL: when it is a seed and the status none of PUSHED_BACK's, the
        target answered."""
        nonlocal reached, home_pushed_back
        path = same_origin(url)
        if status not in PUSHED_BACK and path in seeds:
            reached = True
        elif path == "/":
            home_pushed_back = status in PUSHED_BACK

    def finished(url: str, status: int | None) -> None:
        """A request for this URL ended, with this status or with none: it counts, and when it is a seed, it was sent."""
        path = same_origin(url)
        if path is None or path == stranger:
            return
        if told.get(path) is None:
            told[path] = status
        replies.setdefault(path, set())
        if path in seeds:
            seeds_done.add(path)

    def replied(url: str, status: int, raw_headers, content: bytes) -> None:
        """A whole answer for this URL: keep what it is known by, never a byte of it. A gateway's status is no word of the target's, so
        a target behind one that pushes everything back is not read as one that answers all alike."""
        nonlocal strangers
        path = same_origin(url)
        if path is None or status in GATEWAY:
            return
        where = next((str(v) for k, v in dict(raw_headers).items() if str(k).lower() == "location"), "")
        known = forms(status, where, content[:MAX_FORM].decode("utf-8", "replace"), [path], "/")
        if path == stranger:
            strangers = known
            return
        replies[path] = known
        if 300 <= status <= 399 and where:
            moved.add(path)

    def emit(record: dict) -> bool:
        """Write one record unless the output budget is spent; False means stop."""
        nonlocal written
        line = json.dumps(record, sort_keys=True)
        if written + len(line) + 1 > MAX_OUTPUT:
            return False
        print(line, flush=True)
        written += len(line) + 1
        return True

    class Crawl(Spider):
        name = "knight"
        # The seeds count against max_pages like every other request.
        start_urls = [origin + s for s in SEEDS][: a.max_pages]
        concurrent_requests = 1
        download_delay = 1.0 / a.rate
        autothrottle_enabled = True
        autothrottle_start_delay = 1.0 / a.rate
        logging_level = logging.WARNING
        # Back off when the site pushes back, then move on: no retry, with the delay capped at 5 seconds.
        max_blocked_retries = 0  # a retry would be a request max_pages never counted
        autothrottle_max_delay = max(5.0, 2.0 / a.rate)
        # Set here, never left to Scrapling's defaults, for the orjson alert (CVE-2026-120506, no fixed orjson
        # release). Scrapling 0.5.1 passed each request's fingerprint, a target's link in it, to orjson.dumps; 0.5.4
        # needs no orjson, and these stay off all the same. With them off the fingerprint takes neither the request's
        # keyword arguments nor its headers, and no response cache is written or read. A later default cannot
        # turn one on.
        fp_include_kwargs = False
        fp_include_headers = False
        development_mode = False

        async def is_blocked(self, response: Response) -> bool:
            # Both engines ask this about every answer that arrived in full, and a 429 or 503 then reaches no
            # callback, so the deadline is read here too: a site that answers 429 to everything still ends on time.
            finished(str(response.url), int(response.status))
            self.over()
            # Only "slow down" answers count as blocking. A 401, 403 or 404 is an answer, and the page is recorded.
            answered(str(response.url), int(response.status))
            return response.status in (429, 503)

        def configure_sessions(self, manager) -> None:
            # The in-scope name goes in the Host header; the connection goes to the approved address.
            # No browser impersonation and no disguised headers: the fetch profile says who it is,
            # so the client can match this traffic to their own logs. Disguise belongs to the stealth profile.
            host = host_header(a.host, a.scheme, a.port)
            manager.add(
                "default",
                FetcherSession(
                    impersonate=None,
                    stealthy_headers=False,
                    # Compressed bodies stay allowed: asking for identity broke real servers (Juice Shop's /ftp
                    # listing). Each request reads its body through a Body, so a body that inflates stops at MAX_BODY.
                    headers={"Host": host, "User-Agent": "knight-crawler (authorized security test)"},
                    verify=False,
                    follow_redirects=False,
                    timeout=20,
                    retries=1,
                    # Scrapling builds its own Response, a Selector, with the charset curl read from Content-Type,
                    # and lxml refuses one it does not know (latin-1) before any callback runs, so the page was lost.
                    # That Response holds only the empty body the content callback leaves: naming its encoding here
                    # changes nothing the crawler reads.
                    selector_config={"encoding": "utf-8"},
                ),
            )

        def request(self, url: str) -> Request:
            """A request whose body curl hands to a fresh Body, so no response is held past MAX_BODY."""
            body = Body()
            return Request(url, sid="default", callback=self.parse, meta={"knight_body": body}, content_callback=body)

        async def start_requests(self):
            for url in self.start_urls:
                yield self.request(url)

        def over(self) -> None:
            """The output budget spent, past the deadline, or MAX_TIMEOUTS timeouts in a row once every seed has ended:
            start nothing more. The timeouts stop never skips a seed, so a site that stalls on its discovery files is
            still asked for /. The summary still prints, and says which of the three it was."""
            nonlocal stopped
            late = not full and clock() >= stop_at
            if (full or late or (timeouts >= MAX_TIMEOUTS and seeds_done >= seeds)) and stopped is None:
                stopped = "output_cap" if full else "deadline" if late else "timeouts"
                print(f"stopping: {'output cap reached' if full else 'deadline reached' if late else f'{timeouts} timeouts in a row'}", file=sys.stderr)
                self.pause()

        async def parse(self, response: Response):
            nonlocal timeouts, stranger
            timeouts = 0
            finished(str(response.url), int(response.status))
            self.over()
            body = (getattr(response, "meta", None) or {}).get("knight_body")
            content = bytes(body.data) if isinstance(body, Body) else (response.body or b"")
            replied(str(response.url), int(response.status), response.headers or {}, content)
            links = record(str(response.url), int(response.status), response.headers or {}, content, False)
            if full:
                self.over()
            for link in links:
                if stopped:
                    break
                yield self.request(link)
            # Nothing is left to ask, every address got one reply, and the budget has room for one request more.
            if stranger is None and stopped is None and queued <= told.keys() and len(queued) < a.max_pages and all_alike(replies, moved):
                stranger = f"/knight-{secrets.token_hex(6)}"
                yield self.request(origin + stranger)

        async def on_error(self, request, error: Exception) -> None:
            nonlocal timeouts
            # A body stopped at the cap, or still arriving at the request timeout, is still a page: curl's error
            # carries the status and headers it read.
            timed_out = getattr(error, "code", None) == TIMED_OUT
            timeouts = timeouts + 1 if timed_out else 0
            body = request.meta.get("knight_body") if isinstance(getattr(request, "meta", None), dict) else None
            answer = getattr(error, "response", None)
            status = getattr(answer, "status_code", None)
            has_status = type(status) is int and 100 <= status <= 599
            # A site that sends its status line and then nothing was not read; a body cut at Knight's own cap was.
            finished(str(request.url), status if has_status and isinstance(body, Body) and body.truncated else None)
            self.over()
            if has_status:
                # The answer was cut short after its status line, so a seed answered. A refused or reset connection,
                # or a timeout before any status, leaves curl's status 0 or no answer at all, and counts for nothing.
                answered(str(request.url), status)
            if isinstance(body, Body) and (body.truncated or timed_out) and has_status:
                # Its links are not followed: on_error cannot queue requests, and a page cut short is not read for more.
                record(request.url, status, getattr(answer, "headers", None) or {}, bytes(body.data), True)
                if full:
                    self.over()

    def record(url: str, status: int, raw_headers, content: bytes, truncated: bool) -> list[str]:
        """Record one page and return the same-origin URLs to queue next."""
        nonlocal pages, full, left_out
        path = same_origin(url)
        if path is None or path == stranger or path in seen or pages >= a.max_pages:
            if a.max_pages == 0 and path is not None and path != stranger and path not in seen:
                told[path] = None  # it answered, and the output budget had no room for its record
            return []
        seen.add(path)
        pages += 1
        headers = {str(k).lower(): v for k, v in dict(raw_headers).items()}
        html = "html" in str(headers.get("content-type", ""))
        page = {
            "kind": "page",
            "path": cap(path),
            "status": status,
            "content_type": cap(headers.get("content-type")),
            "server": cap(headers.get("server")),
            "powered_by": cap(headers.get("x-powered-by")),
            "location": cap(local(headers.get("location"))),
            "title": "",
            "forms": [],
            "scripts": [],
            "truncated": truncated,
        }
        links: list[str] = []
        try:
            doc = Selector(content=content, url=url) if html and content else None
            if doc is not None:
                page["title"] = cap(doc.css("title::text").get())
                for form in doc.css("form")[:MAX_LIST]:
                    page["forms"].append({
                        "action": cap(local(form.attrib.get("action"))),
                        "method": cap((form.attrib.get("method") or "get").lower()),
                        "inputs": [cap(i.attrib.get("name")) for i in form.css("input, select, textarea")[:MAX_LIST] if i.attrib.get("name")],
                    })
                page["scripts"] = [cap(local(s)) for s in doc.css("script::attr(src)").getall()[:MAX_LIST]]
                links = (doc.css("a::attr(href), link::attr(href)").getall() + page["scripts"])[:MAX_LINKS]
            elif path == "/robots.txt" and status == 200:
                # utf-8-sig removes one leading byte order mark, which strip() would leave on the first key.
                for line in content.decode("utf-8-sig", "replace").splitlines()[:MAX_LINKS]:
                    key, _, value = line.partition(":")
                    if key.strip().lower() in ("allow", "disallow", "sitemap") and value.strip():
                        links.append(value.strip())
            elif path == "/sitemap.xml" and status == 200 and content:
                links = Selector(content=content, url=url).css("loc::text").getall()[:MAX_LINKS]
        except Exception:
            # The page is counted already, so a body the parser cannot read (malformed bytes, or no element in it) is
            # recorded like a page that is not HTML: its status and headers, no field read from the body and no link from it.
            page["title"], page["forms"], page["scripts"], links = "", [], [], []
        if headers.get("location"):
            links.append(str(headers["location"]))
        while page["forms"] and len(json.dumps(page, sort_keys=True)) > MAX_RECORD:
            page["forms"] = page["forms"][: len(page["forms"]) // 2]
            page["truncated"] = True
        if not emit(page):
            # The output budget is spent: record nothing more and queue nothing more.
            pages -= 1
            a.max_pages = 0
            full, told[path] = True, None
            return []
        if truncated:
            return []
        out = []
        for link in links:
            try:
                link = urljoin(origin + path, link.strip().split("#")[0])
            except ValueError:
                continue
            target = same_origin(link)
            # max_pages bounds requests, not just records: every queued URL counts.
            if target is None or target in seen or target in queued:
                continue
            if len(queued) + 1 > a.max_pages:
                left_out = True
                continue
            queued.add(target)
            # Always to the approved address: a link under the in-scope name is never looked up.
            parts = urlsplit(link)
            out.append(link if parts.hostname == a.address else parts._replace(netloc=netloc).geturl())
        return out

    queued.update(s for s in SEEDS[: a.max_pages])
    Crawl().start()
    if home_pushed_back and seen <= seeds:
        reached = False
    # A page past the budget was never asked for, so only a crawl that stopped early leaves queued pages behind.
    left = queued - told.keys() if stopped else set()
    stopped = stopped or ("page_budget" if left_out else None)
    print(json.dumps({"kind": "summary", "pages": pages, "origin_port": a.port, "scheme": a.scheme, "reached": reached,
                      **({"stopped": stopped} if stopped and reached else {}), **({"stranger": stranger} if stranger else {})}, sort_keys=True), flush=True)
    if not reached:
        print("the home page got no HTTP status other than 429, 502, 503 or 504, and no page beside the seeds was read: the target was not reached", file=sys.stderr)
        return NOT_REACHED
    # Written last, so nothing a page holds can stand in its place: the parser reads the last line alone.
    alike = "anywhere" if strangers & replies.get("/", set()) else "pages"
    print(json.dumps({COUNT_KEY: requests_pair(told, left, alike if all_alike(replies, moved) else None)}, separators=(",", ":")), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
