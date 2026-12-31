"""containers/crawler/crawl.py run against a fake Scrapling: the same-origin rule, the request budget, caps, seeds, headers and
output shape.

The crawler folder is an image build folder, and images.source_sha256 refuses one that holds __pycache__, so the
module is loaded with bytecode writing off and a test checks no __pycache__ was left behind."""

import asyncio
import importlib.util
import json
import re
import sys
import traceback
import types
from pathlib import Path
from urllib.parse import parse_qsl, quote, unquote_to_bytes, urlencode, urlsplit, urlunsplit

import pytest

from knight import findings, naming, parse, parsers

ROOT = Path(__file__).resolve().parents[1]


class Sel(list):
    def get(self):
        return self[0] if self else None

    def getall(self):
        return list(self)


class Node:
    def __init__(self, attrib, children=()):
        self.attrib = attrib
        self.children = list(children)

    def css(self, sel):
        return Sel(self.children)


class Response:
    def __init__(self, url, spec):
        self.url = url
        self.status = spec.get("status", 200)
        self.headers = spec.get("headers", {"Content-Type": "text/html"})
        self.body = spec.get("body", b"<html></html>")
        self.spec = spec

    def css(self, sel):
        s = self.spec
        if sel == "title::text":
            return Sel([s["title"]] if "title" in s else [])
        if sel == "form":
            return Sel(Node(f, [Node({"name": n} if n else {}) for n in f.get("inputs", [])]) for f in s.get("forms", []))
        if sel == "script::attr(src)":
            return Sel(s.get("scripts", []))
        if sel == "a::attr(href), link::attr(href)":
            return Sel(s.get("links", []))
        if sel == "loc::text":
            return Sel(s.get("locs", []))
        raise AssertionError(sel)


class Request:
    def __init__(self, url, sid="", callback=None, dont_filter=False, meta=None, _retry_count=0, **kwargs):
        self.url = url
        self.sid = sid
        self.callback = callback
        self.dont_filter = dont_filter
        self.meta = meta or {}
        self._retry_count = _retry_count
        self._session_kwargs = kwargs

    def copy(self):
        # As Scrapling's: a copy of meta, and the same session arguments, the content callback among them.
        return Request(self.url, sid=self.sid, callback=self.callback, dont_filter=self.dont_filter, meta=dict(self.meta), _retry_count=self._retry_count, **self._session_kwargs)


class CurlFailure(Exception):
    """What curl_cffi raises when a transfer stops: the error carries the response as far as it got."""

    def __init__(self, message, response, code=23):
        super().__init__(message)
        self.response = response
        self.code = code  # curl's error code: 23 a write the callback stopped, 28 a timeout


class CurlResponse:
    def __init__(self, status, headers):
        self.status_code = status
        self.headers = headers


# Charset names lxml refuses with LookupError when it builds a parser, before it reads a byte (lxml 6.1.0 with
# libxml2 2.14.6, in any letter case). It knows latin1 and iso-8859-1.
LXML_UNKNOWN = {"latin-1", "utf8mb4", "binary", "none", "x-user-defined"}


def charset(headers):
    """The charset curl_cffi reads from Content-Type, as it is written there (its CHARSET_RE), or None."""
    content_type = next((str(v) for k, v in headers.items() if k.lower() == "content-type"), "")
    found = re.search(r"""charset\s*=\s*["']?([\w-]+)["']?""", content_type, re.IGNORECASE)
    return found.group(1) if found else None


def requote(url):
    """The URL as curl_cffi 0.17.1 sends it and reports it back, from requote_uri: an escaped letter, digit or -._~
    decoded, then every character outside its safe set percent-encoded, an escape already there kept. A % followed
    by two letters or digits that are not hex makes it quote the URL as given with % out of the safe set instead, so
    every % becomes %25."""
    unreserved = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    parts = url.split("%")
    for i in range(1, len(parts)):
        h = parts[i][0:2]
        if len(h) == 2 and h.isalnum():
            try:
                c = chr(int(h, 16))
            except ValueError:
                return quote(url, safe="!#$&'()*+,/:;=?@[]~|")
            parts[i] = c + parts[i][2:] if c in unreserved else f"%{parts[i]}"
        else:
            parts[i] = f"%{parts[i]}"
    return quote("".join(parts), safe="!#$%&'()*+,/:;=?@[]~|")


# What w3lib 2.5.0 leaves as it is in a canonical path, past letters, digits and -._~: RFC 3986's reserved characters
# other than "#", with "|" and "%".
PATH_SAFE = ":/?[]@!$&'()*+,;=|%"


def canonical(url):
    """The URL the pinned Scrapling's scheduler fingerprints: the URL as curl_cffi would send it (requote; Scrapling
    0.5.1 took it as given), then w3lib 2.5.0's canonicalize_url: no fragment, scheme and host in lower case, the query
    arguments sorted, and the path unquoted and quoted again with an escaped %, /, ; or ? kept, then its dot segments
    resolved. A raw and a percent-encoded form of one path are one URL."""
    parts = urlsplit(requote(url))
    path = re.sub(r"%(25|2[fF]|3[bBfF])", lambda m: "%25" + m.group(1).upper(), parts.path)
    path = quote(unquote_to_bytes(path), safe=PATH_SAFE) or "/"
    segments = []
    for segment in path.split("/")[1:]:
        if segment == "..":
            segments[-1:] = []
        elif segment != ".":
            segments.append(segment)
    if path.rsplit("/", 1)[-1] in (".", ".."):
        segments.append("")  # a trailing dot segment leaves the path ending in "/"
    query = urlencode(sorted(parse_qsl(parts.query, keep_blank_values=True)))
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), "/" + "/".join(segments), query, ""))


def site_spec(url, default):
    """The spec of the page a URL reaches: the server reads the URL curl sent, so a raw and an encoded URL are one page."""
    if url in World.site:
        return World.site[url]
    return next((spec for key, spec in World.site.items() if requote(key) == requote(url)), default)


class LxmlError(Exception):
    """Stands in for lxml.etree.LxmlError, the base of what lxml raises while it parses (ParserError) and from a
    query (XPathEvalError). It derives from lxml's own Error and from Exception only, so no handler for a builtin
    error type (ValueError, AttributeError, LookupError) catches it."""


class Selector:
    """scrapling.parser.Selector over the body the crawler kept: answers from the site spec, and records what it was given.

    A spec's "unparsable" makes it fail the way upstream PRs #528 and #536 report the real one failing: "constructor"
    raises a parser error while it parses (malformed bytes), and "css" raises from every query, as when a body that
    holds only whitespace, a doctype or a comment leaves the root as None and css() calls None.xpath. "scripts" raises
    only from the script query, after the title and the forms were read."""

    built: list = []

    def __init__(self, content=None, url="", **kw):
        Selector.built.append((url, len(content or b"")))
        self.response = Response(url, site_spec(url, {}))
        if self.response.spec.get("unparsable") == "constructor":
            raise LxmlError("the parser could not read this body")

    def css(self, sel):
        unparsable = self.response.spec.get("unparsable")
        if unparsable == "css":
            raise AttributeError("'NoneType' object has no attribute 'xpath'")
        if unparsable == "scripts" and sel == "script::attr(src)":
            raise LxmlError("the query could not be run on this body")
        return self.response.css(sel)


# A body for a page whose spec gives none, so the crawler has something to parse.
HTML = b"<html></html>"


class World:
    paused = 0
    site: dict = {}
    fetched: list = []
    sessions: dict = {}
    spider = None
    # (url, exception) for each exception the fake engine sent from a callback to on_error: Scrapling's engine logs
    # each one with its traceback, and the crawl fixture fails a test that left one here.
    callback_errors: list = []


class Spider:
    # Scrapling's own defaults: the answers it counts as blocked, and how many times it sends a blocked request again.
    max_blocked_retries = 3

    async def is_blocked(self, response):
        return response.status in {401, 403, 407, 429, 444, 500, 502, 503, 504}

    async def start_requests(self):
        # Scrapling's own default: one plain request per start URL.
        for url in self.start_urls:
            yield Request(url)

    async def on_error(self, request, error):
        pass

    def pause(self):
        # Scrapling's graceful stop: no new request starts, and the crawl returns.
        World.paused += 1
        self._paused = True

    def start(self):
        World.spider = self

        class Manager:
            def add(self, name, session):
                World.sessions[name] = session

        self.configure_sessions(Manager())

        queue, seen = [], set()

        def enqueue(req):
            # Scrapling's scheduler drops a request whose fingerprint it has seen unless dont_filter is set. With no
            # body and the one session, the fingerprint comes down to the canonical URL.
            fingerprint = (req.sid or "default", canonical(req.url))
            if req.dont_filter or fingerprint not in seen:
                seen.add(fingerprint)
                queue.append(req)

        async def drive():
            async for r in self.start_requests():
                enqueue(r)
            while queue and len(World.fetched) < 200 and not getattr(self, "_paused", False):
                req = queue.pop(0)
                World.fetched.append(req.url)
                spec = site_spec(req.url, World.site.get("*") or {"status": 404, "headers": {"Content-Type": "text/html"}})
                # A Request keeps its URL as given, and the response carries the URL curl sent.
                response = Response(requote(req.url), spec)
                response.meta = dict(req.meta)
                if "no_answer" in spec:
                    # curl read no status line: the connection was refused or reset, or its timeout fired first.
                    # curl_cffi's error then carries a response whose status is 0, or none at all.
                    answer = None if spec.get("no_response") else CurlResponse(spec.get("status", 0), {})
                    await self.on_error(req, CurlFailure("no answer", answer, code=spec["no_answer"]))
                    continue
                write = req._session_kwargs.get("content_callback")
                if write is not None:
                    # curl hands the decoded body to the callback in chunks; a return of 0xFFFFFFFF stops the transfer.
                    body = spec.get("body", HTML)
                    stopped = False
                    for at in range(0, max(len(body), 1), 16384):
                        if write(body[at : at + 16384]) == 0xFFFFFFFF:
                            stopped = True
                            break
                    if spec.get("timeout"):
                        # curl gave up after its per-request timeout, with this much of the body read.
                        await self.on_error(req, CurlFailure("timed out", CurlResponse(response.status, response.headers), code=28))
                        continue
                    if stopped or spec.get("error"):
                        await self.on_error(req, CurlFailure("stopped", CurlResponse(response.status, response.headers)))
                        continue
                    response.body = b""  # with a content callback, curl keeps no body of its own
                # Scrapling then builds its own Response, a Selector, over curl's answer, with the charset curl read
                # unless the session's selector_config names an encoding. lxml refuses a charset it does not know
                # before it parses anything, and the engine sends that LookupError to on_error.
                config = getattr(World.sessions.get(req.sid or "default"), "kw", {}).get("selector_config") or {}
                encoding = config.get("encoding", charset(response.headers) or "utf-8")
                if str(encoding).lower() in LXML_UNKNOWN:
                    await self.on_error(req, LookupError(f"unknown encoding: '{encoding}'"))
                    continue
                # The engine asks is_blocked about every answer that arrived in full. A blocked one reaches no
                # callback: it is sent again while its retries last, and then only a warning is logged.
                if await self.is_blocked(response):
                    if req._retry_count < self.max_blocked_retries:
                        retry = req.copy()
                        retry._retry_count += 1
                        retry.dont_filter = True  # as the engine sets it, so the scheduler takes the same URL again
                        enqueue(retry)
                    continue
                try:
                    async for r in self.parse(response):
                        enqueue(r)
                except Exception as error:
                    # Scrapling's engine logs an exception from the callback, sends it to on_error, then takes the
                    # next request. on_error keeps nothing for a page that was not cut short, so it is kept here.
                    World.callback_errors.append((req.url, error))
                    await self.on_error(req, error)

        asyncio.run(drive())


class FetcherSession:
    def __init__(self, **kw):
        self.kw = kw


def load_crawler(name="crawl_under_test"):
    spec = importlib.util.spec_from_file_location(name, ROOT / "containers/crawler" / "crawl.py")
    mod = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@pytest.fixture
def crawler():
    return load_crawler()


@pytest.fixture
def crawl(monkeypatch, crawler):
    scr = types.ModuleType("scrapling")
    fet = types.ModuleType("scrapling.fetchers")
    spi = types.ModuleType("scrapling.spiders")
    par = types.ModuleType("scrapling.parser")
    fet.FetcherSession = FetcherSession
    spi.Request, spi.Response, spi.Spider = Request, Response, Spider
    par.Selector = Selector
    for name, mod in (("scrapling", scr), ("scrapling.fetchers", fet), ("scrapling.spiders", spi), ("scrapling.parser", par)):
        monkeypatch.setitem(sys.modules, name, mod)
    mod = crawler
    World.site, World.fetched, World.sessions, World.spider = {}, [], {}, None
    World.paused = 0
    World.callback_errors = []
    Selector.built = []

    def go(site, address="10.0.0.5", port=3000, scheme="http", max_pages=50, rate=5, host="app.test", timeout=900, allow_callback_errors=False):
        """Run one crawl of `site`. It fails when a callback raised, unless the test passes allow_callback_errors
        and reads World.callback_errors itself: a raise that on_error swallows would otherwise pass any test that
        checks only an absence or the session settings."""
        World.site = site
        World.callback_errors = []
        monkeypatch.setattr(sys, "argv", ["crawl", "--address", address, "--host", host, "--port", str(port), "--scheme", scheme, "--max-pages", str(max_pages), "--rate", str(rate), "--timeout", str(timeout)])
        code = mod.main()
        if not allow_callback_errors:
            assert World.callback_errors == [], "a callback raised:\n" + "".join(traceback.format_exception(World.callback_errors[0][1]))
        return code

    go.mod = mod
    return go


def records_of(out):
    """A crawl's page records and its summary, less the count that is the last line of a crawl that reached its target."""
    return [json.loads(line) for line in parse.split_count(out.encode())[0].decode().splitlines()]


def out_records(capsys):
    return records_of(capsys.readouterr().out)


ORIGIN = "http://10.0.0.5:3000"


def test_only_links_on_the_one_origin_are_followed(crawl, capsys):
    links = [
        "/a", ORIGIN + "/b?x=1#frag", "https://10.0.0.5:3000/c", ORIGIN.replace("3000", "3001") + "/d",
        "http://10.0.0.6:3000/e", "//evil.example/f", "http://10.0.0.5:3000@evil.example/h",
        "http:///i", "mailto:x@y.test", "http://10.0.0.5/j", "javascript:alert(1)", "#top",
    ]
    assert crawl({ORIGIN + "/": {"title": "Home", "links": links}}) == 0
    fetched = set(World.fetched)
    assert ORIGIN + "/a" in fetched and ORIGIN + "/b?x=1" in fetched
    for u in fetched:
        assert u.startswith(ORIGIN + "/"), u
    pages = [r for r in out_records(capsys) if r["kind"] == "page"]
    assert {"/a", "/b?x=1"} <= {p["path"] for p in pages}
    assert not any("evil" in p["path"] or p["path"].startswith("//") for p in pages)


def test_a_base_href_or_a_refresh_never_moves_the_crawl_off_the_origin(crawl, capsys):
    # The page says its base is another host and asks to refresh there. The crawler reads neither: relative
    # links resolve against the page's own URL, and a Refresh header or meta refresh is never followed.
    body = (
        b'<html><head><base href="http://offscope.lab.test/"><meta http-equiv="refresh" content="0; url=http://offscope.lab.test/">'
        b'</head><body><a href="relative/x">x</a></body></html>'
    )
    page = {"title": "Home", "body": body, "headers": {"Content-Type": "text/html", "Refresh": "0; url=http://offscope.lab.test/"}, "links": ["relative/x", "http://offscope.lab.test/canonical"]}
    assert crawl({ORIGIN + "/": page}) == 0
    assert ORIGIN + "/relative/x" in World.fetched
    assert all(u.startswith(ORIGIN + "/") for u in World.fetched), World.fetched


def test_seeds_and_the_default_port_for_each_scheme(crawl, capsys):
    crawl({"http://10.0.0.5:80/": {"links": ["http://10.0.0.5/k", "https://10.0.0.5/l"]}}, port=80)
    assert World.fetched[:4] == ["http://10.0.0.5:80/robots.txt", "http://10.0.0.5:80/sitemap.xml", "http://10.0.0.5:80/.well-known/security.txt", "http://10.0.0.5:80/"]
    assert "http://10.0.0.5/k" in World.fetched and not any("/l" in u for u in World.fetched)
    World.fetched.clear()
    crawl({"https://10.0.0.5:443/": {"links": ["https://10.0.0.5/m", "http://10.0.0.5:443/n"]}}, port=443, scheme="https")
    assert "https://10.0.0.5/m" in World.fetched and not any(u.endswith("/n") for u in World.fetched)


def test_ipv6_origin(crawl, capsys):
    crawl({"http://[fd00::5]:8080/": {"links": ["http://[fd00::5]:8080/x", "http://[fd00::6]:8080/y", "/z"]}}, address="fd00::5", port=8080)
    assert World.fetched[0] == "http://[fd00::5]:8080/robots.txt"
    assert "http://[fd00::5]:8080/x" in World.fetched and "http://[fd00::5]:8080/z" in World.fetched
    assert not any("fd00::6" in u for u in World.fetched)


def test_a_bare_origin_link_is_the_root_and_each_path_is_recorded_once(crawl, capsys):
    crawl({ORIGIN + "/": {"links": [ORIGIN, ORIGIN + "/", "/a", "/a", "/a#x"]}, ORIGIN + "/a": {"links": ["/", "/a"]}})
    pages = [r["path"] for r in out_records(capsys) if r["kind"] == "page"]
    assert pages.count("/") == 1 and pages.count("/a") == 1 and "" not in pages


def test_a_link_repeated_on_one_page_is_fetched_once(crawl, capsys):
    crawl({ORIGIN + "/": {"links": ["/a", "/a", "/a#x"]}})
    assert World.fetched.count(ORIGIN + "/a") == 1


def test_the_page_cap_and_the_summary_agree_and_parse(crawl, capsys):
    site = {ORIGIN + "/": {"links": [f"/p{i}" for i in range(30)]}}
    crawl(site, max_pages=3)
    recs = out_records(capsys)
    pages = [r for r in recs if r["kind"] == "page"]
    assert len(pages) == 3 and recs[-1] == {"kind": "summary", "pages": 3, "origin_port": 3000, "scheme": "http", "reached": True}
    data = ("\n".join(json.dumps(r) for r in recs) + "\n").encode()
    assert len(parse.parse("scrapling_crawl_v1", data)) == 3


def test_robots_sitemap_and_location_are_followed_on_origin_only(crawl, capsys):
    site = {
        ORIGIN + "/robots.txt": {"headers": {"Content-Type": "text/plain"}, "body": b"User-agent: *\nDisallow: /admin\nAllow: /pub\nSitemap: http://evil.example/s.xml\nCrawl-delay: /nope\n"},
        ORIGIN + "/sitemap.xml": {"headers": {"Content-Type": "application/xml"}, "locs": [ORIGIN + "/from-sitemap", "http://evil.example/x"]},
        ORIGIN + "/": {"status": 302, "headers": {"Content-Type": "text/html", "Location": "/landing"}},
        ORIGIN + "/pub": {"status": 302, "headers": {"Content-Type": "text/plain", "Location": "http://evil.example/"}},
    }
    crawl(site)
    f = set(World.fetched)
    assert {ORIGIN + "/admin", ORIGIN + "/pub", ORIGIN + "/from-sitemap", ORIGIN + "/landing"} <= f
    assert not any("evil" in u or "nope" in u for u in f)


def test_a_link_under_the_in_scope_name_is_followed_at_the_approved_address_and_no_other_name_is(crawl, capsys):
    # A site writes absolute links under its own name, and each was dropped as another origin with no word, so the
    # crawl of an ordinary site ended at its home page. The name is never looked up: the request goes to the address.
    own = "http://app.test:3000"
    site = {
        ORIGIN + "/robots.txt": {"headers": {"Content-Type": "text/plain"}, "body": f"Allow: {own}/from-robots\n".encode()},
        ORIGIN + "/sitemap.xml": {"headers": {"Content-Type": "application/xml"}, "locs": [own + "/from-sitemap"]},
        ORIGIN + "/": {"status": 302, "headers": {"Content-Type": "text/html", "Location": own + "/landing"},
                       "links": ["HTTP://APP.TEST:3000/upper?q=1#frag", "//app.test:3000/no-scheme", own, ORIGIN + "/landing",
                                 "http://app.test/other-port", "https://app.test:3000/other-scheme", "http://user@app.test:3000/user",
                                 "http://www.app.test:3000/sub", "http://app.test.evil.example:3000/after", "http://evil.example:3000/evil",
                                 own + "//evil.example/slashes", own + "/back\\slash"]},
    }
    assert crawl(site) == 0
    assert World.fetched == SEED_URLS + [ORIGIN + p for p in ("/from-robots", "/from-sitemap", "/upper?q=1", "/no-scheme", "/landing")]
    pages = [r["path"] for r in out_records(capsys) if r["kind"] == "page"]
    assert pages.count("/") == 1 and {"/from-robots", "/from-sitemap", "/upper?q=1", "/landing"} <= set(pages)


def test_a_redirect_a_form_and_a_script_under_the_in_scope_name_are_recorded_as_their_paths(crawl, capsys):
    # The parser keeps no value that names a host, so each of these was lost from the record though it is on the origin.
    own = "HTTP://App.Test:3000"
    site = {ORIGIN + "/": {"status": 302, "headers": {"Content-Type": "text/html", "Location": own + "/in?next=/a"},
                           "forms": [{"action": own + "/send"}, {"action": "send?x=1"}, {"action": "http://evil.example/f"}, {"action": ORIGIN + "/addr"}],
                           "scripts": [own + "/app.js", "//app.test:3000/b.js", "http://app.test:3001/c.js", "https://app.test:3000/d.js", "/e.js", "http://[bad/f.js"]}}
    assert crawl(site) == 0
    [home] = [r for r in parse.scrapling_crawl_v1(capsys.readouterr().out.encode()) if r["path"] == "/"]
    assert home["location"] == "/in?next=/a"
    assert [f["action"] for f in home["forms"]] == ["/send", "send?x=1", None, "/addr"]
    assert home["scripts"] == ["/app.js", "/b.js", "/e.js"]


def test_a_crawl_whose_page_budget_left_links_out_says_so(crawl, capsys):
    many = {ORIGIN + "/": {"links": [f"/p{i}" for i in range(9)]}}
    for budget, word in ((10, {"stopped": "page_budget"}), (13, {})):
        assert crawl(many, max_pages=budget) == 0
        assert parsers.parse_summarized("scrapling_crawl_v1", capsys.readouterr().out.encode())[1] == word
    # A link asked for before, or off the origin, was not left out.
    assert crawl({ORIGIN + "/": {"links": ["/robots.txt", "/", "http://evil.example/x"]}}, max_pages=4) == 0
    assert "stopped" not in summary(out_records(capsys))


@pytest.mark.parametrize("scheme, port, address, netloc", [("http", 80, "10.0.0.5", "10.0.0.5:80"), ("https", 443, "fd00::5", "[fd00::5]:443")])
def test_a_link_under_the_name_takes_the_schemes_own_port(crawl, capsys, scheme, port, address, netloc):
    origin = f"{scheme}://{netloc}"
    crawl({origin + "/": {"links": [f"{scheme}://app.test/a", f"{scheme}://app.test:3000/b"]}}, scheme=scheme, port=port, address=address)
    assert World.fetched[4:] == [origin + "/a"]


def test_session_headers_and_pacing(crawl, capsys):
    crawl({}, port=3000, rate=50)
    kw = World.sessions["default"].kw
    assert kw["headers"]["Host"] == "app.test:3000" and kw["headers"]["User-Agent"].startswith("knight-crawler")
    assert kw["impersonate"] is None and kw["stealthy_headers"] is False and kw["follow_redirects"] is False
    s = World.spider
    assert s.download_delay == pytest.approx(0.1) and s.concurrent_requests == 1 and s.autothrottle_max_delay == 5.0
    # Scrapling sends a blocked request 3 more times by default, outside the max_pages budget.
    assert s.max_blocked_retries == 0
    crawl({}, port=443, scheme="https", rate=1)
    assert World.sessions["default"].kw["headers"]["Host"] == "app.test"
    assert World.spider.download_delay == 1.0


# Nine of these thirteen failed before the change they came with. An IPv6 target's address stood in the header with no brackets,
# so its last part and the port ran together, http on 443 and https on 80 lost their port, and the target kept the spelling it
# was typed in. The other four hold what was right. Each header is the one Knight's own findings.host_header writes.
@pytest.mark.parametrize("host, scheme, port, header", [
    ("app.test", "http", 80, "app.test"), ("app.test", "https", 443, "app.test"), ("app.test", "http", 3000, "app.test:3000"),
    ("2001:db8::7", "http", 80, "[2001:db8::7]"), ("2001:db8::7", "https", 443, "[2001:db8::7]"), ("2001:db8::7", "http", 3000, "[2001:db8::7]:3000"),
    ("192.0.2.7", "http", 8080, "192.0.2.7:8080"), ("app.test", "http", 443, "app.test:443"), ("app.test", "https", 80, "app.test:80"),
    ("App.Test.", "http", 80, "app.test"), ("192.0.2.7.", "http", 8080, "192.0.2.7:8080"), ("::ffff:192.0.2.7", "http", 3000, "192.0.2.7:3000"),
    ("2001:DB8:0::7", "http", 3000, "[2001:db8::7]:3000"),
])
def test_the_host_header_names_the_target_and_its_port(crawl, capsys, host, scheme, port, header):
    crawl({}, host=host, scheme=scheme, port=port)
    assert World.sessions["default"].kw["headers"]["Host"] == header == findings.host_header(naming.canonical_target(host), scheme, port)


def test_only_slow_down_answers_count_as_blocking(crawl, capsys):
    crawl({})
    s = World.spider
    blocked = {code: asyncio.run(s.is_blocked(Response("x", {"status": code}))) for code in (200, 401, 403, 404, 429, 503)}
    assert blocked == {200: False, 401: False, 403: False, 404: False, 429: True, 503: True}


def test_a_429_or_503_answer_is_neither_retried_nor_recorded(crawl, capsys):
    # With no blocked retries Scrapling's engine logs a warning and returns before any callback, so such a page is
    # sent once, not recorded and not counted, and nothing it lists is followed. A 401 is an answer, and recorded.
    site = {
        ORIGIN + "/": {"title": "Home", "links": ["/busy", "/down", "/locked", "/after"]},
        ORIGIN + "/busy": {"status": 429, "headers": {"Content-Type": "text/html", "Retry-After": "1"}, "links": ["/never"]},
        ORIGIN + "/down": {"status": 503, "links": ["/never"]},
        ORIGIN + "/locked": {"status": 401, "title": "Sign in"},
        ORIGIN + "/after": {"title": "After"},
    }
    assert crawl(site) == 0
    out = capsys.readouterr().out
    parsed = parse.parse("scrapling_crawl_v1", out.encode())
    recs = records_of(out)
    paths = [r["path"] for r in recs if r["kind"] == "page"]
    assert "/busy" not in paths and "/down" not in paths and {"/locked", "/after"} <= set(paths)
    assert recs[-1]["kind"] == "summary" and recs[-1]["pages"] == len(paths) == len(parsed)
    assert World.fetched.count(ORIGIN + "/busy") == 1 and World.fetched.count(ORIGIN + "/down") == 1
    assert not any(u.startswith(ORIGIN + "/never") for u in World.fetched)


@pytest.mark.parametrize("change", [{"port": 0}, {"port": 65536}, {"max_pages": 0}, {"max_pages": 501}, {"rate": 0}, {"rate": 10001}])
def test_out_of_range_arguments_are_refused(crawl, capsys, change):
    assert crawl({}, **change) == 2
    assert World.fetched == []


def test_a_malformed_port_in_one_link_does_not_drop_the_others(crawl, capsys):
    crawl({ORIGIN + "/": {"links": ["http://10.0.0.5:abc/", "http://10.0.0.5:99999/", "/after"]}})
    assert ORIGIN + "/after" in World.fetched


def test_a_response_url_without_a_host_is_ignored(crawl, capsys):
    crawl({})
    async def collect():
        return [r async for r in World.spider.parse(Response("http:///x", {"links": ["/y"]}))]
    assert asyncio.run(collect()) == []


def test_a_fetched_page_is_not_requested_again(crawl, capsys):
    crawl({ORIGIN + "/": {"links": ["/a"]}, ORIGIN + "/a": {"links": ["/", ORIGIN + "/"]}})
    assert World.fetched.count(ORIGIN + "/") == 1


def test_the_seeds_and_every_queued_link_count_against_max_pages(crawl, capsys):
    crawl({ORIGIN + "/": {"links": [f"/p{i}" for i in range(30)]}}, max_pages=1)
    # The discovery files go first, so a one-page budget reads robots.txt.
    assert World.fetched == [ORIGIN + "/robots.txt"]
    World.fetched.clear()
    crawl({ORIGIN + "/": {"links": [f"/p{i}" for i in range(30)]}}, max_pages=6)
    assert len(World.fetched) == 6 and World.fetched[4:] == [ORIGIN + "/p0", ORIGIN + "/p1"]


def test_robots_sitemap_lines_are_followed_and_a_missing_robots_is_not_read(crawl, capsys):
    crawl({ORIGIN + "/robots.txt": {"headers": {"Content-Type": "text/plain"}, "body": b"Sitemap: /sm2.xml\n"}})
    assert ORIGIN + "/sm2.xml" in World.fetched
    World.fetched.clear()
    crawl({ORIGIN + "/robots.txt": {"status": 404, "headers": {"Content-Type": "text/plain"}, "body": b"Disallow: /secret\n"}})
    assert ORIGIN + "/secret" not in World.fetched


@pytest.mark.parametrize("body, path", [(b"\xef\xbb\xbfDisallow: /secret\n", "/secret"), (b"\xef\xbb\xbfSitemap: /sm2.xml\n", "/sm2.xml")], ids=["disallow", "sitemap"])
def test_a_robots_txt_that_starts_with_a_byte_order_mark_keeps_its_first_line(crawl, capsys, body, path):
    # A byte order mark decoded as text stays on the first key as U+FEFF, and str.strip() does not remove it.
    crawl({ORIGIN + "/robots.txt": {"status": 200, "headers": {"Content-Type": "text/plain"}, "body": body}})
    assert ORIGIN + path in World.fetched


def test_the_parser_refuses_a_protocol_relative_path():
    data = (json.dumps({"kind": "page", "path": "//evil.example/x", "status": 200}) + "\n" + json.dumps({"kind": "summary", "pages": 1}) + "\n").encode()
    with pytest.raises(parse.ParseError):
        parse.parse("scrapling_crawl_v1", data)


# --- origin_path, without Scrapling ----------------------------------------------------------


def test_the_crawler_loads_without_scrapling_and_leaves_no_bytecode(monkeypatch):
    monkeypatch.setitem(sys.modules, "scrapling", None)  # any import of it would fail
    mod = load_crawler("crawl_without_scrapling")
    assert mod.origin_path(ORIGIN + "/x", "http", "10.0.0.5", 3000) == "/x"
    assert not (ROOT / "containers/crawler" / "__pycache__").exists()


@pytest.mark.parametrize(
    "url, path",
    [
        (ORIGIN + "/a?b=1", "/a?b=1"),
        (ORIGIN, "/"),
        (ORIGIN + "/a#frag", "/a"),
        ("HTTP://10.0.0.5:3000/a", "/a"),
        ("http://user@10.0.0.5:3000/a", None),
        ("http://user:pw@10.0.0.5:3000/a", None),
        ("http://:pw@10.0.0.5:3000/a", None),
        ("http://10.0.0.5:abc/a", None),
        ("http://10.0.0.5:99999/a", None),
        ("http://10.0.0.5:3000//evil.example/a", None),
        ("http://10.0.0.5:3000/a\\b", None),
        ("http://10.0.0.5:3000\\@evil.example/", None),
        ("https://10.0.0.5:3000/a", None),
        ("http://10.0.0.6:3000/a", None),
        ("http://10.0.0.5:3001/a", None),
        ("http:///a", None),
        ("http://[fd00::5/", None),
        # Percent-encoded as curl_cffi sends it, an escape already there kept.
        (ORIGIN + "/a b?q=x y", "/a%20b?q=x%20y"),
        (ORIGIN + "/über", "/%C3%BCber"),
        (ORIGIN + "/\u200b/x", "/%E2%80%8B/x"),
        (ORIGIN + "/a%20b|c", "/a%20b|c"),
        (ORIGIN + "/a\ud800", None),
        # curl_cffi decodes an escaped letter, digit or -._~ first, and quotes every % of a path with an escape that
        # is not hex. It never decodes a / or a backslash, so an escaped one stays escaped.
        (ORIGIN + "/%7Euser/big", "/~user/big"),
        (ORIGIN + "/a%20b%zz", "/a%2520b%25zz"),
        (ORIGIN + "/x/%2e%2e/y", "/x/../y"),
        (ORIGIN + "/%2F%2Fevil", "/%2F%2Fevil"),
        (ORIGIN + "/a%5Cb", "/a%5Cb"),
    ],
)
def test_origin_path_keeps_only_this_origin(crawler, url, path):
    assert crawler.origin_path(url, "http", "10.0.0.5", 3000) == path


def test_origin_path_default_ports():
    mod = load_crawler()
    assert mod.origin_path("http://10.0.0.5/a", "http", "10.0.0.5", 80) == "/a"
    assert mod.origin_path("https://10.0.0.5/a", "https", "10.0.0.5", 443) == "/a"
    assert mod.origin_path("https://10.0.0.5/a", "https", "10.0.0.5", 80) is None


def test_cap_strips_control_format_and_separator_characters_before_cutting(crawler):
    odd = "\x00\x1b\x7f\x85​‏  ‮⁦﻿؜"
    assert crawler.cap("a" + odd + "b") == "ab"
    assert crawler.cap(odd * 100 + "x" * 300) == "x" * crawler.MAX_FIELD
    assert crawler.cap(None) == "" and crawler.cap(5) == "5"


# --- the crawl, with the fake Scrapling ---------------------------------------------------------


def test_credentials_in_a_link_are_never_followed(crawl, capsys):
    crawl({ORIGIN + "/": {"links": ["http://admin:pw@10.0.0.5:3000/x", "http://admin@10.0.0.5:3000/y", "/z"]}})
    assert ORIGIN + "/z" in World.fetched
    assert not any("@" in u for u in World.fetched)
    assert not any(u.endswith(("/x", "/y")) for u in World.fetched)


def test_double_slash_and_backslash_paths_are_never_followed(crawl, capsys):
    crawl({ORIGIN + "/": {"links": ["//evil.example/a", ORIGIN + "//evil.example/b", "/c\\d", "\\\\evil.example\\e", "/ok"]}})
    assert ORIGIN + "/ok" in World.fetched
    assert not any("evil" in u or "\\" in u or u.startswith(ORIGIN + "//") for u in World.fetched)


def test_links_read_from_one_page_are_capped(crawl, capsys, monkeypatch):
    monkeypatch.setattr(crawl.mod, "MAX_LINKS", 5)
    crawl({ORIGIN + "/": {"links": [f"/p{i}" for i in range(20)]}})
    assert [u for u in World.fetched if "/p" in u] == [ORIGIN + f"/p{i}" for i in range(5)]


def test_output_stops_at_the_byte_cap_and_the_summary_counts_what_was_written(crawl, capsys, monkeypatch):
    monkeypatch.setattr(crawl.mod, "MAX_OUTPUT", 600)
    crawl({ORIGIN + "/": {"title": "t" * 200, "links": [f"/p{i}" for i in range(30)]}, **{ORIGIN + f"/p{i}": {"title": "t" * 200} for i in range(30)}})
    out = capsys.readouterr().out
    lines = parse.split_count(out.encode())[0].decode().splitlines()
    records = [json.loads(line) for line in lines]
    pages = [r for r in records if r["kind"] == "page"]
    assert 0 < len(pages) < 30
    assert sum(len(line) + 1 for line in lines[:-1]) <= 600
    assert records[-1]["kind"] == "summary" and records[-1]["pages"] == len(pages)


def test_the_session_sets_no_accept_encoding_so_compression_stays_on(crawl, capsys):
    crawl({})
    # Compression stays on: asking for identity broke Juice Shop's directory listing.
    assert "Accept-Encoding" not in World.sessions["default"].kw["headers"]


def test_control_and_format_characters_in_page_fields_are_stripped(crawl, capsys):
    crawl({ORIGIN + "/": {"title": "Ho me\x1b[2J‮", "headers": {"Content-Type": "text/html", "Server": "ng​inx"}}})
    first = next(r for r in out_records(capsys) if r["kind"] == "page" and r["path"] == "/")
    assert first["title"] == "Home[2J" and first["server"] == "nginx"


def test_the_x_powered_by_header_is_kept_as_a_capped_field_and_parses(crawl, capsys):
    # The two headers that name a technology: Server and X-Powered-By. Rule set web-1's graph reads both.
    crawl({ORIGIN + "/": {"title": "Home", "headers": {"Content-Type": "text/html", "X-Powered-By": "Express‮" + "x" * 400}}})
    out = capsys.readouterr().out
    first = next(r for r in records_of(out) if r["kind"] == "page" and r["path"] == "/")
    assert first["powered_by"].startswith("Express") and len(first["powered_by"]) == 256 and "‮" not in first["powered_by"]
    page = next(p for p in parse.scrapling_crawl_v1(out.encode()) if p["path"] == "/")
    assert page["powered_by"] == first["powered_by"] and page["server"] is None


# --- one hostile body: capped, recorded as truncated, and the crawl goes on ---------------


def test_a_body_past_the_cap_stops_its_transfer_and_is_recorded_as_truncated(crawl, capsys, monkeypatch):
    monkeypatch.setattr(crawl.mod, "MAX_BODY", 40000)
    bomb = b"<html><title>x</title>" + b"\0" * 100000  # a body that inflates past the cap, as a gzip bomb does
    site = {ORIGIN + "/": {"title": "Home", "links": ["/bomb", "/after"]}, ORIGIN + "/bomb": {"title": "Bomb", "body": bomb, "links": ["/never"]}, ORIGIN + "/after": {"title": "After"}}
    assert crawl(site) == 0
    out = capsys.readouterr().out
    recs = records_of(out)
    pages = {r["path"]: r for r in recs if r["kind"] == "page"}
    # The bomb is a page like any other, marked truncated, read only up to the cap, and its links are not followed.
    assert pages["/bomb"]["truncated"] is True and pages["/bomb"]["status"] == 200 and pages["/bomb"]["title"] == "Bomb"
    assert (ORIGIN + "/bomb", 40000) in Selector.built and ORIGIN + "/never" not in World.fetched
    # Every other page is still there, and the output parses whole.
    assert pages["/after"]["truncated"] is False and pages["/"]["title"] == "Home"
    parsed = {p["path"]: p for p in parse.scrapling_crawl_v1(out.encode())}
    assert parsed["/bomb"]["truncated"] is True and parsed["/after"]["truncated"] is False


def test_the_body_cap_is_the_documented_four_megabytes(crawler):
    assert crawler.MAX_BODY == 4 * 1024 * 1024
    body = crawler.Body()
    assert body(b"a" * 10) == 10 and not body.truncated
    body.data = bytearray(b"a" * (crawler.MAX_BODY - 5))
    assert body(b"b" * 10) == 0xFFFFFFFF and body.truncated and len(body.data) == crawler.MAX_BODY


def test_a_resource_that_fails_for_another_reason_is_skipped_and_the_crawl_goes_on(crawl, capsys):
    site = {ORIGIN + "/": {"links": ["/broken", "/after"]}, ORIGIN + "/broken": {"error": True}, ORIGIN + "/after": {"title": "After"}}
    assert crawl(site) == 0
    recs = out_records(capsys)
    paths = [r["path"] for r in recs if r["kind"] == "page"]
    # A transfer that failed without passing the cap is not a page: nothing about it is known for certain.
    assert "/after" in paths and "/broken" not in paths
    assert recs[-1]["kind"] == "summary" and recs[-1]["pages"] == len(paths)


def test_every_request_carries_its_own_capped_body(crawl, capsys):
    crawl({ORIGIN + "/": {"links": ["/a"]}})
    # The seeds and every followed link: a request the crawler makes without a body cap would be read whole.
    assert ORIGIN + "/a" in World.fetched and len(Selector.built) >= 2


# --- A slow site ends the crawl on time, with what it has ------------------


class Clock:
    """A clock that moves `step` seconds every time the crawler reads it."""

    def __init__(self, step):
        self.now, self.step = 0.0, step

    def __call__(self):
        self.now += self.step
        return self.now


def drip(n):
    """A home page linking n pages that each answer slowly and then time out, as a 1 byte a second site does."""
    site = {ORIGIN + "/": {"title": "Home", "links": [f"/drip{i}" for i in range(n)]}}
    site.update({ORIGIN + f"/drip{i}": {"body": b"x" * 20, "timeout": True} for i in range(n)})
    return site


def test_the_crawl_stops_at_its_own_deadline_and_still_prints_its_summary(crawl, capsys, monkeypatch):
    monkeypatch.setattr(crawl.mod, "MAX_TIMEOUTS", 1000)
    # Every page takes 30 seconds; the profile's 900 second timeout leaves a deadline 60 seconds before it.
    monkeypatch.setattr(crawl.mod, "clock", Clock(30))
    assert crawl(drip(60), max_pages=60) == 0
    recs = out_records(capsys)
    assert recs[-1]["kind"] == "summary" and recs[-1]["pages"] == len(recs) - 1
    assert World.paused >= 1 and len(World.fetched) < 30  # 840 seconds of 30 second pages, never all 60


def test_the_deadline_comes_from_the_profile_timeout(crawler):
    assert crawler.deadline(900) == 840 and crawler.deadline(300) == 240
    import yaml

    prof = yaml.safe_load((ROOT / "profiles" / "web" / "scrapling.fetch.yaml").read_text())
    for argv in prof["argv_by_profile"].values():
        assert argv[argv.index("--timeout") + 1] == "{timeout_seconds}"


@pytest.mark.parametrize("timeout", [0, 119, 86401])
def test_a_profile_timeout_too_short_for_a_margin_is_refused(crawl, capsys, timeout):
    assert crawl({}, timeout=timeout) == 2


def test_consecutive_timeouts_stop_the_crawl_and_each_timed_out_page_is_recorded_as_truncated(crawl, capsys, monkeypatch):
    monkeypatch.setattr(crawl.mod, "MAX_TIMEOUTS", 3)
    assert crawl(drip(20), max_pages=30) == 0
    recs = out_records(capsys)
    timed_out = [r for r in recs if r["kind"] == "page" and r["path"].startswith("/drip")]
    assert len(timed_out) == 3 and all(r["truncated"] is True and r["status"] == 200 for r in timed_out)
    assert World.paused == 1 and recs[-1]["kind"] == "summary"
    assert parse.scrapling_crawl_v1(("\n".join(json.dumps(r) for r in recs) + "\n").encode())


def test_a_page_that_answers_resets_the_count_of_timeouts(crawl, capsys, monkeypatch):
    monkeypatch.setattr(crawl.mod, "MAX_TIMEOUTS", 2)
    site = drip(0)
    links = []
    for i in range(4):
        links += [f"/slow{i}", f"/fast{i}"]
        site[ORIGIN + f"/slow{i}"] = {"body": b"x", "timeout": True}
        site[ORIGIN + f"/fast{i}"] = {"title": "fast"}
    site[ORIGIN + "/"]["links"] = links
    assert crawl(site) == 0
    assert World.paused == 0 and all(ORIGIN + f"/fast{i}" in World.fetched for i in range(4))


def test_a_crawl_that_stops_early_says_why_in_its_summary_and_a_whole_one_says_nothing(crawl, capsys, monkeypatch):
    # All three stops ended with the summary and the exit code of a whole crawl, so nobody could tell the two apart.
    counts = []

    def said(site, **kw):
        assert crawl(site, max_pages=60, **kw) == 0
        out = capsys.readouterr().out.encode()
        records, told = parsers.parse_summarized("scrapling_crawl_v1", out)
        assert records == parse.scrapling_crawl_v1(out) and records_of(out.decode())[-1].get("stopped") == told.get("stopped")
        counts.append(len(records))
        return told

    many = {ORIGIN + "/": {"title": "Home", "links": [f"/p{i}" for i in range(30)]}}
    assert said(many) == {} and World.paused == 0
    assert said(drip(20)) == {"stopped": "timeouts"} and World.paused == 1
    with monkeypatch.context() as slow:
        slow.setattr(crawl.mod, "clock", Clock(30))
        assert said(many) == {"stopped": "deadline"}
    monkeypatch.setattr(crawl.mod, "MAX_OUTPUT", 1500)
    World.paused, World.fetched = 0, []
    assert said(many) == {"stopped": "output_cap"}
    # The budget was spent with links still queued: the crawl pauses, and the page it could not write is its last request.
    assert World.paused == 1 and len(World.fetched) == counts[-1] + 1 < 34


def test_one_page_cannot_spend_the_output_budget(crawl, capsys):
    # Escaped, one character past the Basic Multilingual Plane is 12 bytes, so 64 forms of 64 long names passed the
    # 8 MiB budget by themselves: the page was lost and the crawl ended there.
    names = [chr(0x10000 + i) * 256 for i in range(64)]
    site = {ORIGIN + "/": {"title": "Home", "forms": [{"action": f"/f{i}", "inputs": names} for i in range(64)], "links": ["/next"]}, ORIGIN + "/next": {"title": "Next"}}
    assert crawl(site) == 0
    out = capsys.readouterr().out
    pages = {r["path"]: r for r in records_of(out) if r["kind"] == "page"}
    assert pages["/"]["title"] == "Home" and pages["/next"]["title"] == "Next"
    # What was cut is the end of the form list, and the page says that it is not whole.
    kept = [f["action"] for f in pages["/"]["forms"]]
    assert kept == [f"/f{i}" for i in range(len(kept))] and 0 < len(kept) < 64 and pages["/"]["truncated"] is True and pages["/next"]["truncated"] is False
    assert max(len(line) for line in out.splitlines()) <= crawl.mod.MAX_RECORD < crawl.mod.MAX_OUTPUT / 3
    assert "stopped" not in records_of(out)[-1]
    # The largest page of plain letters is kept whole.
    capsys.readouterr()
    assert crawl({ORIGIN + "/": {"forms": [{"action": "/f", "inputs": ["n" * 256] * 64}] * 64}}) == 0
    [home] = [r for r in out_records(capsys) if r["kind"] == "page" and r["path"] == "/"]
    assert len(home["forms"]) == 64 and home["truncated"] is False


def test_a_long_token_is_never_kept_in_part_in_any_field_of_a_page(crawl, capsys):
    # Cut at 256 characters a JSON Web Token has lost its third part, so the scrub no longer knew it and its first two
    # stayed in the record: a sign-in or reset link holds one in its path.
    token = "eyJ" + "A" * 60 + "." + "eyJ" + "B" * 300 + "." + "C" * 43
    reset = "/reset/" + token
    site = {ORIGIN + "/": {"status": 302, "headers": {"Content-Type": "text/html", "Location": reset, "Server": f"s {token}"}, "title": f"Hello {token} there",
                           "forms": [{"action": reset, "inputs": [token]}], "scripts": [f"/s/{token}.js"], "links": ["/plain"]},
            ORIGIN + "/plain": {"title": "eyebrow " * 60}}
    assert crawl(site) == 0
    out = capsys.readouterr().out
    assert "AAAAAAAA" not in out and "BBBBBBBB" not in out
    # The page itself was asked for whole, and what stood before the token is kept.
    assert ORIGIN + reset in World.fetched
    pages = {r["path"]: r for r in records_of(out) if r["kind"] == "page"}
    assert "/reset/" in pages and pages["/"]["location"] == "/reset/" and pages["/"]["title"] == "Hello " and pages["/"]["scripts"][0] == "/s/"
    assert pages["/plain"]["title"] == ("eyebrow " * 60)[:256]
    assert len(parse.parse("scrapling_crawl_v1", out.encode())) == len(pages)


def test_the_crawler_cuts_a_token_as_the_parser_does(crawler):
    # The image holds no copy of parse.py, so the crawler has the shapes and the cut once more, held equal here.
    bounded = {form: pattern for form, pattern in parse.SCRUBBED.items() if form != "private_key"}
    assert {form: (shape.pattern, starts and starts.pattern) for form, (shape, starts) in crawler.TOKENS.items()} == {
        form: (pattern.pattern, parse.SCRUBBED_STARTS[form].pattern if form in parse.SCRUBBED_STARTS else None) for form, pattern in bounded.items()}
    for token in ("eyJ" + "a" * 40 + ".eyJ" + "b" * 90 + "." + "c" * 43, "AKIA" + "Q" * 16, "gh" + "p_" + "d" * 36, "github" + "_pat_" + "e" * 60,
                  "gh" + "s_1234567_ey" + "f" * 34 + ".ey" + "g" * 90 + "." + "h" * 43, "xox" + "b-" + "1" * 30):
        for before in range(120, 260):
            for edge in ("/", "%20"):
                text = "w" * before + edge + token + "/ey-" + "z" * 300
                assert crawler.cut(text, 256) == parse.cut(text, 256)
    for before in range(180, 260):
        text = "w" * before + "/" + ".".join("ey" + c * 20 for c in "abcdef")
        assert crawler.cut(text, 256) == parse.cut(text, 256)


def test_a_run_of_429_answers_still_stops_at_the_deadline_and_prints_its_summary(crawl, capsys, monkeypatch):
    # A 429 or 503 that arrives in full reaches neither parse nor on_error, which read the deadline. A site that
    # trips its rate limiter and answers 429 from then on ran the crawl into Knight's timeout, which kills the
    # container and loses every page and the summary.
    monkeypatch.setattr(crawl.mod, "clock", Clock(30))
    site = {ORIGIN + "/": {"title": "Home", "links": [f"/busy{i}" for i in range(60)]}}
    site.update({ORIGIN + f"/busy{i}": {"status": 429} for i in range(60)})
    assert crawl(site, max_pages=70) == 0
    captured = capsys.readouterr()
    recs = records_of(captured.out)
    assert recs[-1]["kind"] == "summary" and recs[-1]["pages"] == len(recs) - 1
    assert "stopping: deadline reached" in captured.err
    # The deadline is the 29th read of the clock: one sets it, each seed reads it twice (is_blocked and parse) and
    # each 429 once, so the crawl pauses after the 4 seeds and 20 of the 60 pages.
    assert World.paused == 1 and len(World.fetched) == 24
    assert parse.scrapling_crawl_v1(("\n".join(json.dumps(r) for r in recs) + "\n").encode())


def test_a_page_that_parses_records_its_forms_and_scripts_and_the_script_is_fetched(crawl, capsys):
    # Every field read from a body sits in one try, and its except records the page as one with no body, so a slip
    # in the crawler's own reading would pass as an empty page. A form with no action and no method sends a GET to
    # the page itself, and an input without a name sends nothing.
    site = {ORIGIN + "/": {"title": "Home", "forms": [{"inputs": ["user", ""]}], "scripts": ["/app.js"]}}
    assert crawl(site) == 0
    pages = {r["path"]: r for r in out_records(capsys) if r["kind"] == "page"}
    assert pages["/"]["title"] == "Home" and pages["/"]["forms"] == [{"action": "", "method": "get", "inputs": ["user"]}]
    assert pages["/"]["scripts"] == ["/app.js"] and ORIGIN + "/app.js" in World.fetched


# --- a body the parser cannot read: the page is still recorded, and the summary still counts it ------------


@pytest.mark.parametrize(
    "path, spec, truncated",
    [
        ("/broken", {"title": "Broken", "forms": [{"action": "/f"}], "scripts": ["/never.js"], "links": ["/never"], "unparsable": "constructor"}, False),
        ("/broken", {"title": "Broken", "forms": [{"action": "/f"}], "scripts": ["/never.js"], "links": ["/never"], "unparsable": "css"}, False),
        # A redirect whose body fails at the script query, after its title and forms were read.
        ("/broken", {"status": 302, "headers": {"Content-Type": "text/html", "Location": "/landing"}, "title": "Broken", "forms": [{"action": "/f"}], "scripts": ["/never.js"], "links": ["/never"], "unparsable": "scripts"}, False),
        ("/sitemap.xml", {"headers": {"Content-Type": "application/xml"}, "locs": ["/never"], "unparsable": "css"}, False),
        ("/sitemap.xml", {"headers": {"Content-Type": "application/xml"}, "locs": ["/never"], "unparsable": "constructor"}, False),
        # Cut short at the request timeout: on_error records it, and a raise there would end the whole crawl.
        ("/broken", {"title": "Broken", "links": ["/never"], "body": b"<html>", "timeout": True, "unparsable": "css"}, True),
    ],
    ids=["constructor", "none-root", "later-query", "sitemap", "sitemap-constructor", "truncated"],
)
def test_a_page_whose_body_cannot_be_parsed_is_still_recorded_and_the_summary_counts_it(crawl, capsys, path, spec, truncated):
    # Scrapling sends a callback's exception to on_error, which records only a page cut short, so a page the
    # crawler counted and then failed to parse would leave the summary counting one page more than it printed.
    site = {ORIGIN + "/": {"title": "Home", "links": [path, "/after"]}, ORIGIN + path: spec, ORIGIN + "/after": {"title": "After"}}
    assert crawl(site) == 0
    out = capsys.readouterr().out
    parsed = parse.parse("scrapling_crawl_v1", out.encode())
    recs = records_of(out)
    records = [r for r in recs if r["kind"] == "page"]
    assert recs[-1]["kind"] == "summary" and recs[-1]["pages"] == len(records) == len(parsed)
    pages = {r["path"]: r for r in records}
    # Recorded as a page that is not HTML: its status and headers, and nothing read from the body.
    content_type = spec.get("headers", {}).get("Content-Type", "text/html")
    broken = pages[path]
    assert broken["status"] == spec.get("status", 200) and broken["content_type"] == content_type and broken["truncated"] is truncated
    assert broken["title"] == "" and broken["forms"] == [] and broken["scripts"] == []
    # No link from the body is followed, and the crawl goes on.
    assert not any(u.startswith(ORIGIN + "/never") for u in World.fetched)
    assert ORIGIN + "/after" in World.fetched and pages["/after"]["title"] == "After"
    # A Location comes from the headers, not the body, so it is still followed.
    location = spec.get("headers", {}).get("Location")
    assert location is None or ORIGIN + location in World.fetched


# --- a charset lxml does not know: Scrapling's own Response raised before the crawler saw the page ----------------


@pytest.mark.parametrize(
    "path, content_type, spec, followed",
    [
        ("/latin", "text/html; charset=latin-1", {"title": "Latin", "links": ["/deeper"]}, "/deeper"),
        ("/latin", "text/html; charset=utf8mb4", {"title": "Latin", "links": ["/deeper"]}, "/deeper"),
        ("/robots.txt", "text/plain; charset=Latin-1", {"body": b"Disallow: /deeper\n"}, "/deeper"),
        # curl_cffi 0.17.1 reads a quoted charset, and the parameter's name in any letter case, where 0.16.3 read neither.
        ("/latin", 'text/html; Charset="latin-1"', {"title": "Latin", "links": ["/deeper"]}, "/deeper"),
    ],
    ids=["latin-1", "utf8mb4", "robots", "quoted"],
)
def test_a_page_whose_charset_lxml_does_not_know_is_still_recorded(crawl, capsys, path, content_type, spec, followed):
    # curl_cffi reports the charset of Content-Type as it is written, and Scrapling builds its own Response, a
    # Selector, with it before any callback runs. lxml knows latin1 but refuses latin-1 before it reads a byte, so
    # the page and every link behind it were lost, while its whole body sat in the request's Body.
    site = {ORIGIN + "/": {"title": "Home", "links": [path, "/after"]}, ORIGIN + path: {**spec, "headers": {"Content-Type": content_type, "Server": "nginx"}}, ORIGIN + "/after": {"title": "After"}}
    assert crawl(site) == 0
    out = capsys.readouterr().out
    parsed = parse.parse("scrapling_crawl_v1", out.encode())
    recs = records_of(out)
    pages = {r["path"]: r for r in recs if r["kind"] == "page"}
    assert recs[-1]["kind"] == "summary" and recs[-1]["pages"] == len(pages) == len(parsed)
    page = pages[path]
    assert page["status"] == 200 and page["content_type"] == content_type and page["server"] == "nginx" and page["truncated"] is False
    # The page reached the callback, so the crawler read its body and followed what it lists.
    assert ORIGIN + followed in World.fetched and ORIGIN + "/after" in World.fetched


# --- a path curl percent-encodes: every record holds the path curl sent, so the output still parses -------------


@pytest.mark.parametrize(
    "path, sent",
    [("/a b", "/a%20b"), ("/über", "/%C3%BCber"), ("/\u200b/x", "/%E2%80%8B/x"), ("/%7Euser/big", "/~user/big"), ("/a%20b%zz", "/a%2520b%25zz")],
    ids=["space", "non-ascii", "zero-width", "unreserved-escape", "non-hex-escape"],
)
@pytest.mark.parametrize("via", ["link", "robots"])
def test_a_page_cut_short_at_a_path_curl_encodes_is_recorded_as_curl_sent_it(crawl, capsys, path, sent, via):
    # curl_cffi percent-encodes a URL before it sends it, and a page that answers in full is recorded from the URL
    # curl reports. A page cut short is recorded from on_error, which has only the URL the crawler queued: its raw
    # path failed the parser's printable path rule (and a zero-width space was stripped, leaving //x), so the
    # whole output was refused.
    site = {ORIGIN + path: {"body": b"x" * 20, "timeout": True}, ORIGIN + "/after": {"title": "After"}}
    if via == "robots":
        site[ORIGIN + "/robots.txt"] = {"headers": {"Content-Type": "text/plain"}, "body": f"Disallow: {path}\nAllow: /after\n".encode()}
    else:
        site[ORIGIN + "/"] = {"title": "Home", "links": [path, "/after"]}
    assert crawl(site) == 0
    out = capsys.readouterr().out
    parsed = parse.parse("scrapling_crawl_v1", out.encode())
    recs = records_of(out)
    pages = [r for r in recs if r["kind"] == "page"]
    assert recs[-1]["kind"] == "summary" and recs[-1]["pages"] == len(pages) == len(parsed)
    cut = next(r for r in pages if r["path"] == sent)
    assert cut["truncated"] is True and cut["status"] == 200
    assert World.fetched.count(ORIGIN + path) == 1 and ORIGIN + "/after" in World.fetched


def test_a_link_written_raw_and_percent_encoded_takes_one_request_of_the_budget(crawl, capsys):
    # Both forms are one URL on the wire. Scrapling's scheduler drops the second as a duplicate, but every URL the
    # crawler queues takes one of max_pages, so a duplicate spelling took the place of the next link: here /c.
    links = ["/a b", "/a%20b", "/über", "/%C3%BCber", "/c"]
    site = {ORIGIN + "/": {"title": "Home", "links": links}, ORIGIN + "/a b": {"title": "A"}, ORIGIN + "/über": {"title": "U"}, ORIGIN + "/c": {"title": "C"}}
    assert crawl(site, max_pages=7) == 0
    assert World.fetched[4:] == [ORIGIN + "/a b", ORIGIN + "/über", ORIGIN + "/c"]
    pages = {r["path"]: r for r in out_records(capsys) if r["kind"] == "page"}
    assert pages["/a%20b"]["title"] == "A" and pages["/%C3%BCber"]["title"] == "U" and pages["/c"]["title"] == "C"


def test_a_link_with_an_escape_that_is_not_hex_and_its_encoded_form_are_fetched_once(crawl, capsys):
    # curl_cffi sends both as /x%25zz. Scrapling's scheduler drops the second (0.5.1's took them for two URLs),
    # but only after the crawler queued it at the cost of one of max_pages, so the crawler has to see one itself.
    site = {ORIGIN + "/": {"title": "Home", "links": ["/x%zz", "/x%25zz", "/c"]}, ORIGIN + "/x%zz": {"title": "X"}, ORIGIN + "/c": {"title": "C"}}
    assert crawl(site, max_pages=6) == 0
    assert World.fetched[4:] == [ORIGIN + "/x%zz", ORIGIN + "/c"]
    pages = {r["path"]: r for r in out_records(capsys) if r["kind"] == "page"}
    assert pages["/x%25zz"]["title"] == "X" and pages["/c"]["title"] == "C"


# --- a crawl whose seeds got no HTTP status reached nothing: it exits 4, and the summary says so ------------------

SEED_URLS = [ORIGIN + s for s in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/")]
# What curl gives when no status line arrives: a refused connection (7), a reset (56) or a timeout before any answer
# (28), with a response whose status is 0, or none at all, and a status curl read that is no HTTP status.
NO_ANSWERS = {
    "refused": {"no_answer": 7},
    "reset-no-response": {"no_answer": 56, "no_response": True},
    "timeout": {"no_answer": 28},
    "status-600": {"no_answer": 56, "status": 600},
}


def silent(**answers):
    """A site whose four seeds get no status, past the ones `answers` names by path."""
    site = {url: dict(NO_ANSWERS["refused"]) for url in SEED_URLS}
    site.update({ORIGIN + path: spec for path, spec in answers.items()})
    return site


def summary(recs):
    assert recs[-1]["kind"] == "summary"
    return recs[-1]


@pytest.mark.parametrize("how", list(NO_ANSWERS), ids=list(NO_ANSWERS))
def test_a_crawl_whose_seeds_get_no_status_exits_4_and_says_it_reached_nothing(crawl, capsys, how):
    # A closed port or a host that never answers printed a summary of 0 pages and exited 0, which Knight
    # recorded as a call done with nothing found. No seed got a status, so the crawl reached nothing.
    site = {url: dict(NO_ANSWERS[how]) for url in SEED_URLS}
    assert crawl(site) == 4
    recs = out_records(capsys)
    assert recs == [{"kind": "summary", "pages": 0, "origin_port": 3000, "scheme": "http", "reached": False}]
    # No request is added: the seeds alone were sent, every one of them, since the timeouts stop never skips a seed.
    assert World.fetched == SEED_URLS


def test_only_the_seeds_max_pages_keeps_count_toward_reaching_the_target(crawl, capsys):
    # With a budget of two requests the seeds are robots.txt and sitemap.xml; the home page is never asked.
    assert crawl(silent(**{"/": {"title": "Home"}}), max_pages=2) == 4
    assert World.fetched == SEED_URLS[:2]
    assert summary(out_records(capsys))["reached"] is False


PUSHED_BACK = (429, 502, 503, 504)


@pytest.mark.parametrize("status", PUSHED_BACK)
def test_a_crawl_whose_every_seed_was_pushed_back_exits_4_so_the_origin_is_not_closed_for_good(crawl, capsys, status):
    # Each such seed counted as reached, so the crawl ended done with nothing seen, and the plan never crawled that
    # origin again: a target that answers 429 to everything closed its own web app to every later rule.
    answer = {"status": status, "headers": {"Content-Type": "text/plain"}, "body": b"slow down"}
    cut = {**answer, "timeout": True}
    for site in ({url: answer for url in SEED_URLS}, silent(**{"/": answer}), silent(**{"/": cut})):
        World.fetched = []
        assert crawl(site) == 4
        shown = capsys.readouterr()
        assert summary([json.loads(line) for line in shown.out.splitlines()])["reached"] is False and World.fetched == SEED_URLS
        assert "the home page got no HTTP status other than 429, 502, 503 or 504, and no page beside the seeds was read: the target was not reached" in shown.err
    # The home page's own answer, a 404 included, and the crawl counts as before.
    assert crawl({**{url: answer for url in SEED_URLS}, ORIGIN + "/": {"status": 404}}) == 0
    assert summary(out_records(capsys))["reached"] is True


@pytest.mark.parametrize("status", PUSHED_BACK)
def test_a_404_for_robots_does_not_make_a_pushed_back_home_page_a_crawl_that_is_done(crawl, capsys, status):
    # One 404 for a discovery file was enough to end the crawl done with that page alone, so a target could still
    # close its own origin to the plan.
    answer = {"status": status, "headers": {"Content-Type": "text/plain"}, "body": b"slow down"}
    site = {**{url: answer for url in SEED_URLS}, ORIGIN + "/robots.txt": {"status": 404}}
    assert crawl(site) == 4
    assert summary(out_records(capsys))["reached"] is False and World.fetched == SEED_URLS
    # A site whose limiter bites the home page keeps the pages its discovery files led to.
    site[ORIGIN + "/robots.txt"] = {"headers": {"Content-Type": "text/plain"}, "body": b"Allow: /shop"}
    site[ORIGIN + "/shop"] = {"title": "Shop"}
    assert crawl(site) == 0
    recs = out_records(capsys)
    assert summary(recs)["reached"] is True and "/shop" in [r["path"] for r in recs if r["kind"] == "page"]


@pytest.mark.parametrize("status", [401, 403, 404, 500])
@pytest.mark.parametrize("seed", ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/"])
def test_one_seed_answering_with_any_status_reaches_the_target(crawl, capsys, seed, status):
    # Any status line but the four of PUSHED_BACK counts, an error included: the target answered.
    assert crawl(silent(**{seed: {"status": status, "headers": {"Content-Type": "text/plain"}, "body": b"no"}})) == 0
    out = capsys.readouterr().out
    recs = records_of(out)
    pages = [r for r in recs if r["kind"] == "page"]
    assert [p["path"] for p in pages] == [seed]
    assert summary(recs) == {"kind": "summary", "pages": len(pages), "origin_port": 3000, "scheme": "http", "reached": True}
    assert World.fetched == SEED_URLS
    assert len(parse.parse("scrapling_crawl_v1", out.encode())) == len(pages)


def test_a_one_page_site_with_no_links_is_reached(crawl, capsys):
    assert crawl(silent(**{"/": {"title": "Only"}})) == 0
    recs = out_records(capsys)
    assert [(r["path"], r["status"], r["title"]) for r in recs if r["kind"] == "page"] == [("/", 200, "Only")]
    assert summary(recs) == {"kind": "summary", "pages": 1, "origin_port": 3000, "scheme": "http", "reached": True}
    assert World.fetched == SEED_URLS


@pytest.mark.parametrize("cut, recorded", [("timeout", True), ("cap", True), ("reset", False)])
def test_a_seed_cut_short_with_a_status_reaches_the_target(crawl, capsys, monkeypatch, cut, recorded):
    # The status line arrived and the answer then stopped: at curl's request timeout, at the body cap, or on a reset.
    monkeypatch.setattr(crawl.mod, "MAX_BODY", 100)
    spec = {"timeout": {"body": b"x" * 20, "timeout": True}, "cap": {"body": b"x" * 500}, "reset": {"error": True, "status": 404}}[cut]
    assert crawl(silent(**{"/sitemap.xml": spec})) == 0
    recs = out_records(capsys)
    pages = [r for r in recs if r["kind"] == "page"]
    assert [(p["path"], p["truncated"]) for p in pages] == ([("/sitemap.xml", True)] if recorded else [])
    assert summary(recs)["reached"] is True and summary(recs)["pages"] == len(pages)


# --- the timeouts stop never skips a seed; the discovery files still go first (T5) -------------------------------


def test_a_site_that_stalls_on_its_discovery_files_is_still_asked_for_its_home_page(crawl, capsys):
    # Three timeouts in a row on robots.txt, sitemap.xml and security.txt stopped the crawl before it asked for /,
    # so a site whose home page answers exited 4. The stop now waits until every seed has been sent.
    assert crawl(silent(**{"/robots.txt": NO_ANSWERS["timeout"], "/sitemap.xml": NO_ANSWERS["timeout"],
                           "/.well-known/security.txt": NO_ANSWERS["timeout"], "/": {"title": "Home"}})) == 0
    assert World.fetched == SEED_URLS
    recs = out_records(capsys)
    assert [(r["path"], r["status"]) for r in recs if r["kind"] == "page"] == [("/", 200)]
    assert summary(recs)["reached"] is True


def test_the_discovery_files_go_first_so_robots_names_a_page_the_home_page_links_would_crowd_out(crawl, capsys):
    # docs/lessons.md T5: the home page's links filled the request budget before robots.txt could name Juice Shop's
    # /ftp. With the discovery files first, what robots.txt names is queued before the home page's links.
    site = {ORIGIN + "/": {"links": [f"/p{i}" for i in range(80)]},
            ORIGIN + "/robots.txt": {"headers": {"Content-Type": "text/plain"}, "body": b"Disallow: /ftp\n"}}
    crawl(site, max_pages=50)
    assert World.fetched[:4] == SEED_URLS and len(World.fetched) == 50
    assert ORIGIN + "/ftp" in World.fetched


def test_a_seed_answered_with_a_429_counts_as_sent_for_the_timeouts_stop(crawl, capsys, monkeypatch):
    # A 429 or 503 reaches no callback, so is_blocked marks the seed as sent: three timeouts after it still stop.
    monkeypatch.setattr(crawl.mod, "MAX_TIMEOUTS", 3)
    site = drip(10)
    site.update({ORIGIN + p: {"status": 429, "headers": {"Content-Type": "text/plain"}, "body": b"slow down"}
                 for p in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt")})
    assert crawl(site, max_pages=30) == 0
    assert World.paused == 1 and [u for u in World.fetched if "/drip" in u] == [ORIGIN + f"/drip{i}" for i in range(3)]


def test_the_deadline_still_stops_the_crawl_before_every_seed_is_sent_and_says_so(crawl, capsys, monkeypatch):
    # Each read of the clock moves it 300 seconds: the deadline (840 seconds) passes as the third seed times out.
    monkeypatch.setattr(crawl.mod, "clock", Clock(300))
    site = silent(**{"/robots.txt": NO_ANSWERS["timeout"], "/sitemap.xml": NO_ANSWERS["timeout"],
                     "/.well-known/security.txt": NO_ANSWERS["timeout"], "/": {"title": "Home"}})
    assert crawl(site) == 4
    assert World.fetched == SEED_URLS[:3] and World.paused == 1
    assert "stopping: deadline reached" in capsys.readouterr().err


def test_a_seed_that_ends_in_an_error_counts_as_sent_so_the_timeouts_stop_still_fires(crawl, capsys):
    # A planted fault: on_error not marking its seed as sent left the timeouts stop off for the whole crawl
    # once one discovery file failed. Here the three discovery files are refused, the home page answers, and every link
    # it names stalls: the stop fires after three of them.
    site = silent(**{"/": {"links": [f"/p{i}" for i in range(40)]}})
    site.update({ORIGIN + f"/p{i}": NO_ANSWERS["timeout"] for i in range(40)})
    assert crawl(site, max_pages=50) == 0
    assert World.paused == 1 and [u for u in World.fetched if "/p" in u] == [ORIGIN + f"/p{i}" for i in range(3)]


# --- Scrapling 0.5.4: what the move keeps -------------------------------------------------------


def test_the_image_keeps_private_addresses_reachable_by_name():
    # Scrapling 0.5.4 refuses every private address when SCRAPLING_INTERNAL_REQUESTS is 0. Its default is 1 today; an
    # approved internal target must not hang on a default, so the image sets it.
    text = (ROOT / "containers/crawler" / "Dockerfile").read_text(encoding="utf-8")
    assert re.findall(r"^ENV .*\bSCRAPLING_INTERNAL_REQUESTS=(\S+)", text, re.M) == ["1"]
    assert text.count("SCRAPLING_INTERNAL_REQUESTS=") == 2, "one line of the comment and the ENV line, and nothing later resets it"


def test_the_crawler_lock_holds_no_orjson():
    # orjson 3.13.0 has a Critical flaw with no fixed release on 2026-12-22 (CVE-2026-120506). Scrapling 0.5.4
    # does not need it, and 0.5.1 did.
    pins = (ROOT / "containers/crawler" / "requirements.txt").read_text(encoding="utf-8")
    names = re.findall(r"^([a-z0-9._-]+)(?:\[[a-z,]+\])?==", pins, re.M)
    assert "scrapling" in names and "orjson" not in names


# The crawler imports browserforge and patchright through Scrapling at every crawl, and calls neither.
# The classes that would use them, Scrapling's stealth browser sessions and its browser fetchers, are never named in
# containers/crawler/, a session is only ever Scrapling's HTTP fetcher with no impersonation and no disguised headers, and no
# file of containers/crawler/ imports either package itself. A pin: it held before the row was told true.
STEALTH_NAMES = frozenset({"StealthyFetcher", "StealthySession", "AsyncStealthySession", "DynamicFetcher",
                           "DynamicSession", "AsyncDynamicSession", "HeaderGenerator", "FingerprintGenerator"})


def test_no_stealth_class_is_ever_made_in_the_crawler_and_its_one_session_says_who_it_is():
    import ast

    for path in sorted((ROOT / "containers/crawler").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        names |= {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        names |= {alias.asname or alias.name for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                  for alias in node.names}
        assert not names & STEALTH_NAMES, (path, names & STEALTH_NAMES)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                modules = [node.module or ""] if isinstance(node, ast.ImportFrom) else [a.name for a in node.names]
                assert not any(m.split(".")[0] in ("browserforge", "patchright", "playwright") for m in modules), path
                assert not any(m.startswith("scrapling.engines") for m in modules), path
    tree = ast.parse((ROOT / "containers/crawler" / "crawl.py").read_text(encoding="utf-8"))
    sessions = [node for node in ast.walk(tree) if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id == "FetcherSession"]
    assert len(sessions) == 1
    [session] = sessions
    keywords = {k.arg: k.value for k in session.keywords}
    assert isinstance(keywords["impersonate"], ast.Constant) and keywords["impersonate"].value is None
    assert isinstance(keywords["stealthy_headers"], ast.Constant) and keywords["stealthy_headers"].value is False


# The orjson alert (CVE-2026-120506, no fixed orjson release): Scrapling 0.5.1 passed each request's fingerprint to
# orjson.dumps, and a target's link URL is in it. The two dumps flaws need nested arrays or strings followed by numbers,
# which the fingerprint holds only with fp_include_kwargs or fp_include_headers on, and development mode writes and reads
# a response cache through orjson.loads. Scrapling 0.5.4 needs no orjson. crawl.py's spider still sets all three to
# False itself, so a later Scrapling default cannot turn one on, and nothing else in crawl.py names them. Red before
# crawl.py set them: it left all three to Scrapling's defaults. The source is read, since the spider class is made
# inside main().
ORJSON_SHAPES = ("fp_include_kwargs", "fp_include_headers", "development_mode")


def test_the_spider_never_turns_on_the_fingerprint_shapes_or_the_cache_that_reach_orjson():
    """The orjson alert (CVE-2026-120506, no fixed release): Scrapling's request fingerprint takes the request's keyword
    arguments and headers, the nested shapes the flaws need, only with fp_include_kwargs or fp_include_headers on, and
    development_mode writes and reads a response cache. crawl.py's one Spider class sets each of the three, once, to
    False in its body, and no other line of crawl.py names one. Read as a syntax tree, since Scrapling is not importable here."""
    import ast

    tree = ast.parse((ROOT / "containers/crawler" / "crawl.py").read_text(encoding="utf-8"))
    spiders = [node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)
               and any(isinstance(base, ast.Name) and base.id == "Spider" for base in node.bases)]
    assert len(spiders) == 1, [spider.name for spider in spiders]
    [spider] = spiders
    held = {}
    for node in spider.body:
        if isinstance(node, ast.Assign):
            held.update({target.id: node.value for target in node.targets if isinstance(target, ast.Name)})
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            held[node.target.id] = node.value
    for name in ORJSON_SHAPES:
        assert name in held, f"crawl.py's spider leaves {name} to Scrapling's default"
        assert isinstance(held[name], ast.Constant) and held[name].value is False, name
    # Each name stands once in crawl.py, as that class line: no attribute, keyword, setattr string or later line sets
    # one again.
    named = [node for node in ast.walk(tree)
             if (isinstance(node, ast.Name) and node.id in ORJSON_SHAPES)
             or (isinstance(node, ast.Attribute) and node.attr in ORJSON_SHAPES)
             or (isinstance(node, ast.keyword) and node.arg in ORJSON_SHAPES)
             or (isinstance(node, ast.Constant) and node.value in ORJSON_SHAPES)]
    assert len(named) == len(ORJSON_SHAPES), [ast.dump(node) for node in named]


# How much of what a crawl asked for got an answer, and what its target refused. Each test failed before.
def count_of(out):
    """What the last line of a crawl's output says of its requests."""
    line = out.splitlines()[-1]
    assert out.endswith(line + "\n") and parse.COUNT_LINE.fullmatch(line.encode()), line
    return json.loads(line)["knight-requests"]


def every(status, paths=("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/"), **more):
    return {ORIGIN + path: {"status": status, **more} for path in paths}


@pytest.mark.parametrize(("site", "said"), [
    ({ORIGIN + "/": {"links": ["/a"]}}, (5, 0)),
    (every(403), (4, 0, {"403": 4}, True)),
    ({**every(503), **every(403, ("/",))}, (4, 3, {"403": 1, "503": 3}, True)),
    ({**every(403), **every(429, ("/robots.txt",)), **every(401, ("/sitemap.xml",))}, (4, 1, {"401": 1, "403": 2, "429": 1}, False)),
    ({**every(403), **every(429, ("/robots.txt",))}, (4, 1, {"403": 3, "429": 1}, True)),
    (every(401), (4, 0, {"401": 4}, False)),
    ({**every(400), **every(403, ("/",))}, (4, 0, {"403": 1}, False)),
    ({**every(403), **every(302, ("/",), headers={"Location": "https://sign-in.example.test/"})}, (4, 0, {"403": 3}, False)),
    ({**every(403), **every(404, ("/robots.txt",))}, (4, 0, {"403": 3}, False)),
    ({ORIGIN + "/": {"links": ["/a", "/b"]}, ORIGIN + "/a": {"status": 401}, ORIGIN + "/b": {"status": 500}}, (6, 0, {"401": 1, "500": 1}, False)),
    ({ORIGIN + "/": {"links": ["/a", "/b"]}, ORIGIN + "/a": {"no_answer": 7}}, (6, 1)),
], ids=["whole", "403-to-all", "503-to-all-but-the-home-page", "each-status-counted", "a-gateways-among-them", "a-sign-in-everywhere",
        "bad-input-and-one-refusal", "a-redirect-is-an-answer", "a-404-is-an-answer", "a-sign-in-and-a-broken-page",
        "one-page-reset"])
def test_a_crawl_says_how_many_pages_answered_and_what_its_target_refused(crawl, capsys, site, said):
    assert crawl(site) == 0
    out = capsys.readouterr().out
    assert {key: value for key, value in count_of(out).items() if key != "alike"} == dict(zip(("asked", "unanswered", "refused", "blocked"), said, strict=False))
    # The parser reads the pages alike with the line and without it.
    assert parse.scrapling_crawl_v1(out.encode()) == parse.scrapling_crawl_v1(parse.split_count(out.encode())[0])


def test_a_page_that_sent_its_headers_and_then_nothing_was_not_read(crawl, capsys, monkeypatch):
    # A page cut at Knight's own cap was read as far as Knight reads any.
    site = {ORIGIN + "/": {"links": ["/slow", "/big"]}, ORIGIN + "/slow": {"body": b"x", "timeout": True}, ORIGIN + "/big": {"body": b"y" * 90000}}
    monkeypatch.setattr(crawl.mod, "MAX_BODY", 40000)
    assert crawl(site) == 0
    assert count_of(capsys.readouterr().out) == {"asked": 6, "unanswered": 1}


@pytest.mark.parametrize("why", ["deadline", "timeouts", "output"])
def test_a_crawl_that_stopped_early_counts_the_pages_it_never_sent(crawl, capsys, monkeypatch, why):
    site = drip(20) if why == "timeouts" else {ORIGIN + "/": {"title": "t" * 100, "links": [f"/p{i}" for i in range(20)]}}
    if why == "deadline":
        monkeypatch.setattr(crawl.mod, "clock", Clock(60))
    if why == "output":
        monkeypatch.setattr(crawl.mod, "MAX_OUTPUT", 1400)
    assert crawl(site, max_pages=30) == 0
    out = capsys.readouterr().out
    pages = [r for r in records_of(out) if r["kind"] == "page" and not r["truncated"]]
    count = count_of(out)
    assert count["asked"] == 24, "the four seeds and the twenty links"
    assert 0 < count["unanswered"] < 24
    # What reads as answered is what the records hold: a page the output had no room for was read by nobody.
    assert count["asked"] - count["unanswered"] == len(pages)


def test_a_crawl_that_met_its_page_budget_is_whole(crawl, capsys):
    # The budget is the call's own input: a page past it was never asked for. A path linked in two spellings is one page.
    assert crawl({ORIGIN + "/": {"links": ["/a", "/%61", *(f"/p{i}" for i in range(30))]}}, max_pages=10) == 0
    assert count_of(capsys.readouterr().out) == {"asked": 10, "unanswered": 0}


@pytest.mark.parametrize("answer", [{"no_answer": 7}, {"status": 503}], ids=["no-answer", "pushed-back"])
def test_a_crawl_that_reached_nothing_writes_no_count(crawl, capsys, answer):
    assert crawl({ORIGIN + path: answer for path in crawl.mod.SEEDS}) == crawl.mod.NOT_REACHED
    assert json.loads(capsys.readouterr().out.splitlines()[-1])["kind"] == "summary"


def test_the_crawler_holds_the_harnesss_sets_of_statuses_and_its_count_line(crawler):
    assert crawler.GATEWAY == parse.GATEWAY and crawler.BLOCKS == parse.BLOCKS
    line = json.dumps({crawler.COUNT_KEY: crawler.requests_pair({"/": 403, "/a": 503}, {"/b"})}, separators=(",", ":")).encode()
    assert parse.COUNT_LINE.fullmatch(line)


# A site, or a filter before it, that answers every address with one page. Each case that names one failed before.
def all_pages(answer, *more):
    """A site whose every address, the four seeds and `more`, gets what `answer` gives for its path."""
    return {ORIGIN + path: answer(path) for path in ("/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/", *more)}


def html_page(text, **spec):
    return {"body": f"<html>{text}</html>".encode(), **spec}


INCIDENT = {"n": 10**17}


def stopped_page(_path):
    INCIDENT["n"] += 7919
    return html_page(f"Request stopped. Your support ID is: {INCIDENT['n']}")


def sign_in(path):
    return html_page("moved", status=302, headers={"Content-Type": "text/html", "Location": f"/login?next={quote(path, safe='')}"})


@pytest.mark.parametrize(("site", "alike"), [
    (all_pages(stopped_page), True),
    (all_pages(lambda path: html_page(f"Cannot GET {path}", status=404)), True),
    (all_pages(lambda path: html_page("moved", status=301, headers={"Content-Type": "text/html", "Location": f"https://app.test{path}"})), True),
    ({**all_pages(sign_in), ORIGIN + "/login?next=%2F": html_page("Sign in", links=["/logo.svg"]), ORIGIN + "/logo.svg": html_page("a drawing")}, True),
    ({**all_pages(lambda path: html_page("one page", links=["/app.js"])), ORIGIN + "/app.js": html_page("a script")}, False),
    ({**all_pages(lambda path: html_page("none", status=404)), ORIGIN + "/": html_page("Home")}, False),
    ({**all_pages(stopped_page), ORIGIN + "/": {"no_answer": 7}}, False),
    ({**all_pages(stopped_page), ORIGIN + "/robots.txt": html_page("x", timeout=True)}, False),
    ({**all_pages(lambda path: html_page("stopped", status=503)), ORIGIN + "/": html_page("stopped", status=404)}, False),
], ids=["a-page-that-names-the-incident", "a-404-that-prints-the-address", "a-site-that-moved", "a-sign-in", "one-page-and-its-script", "a-site-with-a-home-page",
        "a-home-page-reset", "a-page-not-read", "a-gateways-page"])
def test_a_crawl_whose_every_address_got_one_reply_says_so(crawl, capsys, site, alike):
    assert crawl(site, max_pages=8) == 0
    assert ("alike" in count_of(capsys.readouterr().out)) is alike


def test_a_crawl_refused_throughout_is_called_blocked_and_not_alike_too(crawl, capsys):
    assert crawl(all_pages(lambda path: html_page("stopped", status=403))) == 0
    assert count_of(capsys.readouterr().out) == {"asked": 4, "unanswered": 0, "refused": {"403": 4}, "blocked": True}


def test_a_crawl_that_stopped_early_says_nothing_was_alike(crawl, capsys, monkeypatch):
    monkeypatch.setattr(crawl.mod, "clock", Clock(100))
    assert crawl(all_pages(stopped_page), timeout=600) == 0
    assert "alike" not in count_of(capsys.readouterr().out)


def test_the_three_wrappers_know_a_reply_by_one_text(crawler):
    import inspect

    from test_zap import load_active, load_wrapper

    active, baseline = load_active(), load_wrapper()
    for w in (active, baseline):
        assert inspect.getsource(w.forms) == inspect.getsource(crawler.forms) and (w.VARIES.pattern, w.MAX_FORM) == (crawler.VARIES.pattern, crawler.MAX_FORM)
    assert inspect.getsource(baseline.all_alike) == inspect.getsource(crawler.all_alike) and baseline.DISCOVERY < crawler.DISCOVERY == set(crawler.SEEDS)
    # A short word and a long one: what a page prints of its question is no difference, and what it says beside it is.
    for word in ("/a b", "/%C3%BC"):
        assert crawler.forms(200, "", f"no {word}!", [word], "/") & crawler.forms(200, "", "no /!", ["/"], "/")
    assert not crawler.forms(200, "", "yes", ["/a"], "/") & crawler.forms(200, "", "no", ["/a"], "/")
    assert not crawler.forms(200, "", "no", ["/a"], "/") & crawler.forms(404, "", "no", ["/a"], "/")


STRANGER = re.compile(re.escape(ORIGIN) + "/knight-[0-9a-f]{12}")


@pytest.mark.parametrize(("other", "word"), [
    (html_page("Request stopped. Your support ID is: 123456789012"), "anywhere"),
    (html_page("no such page", status=404), "pages"),
    ({"no_answer": 7}, "pages"),
    (html_page("Request stopped.", timeout=True), "pages"),
    (html_page("busy", status=503), "pages"),
], ids=["the-same-page", "another-page", "a-reset", "a-page-not-read", "a-gateways"])
def test_a_crawl_answered_alike_asks_for_one_address_nobody_has(crawl, capsys, other, word):
    # Failed before: no such request was sent.
    assert crawl({**all_pages(stopped_page), "*": other}) == 0
    out = capsys.readouterr().out
    assert len(World.fetched) == 5 and STRANGER.fullmatch(World.fetched[-1])
    assert count_of(out) == {"asked": 4, "unanswered": 0, "alike": word}
    # The client finds it by its name; it is no page of the site, and the summary, which is evidence, says which it was.
    records = records_of(out)
    assert [r["path"] for r in records if r["kind"] == "page"] == ["/robots.txt", "/sitemap.xml", "/.well-known/security.txt", "/"]
    assert ORIGIN + records[-1]["stranger"] == World.fetched[-1] and records[-1]["pages"] == 4
    assert [p["path"] for p in parse.scrapling_crawl_v1(out.encode())][-1] == "/"


@pytest.mark.parametrize("site", [
    {ORIGIN + "/": html_page("Home", links=["/a"])}, {**all_pages(lambda path: html_page("stopped", status=503)), ORIGIN + "/": html_page("stopped", status=404)},
    {**all_pages(stopped_page), ORIGIN + "/robots.txt": {"no_answer": 7}},
], ids=["a-site-with-pages", "a-gateways-page", "a-page-that-got-no-answer"])
def test_a_crawl_not_answered_alike_asks_for_no_such_address(crawl, capsys, site):
    # New: the one request stands behind the finding of the test above.
    assert crawl(site) == 0
    assert not any("/knight-" in url for url in World.fetched) and "stranger" not in records_of(capsys.readouterr().out)[-1]


def test_the_address_nobody_has_counts_against_the_page_budget(crawl, capsys):
    # New: no stated bound moves. Four seeds use a budget of four up, and a fifth request fits one of five.
    for budget, sent in ((4, 4), (5, 5)):
        World.fetched.clear()
        assert crawl({**all_pages(stopped_page), "*": html_page("x")}, max_pages=budget) == 0
        assert len(World.fetched) == sent
    capsys.readouterr()


def test_the_address_nobody_has_is_another_each_time(crawl, capsys):
    asked = set()
    for _ in range(2):
        World.fetched.clear()
        assert crawl({**all_pages(stopped_page), "*": html_page("x")}) == 0
        asked.add(World.fetched[-1])
    assert len(asked) == 2
    capsys.readouterr()


def test_the_pages_say_that_a_crawl_may_ask_for_one_address_nobody_has():
    # Where a person reads what a crawl sends. Failed before.
    for name in ("docs/tools/web.md", "docs/scope.md", "profiles/web/scrapling.fetch.yaml"):
        text = " ".join((ROOT / name).read_text(encoding="utf-8").replace("\n#", " ").split())
        assert "`/knight-` and twelve random hex characters" in text, name
