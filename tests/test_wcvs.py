"""Knight's Web Cache Vulnerability Scanner wrapper (containers/wcvs/cache.py), run in this process with this interpreter.

The wrapper is the image's entrypoint. It checks each flag Knight's profile hands it, proves the
cache keys the knightcb query parameter before any probe, starts its own proxy on the
loopback address, which forwards only requests it parsed and wrote out again (condition 2), runs WCVS through that
proxy, and takes its exit code and the tested claim from the finished report and the proxy's counts, never from WCVS's
own exit status (condition 3). No test here needs Docker or WCVS itself: a small local server stands in for the
target, and a stand-in script for WCVS. Each test below failed before the fix: containers/wcvs/ had no cache.py (condition 4).
"""

from __future__ import annotations

import gzip
import json
import re
import shutil
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml

import imagescript
from tlsstandin import Authority, PlainHTTP, TLSStandIn

from knight import parse

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "containers/wcvs" / "cache.py"
PROFILE = ROOT / "profiles" / "web" / "web-cache-vulnerability-scanner.scan.yaml"
TARGET = "edge.lab.test"
WELL_FORMED = re.compile(r"cb[0-9]{12}")
# Every WCVS flag the brief keeps out of any call: force, a header, cookie, parameter or body of the caller's, the
# crawler's domains and exclusions, either wordlist file, a POST of the caller's, a custom cache header, the log and
# completed files, a skip list (the only list is -ot's), and the crawler's limits.
NEVER = {"f", "force", "sh", "setheaders", "sc", "setcookies", "sp", "setparameters", "sb", "setbody", "red", "recdomains",
         "rex", "recexclude", "hw", "headerwordlist", "pw", "parameterwordlist", "post", "ch", "cacheheader", "gl",
         "generatelog", "gc", "generatecompleted", "st", "skiptest", "rin", "recinclude", "rl", "reclimit", "ps",
         "parameterseparator", "ct", "contenttype", "http", "usehttp"}


@pytest.fixture
def cache(tmp_path, monkeypatch):
    mod = imagescript.load(SCRIPT, "deception", "tlspipe", "visitor")
    monkeypatch.setattr(mod, "OUT", str(tmp_path / "out"))
    monkeypatch.setattr(mod, "KEY_GAP", 0)
    return mod


def flags(**over: str) -> list[str]:
    given = {"address": "10.89.0.23", "target": TARGET, "port": "8080", "scheme": "http", "rate": "10", "timeout": "10",
             **over}
    return [part for key, value in given.items() for part in (f"--{key}", value)]


def _names(argv: list[str]) -> set[str]:
    return {arg.lstrip("-") for arg in argv if arg.startswith("-")}


# --- a stand-in target -------------------------------------------------------------------------------------------------


def reply(cache_header: bytes | None = b"X-Cache: MISS", body: bytes = b"ok", extra: bytes = b"", status: bytes = b"200 OK") -> bytes:
    head = b"HTTP/1.1 " + status + b"\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: keep-alive\r\n"
    return head + (cache_header + b"\r\n" if cache_header else b"") + extra + b"\r\n" + body


class Upstream:
    """A target on the loopback address: it reads one request a connection, keeps its bytes, answers and closes."""

    def __init__(self, replies: list[bytes]):
        self.replies = list(replies)
        self.seen: list[bytes] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.stopping = False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self) -> None:
        while not self.stopping:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            with conn:
                conn.settimeout(5)
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                head = data.split(b"\r\n\r\n", 1)[0]
                lengths = [int(line.split(b":", 1)[1]) for line in head.split(b"\r\n")[1:] if line.lower().startswith(b"content-length:")]
                while lengths and len(data) < len(head) + 4 + lengths[0]:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
                self.seen.append(data)
                answer = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
                conn.sendall(answer)

    def close(self) -> None:
        self.stopping = True
        self.thread.join()
        self.sock.close()


@pytest.fixture
def upstream():
    made: list[Upstream] = []

    def make(*replies: bytes) -> Upstream:
        made.append(Upstream(list(replies) or [reply()]))
        return made[-1]

    yield make
    for server in made:
        server.close()


def _read_all(sock: socket.socket) -> bytes:
    data = b""
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                return data
            data += chunk
    except OSError:
        return data


def tunnel(port: int, request: bytes, connect: bytes) -> tuple[bytes, bytes]:
    """What a client gets back from the proxy for one `CONNECT` and one request: the `CONNECT` reply, then the rest."""
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(connect)
        got = b""
        try:
            while b"\r\n\r\n" not in got:
                chunk = sock.recv(65536)
                if not chunk:
                    return got, b""
                got += chunk
            sock.sendall(request)
        except OSError:
            return got, b""
        return got, _read_all(sock)


def call_for(cache, server: Upstream, **over: str):
    return cache.parse_flags(flags(address="127.0.0.1", port=str(server.port), rate="10000", **over))


def connect_line(server: Upstream, host: str = TARGET) -> bytes:
    authority = f"{host}:{server.port}"
    return f"CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n".encode()


def authority_of(server: Upstream) -> bytes:
    """The call's authority for a stand-in target: the target's name and the stand-in's port, as WCVS writes Host."""
    return f"{TARGET}:{server.port}".encode()


@pytest.fixture
def proxied(cache, upstream):
    """A started proxy in front of a stand-in target, and a function that sends one request through it. The marker
    <authority> in a request is replaced by the call's authority, which holds the stand-in's port."""
    started = []

    def make(*replies: bytes):
        server = upstream(*replies)
        proxy = cache.Proxy(call_for(cache, server), avoid=set())
        port = proxy.start()
        started.append(proxy)

        def send(request: bytes, connect: bytes | None = None) -> tuple[bytes, bytes]:
            request = request.replace(b"<authority>", authority_of(server))
            return tunnel(port, request, connect if connect is not None else connect_line(server))

        return server, proxy, send

    yield make
    for proxy in started:
        proxy.stop()


# --- the flags and the command line ----------------------------------------------------------------------------------


def test_the_wrapper_builds_exactly_the_wcvs_argv(cache):
    call = cache.parse_flags(flags())
    assert (call.url, call.authority, call.address, call.port) == ("http://edge.lab.test:8080/", "edge.lab.test:8080", "10.89.0.23", 8080)
    out = cache.OUT
    assert cache.command(call, 41234) == [
        "/opt/knight/bin/wcvs", "-u", "http://edge.lab.test:8080/", "-cb", "knightcb",
        "-ot", "deception,cookies,css,forwarding,dos,headers,parameters,fatget,cloaking,pollution,encoding",
        "-r", "0", "-rr", "10", "-t", "1", "-to", "10", "-gr", "-gp", out + "/", "-nc", "-ns",
        "-up", "-purl", "http://127.0.0.1:41234"]
    # The technique list leaves out request smuggling and response splitting by every word WCVS matches them on.
    techniques = cache.command(call, 41234)[6]
    assert "smuggl" not in techniques and "splitting" not in techniques
    # A name in another case is written in lower case; an IPv6 target goes in brackets.
    assert cache.parse_flags(flags(target="Edge.Lab.Test")).url == "http://edge.lab.test:8080/"
    assert cache.parse_flags(flags(target="fd00:0:0::17")).authority == "[fd00::17]:8080"
    assert cache.parse_flags(flags(address="fd00:0:0::17")).address == "fd00::17"


@pytest.mark.parametrize(("over", "authority", "tunnel", "origin"), [
    ({"port": "8443", "scheme": "https"}, "edge.lab.test:8443", "edge.lab.test:8443", "https://edge.lab.test:8443/"),
    # 443 stands in no Host header over https, as in a browser's; WCVS, handed an http URL with no port, opens its tunnel to 80.
    ({"port": "443", "scheme": "https"}, "edge.lab.test", "edge.lab.test:80", "https://edge.lab.test/"),
    ({"port": "443", "scheme": "https", "target": "fd00::17"}, "[fd00::17]", "[fd00::17]:80", "https://[fd00::17]/"),
    ({"port": "80", "scheme": "https"}, "edge.lab.test:80", "edge.lab.test:80", "https://edge.lab.test:80/"),
    ({"port": "443"}, "edge.lab.test:443", "edge.lab.test:443", "http://edge.lab.test:443/"),
])
def test_wcvs_is_handed_an_http_url_whose_host_is_the_calls_own(cache, over, authority, tunnel, origin):
    call = cache.parse_flags(flags(**over))
    assert (call.authority, call.tunnel, call.origin, call.url) == (authority, tunnel, origin, f"http://{authority}/")
    assert cache.command(call, 1)[2] == call.url


def test_no_built_argv_ever_holds_a_forbidden_flag_and_the_profile_forbids_every_one(cache):
    for rate in ("1", "10000"):
        argv = cache.command(cache.parse_flags(flags(rate=rate)), 1)
        assert not _names(argv) & NEVER
        assert "file:" not in " ".join(argv)
    profile = yaml.safe_load(PROFILE.read_text(encoding="utf-8"))
    assert {flag.lstrip("-") for flag in profile["forbidden_flags"]} == NEVER
    assert profile["argv_by_profile"] == {scheme: [
        "web-cache-vulnerability-scanner", "--address", "{resolved_ip}", "--target", "{target}", "--port", "{inputs.port}",
        "--scheme", scheme, "--rate", "{limits.requests_per_second_per_target}", "--timeout", "{inputs.timeout}"] for scheme in ("http", "https")}


@pytest.mark.parametrize("argv", [
    flags(address="lab-canary.lab.test"),
    flags(address="10.089.0.23"),
    flags(address="fe80::1%eth0"),
    flags(target="lab-canary .lab.test"),
    flags(target="lab-canary.lab.test."),
    flags(target="lab-canary.lab.test\r\nX-Injected: 1"),
    flags(target="-lab-canary"),
    flags(target="lab-canary_x.lab.test"),
    flags(target="file:lab-canary"),
    flags(target="10.0.0.0300"),
    flags(target="a" * 64 + ".lab.test"),
    flags(port="0"),
    flags(port="65536"),
    flags(port="08080"),
    flags(scheme="HTTPS"),
    flags(scheme="ftp"),
    flags(rate="0"),
    flags(rate="10001"),
    flags(rate="1.5"),
    flags(timeout="0"),
    flags(timeout="31"),
    flags()[:-2],
    flags() + ["--timeout", "10"],
    flags() + ["--force", "lab-canary"],
    ["--address"],
    [],
])
def test_any_flag_out_of_form_is_refused_in_fixed_words(cache, argv):
    with pytest.raises(cache.Refused) as caught:
        cache.parse_flags(argv)
    assert "lab-canary" not in str(caught.value) and "10.89.0.23" not in str(caught.value)


# --- the proxy: what it refuses -----------------------------------------------------------

GET = b"GET /?knightcb=cb123456789012 HTTP/1.1\r\nHost: <authority>\r\n\r\n"
REFUSED_REQUESTS = [
    ("transfer-encoding", b"POST / HTTP/1.1\r\nHost: <authority>\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "transfer_encoding"),
    ("transfer-encoding in another case", b"POST / HTTP/1.1\r\nhost: <authority>\r\ntRANSFER-eNCODING: identity\r\n\r\n", "transfer_encoding"),
    ("two content-lengths", b"POST / HTTP/1.1\r\nHost: <authority>\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc", "content_length"),
    ("a content-length list", b"POST / HTTP/1.1\r\nHost: <authority>\r\nContent-Length: 3, 3\r\n\r\nabc", "content_length"),
    ("a signed content-length", b"POST / HTTP/1.1\r\nHost: <authority>\r\nContent-Length: +3\r\n\r\nabc", "content_length"),
    ("a padded content-length", b"POST / HTTP/1.1\r\nHost: <authority>\r\nContent-Length: 03\r\n\r\nabc", "content_length"),
    ("a body over the cap", b"POST / HTTP/1.1\r\nHost: <authority>\r\nContent-Length: 1048577\r\n\r\n", "content_length"),
    ("a bare LF", b"GET / HTTP/1.1\nHost: <authority>\r\n\r\n", "line_break"),
    ("a bare LF ending the head", b"GET / HTTP/1.1\r\nHost: <authority>\n\n", "line_break"),
    ("a bare CR", b"GET / HTTP/1.1\r\nHost: <authority>\rX: 1\r\n\r\n", "line_break"),
    ("an oversize head", b"GET / HTTP/1.1\r\nX-Big: " + b"a" * (40 * 1024) + b"\r\n\r\n", "head_size"),
    ("an obs-fold", b"GET / HTTP/1.1\r\nHost: <authority>\r\nX-Fold: a\r\n b\r\n\r\n", "header"),
    ("a NUL in a value", b"GET / HTTP/1.1\r\nHost: <authority>\r\nX-Nul: a\x00b\r\n\r\n", "header"),
    ("a space before the colon", b"GET / HTTP/1.1\r\nHost : <authority>\r\n\r\n", "header"),
    ("a name that is no token", b"GET / HTTP/1.1\r\nX(Y): 1\r\n\r\n", "header"),
    ("a line with no colon", b"GET / HTTP/1.1\r\nlab-canary\r\n\r\n", "header"),
    ("PURGE", b"PURGE / HTTP/1.1\r\nHost: <authority>\r\n\r\n", "method"),
    ("PUT", b"PUT / HTTP/1.1\r\nHost: <authority>\r\nContent-Length: 0\r\n\r\n", "method"),
    ("a lower-case get", b"get / HTTP/1.1\r\nHost: <authority>\r\n\r\n", "method"),
    ("an absolute form", b"GET http://lab-canary.lab.test/ HTTP/1.1\r\nHost: <authority>\r\n\r\n", "request_line"),
    ("HTTP/1.0", b"GET / HTTP/1.0\r\nHost: <authority>\r\n\r\n", "request_line"),
    ("two spaces", b"GET  / HTTP/1.1\r\nHost: <authority>\r\n\r\n", "request_line"),
    ("a byte past ASCII in the target", "GET /é HTTP/1.1\r\nHost: <authority>\r\n\r\n".encode(), "request_line"),
    ("a second request behind the first", GET + GET, "pipelined"),
    ("a body longer than its length", b"POST / HTTP/1.1\r\nHost: <authority>\r\nContent-Length: 1\r\n\r\nab", "pipelined"),
    ("a malformed buster", b"GET /?knightcb=p123456789012 HTTP/1.1\r\nHost: <authority>\r\n\r\n", "buster"),
    ("a short buster", b"GET /?knightcb=cb12345 HTTP/1.1\r\nHost: <authority>\r\n\r\n", "buster"),
    ("an empty buster", b"GET /?knightcb= HTTP/1.1\r\nHost: <authority>\r\n\r\n", "buster"),
    ("a bare buster name", b"GET /?a=1&knightcb HTTP/1.1\r\nHost: <authority>\r\n\r\n", "buster"),
    ("a buster in upper case", b"GET /?KNIGHTCB=cb123456789012 HTTP/1.1\r\nHost: <authority>\r\n\r\n", "buster"),
    ("a percent-encoded buster name", b"GET /?knight%63b=cb123456789012 HTTP/1.1\r\nHost: <authority>\r\n\r\n", "buster"),
    ("a doubly encoded buster name", b"GET /?knight%2563b=x HTTP/1.1\r\nHost: <authority>\r\n\r\n", "buster"),
    ("a cloaked buster after a semicolon", b"GET /?u=foobar;knightcb=p123456789012 HTTP/1.1\r\nHost: <authority>\r\n\r\n", "buster"),
    ("a well-formed buster beside a malformed one", b"GET /?knightcb=cb123456789012&knightcb=p1 HTTP/1.1\r\nHost: <authority>\r\n\r\n", "buster"),
    # The key check proves the cache keys knightcb on / alone, so a
    # request for any other path is refused, whatever its query; WCVS's CSS poisoning and cache deception techniques ask
    # for such paths. Each row failed before the fix: the proxy forwarded the request.
    ("a stylesheet path", b"GET /static/site.css HTTP/1.1\r\nHost: <authority>\r\n\r\n", "path"),
    ("a static suffix with the buster", b"GET /account/x.css?knightcb=cb123456789012 HTTP/1.1\r\nHost: <authority>\r\n\r\n", "path"),
    ("a path parameter holding a buster", b"GET /;knightcb=cb000000000002 HTTP/1.1\r\nHost: <authority>\r\n\r\n", "path"),
    ("a double slash", b"GET // HTTP/1.1\r\nHost: <authority>\r\n\r\n", "path"),
    ("an encoded slash", b"GET /%2F HTTP/1.1\r\nHost: <authority>\r\n\r\n", "path"),
    ("a dot segment", b"GET /. HTTP/1.1\r\nHost: <authority>\r\n\r\n", "path"),
    ("a POST to another path", b"POST /api HTTP/1.1\r\nHost: <authority>\r\nContent-Length: 0\r\n\r\n", "path"),
]


@pytest.mark.parametrize("method", ["DELETE", "PUT", "PATCH"])
def test_the_proxy_holds_a_requests_own_method_and_sends_one_a_header_names(proxied, method):
    # containers/wcvs/README.md says both: the refusal is of the request's own method, and an override header is one like any other.
    server, proxy, send = proxied()
    assert send(f"{method} / HTTP/1.1\r\nHost: <authority>\r\n\r\n".encode())[1] == b"" and server.seen == []
    assert send(f"GET / HTTP/1.1\r\nHost: <authority>\r\nX-HTTP-Method-Override: {method}\r\n\r\n".encode())[1] != b""
    proxy.stop()
    assert proxy.counts["refused"] == {"method": 1} and f"\r\nX-HTTP-Method-Override: {method}\r\n".encode() in server.seen[0]


@pytest.mark.parametrize(("request_bytes", "reason"), [c[1:] for c in REFUSED_REQUESTS], ids=[c[0] for c in REFUSED_REQUESTS])
def test_the_proxy_refuses_and_closes_on_a_request_it_does_not_forward(proxied, request_bytes, reason):
    server, proxy, send = proxied()
    established, rest = send(request_bytes)
    assert established == b"HTTP/1.1 200 Connection established\r\n\r\n"
    assert rest == b""
    proxy.stop()
    assert server.seen == []
    assert proxy.counts["refused"] == {reason: 1}
    assert proxy.counts["forwarded"] == 0 and proxy.counts["connects"] == 1


# The proxy forwards a request only when it holds exactly one Host
# header, by any case of the name, whose value is the call's authority byte for byte. WCVS's forwarding technique
# (techniques.go 87 to 110 in 2.0.0) builds each value from the URL's host, which holds the port, and its duplicate
# header checks (requests.go 294 to 303) put a second Host, spelled Host or hOsT, before or after the real one. Each
# test below failed before the fix: the proxy wrote any Host out again and sent it to the approved address.
WRONG_HOSTS = [
    ("no host", b"GET / HTTP/1.1\r\nX-A: 1\r\n\r\n"),
    ("no header at all", b"GET / HTTP/1.1\r\n\r\n"),
    ("an empty host", b"GET / HTTP/1.1\r\nHost: \r\n\r\n"),
    ("two hosts spelled host", b"GET / HTTP/1.1\r\nHost: <authority>\r\nHost: <authority>\r\n\r\n"),
    ("a second hOsT after the right one", b"GET / HTTP/1.1\r\nHost: <authority>\r\nhOsT: p1a2b3c4\r\n\r\n"),
    ("a second Host before the right one", b"GET / HTTP/1.1\r\nHost: p1a2b3c4\r\nHost: <authority>\r\n\r\n"),
    ("a hOsT before the right one", b"GET / HTTP/1.1\r\nhOsT: p1a2b3c4\r\nHost: <authority>\r\n\r\n"),
    ("another name", b"GET / HTTP/1.1\r\nHost: lab-canary.lab.test\r\n\r\n"),
    ("another name with the port", b"GET / HTTP/1.1\r\nHost: lab-canary.lab.test:<port>\r\n\r\n"),
    ("the forwarding port", b"GET / HTTP/1.1\r\nHost: <authority>:31337\r\n\r\n"),
    ("the forwarding port after an at sign", b"GET / HTTP/1.1\r\nHost: <authority>:@31337\r\n\r\n"),
    ("the forwarding port after a space", b"GET / HTTP/1.1\r\nHost: <authority> 31337\r\n\r\n"),
    ("a label after the authority", b"GET / HTTP/1.1\r\nHost: <authority>.p1a2b3c4\r\n\r\n"),
    ("a label before the authority", b"GET / HTTP/1.1\r\nHost: p1a2b3c4.<authority>\r\n\r\n"),
    ("the bare target", b"GET / HTTP/1.1\r\nHost: edge.lab.test\r\n\r\n"),
    ("the right name and a wrong port", b"GET / HTTP/1.1\r\nHost: edge.lab.test:1\r\n\r\n"),
    ("the right name in capitals", b"GET / HTTP/1.1\r\nHost: EDGE.LAB.TEST:<port>\r\n\r\n"),
    ("the address", b"GET / HTTP/1.1\r\nHost: 127.0.0.1:<port>\r\n\r\n"),
    ("a trailing dot", b"GET / HTTP/1.1\r\nHost: edge.lab.test.:<port>\r\n\r\n"),
]


@pytest.mark.parametrize("request_bytes", [c[1] for c in WRONG_HOSTS], ids=[c[0] for c in WRONG_HOSTS])
def test_the_proxy_refuses_a_request_without_exactly_one_host_of_the_calls_authority(proxied, request_bytes):
    server, proxy, send = proxied()
    established, rest = send(request_bytes.replace(b"<port>", str(server.port).encode()))
    assert established == b"HTTP/1.1 200 Connection established\r\n\r\n"
    assert rest == b""
    proxy.stop()
    assert server.seen == []
    assert proxy.counts["refused"] == {"host": 1}
    assert proxy.counts["forwarded"] == 0


@pytest.mark.parametrize("name", [b"Host", b"host", b"HOST", b"hOsT"])
def test_the_proxy_takes_the_host_name_in_any_case_with_the_calls_authority(proxied, name):
    server, proxy, send = proxied()
    send(b"GET / HTTP/1.1\r\n" + name + b":  <authority> \r\n\r\n")
    proxy.stop()
    assert proxy.counts["forwarded"] == 1 and proxy.counts["refused"] == {}
    assert server.seen[0].split(b"\r\n")[1] == name + b": " + authority_of(server)


def test_the_bare_target_is_refused_at_port_80_too(cache):
    # fasthttp 1.65.0, which WCVS 2.0.0 sends with, keeps the port of the URL in Host whatever it is, 80 included:
    # uri.go 283 to 319 keeps the host and port it parsed, Request.Write takes uri.Host() and sets Host from it
    # (http.go 1608 to 1618), and header.go 2541 writes that value. So the call's authority is the only Host there is.
    call = cache.parse_flags(flags(port="80"))
    assert call.authority == "edge.lab.test:80"
    with pytest.raises(cache._Drop) as caught:
        cache.rewrite(b"GET / HTTP/1.1\r\nHost: edge.lab.test", "cb123456789012", call.authority)
    assert str(caught.value) == "host"
    out, _, _ = cache.rewrite(b"GET / HTTP/1.1\r\nHost: edge.lab.test:80", "cb123456789012", call.authority)
    assert out.split(b"\r\n")[1] == b"Host: edge.lab.test:80"


def test_every_reason_the_proxy_refuses_by_is_one_of_its_closed_words(cache):
    # The proxy's counts reach the records, so a reason is a word of the closed list the parser holds too.
    used = set(re.findall(r'(?:_Drop|_refuse)\("([a-z_]+)"\)', SCRIPT.read_text(encoding="utf-8")))
    assert used == set(cache.REASONS)
    assert cache.REASONS == parse.WCVS_REFUSALS
    assert len(set(cache.REASONS)) == len(cache.REASONS)


REFUSED_CONNECTS = [
    ("a GET to the proxy", lambda s: b"GET http://edge.lab.test:%d/ HTTP/1.1\r\nHost: edge.lab.test\r\n\r\n" % s.port),
    ("another host", lambda s: connect_line(s, "lab-canary.lab.test")),
    ("the approved address by number", lambda s: connect_line(s, "127.0.0.1")),
    ("another port", lambda s: b"CONNECT edge.lab.test:%d HTTP/1.1\r\n\r\n" % (s.port + 1)),
    ("no port", lambda s: b"CONNECT edge.lab.test HTTP/1.1\r\n\r\n"),
    ("HTTP/1.0", lambda s: b"CONNECT edge.lab.test:%d HTTP/1.0\r\n\r\n" % s.port),
    ("a lower-case connect", lambda s: b"connect edge.lab.test:%d HTTP/1.1\r\n\r\n" % s.port),
    ("a bare LF", lambda s: b"CONNECT edge.lab.test:%d HTTP/1.1\n\n" % s.port),
    ("a request sent before the tunnel opens", lambda s: connect_line(s) + GET),
]


@pytest.mark.parametrize("connect", [c[1] for c in REFUSED_CONNECTS], ids=[c[0] for c in REFUSED_CONNECTS])
def test_the_proxy_opens_a_tunnel_only_to_the_calls_target_and_port(proxied, connect):
    server, proxy, send = proxied()
    established, rest = send(GET, connect(server))
    assert established == b"" and rest == b""
    proxy.stop()
    assert server.seen == []
    assert proxy.counts["connects"] == 0 and proxy.counts["forwarded"] == 0
    assert sum(proxy.counts["refused"].values()) == 1


def test_the_proxy_writes_the_request_out_again_with_exactly_its_content_length_and_closes(proxied):
    server, proxy, send = proxied(reply(b"X-Cache: MISS", extra=b"Keep-Alive: timeout=5\r\n"))
    request = (b"POST /?knightcb=cb123456789012 HTTP/1.1\r\nHost: <authority>\r\nx-poison:   p1  \r\n"
               b"Connection: keep-alive\r\nProxy-Connection: keep-alive\r\nContent-Length: 5\r\n\r\nhello")
    established, rest = send(request)
    assert established == b"HTTP/1.1 200 Connection established\r\n\r\n"
    # The reply comes back whole, with its connection headers replaced by one close, so the client opens a new tunnel
    # for each request.
    assert rest == b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Cache: MISS\r\nConnection: close\r\n\r\nok"
    proxy.stop()
    assert server.seen == [b"POST /?knightcb=cb123456789012 HTTP/1.1\r\nHost: " + authority_of(server) + b"\r\nx-poison: p1\r\n"
                           b"Content-Length: 5\r\nConnection: close\r\n\r\nhello"]
    assert proxy.counts["forwarded"] == 1 and proxy.counts["buster_kept"] == 1 and proxy.counts["refused"] == {}


def test_the_proxy_forwards_a_get_with_a_zero_length_and_a_head(proxied):
    server, proxy, send = proxied(reply(None))
    send(b"GET /?knightcb=cb123456789012 HTTP/1.1\r\nHost: <authority>\r\nContent-Length: 0\r\n\r\n")
    send(b"HEAD /?knightcb=cb123456789012 HTTP/1.1\r\nHost: <authority>\r\n\r\n")
    proxy.stop()
    assert [seen.split(b"\r\n", 1)[0] for seen in server.seen] == [b"GET /?knightcb=cb123456789012 HTTP/1.1",
                                                                  b"HEAD /?knightcb=cb123456789012 HTTP/1.1"]
    assert server.seen[0].endswith(b"Content-Length: 0\r\nConnection: close\r\n\r\n")


# --- the proxy: the buster rule --------------------------------------------------------------------


def test_a_request_with_no_buster_gets_the_runs_one_buster_and_a_well_formed_one_is_kept(proxied):
    server, proxy, send = proxied()
    assert WELL_FORMED.fullmatch(proxy.buster)
    # Every target is the root: the proxy forwards no other path, and a buster in a path parameter is
    # refused with it (REFUSED_REQUESTS).
    for target in (b"/", b"/?", b"/?x=1", b"/?x=1;y=2", b"/?knightcbx=1", b"/?xknightcb=1", b"/?k=knightcb"):
        send(b"GET " + target + b" HTTP/1.1\r\nHost: <authority>\r\n\r\n")
    send(b"GET /?x=1&knightcb=cb000000000001 HTTP/1.1\r\nHost: <authority>\r\n\r\n")
    proxy.stop()
    lines = [seen.split(b"\r\n", 1)[0].decode() for seen in server.seen]
    r = proxy.buster
    assert lines == [f"GET /?knightcb={r} HTTP/1.1", f"GET /?knightcb={r} HTTP/1.1", f"GET /?x=1&knightcb={r} HTTP/1.1",
                     f"GET /?x=1;y=2&knightcb={r} HTTP/1.1", f"GET /?knightcbx=1&knightcb={r} HTTP/1.1",
                     f"GET /?xknightcb=1&knightcb={r} HTTP/1.1", f"GET /?k=knightcb&knightcb={r} HTTP/1.1",
                     "GET /?x=1&knightcb=cb000000000001 HTTP/1.1"]
    assert proxy.counts["buster_added"] == 7 and proxy.counts["buster_kept"] == 1


@pytest.mark.parametrize("query, kept", [(b"utm_content=x;knightcb=cb123456789012", False), (b"a=1;knightcb=cb123456789012;b=2", False),
                                         (b"knightcb=cb123456789012", True), (b"utm_content=x;y=1&knightcb=cb123456789012", True)])
def test_a_buster_only_a_semicolon_sets_apart_is_not_taken_for_the_requests_own(cache, query, kept):
    """A cache that splits a query on & alone and leaves utm_content out of its key would store such a
    request under the bare page, the entry every visitor gets. Failed before: sent on as it was."""
    head = b"GET /?" + query + b" HTTP/1.1\r\nHost: edge.lab.test"
    out, _length, own = cache.rewrite(head, "cb000000000009", "edge.lab.test")
    line = out.split(b"\r\n", 1)[0]
    assert own is kept and line == b"GET /?" + query + (b"" if kept else b"&knightcb=cb000000000009") + b" HTTP/1.1"


def test_the_added_buster_is_one_per_run_and_never_the_key_checks_a_or_b(cache, monkeypatch):
    call = cache.parse_flags(flags())
    # Two runs draw two busters, each of the form WCVS writes, cb and twelve digits.
    first, second = cache.Proxy(call, avoid=set()), cache.Proxy(call, avoid=set())
    assert WELL_FORMED.fullmatch(first.buster) and WELL_FORMED.fullmatch(second.buster)
    assert first.buster != second.buster
    # A draw that equals the key check's A or B is drawn again, from the secrets module.
    draws = iter([5, 7, 5, 7, 9])
    monkeypatch.setattr(cache.visitor.secrets, "randbelow", lambda n: next(draws))
    a, b = cache.buster(), cache.buster()
    assert (a, b) == ("cb100000000005", "cb100000000007")
    assert cache.Proxy(call, avoid={a, b}).buster == "cb100000000009"
    # The key check's B is drawn again until it differs from A.
    draws = iter([3, 3, 4])
    assert cache.key_busters() == ("cb100000000003", "cb100000000004")


# --- the cache key check ------------------------------------------------------------------

HIT, MISS = reply(b"X-Cache: HIT"), reply(b"X-Cache: MISS")


def pair(first: bytes, then: bytes, rounds: int = 5) -> tuple[bytes, ...]:
    """A new address that is `first`, asked for again and kept as `then`, and `rounds` more new ones with the first still kept after each."""
    return (first, then, *((first, then) * rounds))


# What a cache that keys the whole address answers the look before the start with.
KEYED = pair(MISS, HIT)


def _key_check(cache, server: Upstream) -> bool:
    proxy = cache.Proxy(call_for(cache, server), avoid=set())
    return cache.key_check(proxy, "cb111111111111", "cb222222222222")


GONE, FAILED = reply(b"X-Cache: MISS", status=b"404 Not Found"), reply(b"X-Cache: MISS", status=b"503 Service Unavailable")


@pytest.mark.parametrize(("replies", "isolated", "asked"), [
    (KEYED, True, 12),
    (pair(reply(b"Age: 0"), reply(b"Age: 3")), True, 12),
    (pair(reply(b"cf-cache-status: MISS"), reply(b"cf-cache-status: HIT")), True, 12),
    (pair(reply(b"Cache-Status: lab; fwd=miss"), reply(b"Cache-Status: lab; hit")), True, 12),
    # The cache ignores the query string: B is served from A's entry.
    ((MISS, HIT, HIT), False, 3),
    # No cache keeps the page, or no cache answers at all.
    ((MISS, MISS, MISS), False, 2),
    ((reply(None), reply(None), reply(None)), False, 2),
    # A is already cached before Knight sent it.
    ((HIT, HIT, MISS), False, 2),
    # A header WCVS reads by a rule of its own is not taken as a hit.
    ((reply(b"X-Cache-Hits: 0"), reply(b"X-Cache-Hits: 1"), reply(b"X-Cache-Hits: 0")), False, 2),
    # No reply head.
    ((b"lab-canary",), False, 1),
    # Each of these four read as a cache that keeps the two apart before the fix. An answer to B with no cache header says nothing,
    (((MISS, HIT, reply(None), HIT)), False, 3),
    # nor does an error page, whatever its header says,
    ((MISS, HIT, FAILED, HIT), False, 3),
    # and where the one entry for every address ran out as B was asked, B is new and A is no longer A's own: new too, or B's copy.
    ((MISS, HIT, MISS, MISS), False, 4),
    # Two cache machines, each with one entry for every address: the first B meets the empty one, the next B meets one that is full.
    ((MISS, HIT, MISS, HIT, HIT), False, 5),
    # A page that is an error from the start is no page to test, and a cache that names itself on its copies alone proves nothing.
    ((GONE, GONE), False, 1),
    ((reply(None), reply(b"Age: 3")), False, 2),
])
def test_the_key_check_goes_by_the_caches_own_word_with_a_kept_between_five_new_addresses(cache, upstream, replies, isolated, asked):
    server = upstream(*replies)
    assert _key_check(cache, server) is isolated
    lines = [seen.split(b"\r\n", 1)[0] for seen in server.seen]
    a, b = b"GET /?knightcb=cb111111111111 HTTP/1.1", b"GET /?knightcb=cb222222222222 HTTP/1.1"
    assert len(lines) == asked and lines[:4] == [a, a, b, a][:len(lines)]
    # A stands at every second place, and each other address is asked for once.
    assert set(lines[1::2]) <= {a} and len(set(lines[2::2])) == len(lines[2::2]) and all(seen != a for seen in lines[2::2])
    assert all(seen.endswith(b"\r\nHost: edge.lab.test:%d\r\nConnection: close\r\n\r\n" % server.port) for seen in server.seen)


def test_the_key_checks_probes_send_the_one_host_the_proxy_forwards(cache, upstream):
    # The key check proves the cache keys knightcb for requests with this Host, so WCVS's requests must carry the same
    # one (finding M1): each probe as the target saw it passes the proxy's own Host rule, and its Host line is the
    # call's authority.
    server = upstream(*KEYED)
    call = call_for(cache, server)
    assert _key_check(cache, server) is True
    assert len(server.seen) == 12
    for seen in server.seen:
        head = seen.split(b"\r\n\r\n", 1)[0]
        out, length, kept = cache.rewrite(head, "cb123456789012", call.authority)
        assert length == 0 and kept is True
        assert [line for line in out.split(b"\r\n") if line.lower().startswith(b"host:")] == [b"Host: " + call.authority.encode()]


def test_the_key_check_fails_when_the_target_cannot_be_reached(cache, upstream):
    server = upstream(MISS)
    server.close()
    assert _key_check(cache, server) is False


# --- the run: exit code and tested claim --------------------------------------------------

STAND_IN = """#!{python}
import json, os, socket, sys
args = sys.argv[1:]
with open({log!r}, "w") as out:
    json.dump({{"argv": args, "stdin": sys.stdin.read()}}, out)
url, gp, purl = args[args.index("-u") + 1], args[args.index("-gp") + 1], args[args.index("-purl") + 1]


def begins(*headings):
    for heading in headings:
        print("\\n " + "-" * 62 + "\\n| " + heading + "\\n " + "-" * 62, flush=True)


def fetch(path="/", with_host=None):
    host, port = purl.removeprefix("http://").rsplit(":", 1)
    authority = url.removeprefix("http://").rstrip("/")
    with socket.create_connection((host, int(port)), timeout=5) as s:
        s.sendall(("CONNECT %s HTTP/1.1\\r\\nHost: %s\\r\\n\\r\\n" % (authority, authority)).encode())
        got = b""
        while b"\\r\\n\\r\\n" not in got:
            chunk = s.recv(65536)
            if not chunk:
                return got
            got += chunk
        s.sendall(("GET %s HTTP/1.1\\r\\nHost: %s\\r\\n\\r\\n" % (path, authority if with_host is None else with_host)).encode())
        while True:
            chunk = s.recv(65536)
            if not chunk:
                return got
            got += chunk


def report(duration="2m3.25s", site=None, name="WCVS_2026-12-10_10-00-00_aB3dE5gH_Report.json", **keys):
    site = {{"url": url, "isVulnerable": False, "hasError": False, "cacheIndicator": "x-cache", "cacheBusterFound": True,
            "cacheBuster": "knightcb", "errorMessages": None, "results": [], **(site or {{}})}}
    doc = {{"name": "Web_Cache_Vulnerability_Scanner", "version": "2.0.0", "foundVulnerabilities": False, "hasError": False,
           "errorMessages": None, "date": "2026-12-10_10-00-00", "duration": duration, "command": " ".join(sys.argv),
           "websites": [site], **keys}}
    with open(os.path.join(gp, name), "w") as out:
        json.dump(doc, out)
    return doc


{body}
"""


def stand_in(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "wcvs"
    path.write_text(STAND_IN.format(python=sys.executable, log=str(tmp_path / "seen.json"), body=body), encoding="utf-8")
    path.chmod(0o755)
    return path


# What a front page every visitor gets from the cache answers the deception check's two askings with.
KEPT = (MISS, HIT)


def own_of(out: bytes) -> dict:
    """What the deception check saw of such a page, with the word this run drew taken out once its form is held."""
    own = json.loads(out)["knight_deception"]
    assert parse.DECEPTION_WORD.fullmatch(own.pop("word"))
    return own


@pytest.fixture
def run(cache, upstream, tmp_path, monkeypatch, capfdbinary):
    """main() against a stand-in target whose front page is kept (KEPT), so Knight's own deception check ends after two requests, and
    whose next twelve replies pass the key check, with WCVS replaced by `body`. `replies` start with the three a key check begins with, and
    what follows them is what WCVS gets: the other nine, and the page as a visitor gets it before WCVS starts, are put between. The last
    reply is given again and again, the look after the scan among its askers. Of the
    requests the target saw the same are taken out again, with every later look at that page. `replies` that begin in another way are a
    key check that does not pass, and are given as they stand."""

    def go(body: str, replies: tuple[bytes, ...] = (MISS, HIT, MISS, MISS), page: bytes = MISS) -> tuple[int, bytes, bytes, Upstream]:
        server = upstream(*KEPT, *((*KEYED, page, *replies[3:]) if replies[:3] == (MISS, HIT, MISS) else replies))
        monkeypatch.setattr(cache, "BINARY", str(stand_in(tmp_path, body)))
        code = cache.main(flags(address="127.0.0.1", port=str(server.port), rate="10000"))
        out, err = capfdbinary.readouterr()
        # The deception check's two askings: the bare page as anybody asks for it, with no knightcb, no cookie and no word of Knight's.
        assert server.seen[:2] == [f"GET / HTTP/1.1\r\nHost: {TARGET}:{server.port}\r\nConnection: close\r\n\r\n".encode()] * 2
        del server.seen[:2]
        assert [s.split(b"\r\n", 1)[0] for s in server.seen[12:13]] in ([b"GET / HTTP/1.1"], [])
        server.seen[:] = [*server.seen[:3], *(s for s in server.seen[13:] if not s.startswith(b"GET / HTTP/1.1\r\n"))]
        return code, out, err, server

    return go


@pytest.mark.parametrize("exit_code", [0, 1, 3])
def test_a_finished_report_of_the_calls_url_is_printed_whatever_wcvs_exits_with(run, cache, tmp_path, exit_code):
    code, out, err, server = run(f"fetch(); report(); fetch('/?knightcb=cb000000000001'); sys.exit({exit_code})")
    assert code == 0
    doc = json.loads(out)
    assert doc["duration"] == "2m3.25s" and doc["websites"][0]["url"] == f"http://edge.lab.test:{server.port}/"
    # The report's bytes, with two keys put first: what the deception check saw, and the proxy's forwarded count, which holds WCVS's
    # requests alone, the count of those the target did not answer and its refused count for
    # every reason it has, closed words and whole numbers only.
    counts = {"forwarded": 2, "upstream_failed": 0, "refused": {reason: 0 for reason in cache.REASONS}}
    report_bytes = (tmp_path / "out" / "WCVS_2026-12-10_10-00-00_aB3dE5gH_Report.json").read_bytes()
    own = json.dumps(doc["knight_deception"], separators=(",", ":")).encode()
    assert own_of(out) == {"url": f"http://edge.lab.test:{server.port}/", "page": "page_kept"}
    assert out == b'{"knight_deception":' + own + b',"knight_proxy":' + json.dumps(counts, separators=(",", ":")).encode() + b"," + report_bytes[1:]
    assert doc["knight_proxy"] == counts
    seen = json.loads((tmp_path / "seen.json").read_text())
    assert seen["stdin"] == "" and seen["argv"][:2] == ["-u", f"http://edge.lab.test:{server.port}/"]
    # The three key check requests, then the two WCVS sent through the proxy: the first with the run's buster added,
    # which is neither A nor B, and the second with its own kept.
    lines = [s.split(b"\r\n", 1)[0].decode() for s in server.seen]
    assert len(lines) == 5
    a, b = lines[0].split("=")[1].split()[0], lines[2].split("=")[1].split()[0]
    added = lines[3].split("=")[1].split()[0]
    assert lines[1] == lines[0] and WELL_FORMED.fullmatch(a) and WELL_FORMED.fullmatch(b) and a != b
    assert WELL_FORMED.fullmatch(added) and added not in (a, b)
    assert lines[4] == "GET /?knightcb=cb000000000001 HTTP/1.1"
    # One line of counts on standard error, which quotes no value.
    assert err == b"cache: proxy own_checks=2 key_checks=12 looks=2 connects=2 forwarded=2 buster_added=1 buster_kept=1 refused=0 upstream_failed=0\n"


CLEAN_COOKIES = "{'technique': 'Cookies', 'hasError': False, 'errorMessages': None, 'isVulnerable': False, 'checks': None}"


@pytest.mark.parametrize(("name", "after"), [
    # What WCVS planted stands in the page, plain and packed;
    ("a word", lambda word: reply(b"X-Cache: HIT", body=b"<link href='" + word + b"'>")),
    ("a packed word", lambda word: reply(b"X-Cache: HIT", extra=b"Content-Encoding: gzip\r\n", body=gzip.compress(b"<link href='" + word + b"'>"))),
    ("a word in a header", lambda word: reply(b"X-Cache: HIT", extra=b"Location: http://" + word + b"/\r\n")),
    # the cache keeps an error, or a redirect to the page itself, on which every browser goes round in a circle.
    ("an error", lambda word: reply(b"X-Cache: HIT", status=b"400 Bad Request")),
    ("a circle", lambda word: reply(b"X-Cache: HIT", status=b"301 Moved Permanently", extra=b"Location: https://edge.lab.test/\r\n")),
])
def test_a_page_of_the_scans_that_a_visitor_gets_ends_the_call_and_names_it(run, name, after):
    """Failed before: the scan ended done, and nobody heard that every visitor of the site gets its page."""
    body = "fetch('/?knightcb=cb000000000001&x=p123456789012'); report()"
    code, out, err, _ = run(body, replies=(MISS, HIT, MISS, MISS, after(b"p123456789012")))
    assert code == 0 and json.loads(out) == {"knight_run": {"refused": "page_left", "opened": 17}}, err
    assert parse.wcvs_summarized_v1(out) == {"records": [], "summary": {"refused": "page_left", "opened": 17}}


@pytest.mark.parametrize("after", [
    reply(b"X-Cache: HIT", body=b"another text, and an article p999999999999 of the shop"),
    # An error or a redirect no cache gave, and the page as it was right after: the site's own of that moment.
    reply(b"X-Cache: MISS", status=b"503 Service Unavailable"), reply(b"X-Cache: MISS", status=b"302 Found", extra=b"Location: /login\r\n"),
    reply(b"X-Cache: HIT", extra=b"Content-Encoding: gzip\r\n", body=gzip.compress(b"a page")),
], ids=["a page that changed by itself", "an error of the moment", "a redirect of the moment", "a packed page"])
def test_a_page_the_scan_did_not_leave_ends_no_call(run, after):
    code, out, _err, _ = run("fetch('/?knightcb=cb000000000001&x=p123456789012'); report()", replies=(MISS, HIT, MISS, MISS, after, MISS))
    assert code == 0 and "knight_run" not in json.loads(out)


def test_a_broken_page_the_cache_stored_for_the_look_itself_is_found(run, tmp_path):
    """A miss is the moment a cache stores. Failed before: the look took a broken page called a miss for the site's own, ended clean, and the
    next visitor got that very copy."""
    broken = b"400 Bad Request"
    code, out, _err, _ = run("fetch(); report()", replies=(MISS, HIT, MISS, MISS, reply(b"X-Cache: MISS", status=broken), reply(b"X-Cache: HIT", status=broken)))
    assert code == 0 and json.loads(out)["knight_run"]["refused"] == "page_left"
    shutil.rmtree(tmp_path / "out")
    code, out, _err, _ = run("fetch(); report()", replies=(MISS, HIT, MISS, MISS, reply(b"X-Cache: MISS", status=broken)))
    assert code == 0 and json.loads(out)["knight_run"]["refused"] == "not_looked"


@pytest.mark.parametrize("before", [b"", reply(b"X-Cache: MISS", extra=b"Content-Encoding: br\r\n", body=b"\x0b\x02")], ids=["no answer", "brotli"])
def test_a_page_nobody_can_read_before_the_scan_ends_the_call_before_wcvs_starts(run, tmp_path, before):
    """Failed before: the scan ran whole, and only its last look said that it could not be judged."""
    code, out, _err, server = run("fetch(); report()", replies=(MISS, HIT, MISS), page=before)
    assert code == 0 and json.loads(out) == {"knight_run": {"refused": "not_looked", "opened": 15}}
    # Nothing of the scanner's: it never started, and the key check's requests are all that is left of what the target saw.
    assert not (tmp_path / "seen.json").exists() and len(server.seen) == 3


@pytest.mark.parametrize("after", [
    b"", reply(b"X-Cache: HIT", extra=b"Content-Encoding: gzip\r\n", body=gzip.compress(b"p123456789012")[:-9]),
    reply(b"X-Cache: HIT", extra=b"Content-Encoding: gzip\r\n", body=gzip.compress(b"a page") + gzip.compress(b"p123456789012")),
    reply(b"X-Cache: HIT", extra=b"Content-Encoding: gzip\r\n", body=b"no gzip at all"), reply(b"X-Cache: HIT", extra=b"Content-Encoding: br\r\n", body=b"\x0b\x02"),
    reply(None, status=b"500 Internal Server Error"), reply(None, status=b"301 Moved Permanently", extra=b"Location: /\r\n"),
], ids=["no answer", "gzip cut short", "a second gzip part", "gzip in name alone", "brotli", "an error and no cache's word", "a redirect and no cache's word"])
def test_a_scan_that_ends_with_no_page_it_can_read_says_that_nobody_looked(run, after):
    """Nothing of these says that a page of the scan stands there, and nothing says that none does."""
    code, out, _err, _ = run("fetch(); report()", replies=(MISS, HIT, MISS, MISS, after))
    assert code == 0 and json.loads(out) == {"knight_run": {"refused": "not_looked", "opened": 19}}


def test_the_looks_are_no_answers_of_the_scans(run):
    """A target that answers the page alone and none of WCVS's requests was not tested. The looks have a count of their own."""
    code, out, err, _ = run("fetch(); fetch(); report()", replies=(MISS, HIT, MISS, b"", b"", MISS))
    assert code == 2 and out == b"" and b"cache: no request the proxy forwarded got a reply from the target" in err


def test_the_page_is_looked_at_while_the_scan_runs_and_a_page_left_there_stops_it(run, cache, monkeypatch):
    """At a client's rate a scan takes half an hour and more, too long for a page to stand there until its end."""
    monkeypatch.setattr(cache, "LOOK_EVERY", 2)
    bad = reply(b"X-Cache: HIT", body=b"p123456789012")
    started = time.monotonic()
    code, out, _err, server = run("fetch('/?x=p123456789012'); fetch(); __import__('time').sleep(30); report()", replies=(MISS, HIT, MISS, MISS, MISS, bad))
    assert time.monotonic() - started < 15 and code == 0 and json.loads(out)["knight_run"]["refused"] == "page_left"


def test_a_visitors_look_asks_as_a_browser_does_and_carries_no_word_of_the_run(cache, upstream):
    server = upstream(MISS)
    assert cache.Proxy(call_for(cache, server), set()).probe(None).body == b"ok"
    assert server.seen == [b"GET / HTTP/1.1\r\nHost: edge.lab.test:%d\r\nAccept: text/html,application/xhtml+xml,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.5\r\n"
                           b"Accept-Encoding: gzip, deflate\r\nConnection: close\r\n\r\n" % server.port]


def test_both_images_hold_the_one_look_at_a_sites_cache():
    ours = SCRIPT.with_name("visitor.py")
    assert ours.read_bytes() == (ROOT / "containers/smugglex" / "visitor.py").read_bytes()
    for folder, entry in (("smugglex", "smuggle.py"), ("wcvs", "cache.py")):
        lines = (ROOT / "containers" / folder / "Dockerfile").read_text(encoding="utf-8").splitlines()
        assert "COPY --chmod=0555 visitor.py /opt/knight/visitor.py" in lines, folder
        assert "\nimport visitor\n" in (ROOT / "containers" / folder / entry).read_text(encoding="utf-8"), folder


def test_a_refused_request_shows_in_the_records_beside_a_technique_that_found_nothing(run):
    # A run whose proxy refused requests reads, on each record a
    # reader of web_checks sees, how many it refused and under which reason, so a clean technique is not read as fully
    # tested. Failed before the fix: the counts went to standard error alone, which the parser never reads.
    code, out, err, server = run(f"fetch(); fetch('/', 'lab-canary.lab.test'); report(site={{'results': [{CLEAN_COOKIES}]}})")
    assert code == 0
    [record] = parse.wcvs_json_v1(out)
    assert record["technique"] == "cookies" and record["vulnerable"] is False
    assert record["proxy_forwarded"] == 1
    assert record["proxy_refused"] == {**{reason: 0 for reason in parse.WCVS_REFUSALS}, "host": 1}
    assert b"lab-canary" not in out and "lab-canary" not in json.dumps(record)
    assert err.decode().splitlines()[0].endswith(" refused=1 upstream_failed=0 refused_host=1")
    assert len(server.seen) == 4


CLEAN_PARAMETERS = "{'technique': 'Parameters', 'hasError': False, 'errorMessages': None, 'isVulnerable': False, 'checks': None}"


# proxy_forwarded counted requests the target never answered
# alongside the ones it did, no record said how many went unanswered, and a run whose target answered no request the
# proxy forwarded still printed its report. Both tests failed before the fix.
def test_a_request_the_target_never_answers_is_counted_in_the_records(run):
    code, out, err, _ = run(f"fetch(); fetch(); report(site={{'results': [{CLEAN_COOKIES}, {CLEAN_PARAMETERS}]}})",
                            replies=(MISS, HIT, MISS, b"", MISS))
    assert code == 0
    assert json.loads(out)["knight_proxy"] == {"forwarded": 2, "upstream_failed": 1,
                                               "refused": {reason: 0 for reason in parse.WCVS_REFUSALS}}
    records = parse.wcvs_json_v1(out)
    assert [(r["proxy_forwarded"], r["proxy_upstream_failed"]) for r in records] == [(2, 1), (2, 1)]
    assert err.decode().splitlines()[0].endswith(" refused=0 upstream_failed=1")


def test_a_run_whose_target_answered_no_forwarded_request_prints_no_report(run):
    code, out, err, server = run("fetch(); fetch(); report()", replies=(MISS, HIT, MISS, b""))
    assert code == 2 and out == b""
    assert len(server.seen) == 5
    assert err.decode().splitlines()[0].endswith(" forwarded=2 buster_added=2 buster_kept=0 refused=0 upstream_failed=2")
    assert err.decode().splitlines()[1] == "cache: no request the proxy forwarded got a reply from the target"


# Forwarded was counted once a request was sent, so one whose connect failed
# counted as unanswered and not as forwarded, and a record could hold more unanswered requests than forwarded ones; and
# any bytes ending in a blank line counted as the target's answer, where the key check takes only an HTTP/1 reply. Both
# tests failed before the fix.
def test_a_request_whose_connect_fails_is_counted_forwarded_and_unanswered(proxied, monkeypatch):
    server, proxy, send = proxied(reply(b"X-Cache: MISS"))

    def unreachable():
        raise ConnectionRefusedError("refused")

    monkeypatch.setattr(proxy, "_upstream", unreachable)
    established, rest = send(b"GET /?knightcb=cb123456789012 HTTP/1.1\r\nHost: <authority>\r\n\r\n")
    assert established == b"HTTP/1.1 200 Connection established\r\n\r\n" and rest == b""
    proxy.stop()
    assert server.seen == []
    assert proxy.counts["forwarded"] == 1 and proxy.counts["upstream_failed"] == 1


def test_a_reply_that_is_not_an_http_head_is_no_answer(run):
    code, out, err, server = run("fetch(); report()", replies=(MISS, HIT, MISS, b"lab-canary\r\n\r\n"))
    assert code == 2 and out == b""
    assert len(server.seen) == 4
    assert err.decode().splitlines()[0].endswith(" forwarded=1 buster_added=1 buster_kept=0 refused=0 upstream_failed=1")
    assert err.decode().splitlines()[1] == "cache: no request the proxy forwarded got a reply from the target"


def test_a_report_that_already_holds_the_proxys_key_is_refused(run):
    # WCVS never writes knight_proxy; a report that holds it is not one WCVS wrote, so it is not printed.
    code, out, err, _ = run("fetch(); report(knight_proxy={'forwarded': 9, 'refused': {}})")
    assert code == 2 and out == b""
    assert err.decode().splitlines()[1] == "cache: the report already holds the proxy's counts"


def test_the_runs_buster_differs_from_one_run_to_the_next(run, tmp_path):
    busters = []
    for _ in range(2):
        code, _, _, server = run("fetch(); fetch('/'); report()")
        assert code == 0
        # Within a run, both requests WCVS sent with no buster carry the same one.
        first, second = (seen.split(b"\r\n", 1)[0].decode() for seen in server.seen[3:5])
        assert first.split("=")[1] == second.split("=")[1]
        busters.append(first.split("=")[1])
        shutil.rmtree(tmp_path / "out")
    assert busters[0] != busters[1]


@pytest.mark.parametrize(("body", "words"), [
    # WCVS writes its report when it starts, with this duration, and again when it ends; a run that never ended leaves it.
    ("fetch(); report(duration='Not finished yet'); sys.exit(0)", "cache: the report is of a scan that did not finish"),
    ("fetch(); report(duration='lab-canary'); sys.exit(0)", "cache: the report is of a scan that did not finish"),
    ("fetch(); report(duration=None); sys.exit(0)", "cache: the report is of a scan that did not finish"),
    ("fetch(); sys.exit(0)", "cache: wcvs did not leave exactly one report"),
    ("fetch(); report(); report(name='WCVS_2026-12-10_10-00-01_zZ9yY8xX_Report.json')", "cache: wcvs did not leave exactly one report"),
    ("fetch(); report(name='lab-canary.json')", "cache: wcvs did not leave exactly one report"),
    ("fetch(); open(os.path.join(gp, 'WCVS_2026-12-10_10-00-00_aB3dE5gH_Report.json'), 'w').write('lab-canary')",
     "cache: the report is not one JSON object"),
    ("fetch(); report(site={'url': 'http://lab-canary.lab.test:8080/'})", "cache: the report is not of the one URL this call names"),
    ("fetch(); report(websites=[])", "cache: the report is not of the one URL this call names"),
    ("fetch(); report(site={'cacheBuster': 'lab-canary'})", "cache: wcvs did not test with the knightcb cache buster"),
    ("fetch(); report(site={'cacheBusterFound': False, 'cacheBuster': ''})", "cache: wcvs did not test with the knightcb cache buster"),
    # A finished report with no request forwarded tested nothing.
    ("report(); sys.exit(0)", "cache: the proxy forwarded no request"),
])
def test_the_exit_code_and_the_claim_come_from_the_report_and_the_proxys_counts(run, body, words):
    code, out, err, _ = run(body)
    assert code == 2 and out == b""
    lines = err.decode().splitlines()
    assert len(lines) == 2 and lines[0].startswith("cache: proxy own_checks=2 key_checks=12 looks=2 ") and lines[1] == words
    assert "lab-canary" not in err.decode() and "edge.lab.test" not in err.decode()


@pytest.mark.parametrize("replies", [(MISS, HIT, HIT), (MISS, MISS, MISS), (HIT, HIT, MISS), (b"lab-canary",)])
def test_without_an_isolating_cache_key_wcvs_never_runs_and_the_call_ends_with_the_fixed_line(run, tmp_path, replies):
    code, out, err, server = run("fetch(); report()", replies=replies)
    assert code == 2 and out == b""
    assert err == b"not tested: no isolating cache key\n"
    assert not (tmp_path / "seen.json").exists()
    assert len(server.seen) <= 3


# --- Knight's own deception check, through the wrapper ---------------------------------------------------------------------


class Kept:
    """A site of one page that changes with each answer, behind a cache that keeps it under a path that ends in .css and nowhere else,
    or, with `whole`, under any path and query: every answer says hit or miss, and `seen` holds each request's own line."""

    def __init__(self, words: bytes = b"An ordinary page anybody may read. " * 8, chunked: bool = False) -> None:
        self.seen: list[str] = []
        self.held: dict[str, bytes] = {}
        self.words, self.chunked, self.count = words, chunked, 0
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port, self.stopping = self.sock.getsockname()[1], False
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def answer(self, path: str) -> tuple[bytes, bytes]:
        if path in self.held:
            return b"HIT", self.held[path]
        self.count += 1
        body = b"<html><body>\n<p>" + self.words + b"</p>\n<p>token %032d</p>\n</body></html>\n" % self.count
        if path.partition("?")[0].endswith(".css"):
            self.held[path] = body
        return b"MISS", body

    def _serve(self) -> None:
        while not self.stopping:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            with conn:
                conn.settimeout(5)
                data = b""
                while b"\r\n\r\n" not in data and (chunk := conn.recv(65536)):
                    data += chunk
                self.seen.append(data.split(b"\r\n", 1)[0].decode())
                word, body = self.answer(self.seen[-1].split(" ")[1])
                head = b"HTTP/1.1 200 OK\r\nContent-Type: Text/HTML; charset=utf-8\r\nX-Cache: " + word + b"\r\n"
                if self.chunked:
                    half = len(body) // 2
                    sent = b"".join(b"%x;a=b\r\n%s\r\n" % (len(part), part) for part in (body[:half], body[half:])) + b"0\r\n\r\n"
                    conn.sendall(head + b"Transfer-Encoding: chunked\r\n\r\n" + sent)
                else:
                    conn.sendall(head + b"Content-Length: %d\r\n\r\n" % len(body) + body)

    def close(self) -> None:
        self.stopping = True
        self.thread.join()
        self.sock.close()


@pytest.mark.parametrize("chunked", [False, True])
def test_a_page_the_cache_keeps_under_a_files_name_is_found_where_the_scanner_itself_cannot_run(cache, tmp_path, monkeypatch, capfdbinary, chunked):
    monkeypatch.setattr(cache, "BINARY", str(stand_in(tmp_path, "fetch(); report()")))
    site = Kept(chunked=chunked)
    try:
        code = cache.main(flags(address="127.0.0.1", port=str(site.port), rate="10000"))
    finally:
        site.close()
    out, err = capfdbinary.readouterr()
    # The cache keeps no two queries of / apart, so WCVS never ran, and the call says so beside what Knight's own check found.
    assert code == 0 and not (tmp_path / "seen.json").exists() and err.decode().splitlines()[-1] == "not tested: no isolating cache key"
    both = parse.wcvs_summarized_v1(out)
    own = both["summary"]["deception"]
    files = [n for n, path in enumerate(cache.deception.paths(own["word"]), 1) if path.partition("?")[0].endswith(".css")]
    assert own["page"] == "asked" and own["forms"]["found"] == files and len(files) == 22 and len(own["forms"]["not_kept"]) == 12
    assert both["summary"]["no_key"] is True and both["summary"]["proxy_forwarded"] == 75 and both["summary"]["proxy_upstream_failed"] == 0
    [record] = both["records"]
    assert (record["technique"], record["vulnerable"], record["checks"], record["cached"], record["void"]) == ("deception", True, 22, 22, 0)
    assert (record["scheme"], record["host"], record["port"], record["proxy_forwarded"]) == ("http", TARGET, site.port, 75)
    # Every path but the page's own holds the word, and the key check stopped at its second request.
    asked = [line.split(" ")[1] for line in site.seen]
    assert len(asked) == 77 and asked.count("/") == 3 and sum("knightcb" in path for path in asked) == 2
    assert all(path.startswith(f"/{own['word']}") for path in asked if path != "/" and "knightcb" not in path)


@pytest.mark.parametrize(("answer", "word"), [
    (MISS, "not_kept"), (reply(None), "untold"), (reply(b"Server-Timing: app;dur=12"), "untold"), (reply(b"Server-Timing: db;desc=cached"), "untold"),
    (reply(b"Server-Timing: app;dur=12, cdn-cache; desc=MISS"), "not_kept"),
], ids=["a cache that keeps nothing", "no cache header at all", "an application's timing", "an application's own cache", "a delivery network's miss"])
def test_a_check_that_asked_for_its_paths_is_a_result_and_clean_only_where_a_cache_says_so(cache, upstream, tmp_path, monkeypatch, capfdbinary, answer, word):
    monkeypatch.setattr(cache, "BINARY", str(stand_in(tmp_path, "fetch(); report()")))
    server = upstream(answer)
    assert cache.main(flags(address="127.0.0.1", port=str(server.port), rate="10000")) == 0
    out, err = capfdbinary.readouterr()
    assert err.decode().splitlines()[-1] == cache.NO_KEY and not (tmp_path / "seen.json").exists()
    both = parse.wcvs_summarized_v1(out)
    assert both["summary"]["no_key"] is True and both["summary"]["deception"]["forms"][word] == list(range(1, 35))
    assert f"cache: made-up paths are asked for, each beginning with /{both['summary']['deception']['word']}" in err.decode().splitlines()
    assert [(r["technique"], r["vulnerable"]) for r in both["records"]] == [("deception", False)]


@pytest.mark.parametrize(("headers", "kept"), [
    ([("x-cache", "Hit from cdn")], True), ([("age", "12")], True), ([("age", "0")], False), ([("x-cache", "Miss")], False), ([("cf-cache-status", "DYNAMIC")], False),
    *(([(name, value)], True) for name, value in (("x-cache-status", "STALE"), ("cf-cache-status", "EXPIRED"), ("x-cache-status", "UPDATING"), ("cf-cache-status", "REVALIDATED"))),
    ([("cache-status", "edge; fwd=uri-miss; stored")], False), ([("server-timing", "cdn-cache; desc=HIT")], True), ([("server-timing", "db;desc=hit")], None), ([("server-timing", "my-cdn-cache;desc=hit")], None),
    ([("content-type", "text/html")], None), ([], None),
])
def test_a_header_says_that_a_copy_was_kept_only_when_it_is_a_caches(cache, headers, kept):
    assert cache.copy_kept(headers) is kept


@pytest.mark.parametrize(("scheme", "port", "host"), [("http", "80", TARGET), ("https", "443", TARGET), ("http", "443", f"{TARGET}:443"), ("http", "8080", f"{TARGET}:8080")])
def test_the_check_asks_with_the_host_a_browser_sends(cache, scheme, port, host):
    # A site may answer another Host with a redirect to itself, and a cache keyed on the path alone would give that to every visitor.
    assert cache.parse_flags(flags(scheme=scheme, port=port)).visitor == host


def test_the_word_of_the_paths_is_said_before_the_first_of_them_is_asked_for(cache, monkeypatch, capfdbinary):
    # A call that is killed in the check has named it then too, since copies may lie in the target's cache.
    monkeypatch.setattr(cache.deception, "drawn", lambda: "kwzqbcdf")
    proxy = cache.Proxy(cache.Call("127.0.0.1", TARGET, 8080, 1000, 5), set())
    asked: list[str] = []

    def ask(path):
        if path != "/" and set(asked) <= {"/"}:
            assert capfdbinary.readouterr().err == b"cache: made-up paths are asked for, each beginning with /kwzqbcdf\n"
        asked.append(path)
        return cache.deception.Answer(200, "text/html", b"<p>a page</p>", False, True)

    monkeypatch.setattr(proxy, "ask", ask)
    assert cache.deceive(proxy)["word"] == "kwzqbcdf" and len(asked) == 75 and capfdbinary.readouterr().err == b""


def test_a_certificate_that_fails_during_the_check_sends_nothing_more_and_names_the_word(authority, over_https):
    good, bad = authority.leaf(TARGET)[0], authority.leaf("other.lab.test")[0]
    turned: list[int] = []

    def turn(sock, _name, _context):
        turned.append(1)
        if len(turned) > 5:
            sock.context = bad

    good.sni_callback = turn
    page = reply(b"X-Cache: MISS")
    code, out, err, s = over_https("fetch(); report()", good, replies=(page,), kept=())
    assert code == 0 and json.loads(out) == {"knight_run": {"refused": "cert_name", "opened": 5}} and len(s.requests) == 5 and len(turned) == 6
    assert re.search(rb"cache: made-up paths are asked for, each beginning with /[a-z]{8}\n", err)


def test_a_head_that_drips_ends_the_key_check_at_the_calls_timeout(cache):
    listener = socket.create_server(("127.0.0.1", 0))

    def drip() -> None:
        conn, _ = listener.accept()
        with conn:
            conn.recv(65536)
            try:
                for _ in range(80):
                    conn.sendall(b"H")
                    time.sleep(0.1)
            except OSError:
                pass

    thread = threading.Thread(target=drip, daemon=True)
    thread.start()
    started = time.monotonic()
    proxy = cache.Proxy(cache.Call("127.0.0.1", TARGET, listener.getsockname()[1], 1000, 1), set())
    assert proxy.probe("cb123456789012") is None and time.monotonic() - started < 4
    thread.join()
    listener.close()


@pytest.mark.parametrize(("rate", "at_once"), [(1, 2), (3, 6), (4, 8), (50, 8)])
def test_a_low_rate_asks_for_fewer_paths_at_once_so_none_waits_long(cache, monkeypatch, rate, at_once):
    monkeypatch.setattr(cache, "KEY_GAP", 2.0)
    asked: list[int] = []
    monkeypatch.setattr(cache.deception, "check", lambda ask, word, gap, blocks, at_once, begins: asked.append(at_once) or {})
    cache.deceive(cache.Proxy(cache.Call("127.0.0.1", TARGET, 8080, rate, 5), set()))
    assert asked == [at_once]


def test_an_answer_tells_its_date_and_whether_the_cache_stores_it(cache, upstream):
    server = upstream(reply(b"Cache-Status: edge; fwd=uri-miss; stored", extra=b"Date: Wed, 30 Dec 2026 10:00:00 GMT\r\n"),
                      reply(b"Cache-Status: edge; fwd=uri-miss; detail=stored-not"), reply(b"X-Cache: MISS; stored"))
    proxy = cache.Proxy(call_for(cache, server), set())
    first, second, third = proxy.ask("/"), proxy.ask("/"), proxy.ask("/")
    assert (first.date, first.stored, first.hit, first.told) == ("Wed, 30 Dec 2026 10:00:00 GMT", True, False, True)
    assert (second.date, second.stored) == (None, False) and third.stored is False


def test_an_answer_that_was_cut_off_is_none_to_the_check_and_still_the_targets(cache, upstream):
    server = upstream(b"HTTP/1.1 200 OK\r\nX-Cache: HIT\r\nContent-Length: 50\r\n\r\nhalf a page")
    proxy = cache.Proxy(call_for(cache, server), set())
    assert proxy.ask("/") is None and (proxy.counts["forwarded"], proxy.counts["upstream_failed"]) == (1, 0)


def test_a_found_page_stands_beside_the_scanners_own_results(run, cache, monkeypatch):
    # The same check beside a finished report: its word goes into the record of the scanner's own test, which found nothing.
    forms = {word: [] for word in parse.DECEPTION_FORMS} | {"found": [1, 2], "not_kept": list(range(3, 35))}
    seen = {"word": "kwzqbcdf", "page": "asked", "forms": forms, "signs": dict.fromkeys(parse.DECEPTION_SIGNS, 0)}
    real = cache.deceive
    monkeypatch.setattr(cache, "deceive", lambda proxy: {**real(proxy), **seen})
    both = CLEAN_COOKIES.replace("Cookies", "Cache Deception") + ", " + CLEAN_COOKIES
    code, out, _err, _ = run(f"fetch(); report(site={{'results': [{both}]}})")
    assert code == 0
    said = parse.wcvs_summarized_v1(out)
    assert [(r["technique"], r["vulnerable"], r["checks"], r["cached"]) for r in said["records"]] == [("deception", True, 2, 2), ("cookies", False, 0, 0)]
    assert said["summary"] == {"deception": seen}


def test_a_target_that_refuses_only_the_scanner_is_still_said_to_refuse_every_request(run):
    refused = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
    code, out, _err, _ = run(f"fetch(); report(site={{'results': [{CLEAN_COOKIES}]}})", replies=(MISS, HIT, MISS, refused, MISS))
    assert code == 0 and json.loads(out)["knight_proxy"]["target"] == {"refused": {"403": 1}, "blocked": True}


def whole(cache, *parts: bytes, close: bool = True, wait: float = 0.3):
    """cache._whole_answer of bytes a peer sends in `parts`, then closes, or, not `close`, says no more."""
    ours, theirs = socket.socketpair()
    with ours, theirs:
        for part in parts:
            theirs.sendall(part)
        if close:
            theirs.shutdown(socket.SHUT_WR)
        return cache._whole_answer(ours, time.monotonic() + wait)


HEAD = b"HTTP/1.1 200 OK\r\n"


@pytest.mark.parametrize(("parts", "close", "body", "came"), [
    ((HEAD + b"Content-Length: 4\r\n\r\n", b"page"), False, b"page", True),
    ((HEAD + b"Content-Length: 5\r\n\r\n", b"page"), True, None, False),
    ((HEAD + b"\r\npa", b"ge"), True, b"page", True),
    ((HEAD + b"\r\npa", b"ge"), False, None, False),
    ((HEAD + b"Transfer-Encoding: chunked\r\n\r\n4\r\npage\r\n0\r\n\r\n",), False, b"page", True),
    ((HEAD + b"Transfer-Encoding: chunked\r\n\r\n2;a=b\r\npa\r\n2\r\nge\r\n0\r\nX-T: 1\r\n\r\n",), False, b"page", True),
    ((HEAD + b"Transfer-Encoding: chunked\r\n\r\n4\r\npage\r\n",), True, None, False),
    ((HEAD + b"Transfer-Encoding: chunked\r\n\r\n+4\r\npage\r\n0\r\n\r\n",), True, None, False),
    ((HEAD + b"Transfer-Encoding: gzip, chunked\r\n\r\n",), True, None, False),
    ((HEAD + b"Content-Length: 4\r\nContent-Length: 5\r\n\r\npages",), True, None, False),
    ((HEAD + b"Content-Length: 999999999\r\n\r\npage",), True, None, True),
])
def test_an_answer_is_read_whole_or_not_judged(cache, parts, close, body, came):
    head, got, whole_ = whole(cache, *parts, close=close)
    assert head.startswith(b"HTTP/1.1 200") and (got, whole_) == (body, came)


@pytest.mark.parametrize(("parts", "close"), [((b"HTTP/1.1 200 OK\r\n",), True), ((b"SSH-2.0-x\r\n\r\n",), True)])
def test_what_is_no_http_answer_is_none(cache, parts, close):
    assert whole(cache, *parts, close=close) is None


def test_a_page_over_the_cap_is_not_read_to_its_end(cache, monkeypatch):
    monkeypatch.setattr(cache.visitor, "MAX_PAGE", 10)
    monkeypatch.setattr(cache.visitor, "MAX_ANSWER", 20)
    assert whole(cache, HEAD + b"\r\n" + b"x" * 30, close=False)[1:] == (None, True)
    assert whole(cache, HEAD + b"\r\n" + b"x" * 15)[1:] == (None, True)
    assert whole(cache, HEAD + b"Transfer-Encoding: chunked\r\n\r\nb\r\n" + b"x" * 11 + b"\r\n0\r\n\r\n")[1:] == (None, True)


# --- a run the clock stopped ----------------------------------------------------------------------------------------------


NONE_REFUSED = {reason: 0 for reason in parse.WCVS_REFUSALS}


def test_a_run_the_clock_stopped_says_how_far_it_came_and_what_it_had_confirmed(run, cache, monkeypatch):
    monkeypatch.setattr(cache, "WALL_SECONDS", 2)
    started = time.monotonic()
    code, out, err, server = run(
        "begins('Web Cache Deception', 'Cookie Poisoning'); fetch(); print('[+] Cookie lab-canary was successfully poisoned! cachebuster x', flush=True)\n"
        "print('[+] Reason: lab-canary was successfully poisoned!', flush=True); print('[+] Cookie b was successfully poisoned! cachebuster y', flush=True); print('[*] a cookie', flush=True); begins('CSS Poisoning'); fetch(); fetch('/', 'lab-canary.lab.test')\n"
        "report(duration='Not finished yet'); time.sleep(30)".replace("time.sleep", "__import__('time').sleep"))
    assert time.monotonic() - started < 20 and code == 0
    counts = {"forwarded": 2, "upstream_failed": 0, "refused": {**NONE_REFUSED, "host": 1}}
    own = json.loads(out)["knight_deception"]
    assert own_of(out)["page"] == "page_kept" and json.loads(out) == {"knight_deception": own, "knight_proxy": counts, "knight_run": {
        "began": ["deception", "cookies", "css"], "confirmed": {"deception": 0, "cookies": 2, "css": 0}}}
    assert b"lab-canary" not in out + err and err.decode().splitlines()[1:] == ["cache: wcvs ran past 2 seconds and was stopped"]
    # No record: nothing of a stopped scan is a finding, and nothing of it reads as clean.
    both = parse.wcvs_summarized_v1(out)
    assert both["records"] == [] and both["summary"] == {
        "began": ["deception", "cookies", "css"], "confirmed": {"deception": 0, "cookies": 2, "css": 0},
        "proxy_forwarded": 2, "proxy_upstream_failed": 0, "proxy_refused": {**NONE_REFUSED, "host": 1}, "deception": {"word": own["word"], "page": "page_kept"}}
    assert len(server.seen) == 5


def test_a_stopped_run_whose_target_answered_nothing_prints_no_word_of_how_far_it_came(run, cache, monkeypatch):
    monkeypatch.setattr(cache, "WALL_SECONDS", 1.5)
    code, out, err, _ = run("begins('Web Cache Deception'); fetch(); __import__('time').sleep(30)", replies=(MISS, HIT, MISS, b""))
    assert code == 2 and out == b"" and err.decode().splitlines()[1] == "cache: no request the proxy forwarded got a reply from the target"


def test_a_run_that_ends_goes_by_its_report_whatever_it_printed(run):
    # More than a pipe holds, so a WCVS nobody read would hang.
    code, out, _err, _ = run(f"begins('Header Poisoning'); print('[+] x\\n' * 40000, flush=True); fetch(); report(site={{'results': [{CLEAN_COOKIES}]}})")
    assert code == 0 and "knight_run" not in json.loads(out)
    assert [(r["technique"], r["vulnerable"]) for r in parse.wcvs_json_v1(out)] == [("cookies", False)]


LINE = b" " + b"-" * 62 + b"\n"  # as tests/fixtures/wcvs/printed.txt holds it
FOUND = b"[+] Header x-a was successfully poisoned! cachebuster knightcb: cb000000000001 poison: p1\n"


def heading(text: str) -> bytes:
    return LINE + b"| " + text.encode() + b"\n" + LINE


@pytest.mark.parametrize(("printed", "confirmed"), [
    (heading("Web Cache Deception") + heading("CSS Poisoning"), {"deception": 0, "css": 0}),
    # A style sheet's address is the target's text and can stand at the start of a line: one line of the three is no heading.
    (heading("CSS Poisoning") + b"| Header Poisoning\n" + FOUND, {"css": 1}),
    (heading("CSS Poisoning") + LINE + b"| Header Poisoning\n" + FOUND, {"css": 1}),
    (heading("CSS Poisoning") + b"| Header Poisoning\n" + LINE + FOUND, {"css": 1}),
    (heading("CSS Poisoning") + LINE + b"| Header Poisoning\nhttp://lab-canary/\n" + LINE + FOUND, {"css": 1}),
    (heading("CSS Poisoning") + LINE + b"| Header Poisoning and more\n" + LINE + FOUND, {"css": 1}),
    (heading("CSS Poisoning") + LINE + b" | Header Poisoning\n" + LINE + FOUND, {"css": 1}),
    # Never backwards, and never the same one twice, so no count starts again.
    (heading("Header Poisoning") + FOUND + heading("Cookie Poisoning") + heading("Header Poisoning") + FOUND, {"headers": 2}),
    # A confirmation is the start of a line alone, and one before any technique belongs to none.
    (FOUND + heading("Fat GET Poisoning") + b"x " + FOUND + FOUND.replace(b"] ", b"]") + FOUND, {"fatget": 1}),
    # What WCVS prints behind it starts alike and can quote the page, and a deception it words otherwise.
    (heading("Header Poisoning") + FOUND + b"".join(b"[+] " + word + FOUND[4:] for word in (b"URL: ", b"Reason: ", b"Reflections: ", b"Curl 1st Request: ")) + b"[+] a\n",
     {"headers": 1}),
    (heading("Web Cache Deception") + b"[+] /x.css was successfully decepted! appended: x\n", {"deception": 1}),
    # A few words of the page that look like a heading: fewer dashes, or none of WCVS's own space before them.
    (heading("CSS Poisoning") + b" ------\n| Header Poisoning\n ------\n" + FOUND, {"css": 1}),
    (heading("CSS Poisoning") + LINE[1:] + b"| Header Poisoning\n" + LINE[1:] + FOUND, {"css": 1}),
    (heading("Fat GET Poisoning") + b"y" * 9000 + FOUND, {"fatget": 0}),
    (b"\n\n" + heading("Parameter Encoding Poisoning").replace(b"\n", b"\r\n") + FOUND.replace(b"\n", b"\r\n"), {"encoding": 1}),
    (LINE + b"| Web Cache Deception\n", {}),
])
def test_only_wcvss_own_blocks_in_their_order_say_how_far_it_came(cache, printed, confirmed):
    for step in (len(printed), 1, 7):
        progress = cache.Progress()
        for at in range(0, len(printed), step):
            progress.feed(printed[at:at + step])
        assert progress.confirmed == confirmed and list(progress.confirmed) == list(confirmed), step
        assert len(progress._line) <= cache.MAX_LINE


def test_what_wcvs_really_printed_on_the_lab_is_read_as_far_as_it_came(cache):
    """All that WCVS 2.0.0 printed in its image on the staging lab over https, on a network with no way out. Failed before: the lines of dashes start with a space, so no technique had begun, and each of the six lines WCVS
    prints for one poisoning counted as one."""
    printed = (ROOT / "tests" / "fixtures" / "wcvs" / "printed.txt").read_bytes()
    progress = cache.Progress()
    progress.feed(printed)
    assert progress.confirmed == {"deception": 0, "cookies": 0, "css": 0, "forwarding": 2, "dos": 0, "headers": 1, "parameters": 0, "fatget": 0,
                                  "cloaking": 0, "pollution": 0, "encoding": 0}
    # As many as the report of the same run holds checks of each.
    report = parse.wcvs_json_v1((ROOT / "tests" / "fixtures" / "wcvs" / "lab-https.json").read_bytes())
    assert {r["technique"]: r["checks"] for r in report if r["vulnerable"]} == {"forwarding": 2, "headers": 1}
    # WCVS says so of a technique it was not asked for in the same form, and that one is none of the run's.
    assert b"| Skipping HTTP Request Smuggling Poisoning\n" in printed


def test_the_headings_are_the_techniques_the_run_asks_for_in_the_parsers_words_and_order(cache):
    assert tuple(cache.HEADINGS) == tuple(cache.TECHNIQUES.split(",")) == tuple(parse.WCVS_TECHNIQUES.values())
    assert cache.RUN_KEY == parse.SCAN_RUN_KEY and cache.PROXY_KEY == parse.WCVS_PROXY


# --- https: every connection's certificate first --------------------------------------------------------------------------


@pytest.fixture
def authority(cache, tmp_path, monkeypatch):
    made = Authority(tmp_path)
    monkeypatch.setattr(cache.tlspipe, "BUNDLE", str(made.bundle))
    return made


@pytest.fixture
def over_https(cache, tmp_path, monkeypatch, capfdbinary):
    """main() over https against `context`, whose front page is kept and whose next three replies pass the key check, with WCVS replaced by `body`."""
    made: list[TLSStandIn] = []

    def go(body: str, context, replies: tuple[bytes, ...] = (MISS, HIT, MISS, MISS), kept: tuple[bytes, ...] = KEPT) -> tuple[int, bytes, bytes, TLSStandIn]:
        left = [*kept, *(KEYED + (MISS,) if replies[:3] == (MISS, HIT, MISS) else replies[:3]), *replies[3:]]
        made.append(TLSStandIn(context, lambda _message, _raw: left.pop(0) if len(left) > 1 else left[0]))
        monkeypatch.setattr(cache, "BINARY", str(stand_in(tmp_path, body)))
        code = cache.main(flags(address="127.0.0.1", port=str(made[-1].port), rate="10000", scheme="https"))
        out, err = capfdbinary.readouterr()
        return code, out, err, made[-1]

    yield go
    for each in made:
        each.close()


def test_over_https_each_request_has_a_connection_and_a_checked_certificate_of_its_own(authority, over_https, tmp_path):
    asked: list[str] = []
    context = authority.leaf(TARGET)[0]
    context.sni_callback = lambda _sock, name, _context: asked.append(name)
    code, out, err, s = over_https(f"fetch(); fetch('/?knightcb=cb000000000001'); report(site={{'results': [{CLEAN_COOKIES}]}})", context)
    assert code == 0, err
    # The deception check's two, the twelve key checks, the page as a visitor gets it before and after, and the two WCVS sent, no
    # request more: each asked for the target by name, never by its address.
    assert len(s.requests) == s.handshakes == 18 and asked == [TARGET] * 18
    assert all(b"\r\nHost: edge.lab.test:%d\r\n" % s.port in each for each in s.requests)
    # WCVS itself was handed http, for the proxy, and the document says what was reached.
    assert json.loads((tmp_path / "seen.json").read_text())["argv"][1] == f"http://edge.lab.test:{s.port}/"
    assert json.loads(out)["knight_proxy"]["url"] == f"https://edge.lab.test:{s.port}/"
    [record] = parse.wcvs_json_v1(out)
    assert (record["scheme"], record["host"], record["port"]) == ("https", TARGET, s.port)


@pytest.mark.parametrize(("case", "word"), [("name", "cert_name"), ("expired", "cert_expired"), ("self_signed", "cert_untrusted"),
                                            ("other_authority", "cert_untrusted")])
def test_a_certificate_that_fails_ends_the_call_before_the_key_check_sends_a_byte(authority, over_https, tmp_path, case, word):
    signer = authority
    if case == "other_authority":
        (tmp_path / "other").mkdir()
        signer = Authority(tmp_path / "other", "Another test authority")
    context = signer.leaf("other.lab.test" if case == "name" else TARGET, expired=case == "expired", self_signed=case == "self_signed")[0]
    code, out, err, s = over_https("fetch(); report()", context)
    assert code == 0 and json.loads(out) == {"knight_run": {"refused": word, "opened": 0}}
    # One connection, and no second one after it.
    assert s.settled(1) and s.requests == [] and (s.handshakes, s.refused) == (0, 1)
    assert not (tmp_path / "seen.json").exists() and err.decode().count("\n") == 1 and b" forwarded=0 " in err and b" upstream_failed=0" in err
    assert parse.wcvs_summarized_v1(out) == {"records": [], "summary": {"refused": word, "opened": 0}}


def test_a_certificate_that_fails_while_wcvs_runs_stops_it(authority, over_https):
    good, bad = authority.leaf(TARGET)[0], authority.leaf("other.lab.test")[0]
    turned: list[int] = []

    def turn(sock, _name, _context):
        turned.append(1)
        if len(turned) > 16:
            sock.context = bad

    good.sni_callback = turn
    started = time.monotonic()
    code, out, _err, s = over_https("fetch(); fetch(); fetch(); __import__('time').sleep(30); report()", good)
    assert time.monotonic() - started < 15 and code == 0
    assert json.loads(out) == {"knight_run": {"refused": "cert_name", "opened": 16}}
    assert len(s.requests) == 16 and s.settled(17) and s.refused == 1 and len(turned) == 17


def test_a_port_that_speaks_no_tls_is_said_so_and_is_sent_no_request(cache, authority, capfdbinary):
    plain = PlainHTTP()
    try:
        code = cache.main(flags(address="127.0.0.1", port=str(plain.port), scheme="https"))
    finally:
        plain.close()
    out, err = capfdbinary.readouterr()
    assert (code, out, err) == (2, b"", b"not tested: no connection to the port got through a TLS handshake\n") and not any(b"GET" in read for read in plain.read)


def test_a_trust_list_that_cannot_be_read_runs_nothing(cache, tmp_path, monkeypatch, capfdbinary):
    monkeypatch.setattr(cache.tlspipe, "BUNDLE", str(tmp_path / "none.pem"))
    assert cache.main(flags(address="127.0.0.1", scheme="https")) == 2
    assert capfdbinary.readouterr() == (b"", b"cache: the trust list could not be read\n")


def test_a_refused_flag_runs_nothing(cache, tmp_path, monkeypatch, capfdbinary):
    monkeypatch.setattr(cache, "BINARY", str(stand_in(tmp_path, "report()")))
    assert cache.main(flags(address="lab-canary.lab.test")) == 2
    out, err = capfdbinary.readouterr()
    assert out == b"" and err == b"cache: the address is not an IP address\n"
    assert not (tmp_path / "seen.json").exists()


def test_the_wall_clock_sits_under_the_profiles_timeout(cache):
    profile = yaml.safe_load(PROFILE.read_text(encoding="utf-8"))
    assert cache.WALL_SECONDS + 60 == profile["timeout_seconds"]
    assert profile["inputs"]["timeout"]["max"] == cache.MAX_TIMEOUT
    assert profile["parser"] == "wcvs_json_v1" and profile["build"] == "wcvs" and profile["binary"] == "/opt/knight/cache.py"


# --- the build from source ---------------------------------------------
# WCVS 2.0.0's release binaries carry golang.org/x/net v0.43.0 (GO-2026-5026), golang.org/x/text v0.28.0
# (GO-2026-5970) and github.com/klauspost/compress v1.18.0 (GHSA-fpmh-frq8-7rj8, GHSA-259r-337f-4rfw), the release's
# own pins. The image builds WCVS from its 2.0.0 commit through the Go module proxy, as
# containers/naabu/ builds naabu: containers/wcvs/go.mod names WCVS as a tool and raises the three modules past the release's pins, go.sum
# checks every module, and the trust row is gosumdb. Each test below failed before the fix
WCVS_MODULE = "github.com/Hackmanit/Web-Cache-Vulnerability-Scanner"
# The Go module proxy's name for the commit WCVS tagged 2.0.0 (the tag has no v, so it is no module version).
WCVS_COMMIT = "v0.0.0-20250824140513-dcbff2215b7a"
# What the 2.0.0 release's own go.mod requires, and what containers/wcvs/go.mod raises each to.
RELEASE_PINS = {"golang.org/x/net": "v0.43.0", "golang.org/x/text": "v0.28.0", "github.com/klauspost/compress": "v1.18.0"}
RAISED = {"golang.org/x/net": "v0.64.0", "golang.org/x/text": "v0.44.0", "github.com/klauspost/compress": "v1.20.2"}


def _semver(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", version).groups())


def _requires(text: str) -> dict[str, str]:
    return dict(re.findall(r"(?m)^\s*(?:require\s+)?(\S+) (v\S+)(?:\s|$)", text))


def test_wcvs_go_mod_names_the_release_commit_as_a_tool_and_raises_three_modules():
    mod = (ROOT / "containers/wcvs" / "go.mod").read_text(encoding="utf-8")
    assert mod.startswith("module knight/wcvs\n") and f"\ntool {WCVS_MODULE}\n" in mod
    requires = _requires(mod)
    assert requires[WCVS_MODULE] == WCVS_COMMIT
    for module, version in RAISED.items():
        assert requires[module] == version, module
        assert _semver(version) > _semver(RELEASE_PINS[module]), module
    sums = (ROOT / "containers/wcvs" / "go.sum").read_text(encoding="utf-8").splitlines()
    for module, version in {WCVS_MODULE: WCVS_COMMIT, **RAISED}.items():
        assert [line for line in sums if line.startswith(f"{module} {version} h1:")], module


def test_the_build_stops_once_the_release_pins_the_raised_versions_itself():
    # The Dockerfile reads the go.mod of the WCVS module it downloaded and stops unless it still requires each module at
    # the release's own pin, the one containers/wcvs/go.mod raises. A bump to a release that raised them itself stops the build, and
    # this test then fails until the raise is dropped or moved past the new pin, so the raise never rots.
    text = (ROOT / "containers/wcvs" / "Dockerfile").read_text(encoding="utf-8")
    checked = dict(re.findall(r"\^\[\[:space:\]\]\+((?:golang\.org/x|github\.com/klauspost)/[a-z]+) (v[0-9.]+)\(", text.replace("\\.", ".")))
    assert checked == RELEASE_PINS
    requires = _requires((ROOT / "containers/wcvs" / "go.mod").read_text(encoding="utf-8"))
    for module, pin in checked.items():
        assert _semver(requires[module]) > _semver(pin), module


def test_the_wcvs_image_builds_from_source_offline_after_one_checked_download():
    lines = [" ".join(line.split()) for line in re.sub(r"\\\n", " ", (ROOT / "containers/wcvs" / "Dockerfile").read_text(encoding="utf-8")).splitlines()]
    froms = [line for line in lines if line.startswith("FROM ")]
    naabu = [line for line in (ROOT / "containers/naabu" / "Dockerfile").read_text(encoding="utf-8").splitlines() if line.startswith("FROM golang:")]
    # The Go builder is naabu's, by the same digest, and the image Knight runs keeps its Python base.
    assert froms[0] == naabu[0].split(" AS ")[0] + " AS build"
    assert froms[1].startswith("FROM python:3.15-slim-trixie@sha256:")
    assert not [line for line in lines if line.startswith("ADD ")]
    runs = [line for line in lines if line.startswith("RUN ")]
    # One step reaches the module proxy: the download, which go.sum checks.
    assert [line for line in runs if "--network=none" not in line] == ["RUN go mod download"]
    # From the module proxy alone, and go.sum held unchanged across it (supply._go_runs holds the shape).
    assert "ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org" in lines
    assert runs[runs.index("RUN go mod download") + 1] == "RUN --network=none cmp go.sum /knight/go.sum && go mod verify"
    [build] = [line for line in runs if "go build" in line]
    assert "GOPROXY=off" in build and f" {WCVS_MODULE}" in build and "-trimpath" in build
    assert "-o /out/wcvs.bin " in build and "COPY --from=build /out/wcvs.bin /opt/knight/bin/wcvs" in lines


def test_wcvs_installs_through_the_go_checksum_database_off_the_exempt_list():
    from knight import supply

    [row] = [row for row in supply.trust_rows() if row.tool == "web-cache-vulnerability-scanner"]
    [naabu] = [row for row in supply.trust_rows() if row.tool == "naabu"]
    assert (row.kind, row.identity, row.hosts) == ("gosumdb", naabu.identity, naabu.hosts)
    assert "web-cache-vulnerability-scanner" not in supply.NO_IDENTITY_EXEMPT
    assert "web-cache-vulnerability-scanner" not in supply.EXEMPT_WORDS
    lock = json.loads((ROOT / "containers/wcvs" / "tool.lock").read_text(encoding="utf-8"))
    assert lock["signer"] == {"kind": "gosumdb", "identity": naabu.identity}
    [module] = lock["artifacts"]
    assert (module["name"], module["path"], module["version"]) == ("module", WCVS_MODULE, WCVS_COMMIT)
    assert lock["version"] == WCVS_COMMIT[1:]
    assert supply.pin_problems(ROOT / "containers/wcvs", lock, row) == []


# A gateway's reply is no answer of the target's, and what the target refused is counted by status. Each
# test but the one that says so failed before: the proxy read no status.
def status_reply(status: bytes) -> bytes:
    return reply(b"X-Cache: MISS").replace(b"200 OK", status, 1)


FORBIDDEN, GONE_AWAY, FAILED_ON_IT = (status_reply(s) for s in (b"403 Forbidden", b"503 Service Unavailable", b"500 Internal Server Error"))


@pytest.mark.parametrize(("replies", "failed", "target"), [
    ((FORBIDDEN,) * 3, 0, {"refused": {"403": 3}, "blocked": True}),
    ((FORBIDDEN, MISS, GONE_AWAY), 1, {"refused": {"403": 1, "503": 1}, "blocked": False}),
    ((FORBIDDEN, status_reply(b"302 Found"), FORBIDDEN), 0, {"refused": {"403": 2}, "blocked": False}),
    ((status_reply(b"401 Unauthorized"),) * 3, 0, {"refused": {"401": 3}, "blocked": False}),
    ((FORBIDDEN, FORBIDDEN, GONE_AWAY), 1, {"refused": {"403": 2, "503": 1}, "blocked": True}),
    ((FORBIDDEN, status_reply(b"404 Not Found"), FORBIDDEN), 0, {"refused": {"403": 2}, "blocked": False}),
], ids=["403-to-all", "a-gateways-among-them", "a-redirect-is-an-answer", "a-sign-in-everywhere", "refused-but-for-a-gateway", "a-404-is-an-answer"])
def test_the_proxy_counts_what_the_target_refused_by_status(run, replies, failed, target):
    code, out, err, server = run(f"fetch(); fetch(); fetch(); report(site={{'results': [{CLEAN_COOKIES}, {CLEAN_PARAMETERS}]}})", replies=(MISS, HIT, MISS, *replies, MISS))
    assert code == 0, err
    counts = json.loads(out)["knight_proxy"]
    assert counts["forwarded"] == 3 and counts["upstream_failed"] == failed and counts["target"] == target
    for record in parse.wcvs_json_v1(out):
        assert record["proxy_target_refused"] == target["refused"] and record["proxy_target_blocked"] is target["blocked"]
    # The reply still reaches the scanner, whatever its status.
    assert len(server.seen) == 6


def test_a_run_a_gateway_alone_answered_prints_no_report(run):
    code, out, err, _ = run("fetch(); fetch(); report()", replies=(MISS, HIT, MISS, GONE_AWAY))
    assert code == 2 and out == b"" and err.decode().splitlines()[0].endswith(" upstream_failed=2")


def test_a_site_that_fails_on_a_poisoned_request_refused_nothing(run):
    # New: it holds the exception the proxy makes for what a technique looks for.
    code, out, _err, _ = run(f"fetch(); report(site={{'results': [{CLEAN_COOKIES}]}})", replies=(MISS, HIT, MISS, FAILED_ON_IT, MISS))
    assert code == 0 and json.loads(out)["knight_proxy"] == {"forwarded": 1, "upstream_failed": 0, "refused": {reason: 0 for reason in parse.WCVS_REFUSALS}}


def test_the_proxy_holds_the_harnesss_gateway_set_and_no_status_of_its_own(cache):
    assert cache.GATEWAY == parse.GATEWAY and cache.BLOCKS < parse.BLOCKS


@pytest.mark.parametrize("target", [
    {"refused": {"403": 4}, "blocked": True}, {"refused": {"503": 1}, "blocked": True}, {"refused": {"404": 1}, "blocked": False}, {"refused": {}, "blocked": False},
    {"refused": {"403": 1}}, {"refused": {"403": 1}, "blocked": 0}, {"refused": {"403": 1}, "blocked": False, "more": 1}, None,
], ids=["more-than-were-answered", "a-gateways-the-count-lacks", "no-block", "none", "half-of-it", "no-yes-or-no", "one-key-more", "null"])
def test_the_parser_refuses_refusals_that_do_not_fit_the_proxys_counts(run, target):
    _code, out, _err, _ = run(f"fetch(); report(site={{'results': [{CLEAN_COOKIES}]}})")
    doc = json.loads(out)
    assert parse.wcvs_json_v1(json.dumps(doc).encode())
    doc["knight_proxy"].update(forwarded=3, target=target)
    with pytest.raises(parse.ParseError, match="what the target refused do not fit"):
        parse.wcvs_json_v1(json.dumps(doc).encode())
