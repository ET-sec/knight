"""Knight's Web Cache Vulnerability Scanner wrapper (containers/wcvs/cache.py), run in this process with this interpreter.

The wrapper is the image's entrypoint. It checks each flag Knight's profile hands it, proves the
cache keys the knightcb query parameter before any probe, starts its own proxy on the
loopback address, which forwards only requests it parsed and wrote out again (condition 2), runs WCVS through that
proxy, and takes its exit code and the tested claim from the finished report and the proxy's counts, never from WCVS's
own exit status (condition 3). No test here needs Docker or WCVS itself: a small local server stands in for the
target, and a stand-in script for WCVS. Each test below failed before the fix: containers/wcvs/ had no cache.py (condition 4).
"""

from __future__ import annotations

import importlib.util
import json
import re
import shutil
import socket
import sys
import threading
from pathlib import Path

import pytest
import yaml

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


def _load():
    spec = importlib.util.spec_from_file_location("cache_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in the build folder: the image hash leaves it out, and the binding refuses a folder that holds one.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@pytest.fixture
def cache(tmp_path, monkeypatch):
    mod = _load()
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


def reply(cache_header: bytes | None = b"X-Cache: MISS", body: bytes = b"ok", extra: bytes = b"") -> bytes:
    head = b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: keep-alive\r\n"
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


def test_no_built_argv_ever_holds_a_forbidden_flag_and_the_profile_forbids_every_one(cache):
    for rate in ("1", "10000"):
        argv = cache.command(cache.parse_flags(flags(rate=rate)), 1)
        assert not _names(argv) & NEVER
        assert "file:" not in " ".join(argv)
    profile = yaml.safe_load(PROFILE.read_text(encoding="utf-8"))
    assert {flag.lstrip("-") for flag in profile["forbidden_flags"]} == NEVER
    assert profile["argv_by_profile"]["http"] == [
        "web-cache-vulnerability-scanner", "--address", "{resolved_ip}", "--target", "{target}", "--port", "{inputs.port}",
        "--scheme", "http", "--rate", "{limits.requests_per_second_per_target}", "--timeout", "{inputs.timeout}"]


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
    flags(scheme="https"),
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
    monkeypatch.setattr(cache.secrets, "randbelow", lambda n: next(draws))
    a, b = cache.buster(), cache.buster()
    assert (a, b) == ("cb100000000005", "cb100000000007")
    assert cache.Proxy(call, avoid={a, b}).buster == "cb100000000009"
    # The key check's B is drawn again until it differs from A.
    draws = iter([3, 3, 4])
    assert cache.key_busters() == ("cb100000000003", "cb100000000004")


# --- the cache key check ------------------------------------------------------------------

HIT, MISS = reply(b"X-Cache: HIT"), reply(b"X-Cache: MISS")


def _key_check(cache, server: Upstream) -> bool:
    proxy = cache.Proxy(call_for(cache, server), avoid=set())
    return cache.key_check(proxy, "cb111111111111", "cb222222222222")


@pytest.mark.parametrize(("replies", "isolated"), [
    ((MISS, HIT, MISS), True),
    ((reply(b"Age: 0"), reply(b"Age: 3"), reply(None)), True),
    ((reply(b"cf-cache-status: MISS"), reply(b"cf-cache-status: HIT"), reply(b"cf-cache-status: MISS")), True),
    ((reply(b"Cache-Status: lab; fwd=miss"), reply(b"Cache-Status: lab; hit"), reply(b"Cache-Status: lab; fwd=miss")), True),
    # The cache ignores the query string: B is served from A's entry.
    ((MISS, HIT, HIT), False),
    # No cache answers at all.
    ((MISS, MISS, MISS), False),
    ((reply(None), reply(None), reply(None)), False),
    # A is already cached before Knight sent it.
    ((HIT, HIT, MISS), False),
    # A header WCVS reads by a rule of its own is not taken as a hit.
    ((reply(b"X-Cache-Hits: 0"), reply(b"X-Cache-Hits: 1"), reply(b"X-Cache-Hits: 0")), False),
    # No reply head.
    ((b"lab-canary",), False),
])
def test_the_key_check_needs_a_miss_then_a_hit_on_a_and_a_miss_on_b(cache, upstream, replies, isolated):
    server = upstream(*replies)
    assert _key_check(cache, server) is isolated
    lines = [seen.split(b"\r\n", 1)[0] for seen in server.seen]
    assert lines[:3] == [b"GET /?knightcb=cb111111111111 HTTP/1.1", b"GET /?knightcb=cb111111111111 HTTP/1.1",
                         b"GET /?knightcb=cb222222222222 HTTP/1.1"][:len(lines)]
    assert all(seen.endswith(b"\r\nHost: edge.lab.test:%d\r\nConnection: close\r\n\r\n" % server.port) for seen in server.seen)


def test_the_key_checks_probes_send_the_one_host_the_proxy_forwards(cache, upstream):
    # The key check proves the cache keys knightcb for requests with this Host, so WCVS's requests must carry the same
    # one (finding M1): each probe as the target saw it passes the proxy's own Host rule, and its Host line is the
    # call's authority.
    server = upstream(MISS, HIT, MISS)
    call = call_for(cache, server)
    assert _key_check(cache, server) is True
    assert len(server.seen) == 3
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


@pytest.fixture
def run(cache, upstream, tmp_path, monkeypatch, capfdbinary):
    """main() against a stand-in target whose first three replies pass the key check, with WCVS replaced by `body`."""

    def go(body: str, replies: tuple[bytes, ...] = (MISS, HIT, MISS, MISS)) -> tuple[int, bytes, bytes, Upstream]:
        server = upstream(*replies)
        monkeypatch.setattr(cache, "BINARY", str(stand_in(tmp_path, body)))
        code = cache.main(flags(address="127.0.0.1", port=str(server.port), rate="10000"))
        out, err = capfdbinary.readouterr()
        return code, out, err, server

    return go


@pytest.mark.parametrize("exit_code", [0, 1, 3])
def test_a_finished_report_of_the_calls_url_is_printed_whatever_wcvs_exits_with(run, cache, tmp_path, exit_code):
    code, out, err, server = run(f"fetch(); report(); fetch('/?knightcb=cb000000000001'); sys.exit({exit_code})")
    assert code == 0
    doc = json.loads(out)
    assert doc["duration"] == "2m3.25s" and doc["websites"][0]["url"] == f"http://edge.lab.test:{server.port}/"
    # The report's bytes, with one key put first: the proxy's forwarded count, the count of those the target
    # did not answer and its refused count for
    # every reason it has, closed words and whole numbers only.
    counts = {"forwarded": 2, "upstream_failed": 0, "refused": {reason: 0 for reason in cache.REASONS}}
    report_bytes = (tmp_path / "out" / "WCVS_2026-12-10_10-00-00_aB3dE5gH_Report.json").read_bytes()
    assert out == b'{"knight_proxy":' + json.dumps(counts, separators=(",", ":")).encode() + b"," + report_bytes[1:]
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
    assert err == b"cache: proxy key_checks=3 connects=2 forwarded=2 buster_added=1 buster_kept=1 refused=0 upstream_failed=0\n"


CLEAN_COOKIES = "{'technique': 'Cookies', 'hasError': False, 'errorMessages': None, 'isVulnerable': False, 'checks': None}"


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
    assert len(lines) == 2 and lines[0].startswith("cache: proxy key_checks=3 ") and lines[1] == words
    assert "lab-canary" not in err.decode() and "edge.lab.test" not in err.decode()


@pytest.mark.parametrize("replies", [(MISS, HIT, HIT), (MISS, MISS, MISS), (HIT, HIT, MISS), (b"lab-canary",)])
def test_without_an_isolating_cache_key_wcvs_never_runs_and_the_call_ends_with_the_fixed_line(run, tmp_path, replies):
    code, out, err, server = run("fetch(); report()", replies=replies)
    assert code == 2 and out == b""
    assert err == b"not tested: no isolating cache key\n"
    assert not (tmp_path / "seen.json").exists()
    assert len(server.seen) <= 3


def test_the_wrapper_stops_wcvs_at_its_wall_clock(run, cache, monkeypatch):
    monkeypatch.setattr(cache, "WALL_SECONDS", 1)
    code, out, err, _ = run("fetch(); report(duration='Not finished yet'); import time; time.sleep(30)")
    assert code == 2 and out == b""
    assert err.decode().splitlines()[1] == "cache: wcvs ran past 1 seconds and was stopped"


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
    code, out, err, server = run(f"fetch(); fetch(); fetch(); report(site={{'results': [{CLEAN_COOKIES}, {CLEAN_PARAMETERS}]}})", replies=(MISS, HIT, MISS, *replies))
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
    code, out, _err, _ = run(f"fetch(); report(site={{'results': [{CLEAN_COOKIES}]}})", replies=(MISS, HIT, MISS, FAILED_ON_IT))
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
