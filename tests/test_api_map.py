"""containers/api-map/map.py, the static half of the API mapper: the tokenizer that reads
endpoint paths out of script text without running it, and the fetcher that GETs the listed same-origin scripts.

The api-map folder is an image build folder, and images.source_sha256 refuses one that holds __pycache__, so the
module is loaded with bytecode writing off and a test checks no __pycache__ was left behind."""

import contextlib
import hashlib
import http.client
import http.server
import importlib.util
import json
import re
import signal
import socket
import ssl
import sys
import threading
import time
import tracemalloc
from pathlib import Path

import pytest

from knight import findings, naming

ROOT = Path(__file__).resolve().parents[1]
HOST = "app.example.test"
LOOPBACK = "127.0.0.1"


def load_mapper(name="api_map_under_test"):
    spec = importlib.util.spec_from_file_location(name, ROOT / "containers/api-map" / "map.py")
    mod = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    sys.modules[name] = mod  # its dataclasses look their module up by name while it loads
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@pytest.fixture(scope="module")
def mapper():
    return load_mapper()


def found(mapper, text, scheme="http", port=80):
    return [(e.path, e.method) for e in mapper.endpoints(text, mapper.Origin(scheme, HOST, port))]


# The tokenizer.


def test_a_fetch_with_no_options_is_a_get_and_its_method_word_is_taken_when_it_sits_in_the_call(mapper):
    text = 'fetch("/api/me"); fetch(\'/api/orders\', {method: "POST", body: x}); fetch("/api/opaque", opts);'
    assert found(mapper, text) == [("/api/me", "GET"), ("/api/orders", "POST"), ("/api/opaque", None)]


def test_an_xhr_open_takes_the_method_literal_before_the_path(mapper):
    assert found(mapper, 'xhr.open("DELETE", "/api/orders/7"); r.open(m, "/api/x")') == [
        ("/api/orders/7", "DELETE"), ("/api/x", None)]


@pytest.mark.parametrize("call,method", [("axios.get", "GET"), ("client.post", "POST"), ("api.put", "PUT"),
                                         ("http.patch", "PATCH"), ("this.$http.delete", "DELETE"),
                                         ("axios.head", "HEAD")])
def test_a_client_wrapper_names_the_method(mapper, call, method):
    assert found(mapper, f'{call}("/api/items")') == [("/api/items", method)]


def test_a_bare_path_literal_is_found_with_no_method(mapper):
    assert found(mapper, 'const BASE = "/api/v2/users";') == [("/api/v2/users", None)]


def test_variable_segments_are_written_as_braces(mapper):
    text = 'fetch(`/api/orders/${id}/items/${n + 1}`); a = "/api/users/{userId}"; b = "/api/carts/:cartId/lines"'
    assert found(mapper, text) == [("/api/orders/{}/items/{}", "GET"), ("/api/users/{}", None),
                                   ("/api/carts/{}/lines", None)]


def test_a_query_or_fragment_is_cut_from_the_path(mapper):
    assert found(mapper, 'fetch("/api/search?q=" + q); x = "/app#/route"') == [("/api/search", "GET"), ("/app", None)]


def test_an_absolute_url_counts_only_on_the_origin(mapper):
    text = ('fetch("http://app.example.test/api/a"); fetch("http://app.example.test:80/api/b");'
            'fetch("https://app.example.test/api/c"); fetch("http://other.example.test/api/d");'
            'fetch("//cdn.example.test/api/e"); fetch("http://app.example.test:8080/api/f")')
    assert found(mapper, text) == [("/api/a", "GET"), ("/api/b", "GET")]


def test_comments_and_text_that_is_not_a_path_give_nothing(mapper):
    text = ('// fetch("/api/commented")\n/* "/api/blocked" */ x = "hello world"; y = "/"; z = "/ api"; w = "api/x";'
            ' v = "/api/\\u0000"; u = "/' + "a" * 300 + '"; t = "/api/\x01x"; s = "/café"')
    assert found(mapper, text) == []


def test_each_path_is_kept_once_per_method_with_its_first_offset(mapper):
    text = 'fetch("/api/me"); fetch("/api/me"); axios.post("/api/me")'
    got = mapper.endpoints(text, mapper.Origin("http", HOST, 80))
    assert [(e.path, e.method, e.offset) for e in got] == [("/api/me", "GET", 6), ("/api/me", "POST", 47)]


def test_the_endpoints_of_one_script_are_capped(mapper):
    text = ";".join(f'"/api/p{i}"' for i in range(mapper.MAX_PER_SCRIPT + 50))
    got = mapper.endpoints(text, mapper.Origin("http", HOST, 80))
    assert len(got) == mapper.MAX_PER_SCRIPT


# Where a script names more paths than one script keeps, the unread offset is where the last kept path ends. A script
# that names exactly its cap, with nothing after, has none.
def test_a_script_that_names_more_paths_than_its_cap_says_the_rest_was_not_read(mapper):
    origin, last = mapper.Origin("http", HOST, 80), f'"/api/p{mapper.MAX_PER_SCRIPT - 1}"'
    text = ";".join(f'"/api/p{i}"' for i in range(mapper.MAX_PER_SCRIPT + 50))
    unread: list[int] = []
    assert len(mapper.endpoints(text, origin, None, unread)) == mapper.MAX_PER_SCRIPT
    assert unread == [text.index(last) + len(last)]
    exact, unread = ";".join(f'"/api/p{i}"' for i in range(mapper.MAX_PER_SCRIPT)), []
    assert len(mapper.endpoints(exact, origin, None, unread)) == mapper.MAX_PER_SCRIPT and unread == []


def test_an_unclosed_string_or_template_ends_the_scan_without_an_error(mapper):
    assert found(mapper, 'fetch("/api/a"); x = "/api/unclosed') == [("/api/a", "GET")]
    assert found(mapper, 'fetch(`/api/b/${') == []


@contextlib.contextmanager
def no_hang(seconds: int):
    """Fail the test in `seconds` instead of letting a scan that never ends hold the run."""

    def give_up(*args):
        raise TimeoutError(f"the scan took more than {seconds} seconds")

    old = signal.signal(signal.SIGALRM, give_up)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


# Failed before: a template literal was read one character at a time into a string that
# was copied for each, so its cost grew with the square of its length. 800,000 characters took 7.3 seconds, and a
# script that is one template at the 4 MiB body cap about 200, so a hostile script could hold a map call until
# Knight's own timeout killed it. Failed before the fix: the alarm went off.
@pytest.mark.parametrize("shape", ["one template", "one piece after a substitution", "escapes", "one quoted string"])
def test_a_literal_as_long_as_the_body_cap_is_read_in_time_that_grows_with_its_length(mapper, shape):
    size = mapper.MAX_BODY - 16
    text = {"one template": "`" + "a" * size + "`", "one piece after a substitution": "`${x}" + "a" * size + "`",
            "escapes": "`" + "\\n" * (size // 2) + "`", "one quoted string": "'" + "a" * size + "'"}[shape]
    with no_hang(90):
        lits = mapper.literals(text)
    assert len(lits) == 1 and (lits[0].start, lits[0].end) == (0, len(text))
    assert sum(len(piece) for piece in lits[0].pieces) == len(text) - (6 if shape == "one piece after a substitution" else 2)


# A slash that opens no comment is told by what stands before it (read). A reader that takes the two slashes of
# /^https?:\/\// for a comment loses the rest of the line, which in a bundle is the rest of the script, and one that
# lets a quote or backtick inside a regular expression open a string misreads every literal after it.
@pytest.mark.parametrize("text", [
    'var r=/^https?:\\/\\//;fetch("/api/after")',
    'if(/["\']/.test(s))fetch("/api/after")',
    'x=a.replace(/\\/+$/,"");fetch("/api/after")',
    'return/[`]/.test(s)||fetch("/api/after")',
    'if(ok)/^\\/x\\/"/.test(p)&&fetch("/api/after")',
    'var r = /[/"]/g; fetch("/api/after")',
    # Inside a template's substitution, and after a comment, by the same rules: a quote or brace in such a regular
    # expression closes nothing, and a word in a comment does not count as a name before the slash.
    'var q=`<a title="${s.replace(/"/g,"&quot;")}">`;fetch("/api/after")',
    'var q=`${s.replace(/[{]/g,"")}`;fetch("/api/after")',
    "var q=`${s.replace(/'/g,\"\")}`;fetch(\"/api/after\")",
    '// quotes\n/"/.test(s);fetch("/api/after")',
    'x = /* c */ /["]/.test(y);fetch("/api/after")',
])
def test_a_regular_expression_is_skipped_and_the_paths_after_it_on_its_line_are_found(mapper, text):
    assert ("/api/after", "GET") in found(mapper, text)
    assert mapper.read(text)[1] is None


def test_a_division_is_read_as_one_and_the_paths_after_it_are_found(mapper):
    text = 'a=b/2;c=(x+y)/z;d=n++/2;e=arr[0]/4;f="x".length/2;g=f(a)/"/api/x".length;h=a.in/2;i=o.return/3;fetch("/api/after")'
    assert found(mapper, text) == [("/api/x", None), ("/api/after", "GET")]
    assert mapper.read(text)[1] is None


# An unclosed literal, comment or regular expression, and a slash the reader cannot tell (after a closing brace, a
# block's or an object's), each stop the reader at its offset, and what came before is kept.
@pytest.mark.parametrize("text,at", [
    ('fetch("/api/a"); x = "/api/unclosed', 21),
    ('fetch("/api/a"); x = `/api/${', 21),
    ('fetch("/api/a"); /* open', 17),
    ('fetch("/api/a"); r = /unclosed\nfetch("/api/b")', 21),
    ('fetch("/api/a"); if(a){b()}/x/.test(c); fetch("/api/b")', 27),
])
def test_what_the_reader_cannot_read_stops_it_at_an_offset_and_what_came_before_is_kept(mapper, text, at):
    assert mapper.read(text)[1] == at and text[at] in "\"`/"
    assert found(mapper, text) == [("/api/a", "GET")]


def test_deep_nesting_and_long_runs_are_read_with_no_recursion_in_time_that_grows_with_their_length(mapper):
    # The reader holds what is open on a stack of its own, so a script of nested templates costs no Python frames.
    for text in ("`${" * 100000, "(" * 300000, "a/" * 150000, "=/a/;" * 60000, ("`${`" * 30000) + ("`}`" * 30000)):
        with no_hang(30):
            mapper.read(text)
    assert mapper.read("`${" * 100000)[1] == 0


def test_a_template_literal_keeps_the_pieces_it_kept_before(mapper):
    lits = mapper.literals("`/api/${a}/x/${b(`${c}`)}`; `plain`; `${only}`; `a\\`b${c}\\${d}`")
    assert [lit.pieces for lit in lits] == [["/api/", "", "/x/", "", ""], ["plain"], ["", "", ""], ["a\\`b", "", "\\${d}"]]


def test_the_scan_never_runs_or_imports_the_script(mapper, tmp_path):
    marker = tmp_path / "ran"
    text = f'__import__("os").mknod("{marker}"); fetch("/api/x")'
    assert ("/api/x", "GET") in found(mapper, text)
    assert not marker.exists()
    source = (ROOT / "containers/api-map" / "map.py").read_text()
    assert not re.search(r"\beval\(|\bexec\(|(?<!re\.)compile\(|__import__|importlib|subprocess|os\.system", source)


# The fetcher, against a loopback server that records what it was sent.


class Site:
    def __init__(self, pages):
        self.pages = pages
        self.seen = []
        site = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                site.seen.append((self.command, self.path, dict(self.headers.items())))
                status, body, ctype = site.pages.get(self.path, (404, b"", "text/plain"))
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                if status in (301, 302):
                    self.send_header("Location", "/api/redirected.js")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer((LOOPBACK, 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def site():
    s = Site({})
    yield s
    s.close()


def run(mapper, site, scripts, capsys, rate=100.0, timeout=120, err=None):
    """The mapper's exit and its output lines; its standard error is appended to `err` when one is given."""
    argv = ["--address", LOOPBACK, "--host", HOST, "--port", str(site.port), "--scheme", "http", "--rate", str(rate),
            "--timeout", str(timeout), "--scripts", ",".join(scripts)]
    code = mapper.main(argv)
    captured = capsys.readouterr()
    if err is not None:
        err.append(captured.err)
    lines = [json.loads(line) for line in captured.out.splitlines()]
    return code, lines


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
def test_the_host_header_names_the_target_and_its_port(mapper, monkeypatch, host, scheme, port, header):
    sent = []

    class Closed(OSError):
        pass

    def stop(self):
        raise Closed

    for conn in (mapper._Connection, http.client.HTTPConnection):
        monkeypatch.setattr(conn, "connect", lambda self: setattr(self, "sock", socket.socket()))
        monkeypatch.setattr(conn, "putheader", lambda self, name, value: sent.append((name, value)))
        monkeypatch.setattr(conn, "endheaders", stop)
    args = mapper.parse_args(["--address", LOOPBACK, "--host", host, "--port", str(port), "--scheme", scheme, "--rate", "5", "--timeout", "120", "--scripts", "/a.js"])
    with pytest.raises(Closed):
        mapper.fetch(args, "/a.js", time.monotonic() + 30)
    assert dict(sent)["Host"] == header == findings.host_header(naming.canonical_target(host), scheme, port)
    # The server name of TLS and the origin a script's links are held to are read from the same argument.
    assert args.host == naming.canonical_target(host)


def test_the_listed_scripts_are_fetched_by_get_on_the_approved_address_with_no_credential(mapper, site, capsys):
    app = b'fetch("/api/me"); axios.delete("/api/orders/" + id)'
    site.pages = {"/static/app.js": (200, app, "application/javascript")}
    code, lines = run(mapper, site, ["/static/app.js", "/static/missing.js"], capsys)
    assert code == 0
    assert [(m, p) for m, p, _ in site.seen] == [("GET", "/static/app.js"), ("GET", "/static/missing.js")]
    for _, _, headers in site.seen:
        assert headers["Host"] == f"{HOST}:{site.port}"
        assert not {"Cookie", "Authorization"} & set(headers)
        assert headers["User-Agent"] == mapper.USER_AGENT
    script, me, orders, missing, summary = lines
    assert script == {"kind": "script", "path": "/static/app.js", "status": 200, "content_type": "application/javascript",
                      "sha256": hashlib.sha256(app).hexdigest(), "size": len(app), "truncated": False}
    assert (missing["status"], missing["sha256"]) == (404, None)
    assert me == {"kind": "endpoint", "script": "/static/app.js", "script_sha256": hashlib.sha256(app).hexdigest(),
                  "path": "/api/me", "method": "GET", "offset": 6}
    assert (orders["path"], orders["method"]) == ("/api/orders/", "DELETE")
    assert summary == {"kind": "summary", "scripts": 2, "answered": 2, "endpoints": 2, "reached": True, "stopped": None}


# An unread line follows the endpoints of a script the reader stopped in, with the offset where reading stopped. A
# script read whole has none.
def test_a_script_the_reader_stopped_in_gets_an_unread_line_after_its_endpoints(mapper, site, capsys):
    part = b'fetch("/api/kept"); if(a){b()}/x/.test(c); fetch("/api/lost")'
    whole = b'fetch("/api/whole")'
    site.pages = {"/static/part.js": (200, part, "application/javascript"),
                  "/static/whole.js": (200, whole, "application/javascript")}
    code, lines = run(mapper, site, ["/static/part.js", "/static/whole.js"], capsys)
    assert code == 0
    assert [line["kind"] for line in lines] == ["script", "endpoint", "unread", "script", "endpoint", "summary"]
    assert lines[1]["path"] == "/api/kept"
    assert lines[2] == {"kind": "unread", "script": "/static/part.js", "script_sha256": hashlib.sha256(part).hexdigest(),
                        "offset": part.index(b"/x/")}
    assert lines[-1]["endpoints"] == 2


def test_a_redirect_is_recorded_and_never_followed(mapper, site, capsys):
    site.pages = {"/app.js": (302, b"", "text/plain"), "/api/redirected.js": (200, b'fetch("/api/no")', "text/plain")}
    code, lines = run(mapper, site, ["/app.js"], capsys)
    assert code == 0 and [p for _, p, _ in site.seen] == ["/app.js"]
    assert lines[0]["status"] == 302 and lines[0]["sha256"] is None
    assert [r["kind"] for r in lines] == ["script", "summary"]


# The scan keeps every literal it finds until it returns,
# so a body of empty literals, two bytes each, costs it about 116 traced bytes for each of its bytes on Python 3.14
# and 112 on 3.12, as much at 64 KiB as at 4 MiB. Measured on the mapper itself with that worst script, its whole peak
# is about 145 MiB at 1 MiB, 272 MiB at 2 MiB and 526 MiB at 4 MiB, so the 4 MiB cap holds the scan within three
# quarters of the profile's 768m. A real bundle can pass 1 MiB (the lab shop's main.js is 1.2 MB).
# The cost is traced on a 64 KiB sample: tracing a whole scan costs the test hundreds of MiB.
# What passes the cap is refused before the scan, and an unread line at offset 0 says none of it was read.
def test_a_body_past_the_cap_is_refused_before_the_scan_and_the_cap_holds_the_scan_within_the_profiles_memory(
        mapper, site, capsys):
    profile = (ROOT / "profiles" / "web" / "api-map.static.yaml").read_text(encoding="utf-8")
    memory = int(re.search(r"^memory: ([0-9]+)m$", profile, re.MULTILINE).group(1)) * 1024 * 1024
    sample = "''" * 32768
    started = not tracemalloc.is_tracing()
    if started:
        tracemalloc.start()
    try:
        tracemalloc.reset_peak()
        before = tracemalloc.get_traced_memory()[0]
        mapper.endpoints(sample, mapper.Origin("http", HOST, 80))
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        if started:
            tracemalloc.stop()
    assert (peak - before) / len(sample) * mapper.MAX_BODY < memory * 3 / 4
    big = (b"''" * (mapper.MAX_BODY // 2 + 1))[:mapper.MAX_BODY + 1]
    app = b'fetch("/api/me")'
    site.pages = {"/big.js": (200, big, "text/javascript"), "/static/app.js": (200, app, "application/javascript")}
    err: list[str] = []
    code, lines = run(mapper, site, ["/big.js", "/static/app.js"], capsys, err=err)
    assert code == 0
    refused, unread, script, me, summary = lines
    assert refused == {"kind": "script", "path": "/big.js", "status": 200, "content_type": "text/javascript",
                       "sha256": hashlib.sha256(big[:mapper.MAX_BODY]).hexdigest(), "size": mapper.MAX_BODY,
                       "truncated": True}
    assert unread == {"kind": "unread", "script": "/big.js", "script_sha256": refused["sha256"], "offset": 0}
    assert (script["path"], me["script"], me["path"]) == ("/static/app.js", "/static/app.js", "/api/me")
    assert summary == {"kind": "summary", "scripts": 2, "answered": 2, "endpoints": 1, "reached": True, "stopped": None}
    assert err == [f"api-map: /big.js: {mapper.PAST_CAP}\n"]


# A path in the last bytes of a script just under the cap is found, and the script is read whole, with no unread line.
def test_a_path_at_the_very_end_of_a_script_just_under_the_cap_is_found(mapper, site, capsys):
    tail = b';fetch("/api/last")'
    body = b"x=1;" * ((mapper.MAX_BODY - len(tail)) // 4) + tail
    assert mapper.MAX_BODY - 4 < len(body) <= mapper.MAX_BODY
    site.pages = {"/big.js": (200, body, "text/javascript")}
    code, lines = run(mapper, site, ["/big.js"], capsys)
    assert code == 0
    assert [line["kind"] for line in lines] == ["script", "endpoint", "summary"]
    assert (lines[0]["truncated"], lines[1]["path"], lines[1]["method"]) == (False, "/api/last", "GET")


class DripSite:
    """A loopback server that answers each path with its reply's first bytes at once and the rest one byte at a time,
    `gap` seconds apart or the reply's own gap, until all are written or the test closes it. Each connection is served
    on a thread of its own, so a reply still dripping never holds up the next connection."""

    def __init__(self, replies, gap=0.05):
        self.replies, self.gap, self.stop = replies, gap, threading.Event()
        self.listener = socket.create_server((LOOPBACK, 0))
        self.port = self.listener.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            threading.Thread(target=self.answer, args=(conn,), daemon=True).start()

    def answer(self, conn):
        with conn:
            request = b""
            while b"\r\n\r\n" not in request and (piece := conn.recv(4096)):
                request += piece
            first, rest, *gap = self.replies[request.split(b" ")[1].decode()]
            try:
                conn.sendall(first)
                for i in range(len(rest)):
                    if self.stop.wait(gap[0] if gap else self.gap):
                        return
                    conn.sendall(rest[i:i + 1])
            except OSError:
                pass

    def close(self):
        self.stop.set()
        self.listener.close()


#  The mapper checked its deadline only before each
# request, and each socket read had a limit of its own, so a script sent one byte every 19 seconds held its fetch past
# the profile's timeout: the container was killed, and every candidate already read was lost with it. Each fetch now
# has a deadline for its connection, head and body together, and a watchdog shuts its socket there: a body cut there is
# kept as far as it came, and a head not whole by then, its status line or its headers, is no answer. Added since: a
# chunked body, whose cut read lost what had come, and the
# headers that drip after a whole status line, which were kept as a status. Failed before: the dripping body was read to
# its end, and the run took past its bound; then the chunked body came back empty, and the dripping headers as 200.
def test_a_reply_that_drips_is_cut_at_the_fetchs_deadline_and_the_other_scripts_are_still_mapped(mapper, capsys,
                                                                                                monkeypatch):
    monkeypatch.setattr(mapper, "FETCH_SECONDS", 0.5, raising=False)
    early, app = b'fetch("/api/early");', b'fetch("/api/me")'
    ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nContent-Length: %d\r\n\r\n"
    chunked = b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nTransfer-Encoding: chunked\r\n\r\n400\r\n"
    site = DripSite({"/drip-body.js": (ok % (len(early) + 100) + early, b" " * 100),
                     "/drip-chunked.js": (chunked + early, b" " * (0x400 - len(early)) + b"\r\n0\r\n\r\n"),
                     "/drip-status.js": (b"", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 0.25),
                     "/drip-head.js": (b"HTTP/1.1 200 OK\r\n", b"X-Slow: " + b"a" * 80 + b"\r\nContent-Length: 0\r\n\r\n"),
                     "/app.js": (ok % len(app) + app, b"")})
    err: list[str] = []
    try:
        began = time.monotonic()
        code, lines = run(mapper, site, ["/drip-body.js", "/drip-chunked.js", "/drip-status.js", "/drip-head.js",
                                         "/app.js"], capsys, err=err)
        took = time.monotonic() - began
    finally:
        site.close()
    assert code == 0
    body, found_early, unread_body, cut_chunked, found_chunked, unread_chunked, status, head, script, me, summary = lines
    # A body that broke off is read as far as it came, and an unread line at its end says the rest was not.
    assert (unread_body["kind"], unread_body["script"], unread_chunked["kind"], unread_chunked["script"]) == (
        "unread", "/drip-body.js", "unread", "/drip-chunked.js")
    assert (body["path"], body["status"], body["truncated"]) == ("/drip-body.js", 200, True)
    assert len(early) <= body["size"] < len(early) + 100
    assert (found_early["script"], found_early["path"]) == ("/drip-body.js", "/api/early")
    assert (cut_chunked["path"], cut_chunked["status"], cut_chunked["truncated"]) == ("/drip-chunked.js", 200, True)
    assert len(early) <= cut_chunked["size"] < 0x400
    assert (found_chunked["script"], found_chunked["path"]) == ("/drip-chunked.js", "/api/early")
    assert [(r["path"], r["status"]) for r in (status, head)] == [("/drip-status.js", None), ("/drip-head.js", None)]
    assert (script["path"], me["script"], me["path"]) == ("/app.js", "/app.js", "/api/me")
    assert summary == {"kind": "summary", "scripts": 5, "answered": 3, "endpoints": 3, "reached": True, "stopped": None}
    assert "api-map: /drip-status.js: no answer" in err[0] and "api-map: /drip-head.js: no answer" in err[0]
    assert took < 5


# A reply that says its Content-Length, sends less and closes was read
# as whole: read1 gives nothing at the end of the stream and raises nothing, so the loop took the close for the body's
# end. http.client counts the bytes the reply still owes, and a body that ends owing any is now kept as far as it came,
# scanned and marked truncated, as a chunked body cut short already was. Failed before: the short body said false.
def test_a_body_the_server_ends_short_of_its_length_is_kept_scanned_and_marked_truncated(mapper, capsys):
    early = b'fetch("/api/early");'
    ok = b"HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nContent-Length: %d\r\n\r\n"
    site = DripSite({"/short.js": (ok % 1000 + early, b""), "/whole.js": (ok % len(early) + early, b"")})
    try:
        code, lines = run(mapper, site, ["/short.js", "/whole.js"], capsys)
    finally:
        site.close()
    assert code == 0
    short, found_short, unread_short, whole, found_whole, summary = lines
    assert unread_short == {"kind": "unread", "script": "/short.js", "script_sha256": short["sha256"], "offset": len(early)}
    assert (short["path"], short["status"], short["size"], short["truncated"]) == ("/short.js", 200, len(early), True)
    assert (found_short["script"], found_short["path"]) == ("/short.js", "/api/early")
    # A body that came whole, its length and no more, is not marked.
    assert (whole["path"], whole["status"], whole["size"], whole["truncated"]) == ("/whole.js", 200, len(early), False)
    assert (found_whole["script"], found_whole["path"]) == ("/whole.js", "/api/early")
    assert (summary["scripts"], summary["answered"]) == (2, 2)


# wrap_socket detaches the plain socket before its handshake, so the socket the watchdog held had no descriptor and a
# handshake sent slowly ran past the deadline; and SSLSocket.shutdown drops its TLS object before it shuts, so a read
# in flight could raise ValueError or AttributeError, which nothing caught, or take raw bytes. The handshake now runs
# on the TLS socket the watchdog holds, after a last look at the deadline, under a connect timeout the deadline bounds,
# and the watchdog shuts the descriptor alone. Failed before: the silent peer held the handshake to its socket timeout,
# and the TLS object went.
def test_a_tls_handshake_ends_at_the_fetchs_deadline_and_the_watchdog_keeps_the_tls_object(mapper, monkeypatch):
    monkeypatch.setattr(mapper, "REQUEST_TIMEOUT", 5)
    with socket.create_server((LOOPBACK, 0)) as silent:  # it takes the connection and never says a word
        args = mapper.parse_args(["--address", LOOPBACK, "--host", HOST, "--port", str(silent.getsockname()[1]),
                                  "--scheme", "https", "--rate", "1", "--timeout", "120", "--scripts", "/x.js"])
        began = time.monotonic()
        with pytest.raises(OSError):
            mapper.fetch(args, "/x.js", time.monotonic() + 0.5)
        assert time.monotonic() - began < 3
    plain, peer = socket.socketpair()
    with peer:
        context = ssl.create_default_context()
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        with context.wrap_socket(plain, server_hostname=HOST, do_handshake_on_connect=False) as tls:
            conn = mapper._Connection(LOOPBACK, 443, HOST)
            conn.sock = tls
            mapper._expire(conn, threading.Event())
            assert tls._sslobj is not None
            # The read after the watchdog ends at once, and never with ValueError or AttributeError, which nothing in
            # fetch catches. How it ends depends on the Python and OpenSSL that run it: with an OSError where the
            # handshake's first write meets the shut socket (BrokenPipeError on Python 3.14.4 with OpenSSL 3.5.5), or with
            # the end of the stream where Python's ssl reads the end first and suppress_ragged_eofs makes it b'' (Python
            # 3.12.16 with OpenSSL 3.5.9, the version CI runs). fetch takes both: a handshake cut so raises SSLEOFError,
            # an OSError, and a body read cut so ends its loop, and the deadline marks the body truncated.
            try:
                got = tls.recv(1)
            except OSError:
                got = b""
            assert got == b""


class Clock:
    """The mapper's clock, moved by the test's own fetch and by the mapper's pacing."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


# The mapper looked at its deadline before its pacing wait and
# not after it, so a wait that crossed the deadline still started a fetch past it, and a run whose last script that was
# said it had not stopped. Failed before: the third script was fetched after the deadline.
def test_a_pacing_wait_that_crosses_the_deadline_stops_the_run_there(mapper, capsys, monkeypatch):
    clock, asked = Clock(), []

    def fetch(args, path, until):
        asked.append(path)
        clock.now = 50.0 + len(asked)
        return 200, "text/javascript", b'fetch("/api/me")', False, False

    monkeypatch.setattr(mapper, "time", clock)
    monkeypatch.setattr(mapper, "fetch", fetch)
    argv = ["--address", LOOPBACK, "--host", HOST, "--port", "80", "--scheme", "http", "--rate", "0.1",
            "--timeout", "120", "--scripts", "/a.js,/b.js,/c.js"]
    assert mapper.main(argv) == 0
    *_, summary = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert asked == ["/a.js", "/b.js"]
    assert (summary["scripts"], summary["answered"], summary["stopped"]) == (3, 2, "deadline")


def test_a_script_list_that_is_not_same_origin_paths_is_refused_before_any_request(mapper, site, capsys):
    for bad in (["http://app.example.test/x.js"], ["//cdn.example.test/x.js"], ["/a b.js"], ["x.js"], []):
        with pytest.raises(SystemExit):
            run(mapper, site, bad, capsys)
    assert site.seen == []


def test_a_target_that_never_answers_exits_not_reached(mapper, capsys):
    with socket.socket() as s:
        s.bind((LOOPBACK, 0))
        port = s.getsockname()[1]
    argv = ["--address", LOOPBACK, "--host", HOST, "--port", str(port), "--scheme", "http", "--rate", "100",
            "--timeout", "120", "--scripts", "/a.js"]
    assert mapper.main(argv) == mapper.NOT_REACHED
    *_, summary = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert (summary["reached"], summary["answered"]) == (False, 0)


def test_no_pycache_is_left_in_the_build_folder():
    folder = ROOT / "containers/api-map"
    assert (folder / "map.py").is_file() and not (folder / "__pycache__").exists()
