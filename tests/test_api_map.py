"""api-map/map.py, the static half of the API mapper: the tokenizer that reads
endpoint paths out of script text without running it, and the fetcher that GETs the listed same-origin scripts.

The api-map folder is an image build folder, and images.source_sha256 refuses one that holds __pycache__, so the
module is loaded with bytecode writing off and a test checks no __pycache__ was left behind."""

import contextlib
import hashlib
import http.server
import importlib.util
import json
import re
import signal
import socket
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HOST = "app.example.test"
LOOPBACK = "127.0.0.1"


def load_mapper(name="api_map_under_test"):
    spec = importlib.util.spec_from_file_location(name, ROOT / "api-map" / "map.py")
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
    with no_hang(30):
        lits = mapper.literals(text)
    assert len(lits) == 1 and (lits[0].start, lits[0].end) == (0, len(text))
    assert sum(len(piece) for piece in lits[0].pieces) == len(text) - (6 if shape == "one piece after a substitution" else 2)


def test_a_template_literal_keeps_the_pieces_it_kept_before(mapper):
    lits = mapper.literals("`/api/${a}/x/${b(`${c}`)}`; `plain`; `${only}`; `a\\`b${c}\\${d}`")
    assert [lit.pieces for lit in lits] == [["/api/", "", "/x/", "", ""], ["plain"], ["", "", ""], ["a\\`b", "", "\\${d}"]]


def test_the_scan_never_runs_or_imports_the_script(mapper, tmp_path):
    marker = tmp_path / "ran"
    text = f'__import__("os").mknod("{marker}"); fetch("/api/x")'
    assert ("/api/x", "GET") in found(mapper, text)
    assert not marker.exists()
    source = (ROOT / "api-map" / "map.py").read_text()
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


def run(mapper, site, scripts, capsys, rate=100.0, timeout=120):
    argv = ["--address", LOOPBACK, "--host", HOST, "--port", str(site.port), "--scheme", "http", "--rate", str(rate),
            "--timeout", str(timeout), "--scripts", ",".join(scripts)]
    code = mapper.main(argv)
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    return code, lines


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


def test_a_redirect_is_recorded_and_never_followed(mapper, site, capsys):
    site.pages = {"/app.js": (302, b"", "text/plain"), "/api/redirected.js": (200, b'fetch("/api/no")', "text/plain")}
    code, lines = run(mapper, site, ["/app.js"], capsys)
    assert code == 0 and [p for _, p, _ in site.seen] == ["/app.js"]
    assert lines[0]["status"] == 302 and lines[0]["sha256"] is None
    assert [r["kind"] for r in lines] == ["script", "summary"]


def test_a_body_past_the_cap_is_cut_and_scanned_up_to_the_cap(mapper, site, capsys, monkeypatch):
    monkeypatch.setattr(mapper, "MAX_BODY", 64)
    body = b'fetch("/api/early");' + b" " * 100 + b'fetch("/api/late")'
    site.pages = {"/big.js": (200, body, "text/javascript")}
    code, lines = run(mapper, site, ["/big.js"], capsys)
    assert code == 0
    assert (lines[0]["truncated"], lines[0]["size"]) == (True, 64)
    assert lines[0]["sha256"] == hashlib.sha256(body[:64]).hexdigest()
    assert [r["path"] for r in lines if r["kind"] == "endpoint"] == ["/api/early"]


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
    assert not (ROOT / "api-map" / "__pycache__").exists()
