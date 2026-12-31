"""Knight's parameter finder (containers/param-finder/find.py), run in this process against a page on the loopback address.

It guesses query parameter names a page honours and no link shows. What it must never do is report a name a page only
repeats, print a list it did not finish, or guess at a page whose cache would keep the answer for real users. Each test
failed before the commit that added containers/param-finder/ (piece 2 of its plan).
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import importlib.util
import json
import re
import socket
import sys
import threading
import time
import urllib.parse
from pathlib import Path

import pytest

from knight import cli, naming, parse, profile, run, tools

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/param-finder"
LOOPBACK, HOST = "127.0.0.1", "shop.example.test"
# A short list, so a test takes a few dozen requests. The names of `page` below sit in different groups of 32.
NAMES = [f"name{n:03}" for n in range(70)] + ["debug", "admin", "next"]
PAGE = {"items": ["one", "two"], "id": 7}


@pytest.fixture
def find(monkeypatch, tmp_path):
    """find.py as a module, reading a short list of its own under the hash it checks."""
    spec = importlib.util.spec_from_file_location("param_finder_under_test", FOLDER / "find.py")
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in the build folder: the image hash leaves it out, and the binding refuses a folder that holds one.
    monkeypatch.setattr(sys, "dont_write_bytecode", True)
    monkeypatch.setitem(sys.modules, spec.name, mod)  # its dataclasses look their module up by name while it loads
    spec.loader.exec_module(mod)
    use(mod, monkeypatch, tmp_path, NAMES)
    monkeypatch.setattr(mod, "CACHE_WAIT", 0.0)  # its own length has a test
    return mod


def use(mod, monkeypatch, tmp_path, names) -> None:
    path = tmp_path / "names.txt"
    path.write_text("".join(f"{name}\n" for name in names), encoding="ascii")
    monkeypatch.setattr(mod, "NAMES_FILE", path)
    monkeypatch.setattr(mod, "NAMES_SHA256", hashlib.sha256(path.read_bytes()).hexdigest())


@pytest.fixture
def ask(find, capsys):
    """Run the finder against `answer`, a function of the pairs and the raw query that gives a status, headers and a body
    (or None, to hang up): its exit, its document or None, its words, and each request it sent."""
    servers = []

    def run(answer, page="/shop", rate=100_000.0, timeout=900):
        seen = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                url = urllib.parse.urlsplit(self.path)
                seen.append((self.command, self.path, dict(self.headers.items())))
                got = answer(dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True)), url.query)
                if got is None:
                    self.close_connection = True
                    return
                status, headers, body = got
                self.send_response(status)
                for name, value in {"Content-Length": str(len(body)), **headers}.items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body.encode())

            do_POST = do_HEAD = do_PUT = do_DELETE = do_OPTIONS = do_GET

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer((LOOPBACK, 0), Handler)
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        code = find.main(["--address", LOOPBACK, "--host", HOST, "--port", str(server.server_port), "--scheme", "http", "--page", page,
                          "--rate", str(rate), "--timeout", str(timeout)])
        out, err = capsys.readouterr()
        return code, json.loads(out) if out else None, err, seen

    yield run
    for server in servers:
        server.shutdown()
        server.server_close()


def page(**more):
    return 200, {}, json.dumps(PAGE | more)


def stopped(result, code: int, words: str) -> list:
    """The run ended with nothing printed and one line that says `words`. Returns the requests."""
    got, document, err, seen = result
    assert (got, document) == (code, None), err
    assert err.startswith("param-finder: ") and words in err and err.count("\n") == 1, err
    return seen


# --- what it finds ----------------------------------------------------------------------------------------------------


def test_the_one_hidden_name_is_found_and_the_clean_page_gives_none(ask):
    code, document, err, seen = ask(lambda pairs, _: page(debug="on") if "debug" in pairs else page())
    assert (code, err) == (0, "")
    [one] = document["found"]
    assert (one["name"], one["changed"], one["status"], one["control_status"]) == ("debug", ["length", "body"], 200, 200)
    assert one["length"] > one["control_length"]
    assert {key: value for key, value in document.items() if key not in ("found", "port")} == {
        "scheme": "http", "host": HOST, "complete": True, "status": 200, "length": len(page()[2]), "control_length": len(page()[2]), "random_name_changes": [], "names": len(NAMES),
        "requests": len(seen), "unresolved": 0}
    code, document, _, _ = ask(lambda pairs, _: page())
    assert (code, document["found"], document["unresolved"]) == (0, [], 0)


def test_a_filters_one_page_for_everything_is_told_by_its_length(ask):
    # A block page that answers 200 and never changes gave the same document as an honest clean page. The page as it
    # is asked first gives its length, in bytes, for a person to hold to the page they know.
    block = "<h1>Request blocked</h1>"
    code, blocked, _, _ = ask(lambda pairs, _: (200, {}, block))
    assert (code, blocked["found"], blocked["unresolved"], blocked["random_name_changes"]) == (0, [], 0, [])
    _, clean, _, _ = ask(lambda pairs, _: page())
    assert (blocked["length"], clean["length"]) == (len(block), len(page()[2])) and blocked["length"] != clean["length"]
    # The page as it is, and not the one random names give: here each name sent adds a letter.
    _, longer, _, _ = ask(lambda pairs, _: (200, {}, "page" + "x" * len(pairs)))
    assert (longer["length"], longer["control_length"]) == (4, 6) and "length" in longer["random_name_changes"]
    # A filter that starts at the second request leaves the first answer the page's own, so the length with a random
    # name stands beside it.
    _, late, _, _ = ask(lambda pairs, _: (200, {}, block) if pairs else page())
    assert (late["length"], late["control_length"], late["found"]) == (len(page()[2]), len(block), [])


def test_each_kind_of_change_is_said_in_its_own_word(ask):
    kinds = {"debug": (500, {}, json.dumps(PAGE)), "admin": (200, {"Content-Type": "text/plain"}, json.dumps(PAGE)),
             "next": (302, {"Location": "/login"}, json.dumps(PAGE)), "name001": (200, {}, json.dumps(PAGE | {"id": 8}))}

    def answer(pairs, _):
        hit = [name for name in kinds if name in pairs]
        return (200, {"Content-Type": "application/json"}, json.dumps(PAGE)) if not hit else kinds[hit[0]] if hit[0] == "admin" else (
            kinds[hit[0]][0], {"Content-Type": "application/json"} | kinds[hit[0]][1], kinds[hit[0]][2])

    _, document, _, _ = ask(answer)
    assert {one["name"]: one["changed"] for one in document["found"]} == {
        "admin": ["type"], "debug": ["status"], "name001": ["body"], "next": ["status", "redirect"]}


def test_a_name_whose_value_alone_comes_back_is_found_as_reflected(ask):
    _, document, _, _ = ask(lambda pairs, _: (200, {}, "hello " + pairs.get("debug", "")))
    assert [(one["name"], one["changed"]) for one in document["found"]] == [("debug", ["reflected"])]


def test_a_name_that_fills_a_field_is_found_on_a_page_that_repeats_its_own_address(ask):
    # The link brings every value back once already, so it is the second time that says the page honours the name.
    _, document, _, _ = ask(lambda pairs, query: (200, {}, f"<a href='/shop?{query}'><input name=q value='{pairs.get('debug', '')}'>"))
    assert [(one["name"], one["changed"]) for one in document["found"]] == [("debug", ["reflected"])]
    assert document["random_name_changes"] == ["length", "body", "reflected"]


def test_a_page_that_already_has_a_query_keeps_it(ask):
    _, document, _, seen = ask(lambda pairs, _: page(debug="on") if "debug" in pairs and pairs.get("lang") == "en" else page(), page="/shop?lang=en")
    assert [one["name"] for one in document["found"]] == ["debug"]
    assert seen[0][1] == "/shop?lang=en" and all(path.startswith("/shop?lang=en&") for _, path, _ in seen[1:])


# --- what it must not take for a finding ------------------------------------------------------------------------------


@pytest.mark.parametrize("echo", [
    lambda pairs, query: f"<a href='/shop?{query}'>",
    lambda pairs, query: f"<a href='/shop?{query.replace('&', '&amp;')}'>",
    lambda pairs, query: urllib.parse.quote(query, safe=""),
    lambda pairs, query: json.dumps(pairs),
    lambda pairs, query: json.dumps(pairs, indent=2).upper(),
    lambda pairs, query: f"{len(pairs)} parameters",
], ids=["the query", "escaped", "percent encoded", "as JSON", "in capitals", "their number"])
def test_a_page_that_echoes_every_value_does_not_make_every_name_a_finding(ask, echo):
    code, document, err, _ = ask(lambda pairs, query: (200, {}, "page " + echo(pairs, query)))
    assert (code, err) == (0, "") and (document["found"], document["unresolved"]) == ([], 0)
    # The same page with a hidden name still gives that name, so taking the echo out does not blind the finder.
    _, document, _, _ = ask(lambda pairs, query: (200, {}, "page " + echo(pairs, query) + ("; debug is on" if "debug" in pairs else "")))
    assert [one["name"] for one in document["found"]] == ["debug"]


def test_a_page_that_changes_by_itself_is_not_tested_and_prints_nothing(ask):
    count = iter(range(1000))
    seen = stopped(ask(lambda pairs, _: page(count=next(count))), 3, "not tested: the page changes by itself")
    assert len(seen) <= 3 and not guessed(seen)


def guessed(seen) -> list[str]:
    """The names of the list among the names the requests sent."""
    sent = {name for _, path, _ in seen for name, _ in urllib.parse.parse_qsl(urllib.parse.urlsplit(path).query)}
    return sorted(sent & set(NAMES))


@pytest.mark.parametrize("header", [{"X-Cache": "Hit from cdn"}, {"Age": "12"}, {"CF-Cache-Status": "HIT"}, {"X-Cache": "TCP_HIT"}, {"X-Cache-Hits": "3"}])
def test_a_cache_that_ignores_the_query_stops_the_run_before_any_guess(ask, header):
    stored = []

    def answer(pairs, _):
        stored.append(1)
        return 200, header if len(stored) > 1 else {}, "page"

    assert not guessed(stopped(ask(answer), 3, "a shared cache ignores the query"))


def test_no_guess_is_ever_stored_under_the_plain_page_by_a_cache_that_leaves_known_names_out(ask, find, monkeypatch, tmp_path):
    # Such a cache keeps random names apart, so the check before the guesses passes.
    use(find, monkeypatch, tmp_path, [*NAMES, "utm_source", "utm_medium", "utm_term"])
    stored: dict[str, str] = {}

    def answer(pairs, _):
        key = "&".join(f"{name}={value}" for name, value in pairs.items() if not name.startswith("utm_"))
        hit = key in stored
        body = stored.setdefault(key, "shop" + (" from " + pairs["utm_source"] if "utm_source" in pairs else ""))
        return 200, {"X-Cache": "Hit" if hit else "Miss"}, body

    code, document, err, _ = ask(answer)
    assert (code, err) == (0, "") and [one["name"] for one in document["found"]] == ["utm_source"]
    assert stored[""] == "shop"


def test_a_hit_on_a_later_guess_stops_the_run_too(ask):
    def answer(pairs, _):
        return 200, {"X-Cache": "Hit"} if "name040" in pairs else {}, "page"

    seen = stopped(ask(answer), 3, "a shared cache ignores the query")
    assert "name040=" in seen[-1][1]


def test_the_cache_is_asked_again_more_than_a_second_later(ask, find, monkeypatch):
    # A cache that says only its Age says 0 for the first second.
    clock, first = [100.0], []
    monkeypatch.setattr(find, "CACHE_WAIT", 1.5)
    monkeypatch.setattr(find.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(find.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))

    def answer(pairs, _):
        first.append(clock[0])
        return 200, {"Age": str(int(clock[0] - first[0]))}, "page"

    assert not guessed(stopped(ask(answer), 3, "a shared cache ignores the query"))


@pytest.mark.parametrize("status, headers", [(403, {}), (404, {}), (302, {"Location": "/login"}), (500, {})])
def test_a_page_that_turns_every_request_away_is_not_tested(ask, status, headers):
    assert len(stopped(ask(lambda pairs, _: (status, headers, "")), 3, f"the page itself answers {status}")) == 1


def test_a_page_that_refuses_every_name_it_does_not_know_is_not_tested(ask):
    seen = stopped(ask(lambda pairs, _: page() if set(pairs) <= {"debug"} else (400, {}, "")), 3, "and 400 to any name it does not know")
    assert len(seen) == 2


@pytest.mark.parametrize("refuses, status", [(lambda pairs, query: len(pairs) > 20, 400), (lambda pairs, query: len(query) > 500, 414), (lambda pairs, query: len(pairs) > 32, 403)],
                         ids=["many names", "a long address", "as many as a guess"])
def test_a_page_that_refuses_many_names_at_once_is_not_tested_and_gets_no_guess(ask, refuses, status):
    # It obeys debug, and every guess of 32 names would be refused as the random names beside it are.
    seen = stopped(ask(lambda pairs, query: (status, {}, "") if refuses(pairs, query) else page(debug="on") if "debug" in pairs else page()),
                   3, f"the page answers 200, and {status} to 33 names at once")
    assert not guessed(seen)


def test_a_page_that_refuses_many_names_in_words_alone_shows_in_the_document(ask):
    code, document, _, _ = ask(lambda pairs, _: (200, {}, "too many") if len(pairs) > 20 else page())
    assert (code, document["found"], document["random_name_changes"]) == (0, [], ["length", "body"])


def test_a_cache_that_keeps_each_query_apart_does_not_stop_the_run(ask):
    stored: set[str] = set()

    def answer(pairs, query):
        hit = query in stored
        stored.add(query)
        return 200, {"X-Cache": "Hit" if hit else "Miss", "Age": "9" if hit else "0"}, "page" + ("!" if "debug" in pairs else "")

    code, document, err, _ = ask(answer)
    assert (code, err) == (0, "") and [one["name"] for one in document["found"]] == ["debug"]


def test_a_group_no_single_name_explains_is_counted_as_unresolved(ask):
    # Two names of one group that work only together: no single one can be named, and a clean answer would hide them.
    code, document, _, _ = ask(lambda pairs, _: page(both=1) if {"name003", "name020"} <= set(pairs) else page())
    assert (code, document["found"], document["unresolved"]) == (0, [], 1)


# --- when it prints nothing -------------------------------------------------------------------------------------------


def test_an_unanswered_guess_fails_the_run_and_prints_no_partial_list(ask):
    # The hidden name is in the group before the one the page hangs up on, so a partial list would hold it.
    stopped(ask(lambda pairs, _: None if "name069" in pairs else page(on=1) if "name000" in pairs else page()), 4, "a request went unanswered")


def test_a_reply_cut_short_is_no_answer(ask):
    stopped(ask(lambda pairs, _: (200, {"Content-Length": "9000"}, "page")), 4, "a request went unanswered")


def test_a_slow_body_ends_at_the_deadline_of_one_request(find):
    # The head says close, as the finder asked, and http.client then lets go of the socket.
    server, freed = socket.create_server((LOOPBACK, 0)), threading.Event()

    def serve():
        conn, _ = server.accept()
        with conn:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n")
            try:
                while not freed.wait(0.1):
                    conn.sendall(b"x")
            except OSError:
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    args = argparse.Namespace(address=LOOPBACK, port=server.getsockname()[1], host=HOST)
    began = time.monotonic()
    try:
        with pytest.raises(TimeoutError):
            find.fetch(args, "/shop", 0.5)
        assert time.monotonic() - began < 5
    finally:
        freed.set()
        server.close()
        thread.join(5)


def test_a_connection_that_opens_as_its_time_runs_out_asks_nothing(find, monkeypatch):
    sent = []
    monkeypatch.setattr(find.http.client.HTTPConnection, "connect", lambda self: time.sleep(0.3) or setattr(self, "sock", socket.socket()))
    monkeypatch.setattr(find.http.client.HTTPConnection, "putrequest", lambda *args, **kwargs: sent.append(args))
    with pytest.raises(TimeoutError):
        find.fetch(argparse.Namespace(address=LOOPBACK, port=9, host=HOST), "/shop", 0.05)
    assert sent == []


def test_more_changed_names_than_the_cap_fails_the_run(ask, find):
    result = ask(lambda pairs, _: (403, {}, "blocked") if any(name.startswith("name0") for name in pairs) else page())
    stopped(result, 4, f"more than {find.MAX_FOUND} names change the page")


def test_more_unresolved_groups_than_the_cap_fails_the_run(ask, find, monkeypatch):
    monkeypatch.setattr(find, "MAX_UNRESOLVED", 0)
    stopped(ask(lambda pairs, _: page(both=1) if {"name003", "name020"} <= set(pairs) else page()), 4, "groups changed the page")


@pytest.mark.parametrize("status", [429, 503])
def test_a_target_that_slows_the_run_down_ends_it(ask, status):
    seen = stopped(ask(lambda pairs, _: (status, {}, "") if "name040" in pairs else page()), 4, f"the target answered {status}")
    assert "name040" in seen[-1][1]


def test_a_page_that_begins_to_change_in_the_middle_gives_no_list(ask):
    calls = []

    def answer(pairs, _):
        calls.append(1)
        return page(late=1) if len(calls) > 9 else page()

    got = ask(answer)
    assert got[0] == 4 and got[1] is None, got[:3]


def test_a_page_past_the_size_cap_is_not_tested(ask, find, monkeypatch):
    monkeypatch.setattr(find, "MAX_BODY", 64)
    assert len(stopped(ask(lambda pairs, _: (200, {}, "x" * 65)), 3, "larger than 64 bytes")) == 1
    assert ask(lambda pairs, _: (200, {}, "x" * 64))[0] == 0


def test_a_list_that_cannot_finish_in_time_is_refused_before_the_first_request(ask, find):
    need = find.budget(len(NAMES))
    seconds = need + find.DEADLINE_MARGIN  # CACHE_WAIT is 0 here
    assert stopped(ask(lambda pairs, _: page(), rate=1.0, timeout=seconds - 1), 2, f"{need} requests at 1 a second need") == []


def test_a_word_list_with_another_hash_sends_nothing(ask, find):
    with find.NAMES_FILE.open("a", encoding="ascii") as file:
        file.write("planted\n")
    assert stopped(ask(lambda pairs, _: page()), 2, "the word list is not the one") == []


# --- what it sends ----------------------------------------------------------------------------------------------------


def test_every_request_is_a_get_to_the_one_address_at_the_scopes_rate_controls_included(ask, find, monkeypatch):
    clock, starts = [100.0], []
    monkeypatch.setattr(find.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(find.time, "sleep", lambda seconds: clock.__setitem__(0, clock[0] + seconds))
    real = find.fetch

    def fetch(args, target, seconds):
        starts.append(clock[0])
        clock[0] += 0.01  # a quick answer, so nothing but the wait holds the rate
        return real(args, target, seconds)

    monkeypatch.setattr(find, "fetch", fetch)
    code, document, _, seen = ask(lambda pairs, _: page(debug="on") if "debug" in pairs else page(), rate=4.0)
    assert code == 0 and len(starts) == len(seen) == document["requests"]
    assert all(later - before >= 0.25 - 1e-9 for before, later in zip(starts, starts[1:], strict=False))
    assert {command for command, _, _ in seen} == {"GET"} and seen[0][1] == "/shop" and all(path.startswith("/shop?") for _, path, _ in seen[1:])
    for _, _, headers in seen:
        assert headers["Host"].startswith(HOST) and headers["User-Agent"] == find.USER_AGENT
        assert not {"cookie", "authorization", "referer"} & {name.lower() for name in headers}
    # Every value is random and used once, but for the two names the cache check sends twice.
    values = [value for _, path, _ in seen for _, value in urllib.parse.parse_qsl(urllib.parse.urlsplit(path).query)]
    assert len(values) - len(set(values)) == 2 and all(re.fullmatch(r"k[0-9a-f]{12}", value) for value in values)
    assert guessed(seen) == sorted(NAMES)


@pytest.mark.parametrize("host, port, header", [(HOST, 80, HOST), (HOST, 8080, f"{HOST}:8080"), ("2001:db8::7", 80, "[2001:db8::7]"), ("2001:db8::7", 8080, "[2001:db8::7]:8080")])
def test_the_host_header_names_the_target_and_its_port(find, monkeypatch, host, port, header):
    sent = []

    class Closed(OSError):
        pass

    def stop(self):
        raise Closed

    monkeypatch.setattr(find.http.client.HTTPConnection, "connect", lambda self: setattr(self, "sock", socket.socket()))
    monkeypatch.setattr(find.http.client.HTTPConnection, "putheader", lambda self, name, value: sent.append((name, value)))
    monkeypatch.setattr(find.http.client.HTTPConnection, "endheaders", stop)
    with pytest.raises(Closed):
        find.fetch(argparse.Namespace(address=LOOPBACK, port=port, host=host), "/shop", 5)
    assert dict(sent)["Host"] == header


def test_a_redirect_is_recorded_and_never_followed(ask):
    code, document, _, seen = ask(lambda pairs, query: (302, {"Location": f"/elsewhere?{query}"}, "") if "next" in pairs else page())
    assert code == 0 and [one["name"] for one in document["found"]] == ["next"]
    assert "redirect" in document["found"][0]["changed"] and not [path for _, path, _ in seen if path.startswith("/elsewhere")]
    # Where it pointed is the page's own text, so the document does not repeat it.
    assert "elsewhere" not in json.dumps(document)


def test_the_run_never_takes_more_requests_than_it_said_at_the_start(ask, find, monkeypatch, tmp_path):
    # The worst page the caps let through whole: as many names as the cap, each alone in its group or beside another.
    hidden = {f"name{n:03}" for n in range(0, 70, 5)}
    assert 0 < len(hidden) <= find.MAX_FOUND
    code, document, _, seen = ask(lambda pairs, _: page(on=sorted(hidden & set(pairs))) if hidden & set(pairs) else page())
    assert code == 0 and {one["name"] for one in document["found"]} == hidden and len(seen) <= find.budget(len(NAMES))
    # Worked out by hand: 8 around the list, a request for each group and each size of group, and 33 ends of at most
    # 2 for each halving and 3 to make sure.
    assert {count: find.budget(count) for count in (1, 2, 32, 6453)} == {
        1: 8 + 1 + 0 + 33 * 3, 2: 8 + 1 + 1 + 33 * 5, 32: 8 + 1 + 5 + 33 * 13, 6453: 8 + 202 + 11 + 33 * 13}


@pytest.mark.parametrize("argument, value", [
    ("--page", "shop"), ("--page", "//other.example.test/"), ("--page", "/a/../b"), ("--page", "/shop?a=1#x"), ("--page", "http://other.example.test/"),
    ("--address", "shop.example.test"), ("--scheme", "https"), ("--rate", "0"), ("--rate", "inf"), ("--rate", "nan"), ("--port", "0")])
def test_an_argument_off_its_form_is_refused(find, capsys, argument, value):
    argv = {"--address": LOOPBACK, "--host": HOST, "--port": "9", "--scheme": "http", "--page": "/shop", "--rate": "5", "--timeout": "900"}
    with pytest.raises(SystemExit) as refused:
        find.main([word for pair in {**argv, argument: value}.items() for word in pair])
    assert refused.value.code == 2 and capsys.readouterr().out == ""


# --- the list and the image -------------------------------------------------------------------------------------------


def test_the_shipped_list_is_the_one_the_script_names_and_the_page_says_so():
    spec = importlib.util.spec_from_file_location("param_finder_shipped", FOLDER / "find.py")
    mod = importlib.util.module_from_spec(spec)
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
        del sys.modules[spec.name]
    names = mod.load_names()
    assert len(names) == 6453 == len((FOLDER / "names.txt").read_text(encoding="ascii").splitlines()) and "debug" in names
    assert mod.budget(len(names)) == 650 and mod.CACHE_WAIT > 1

    # A name found here is one a person can write as a seed of zap.active, and the page is an object_path input's.
    assert all(profile.SEED.fullmatch(f"/page?{name}=value") for name in names)
    assert (mod.PAGE.pattern, mod.NAME.pattern) == (profile.OBJECT_PATH.pattern, "[A-Za-z0-9._~-]{1,40}")
    readme = (FOLDER / "README.md").read_text(encoding="utf-8")
    for said in ("6,453 names", "8c58297fcc630488a1dee352640030cc649c34a5", "It sends 650 requests at the most", "that is a little over 130 seconds",
                 f"larger than {mod.MAX_BODY // 1024} KiB", f"more than {mod.MAX_FOUND} names or {mod.MAX_UNRESOLVED} unresolved groups", f"Guess {mod.GROUP} names at a time"):
        assert said in readme, said
    notice = (ROOT / "NOTICE").read_text(encoding="utf-8")
    assert "containers/param-finder/names.txt" in notice and "MIT License" in notice and "PortSwigger" in notice
    assert "Permission is hereby granted, free of charge" in (FOLDER / "names.LICENSE").read_text(encoding="utf-8")


def test_the_image_holds_the_script_and_its_list_and_runs_as_nobody():
    lines = (FOLDER / "Dockerfile").read_text(encoding="utf-8").splitlines()
    [base] = [line for line in lines if line.startswith("FROM ")]
    assert "@sha256:" in base and base in (ROOT / "containers/api-map" / "Dockerfile").read_text(encoding="utf-8").splitlines()
    assert [line for line in lines if line.startswith(("COPY ", "ADD "))] == [
        "COPY --chmod=0555 find.py /opt/knight/find.py", "COPY --chmod=0444 names.txt names.LICENSE /opt/knight/"]
    assert lines[-2:] == ["USER 65534:65534", 'ENTRYPOINT ["/opt/knight/find.py"]']


def test_the_page_names_https_and_a_change_of_a_header_alone_among_what_it_misses():
    missed = " ".join((FOLDER / "README.md").read_text(encoding="utf-8").split("## What it does not find", 1)[1].split("\n## ", 1)[0].split())
    for phrase in ("**A site on https.**", "the image holds no trust store", "**A name that changes only a header,**", "sets a cookie",
                   "**Another page in the place of the one meant.**"):
        assert phrase in missed, phrase


def test_the_page_says_which_pages_not_to_name():
    # Failed before: the page named none of the three.
    text = (FOLDER / "README.md").read_text(encoding="utf-8")
    choose = " ".join(text.split("## Which page to name", 1)[1].split("\n## ", 1)[0].split())
    for phrase in ("**Never a page whose GET does something,**", "asks the page itself 212 to 650 times", "**No token, password or session in its query.**",
                   "the run record and the change log", "**Leave out a name you want tried.**", "`?debug=0`", "the guess comes second"):
        assert phrase in choose, phrase


def test_the_page_says_what_runs_the_finder_and_what_has_not_been_done():
    page = " ".join((FOLDER / "README.md").read_text(encoding="utf-8").split())
    for phrase in ("The catalog lists it as `current` with one profile, `guess`", "each call needs its own signed approval", "`param_finder_v1`",
                   "holds each name to `names.txt`", "No `knight run` of it has run end to end.", "passed its live test in the CI `lab-3` job on 2026-12-31",
                   "`tests/live/test_param_finder_live.py`", "`lab/answers/params.yaml`", "**That run passed in the CI `lab-3` job on 2026-12-31.**"):
        assert phrase in page, phrase


# The profile. Each test below failed before it, since there was no such file.
INPUTS = {"scheme": "http", "port": 3000, "page": "/shop?x=1"}
SLOTS = {"resolved_ip": "192.0.2.10", "target": "shop.lab.test", "limits.requests_per_second_per_target": "5", "timeout_seconds": "900"}


def test_the_profile_builds_the_one_command_the_script_reads(find):
    prof = profile.load("web", "param-finder", catalog_profile="guess")
    argv = prof.argv(INPUTS, SLOTS)
    assert argv == ["param-finder", "--address", "192.0.2.10", "--host", "shop.lab.test", "--port", "3000", "--scheme", "http", "--page", "/shop?x=1",
                    "--rate", "5", "--timeout", "900"]
    args = find.parse_args(argv[1:])
    assert (args.address, args.host, args.port, args.page, args.rate, args.timeout) == ("192.0.2.10", "shop.lab.test", 3000, "/shop?x=1", 5.0, 900)
    assert (prof.data["class"], prof.data["parser"], prof.data["seccomp"], prof.data["egress_port"]) == ("exploit", "param_finder_v1", "param-finder", "port")
    # The profile's lowest rate: the whole list fits in its time at 0.75 requests a second, with the 1.5 seconds a cache is
    # given, and not at 0.74.
    need = [find.budget(parse.PARAM_NAMES) / each + 1.5 for each in (0.75, 0.74)]
    assert need[0] <= prof.data["timeout_seconds"] - find.DEADLINE_MARGIN < need[1]
    assert "{} to {} requests".format(*parse.PARAM_REQUESTS) in prof.data["estimate"]["more_when"]


@pytest.mark.parametrize("page", ["shop", "//other.lab.test/", "/a/../b", "/shop#x", "/shop?x=1 --rate 9", "http://other.lab.test/", "", None])
def test_a_page_that_is_no_path_of_the_origin_is_refused_by_the_harness_and_by_the_script(find, page):
    prof = profile.load("web", "param-finder", catalog_profile="guess")
    with pytest.raises(profile.ProfileError):
        prof.argv({**INPUTS, "page": page} if page is not None else {"scheme": "http", "port": 3000}, SLOTS)
    if page is not None:
        with pytest.raises(argparse.ArgumentTypeError):
            find.page(page)


@pytest.mark.parametrize("typed, host", [("Shop.Lab.Test.", "shop.lab.test"), ("2001:DB8:0::7", "2001:db8::7"), ("::ffff:192.0.2.7", "192.0.2.7"),
                                         ("shop.lab.test", "shop.lab.test")])
def test_the_document_names_the_target_as_the_gate_spells_it(find, monkeypatch, capsys, typed, host):
    # The gate allows a target typed with capitals or a last dot, and the parser takes one spelling: before, a whole signed run
    # of the first three was refused at its end.
    monkeypatch.setattr(find, "fetch", lambda args, target, seconds: find.Reply(200, "text/html", "", b"page", False))
    assert find.main(["--address", "192.0.2.10", "--host", typed, "--port", "80", "--scheme", "http", "--page", "/", "--rate", "100000", "--timeout", "900"]) == 0
    assert json.loads(capsys.readouterr().out)["host"] == host == naming.canonical_target(typed) == parse._param_host(host)


def test_the_harness_reads_the_names_of_the_list_the_image_is_built_from(tmp_path):
    names = tools.param_names()
    assert "\n".join(sorted(names)) == "\n".join(sorted((FOLDER / "names.txt").read_text(encoding="ascii").splitlines()))
    assert len(names) == parse.PARAM_NAMES
    assert tools.param_names(tmp_path) == frozenset()


def test_a_name_off_the_list_refuses_every_record_and_is_not_quoted(tmp_path):
    records = parse.param_finder_v1((Path(__file__).parent / "fixtures" / "param_finder" / "found.json").read_bytes())
    parse.param_finder_check(records, tools.param_names())
    with pytest.raises(parse.ParseError) as why:
        parse.param_finder_check([*records[:2], {**records[2], "name": "lab-canary"}, *records[3:]], tools.param_names())
    assert str(why.value) == "param-finder output name 2: it is not on the finder's word list"
    for names in (tools.param_names(tmp_path), sorted(tools.param_names())[1:]):
        # A list that cannot be read, or is another than the image's, keeps nothing, the page's own record too.
        with pytest.raises(parse.ParseError, match="Knight's own copy of the word list is not the one the finder reads"):
            parse.param_finder_check(records[:1], names)


# --- what a person sees of it: no command read web_checks, so a finished run named no result ---------------------


def shown(name: str, page: str = "/shop?x=1") -> list[str]:
    records = parse.param_finder_v1((Path(__file__).parent / "fixtures" / "param_finder" / f"{name}.json").read_bytes())
    return cli._finder_lines(run.Result("done", {"tool": "param-finder", "inputs": {"page": page}}, web_checks=records))


def test_a_finished_run_says_which_page_it_asked_how_long_that_is_and_each_name():
    assert shown("found") == [
        "/shop?x=1 answered 200 with 59 bytes, and 60 with a random name; 6453 names tried in 268 requests, 4 change it, 0 groups unexplained",
        "random names alone change its length, body, reflected, so a name may be hidden behind that",
        "debug changes length, body (status 200, 94 bytes; without it 200, 60 bytes)",
        "file changes status, type, length, body, reflected (status 500, 10 bytes; without it 200, 60 bytes)",
        "next changes status, redirect, length, body (status 302, 45 bytes; without it 200, 60 bytes)",
        "q changes length, body, reflected (status 200, 64 bytes; without it 200, 60 bytes)",
        "check that 59 bytes, and 60 with a random name, is the page you meant: a block page or a sign-in form that answers 200 reads the same"]


def test_a_run_that_names_nothing_never_reads_as_a_clean_page_by_itself():
    assert shown("clean") == [
        "/shop?x=1 answered 200 with 45 bytes, and 45 with a random name; 6453 names tried in 212 requests, 0 change it, 0 groups unexplained",
        "check that 45 bytes, and 45 with a random name, is the page you meant: a block page or a sign-in form that answers 200 reads the same"]


@pytest.mark.parametrize("changed, unresolved, said", [
    (["reflected"], 0, []), (["type", "reflected"], 0, []), (["body"], 0, ["random names alone change its body, so a name may be hidden behind that"]),
    ([], 1, ["1 group changed it while no single name did, so a name may be hidden there"]),
    ([], 3, ["3 groups changed it while no single name did, so a name may be hidden there"])])
def test_a_hint_that_a_name_may_be_hidden_follows_the_finders_own_page(changed, unresolved, said):
    # An unexplained group says so on the screen, and a page that only repeats the values sent does not.
    [page] = parse.param_finder_v1((Path(__file__).parent / "fixtures" / "param_finder" / "clean.json").read_bytes())
    call = {"tool": "param-finder", "inputs": {"page": "/"}}
    lines = cli._finder_lines(run.Result("done", call, web_checks=[{**page, "changed": changed, "unresolved": unresolved}]))
    assert lines[1:-1] == said and lines[-1].startswith("check that ")


def test_no_other_tool_and_no_failed_run_gets_those_lines():
    for tool, checks in (("smugglex", [{"record": "page"}]), ("param-finder", None), ("nmap", None)):
        assert cli._finder_lines(run.Result("done", {"tool": tool, "inputs": {"page": "/"}}, web_checks=checks)) == []


@pytest.mark.parametrize("many", [False, True], ids=["one call", "a list of calls"])
def test_knight_run_prints_them_under_the_call(many, monkeypatch, tmp_path, capsys):
    from knight import dispatch

    records = parse.param_finder_v1((Path(__file__).parent / "fixtures" / "param_finder" / "clean.json").read_bytes())
    call = {"engagement": "lab-pf", "run_id": "r1", "lane": "web", "tool": "param-finder", "target": "shop.lab.test", "inputs": {"page": "/shop"}}
    result = run.Result("done", call, web_checks=records)
    listed = dispatch.Results()
    listed.append(result)
    monkeypatch.setattr(cli, "_verify_expected", lambda *a, **k: {"engagement": "lab-pf"})
    monkeypatch.setattr(run, "execute", lambda *a, **k: result)
    monkeypatch.setattr(dispatch, "execute_many", lambda *a, **k: listed)
    monkeypatch.setattr(dispatch, "settle_deadline", lambda *a, **k: None)
    monkeypatch.setattr(run, "replay_reader", lambda *a, **k: None)
    path = tmp_path / "call.json"
    path.write_text(json.dumps([call] if many else call), encoding="utf-8")
    assert cli.main(["run", "--scope", str(tmp_path / "s.yaml"), "--pub", str(tmp_path / "k.pub"), "--calls" if many else "--call", str(path)]) == 0
    out = capsys.readouterr().out
    assert "/shop answered 200 with 45 bytes, and 45 with a random name; 6453 names tried" in out and "is the page you meant" in out
