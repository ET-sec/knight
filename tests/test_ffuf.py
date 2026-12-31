"""Knight's ffuf wrapper (containers/ffuf/guess.py), run in this process with this interpreter.

The wrapper is the image's entry point. It checks each flag Knight's profiles hand it, works out the most requests the
call can send, asks for three names no server has before ffuf runs, and is the proxy every request of ffuf goes through.
No test here needs a container or ffuf itself: a small server on the loopback address stands in for the target, and a
script the test writes stands in for ffuf.
"""

from __future__ import annotations

import gzip
import hashlib
import importlib.util
import json
import os
import re
import socket
import ssl
import sys
import threading
import time
import types
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from knight import asked, parse, parsers, profile, supply
from knight import run as run_loop

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/ffuf"
SCRIPT = FOLDER / "guess.py"
DIR_PROFILE = ROOT / "profiles" / "web" / "ffuf.dir.yaml"
PARAMS_PROFILE = ROOT / "profiles" / "web" / "ffuf.params.yaml"
TARGET = "site.lab.test"
# Every ffuf flag no call of Knight's may hold: a redirect followed, a second proxy, a command or a file as input, a
# request or an option file, a header, a cookie, a body or a certificate of the caller's, a search in old runs, the
# folders and logs ffuf writes, a scraper, requests before and after each one, and the switches left out.
NEVER = {"-r", "-replay-proxy", "-input-cmd", "-input-num", "-input-shell", "-config", "-search", "-request",
         "-request-proto", "-H", "-b", "-cc", "-ck", "-d", "-od", "-or", "-debug-log", "-audit-log", "-scraperfile",
         "-scrapers", "-preflight", "-postflight", "-http2", "-sni", "-sa", "-ach", "-acs", "-ack", "-enc",
         "-mode", "-mr", "-fr", "-v", "-json", "-c", "-V"}


def _load():
    spec = importlib.util.spec_from_file_location("guess_under_test", SCRIPT)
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
def guess(tmp_path, monkeypatch):
    mod = _load()
    (tmp_path / "tmp").mkdir()
    monkeypatch.setattr(mod, "TMP", str(tmp_path / "tmp"))
    monkeypatch.setattr(mod, "LIST_FOLDER", str(FOLDER / "lists"))
    return mod


@pytest.fixture
def listed(guess, tmp_path, monkeypatch):
    """Adds a word list of the test's own to the table, as `mine`."""
    def add(*lines: str, find: str = "dir", placeholder: bool = False) -> None:
        data = "".join(line + "\n" for line in lines).encode()
        (tmp_path / "lists").mkdir(exist_ok=True)
        (tmp_path / "lists" / "mine.txt").write_bytes(data)
        monkeypatch.setattr(guess, "LIST_FOLDER", str(tmp_path / "lists"))
        monkeypatch.setitem(guess.LISTS, "mine", guess.WordList("mine.txt", hashlib.sha256(data).hexdigest(), find, placeholder))
    return add


DIR = {"find": "dir", "list": "common", "base": "/", "extensions": "none", "recursion": "none", "depth": "1", "raw": "off"}
PARAMS = {"find": "params", "list": "parameters", "page": "/item"}


def flags(own: dict[str, str] = DIR, **over: str) -> list[str]:
    """The flags a profile passes. An underscore in a keyword stands for a dash; a value of None leaves the flag out."""
    given = {"address": "10.89.0.23", "target": TARGET, "port": "8080", "scheme": "http", "rate": "50",
             "max-requests": "50000", "method": "GET", "timeout": "5", "seconds": "60", "ignore-body": "off",
             "match-status": "usual", "filter-status": "none", "match-mode": "or", "filter-mode": "or", **own,
             **{key.replace("_", "-"): value for key, value in over.items()}}
    return [part for key, value in given.items() if value is not None for part in (f"--{key}", value)]


# --- a stand-in target -------------------------------------------------------------------------------------------------


class Site:
    """A web server on the loopback address. `answer` takes the path and query asked and gives (status, headers, body);
    `seen` holds each request's time, method, path, Host and client name."""

    def __init__(self, answer):
        self.seen: list[tuple[float, str, str, str, str]] = []
        site = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _reply(self) -> None:
                site.seen.append((time.monotonic(), self.command, self.path, self.headers["Host"], self.headers["User-Agent"]))
                found = answer(self.path)
                if found is None:  # the server closes and says nothing
                    self.close_connection = True
                    return
                status, headers, body = found
                self.send_response(status)
                for name, value in headers.items():
                    self.send_header(name, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            do_GET = do_HEAD = _reply

            def log_message(self, *_):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


@pytest.fixture
def site():
    made: list[Site] = []

    def make(answer) -> Site:
        made.append(Site(answer))
        return made[-1]

    yield make
    for one in made:
        one.close()


def pages(**known):
    """A site that has the pages named, by path, and answers 404 to every other."""
    def answer(path):
        return known.get(path.lstrip("/").replace(".", "_").replace("/", "__"), (404, {}, b"no such page: " + path.encode()))
    return answer


# --- a stand-in ffuf ---------------------------------------------------------------------------------------------------

# It reads the flags Knight passes and does what ffuf 2.3.0 does with them: it asks the proxy for each word with one more
# try after a failure, asks the calibration's words after the first one, keeps every answer whose status is not 404,
# goes down into folders by either strategy, and writes its file, also when it is told to end. It leaves nothing out by
# its calibration, so what a test finds left out was left out by the wrapper.
STAND_IN = '''#!{python} -I
import http.client, json, os, signal, socket, sys, time
argv = sys.argv[1:]
with open({kept!r}, "w") as out:
    json.dump({{"argv": argv, "env": dict(os.environ), "cwd": os.getcwd(), "stdin": sys.stdin.read(),
               "home": sorted(os.listdir(os.environ["HOME"]))}}, out)
value = lambda flag: argv[argv.index(flag) + 1]
first, words = value("-u"), open(value("-w")).read().split()
name = first[len("http://"):].partition("/")[0]
proxy = ("127.0.0.1", int(value("-x").rpartition(":")[2]))
def ask(url, tries=2):
    for _ in range(tries):
        conn = http.client.HTTPConnection(*proxy, timeout=30)
        try:
            conn.request(value("-X"), spelled(url))
            reply = conn.getresponse()
            body = b"" if "-ignore-body" in argv else reply.read()
            return reply, body, int(reply.getheader("Content-Length") or 0)
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
    return None
def raw(data):
    with socket.create_connection(proxy, timeout=30) as conn:
        conn.sendall(data)
        return conn.recv(65536)
# As Go's client writes a path that holds a character no path may hold, unless ffuf is given -raw.
def spelled(url):
    if "-raw" in argv or not any(c in '"<>^`{{|}}' for c in url):
        return url
    return "".join("%%%02X" % ord(c) if c in '"<>^`{{|}}!()*[]' + chr(39) else c for c in url)
found = []
def told(*_):
    raise KeyboardInterrupt
signal.signal(signal.SIGTERM, told)
{before}
endings = value("-e").split(",") if "-e" in argv else []
words = [w.replace("%EXT%", e) for w in words for e in endings] if "-D" in argv else [w + e for w in words for e in ["", *endings]]
deepest = int(value("-recursion-depth")) if "-recursion" in argv else 0
queue, asked = [(first, 0)], 0
try:
    while queue:
        url, depth = queue.pop(0)
        for word in words:
            at = url.replace("FUZZ", word)
            got = ask(at)
            asked += 1
            if asked == 1:
                for n, flag in enumerate(argv):
                    if flag == "-acc":
                        ask(url.replace("FUZZ", argv[n + 1]), tries=1)
            {each}
            if got is None or got[0].status == 404:
                continue
            reply, body, length = got
            place = reply.getheader("Location") or ""
            found.append({{"input": {{"FFUFHASH": "abc1", "FUZZ": word}}, "position": 1, "status": reply.status, "length": length,
                          "words": 1, "lines": 1, "content-type": "", "redirectlocation": place, "scraper": {{}},
                          "duration": 2500000, "resultfile": "", "url": at, "host": "h"}})
            if depth < deepest and (value("-recursion-strategy") == "greedy" or place == at + "/"):
                queue.append((at + "/FUZZ", depth + 1))
except KeyboardInterrupt:
    pass
doc = {{"commandline": "ffuf", "time": "now", "results": found, "config": {{}}}}
{after}
with open(value("-o"), "w") as out:
    json.dump(doc, out)
'''


@pytest.fixture
def ffuf(guess, tmp_path, monkeypatch):
    """Writes the stand-in with lines of the test's own `before` it asks anything, after `each` word and `after` it has
    its results, and gives back a function that reads what it was run with, or None when it never ran."""
    kept = tmp_path / "ran.json"

    def make(before: str = "", after: str = "", each: str = "pass"):
        binary = tmp_path / "ffuf"
        binary.write_text(STAND_IN.format(python=sys.executable, kept=str(kept), before=before, after=after, each=each), encoding="utf-8")
        binary.chmod(0o755)
        monkeypatch.setattr(guess, "BINARY", str(binary))
        return lambda: json.loads(kept.read_text(encoding="utf-8")) if kept.exists() else None

    return make


def run(guess, capsys, port: int, own: dict[str, str] = DIR, **over: str):
    """main's exit code, its document or None, and its standard error, for a call at the stand-in target."""
    code = guess.main(flags(own, address="127.0.0.1", port=str(port), **{"rate": "10000", **over}))
    said = capsys.readouterr()
    return code, json.loads(said.out) if said.out else None, said.err


def paths(server: Site) -> list[str]:
    return [path for _, _, path, _, _ in server.seen]


# --- the flags and the command line ------------------------------------------------------------------------------------


def built(guess, argv: list[str]) -> list[str]:
    return guess.command(guess.parse_flags(argv), 4711, "/w/words.txt", "/w/result.json", ["n1", "n2", "n3"])


def test_the_wrapper_builds_exactly_the_ffuf_command_line(guess):
    assert built(guess, flags()) == [
        guess.BINARY, "-u", "http://site.lab.test:8080/FUZZ", "-x", "http://127.0.0.1:4711", "-w", "/w/words.txt",
        "-X", "GET", "-t", "1", "-rate", "50", "-timeout", "25", "-maxtime", "60", "-noninteractive", "-s", "-se", "-sf",
        "-of", "json", "-o", "/w/result.json", "-mc", "200-299,301,302,307,401,403,405,500", "-mmode", "or",
        "-fmode", "or", "-ac", "-acc", "n1", "-acc", "n2", "-acc", "n3"]
    argv = built(guess, flags(
        base="/app/", extensions="php,bak", recursion="greedy", depth="2", match_status="all", filter_status="missing",
        match_mode="and", match_size="10", filter_size="11", match_words="12", filter_words="13", match_lines="14",
        filter_lines="15", match_slower="16", filter_slower="17", port="443", scheme="https"))
    # An https target is asked in the clear on the loopback, never by CONNECT, and the two times stay with the wrapper.
    assert argv[2] == "http://site.lab.test:443/app/FUZZ"
    assert argv[argv.index("-mc"):argv.index("-ac")] == [
        "-mc", "all", "-mmode", "and", "-fmode", "or", "-fc", "404,410", "-ms", "10", "-fs", "11", "-mw", "12", "-fw", "13",
        "-ml", "14", "-fl", "15", "-e", ".php,.bak",
        "-recursion", "-recursion-depth", "2", "-recursion-strategy", "greedy", "-maxtime-job", "20"]
    # A list that marks the extension's place takes the extensions with no dot, and -D.
    argv = built(guess, flags(list="pages", extensions="php,bak"))
    assert argv[argv.index("-e"):argv.index("-ac")] == ["-e", "php,bak", "-D"]
    # Parameters go behind the page, whether it has a query already or not; an IPv6 address goes in brackets.
    assert built(guess, flags(PARAMS))[2] == "http://site.lab.test:8080/item?FUZZ=1"
    assert built(guess, flags(PARAMS, page="/item?a=b", target="fd00:0::17"))[2] == "http://[fd00::17]:8080/item?a=b&FUZZ=1"


def test_ffuf_is_told_to_leave_the_body_when_the_call_does_not_read_it(guess):
    # Without it ffuf writes 0 as the length of every HEAD reply, so no page would differ from another.
    assert "-ignore-body" not in built(guess, flags())
    assert "-ignore-body" in built(guess, flags(ignore_body="on"))
    assert "-ignore-body" in built(guess, flags(method="HEAD"))


def every_call():
    for find in (DIR, PARAMS):
        for over in ({}, {"scheme": "https"}, {"method": "HEAD"}, {"ignore_body": "on"}, {"match_size": "1", "filter_slower": "2"}):
            yield flags(find, **over)
    for recursion in ("default", "greedy"):
        yield flags(recursion=recursion, depth="3", extensions="php", list="pages")


def test_no_command_line_ever_holds_a_flag_knight_keeps_out_and_the_one_proxy_is_the_wrappers(guess):
    for call in every_call():
        argv = built(guess, call)
        assert not set(argv) & NEVER
        assert argv.count("-x") == 1 and argv[argv.index("-x") + 1] == "http://127.0.0.1:4711"


def test_both_profiles_forbid_every_flag_knight_keeps_out():
    # -x too: the wrapper alone sets it, so no profile may name it.
    # -raw is an input of dir alone: with it ffuf writes a query twice.
    for path, more in ((DIR_PROFILE, set()), (PARAMS_PROFILE, {"-raw"})):
        assert set(yaml.safe_load(path.read_text(encoding="utf-8"))["forbidden_flags"]) == NEVER | {"-x"} | more


INJECTED = "-x"


@pytest.mark.parametrize("name", [flag[2:] for flag in dict.fromkeys(flags()[::2] + flags(PARAMS)[::2])] + [
    "match-size", "filter-size", "match-words", "filter-words", "match-lines", "filter-lines", "match-slower", "filter-slower"])
def test_no_value_of_any_flag_reaches_ffuf_as_a_flag(guess, name):
    # Each value starting with a dash, or holding a second flag after a space or a line break, is refused outright.
    own = PARAMS if name == "page" else DIR
    for value in (INJECTED, "--replay-proxy", "1 -x http://lab-canary.lab.test", "1\n-x", ""):
        with pytest.raises(guess.Refused) as caught:
            guess.parse_flags(flags(own, **{name: value}))
        assert "lab-canary" not in str(caught.value)


@pytest.mark.parametrize("argv", [
    flags(address="lab-canary.lab.test"),
    flags(address="10.089.0.23"),
    flags(address="fe80::1%eth0"),
    flags(target="lab-canary.lab.test."),
    flags(target="lab-canary.lab.test\r\nX-Injected: 1"),
    flags(target="lab-canary_x.lab.test"),
    flags(target="10.0.0.0300"),
    flags(port="0"),
    flags(port="65536"),
    flags(port="08080"),
    flags(port="٨٠"),
    flags(scheme="ftp"),
    flags(rate="0"),
    flags(rate="10001"),
    flags(max_requests="0"),
    flags(max_requests="50001"),
    flags(max_requests=None),
    flags(find="other"),
    flags(list="parameters"),
    flags(list="../../etc/passwd"),
    flags(PARAMS, list="common"),
    flags(method="POST"),
    flags(method="get"),
    flags(timeout="31"),
    flags(seconds="9"),
    flags(seconds="2701"),
    flags(ignore_body="yes"),
    flags(match_status="none"),
    flags(match_status="200"),
    flags(filter_status="200-299"),
    flags(match_mode="xor"),
    flags(match_size="0"),
    flags(match_size="9" * 5000),
    flags(match_size="1-2"),
    flags(match_words="1", method="HEAD"),
    flags(filter_lines="1", ignore_body="on"),
    flags(base="/lab-canary"),
    flags(base="/lab-canary/?a=b"),
    flags(base="//lab-canary.lab.test/"),
    flags(base="/a/../lab-canary/"),
    flags(base="/%2e%2e/"),
    flags(base="/FUZZ/"),
    flags(base="/FFUFHASH/"),
    flags(PARAMS, page="/item?q=FUZZ"),
    flags(PARAMS, page="http://lab-canary.lab.test/"),
    flags(PARAMS, page="/item#lab-canary"),
    flags(extensions="exe"),
    flags(extensions="php,php"),
    flags(extensions="none,php"),
    flags(extensions=".php"),
    flags(extensions="asp,aspx,bak,conf,gz,html,js"),
    flags(list="pages"),
    flags(recursion="deep"),
    flags(recursion="default", depth="4"),
    flags(recursion="default", depth="0"),
    flags(depth="2"),
    flags(page="/item"),
    flags(PARAMS, base="/"),
    flags(PARAMS, page=None),
    flags(timeout=None),
    flags() + ["--timeout", "5"],
    flags() + ["--replay-proxy", "lab-canary"],
    flags()[:-1],
    ["--address"],
    [],
])
def test_any_flag_out_of_form_is_refused_in_fixed_words(guess, argv):
    with pytest.raises(guess.Refused) as caught:
        guess.parse_flags(argv)
    assert "lab-canary" not in str(caught.value) and "10.89.0.23" not in str(caught.value)


def test_a_refused_flag_sends_nothing_and_never_runs_ffuf(guess, site, ffuf, capsys):
    server, ran = site(pages()), ffuf()
    assert run(guess, capsys, server.port, scheme="ftp") == (2, None, "guess: the scheme is not http or https\n")
    assert server.seen == [] and ran() is None


# --- how many requests -------------------------------------------------------------------------------------------------


def test_a_call_that_could_send_more_than_it_may_sends_nothing(guess, site, ffuf, capsys):
    server, ran = site(pages(admin=(200, {}, b"yes"))), ffuf()
    call = guess.parse_flags(flags(extensions="php,bak", recursion="greedy", depth="2"))
    most = guess.requests_at_most(call, guess.guesses(call, guess.words_of("common")[0]))
    # Every word with no ending and with two, in the first folder and in each of the twenty below it.
    assert most > 3 * 21 * len(guess.words_of("common")[0])
    code, document, said = run(guess, capsys, server.port, extensions="php,bak", recursion="greedy", depth="2", max_requests=str(most - 1))
    assert (code, document) == (2, None)
    assert said == (f"guess: this call could send {most} requests, more than the {most - 1} it may; name fewer extensions "
                    "or no recursion, or let it send more\n")
    assert server.seen == [] and ran() is None


def test_the_document_names_the_most_and_the_sent_and_the_sent_is_what_the_target_saw(guess, site, ffuf, capsys, listed):
    listed("admin", "api", "users.php")
    ffuf()
    server = site(pages(admin=(200, {}, b"yes")))
    code, document, _ = run(guess, capsys, server.port, list="mine")
    # Three names, the call's own folder, three words, ffuf's three, and the last check, of the one name that is there and of one more.
    assert code == 0 and document["requests_sent"] == len(server.seen) == 12
    call = guess.parse_flags(flags(list="mine"))
    assert document["requests_at_most"] == guess.requests_at_most(call, ["admin", "api", "users.php"]) >= 10


def test_a_run_that_would_pass_the_number_is_stopped_at_it_and_says_so(guess, site, ffuf, capsys):
    # The site drops every request for a word, so each is asked twice; one in ten is what the number allows for.
    server = site(lambda path: (404, {}, b"") if re.fullmatch(r"/[a-z][a-z0-9]{8,20}", path) and path[1:] not in words else None)
    words = set(guess.words_of("common")[0])
    ffuf()
    code, document, _ = run(guess, capsys, server.port)
    assert code == 0 and document["why"] == "requests" and document["cut"] == document["words"]
    assert document["requests_sent"] == len(server.seen) <= document["requests_at_most"]


def test_a_recursion_goes_into_no_more_folders_than_the_number_counts(guess, site, ffuf, capsys, listed, monkeypatch):
    monkeypatch.setattr(guess, "MAX_FOLDERS", 2)
    listed("a", "b", "c", "d")
    ffuf()
    server = site(lambda path: (200, {}, path.encode()) if re.fullmatch(r"/[a-d]", path) else (404, {}, b""))
    code, document, _ = run(guess, capsys, server.port, list="mine", recursion="greedy", depth="1")
    # The first folder and two of the four found in it; the four words of each of the two left are missing.
    assert code == 0 and (document["folders"], document["cut"], document["why"]) == (3, 8, "folders")
    assert not [path for path in paths(server) if path.startswith(("/c/", "/d/"))]


# --- the word lists ----------------------------------------------------------------------------------------------------


def test_every_word_list_is_the_file_its_row_names_and_holds_plain_sorted_words(guess):
    assert {row.file for row in guess.LISTS.values()} == {path.name for path in (FOLDER / "lists").iterdir()}
    for name, row in guess.LISTS.items():
        data = (FOLDER / "lists" / row.file).read_bytes()
        words, unusable = guess.words_of(name)
        assert hashlib.sha256(data).hexdigest() == row.sha256
        assert words == sorted(set(words)) == data.decode().split() and unusable == 0
        assert all(("%EXT%" in word) is row.placeholder for word in words)
        # No name here asks a server to end a session or take something away.
        assert not [word for word in words if re.search(r"delete|remove|logout|signout|reset|shutdown|drop|install|purge|reboot", word)]


def test_a_changed_word_list_is_refused_before_anything_is_sent(guess, site, ffuf, capsys, tmp_path, monkeypatch):
    server, ran = site(pages()), ffuf()
    (tmp_path / "lists").mkdir()
    changed = tmp_path / "lists" / "common.txt"
    changed.write_bytes((FOLDER / "lists/common.txt").read_bytes() + b"lab-canary\n")
    monkeypatch.setattr(guess, "LIST_FOLDER", str(tmp_path / "lists"))
    assert run(guess, capsys, server.port) == (2, None, "guess: the word list is not the file its SHA-256 names\n")
    changed.unlink()
    assert run(guess, capsys, server.port) == (2, None, "guess: the word list could not be read\n")
    assert server.seen == [] and ran() is None


def test_a_list_added_later_gives_its_plain_words_and_counts_the_rest(guess, listed):
    listed("admin", "cgi-bin/", "_vti_bin/shtml.dll", "", "# a comment", "admin", "/root", "..", "a/../b", "a//b", "a b", "x?y=1",
           "%2e%2e", "FUZZ", "caf\u00e9", "a#b")
    assert guess.words_of("mine") == (["admin", "cgi-bin/", "_vti_bin/shtml.dll"], 12)
    # A parameter's name holds nothing that would make a second one.
    listed("id", "filter[name]", "a&b", "a=b", "a/b", find="params")
    assert guess.words_of("mine") == (["id", "filter[name]"], 3)
    listed("a b")
    with pytest.raises(guess.Refused, match="holds no word"):
        guess.words_of("mine")


ODD_WORDS = ("{id}", "a<b>(c)", "x|y.php", "plain[1]", "admin")


@pytest.mark.parametrize(("raw", "asked"), [
    # One character Go's client may not send, and it writes the brackets of that path in digits too.
    ("off", ["/%7Bid%7D", "/a%3Cb%3E%28c%29", "/x%7Cy.php", "/plain[1]", "/admin"]),
    ("on", ["/{id}", "/a<b>(c)", "/x|y.php", "/plain[1]", "/admin"]),
])
def test_a_path_reaches_the_target_byte_for_byte_as_ffuf_sends_it(guess, site, ffuf, capsys, listed, raw, asked):
    server, ran = site(lambda path: (200, {}, b"yes") if path in (asked[0], "/admin") else (404, {}, b"")), ffuf()
    listed(*ODD_WORDS)
    code, document, said = run(guess, capsys, server.port, list="mine", raw=raw)
    assert (code, said) == (0, "") and ("-raw" in ran()["argv"]) is (raw == "on")
    # The folder is answered like a missing name here, so the last check asks again for the first page there was, spelled as ffuf sent it.
    assert [path for path in paths(server) if path in asked] == [*asked, asked[0]]
    # The document names the word as the list writes it, and the parser reads that.
    assert [(found["word"], found["url"].rpartition("/")[2]) for found in document["found"]] == [("{id}", "{id}"), ("admin", "admin")]
    assert document["cut"] == 0 and len(parse.ffuf_guess_v1(json.dumps(document).encode())) == 2
    # The names the find was judged by have its characters, spelled the same way.
    # The nonsense names of ffuf's own calibration hold the same characters in the same spelling.
    assert len([path for path in paths(server) if path not in asked and path.endswith("%7B%7D" if raw == "off" else "{}")]) >= 3


def test_words_the_list_may_not_hold_are_left_out_whatever_raw_says(guess, listed):
    listed("a\\b", "..\\..\\x", "a%7Bb", "a?b", "{id}/..", "{id}")
    assert guess.words_of("mine") == (["{id}"], 5)


def test_a_folder_the_target_names_in_digits_is_gone_down_into(guess, site, ffuf, capsys, listed):
    known = {"/%7Bid%7D": (301, {"Location": "/%7Bid%7D/"}, b""), "/%7Bid%7D/admin": (200, {}, b"yes")}
    server = site(lambda path: known.get(path, (404, {}, b"")))
    ffuf()
    listed("{id}", "admin")
    code, document, _ = run(guess, capsys, server.port, list="mine", recursion="default", depth="1")
    assert code == 0 and (document["folders"], document["cut"]) == (2, 0)
    assert [found["url"].split("/", 3)[3] for found in document["found"]] == ["{id}", "{id}/admin"]


def test_a_site_that_answers_every_odd_name_alike_gives_no_find(guess, site, ffuf, capsys, listed):
    # A filter in front of the site that sends every path with an odd character to one page of its own.
    server = site(lambda path: (302, {"Location": "/blocked?p=" + path}, b"") if "%7B" in path else (404, {}, b""))
    ffuf()
    listed("{id}", "{name}", "admin")
    code, document, _ = run(guess, capsys, server.port, list="mine")
    assert code == 0 and document["found"] == [] and document["alike"] + document["unjudged"] == 2


def test_raw_is_no_flag_of_the_parameters(guess):
    assert "-raw" in built(guess, flags(raw="on")) and "-raw" not in built(guess, flags())
    with pytest.raises(guess.Refused):
        guess.parse_flags(flags(PARAMS, raw="on"))
    with pytest.raises(guess.Refused, match="raw is not on or off"):
        guess.parse_flags(flags(raw="1"))


def test_words_with_a_folder_inside_or_a_closing_slash_are_guessed_and_judged_as_such(guess, site, ffuf, capsys, listed):
    # Everything below /old/ and every folder's front page answers alike, whether it is there or not.
    listed("admin/", "old/a.php", "old/b.php", "new/c.php", "users/")
    ffuf()

    def answer(path):
        if path.startswith("/old/") or path.endswith("/"):
            return (200, {}, b"a page for everyone")
        return (200, {}, b"c") if path == "/new/c.php" else (404, {}, b"")
    code, document, _ = run(guess, capsys, site(answer).port, list="mine")
    assert code == 0 and [row["word"] for row in document["found"]] == ["new/c.php"] and document["alike"] == 4


# --- a whole run -------------------------------------------------------------------------------------------------------


def test_a_run_finds_the_pages_that_are_there_and_names_them_on_the_target(guess, site, ffuf, capsys):
    server = site(pages(admin=(200, {"Content-Type": "text/html"}, b"<h1>an admin page</h1>\n"), images=(301, {"Location": "/images/"}, b"")))
    ran = ffuf()
    code, document, said = run(guess, capsys, server.port)
    assert (code, said) == (0, "")
    origin = f"http://{TARGET}:{server.port}"
    found = document.pop("found")
    assert [(row["url"], row["status"], row["redirect"]) for row in found] == [
        (origin + "/admin", 200, ""), (origin + "/images", 301, "/images/")]
    assert found[0].pop("ms") >= 0
    assert found[0] == {"url": origin + "/admin", "word": "admin", "status": 200, "length": 23, "words": 3, "lines": 2,
                        "content_type": "text/html", "redirect": "", "redirect_cut": False}
    assert document.pop("requests_at_most") >= document.pop("requests_sent") == len(server.seen)
    # The folder itself is answered like a missing name here, so nothing tells of a block before the first page there is.
    assert document.pop("unwatched") == guess.words_of("common")[0].index("admin") > 0
    assert document == {
        "format": "knight-ffuf/1", "find": "dir", "origin": origin, "path": "/", "method": "GET", "list": "common",
        "list_sha256": guess.LISTS["common"].sha256, "words": len(guess.words_of("common")[0]), "unusable": 0,
        "calibrated": True, "folders": 1, "cut": 0, "why": "", "alike": 0, "unjudged": 0, "by_time": 0, "left_out": 0}
    # Every request was the wrapper's own and named the target, not the address.
    assert {(host, agent) for _, _, _, host, agent in server.seen} == {(f"{TARGET}:{server.port}", guess.USER_AGENT)}
    # The three names ffuf calibrates with are not the ones the wrapper asked for first.
    argv = ran()["argv"]
    handed = {"/" + argv[n + 1] for n, flag in enumerate(argv) if flag == "-acc"}
    assert len(handed) == 3 and not set(paths(server)[:3]) & handed


def test_the_parser_reads_what_the_wrapper_prints(guess, site, ffuf, capsys):
    server = site(pages(admin=(200, {"Content-Type": "text/html"}, b"yes"), go=(302, {"Location": "http://other.lab.test/"}, b"")))
    ffuf()
    status, document, _ = run(guess, capsys, server.port)
    assert status == 0 and document["found"]
    records, summary = parsers.parse_summarized("ffuf_guess_v1", json.dumps(document).encode())
    assert [(r["url"], r["word"], r["status"]) for r in records] == [(f["url"], f["word"], f["status"]) for f in document["found"]]
    assert summary == {**{key: document[key] for key in parse.FFUF_GUESS_COUNTS}, "why": None}


def test_the_parser_and_the_wrapper_hold_the_same_limits_and_words(guess):
    assert (parse.FFUF_GUESS_FORMAT, parse.FFUF_GUESS_FOUND, parse.FFUF_GUESS_REQUESTS, parse.FFUF_GUESS_FOLDERS, parse.MAX_URL) == (
        guess.FORMAT, guess.MAX_FOUND, guess.MAX_REQUESTS, guess.MAX_FOLDERS + 1, guess.MAX_URL)
    source = SCRIPT.read_text(encoding="utf-8")
    for word in parse.FFUF_GUESS_WHY:
        assert f'"{word}"' in source, word
    # The widest document the wrapper can print, every character of the target's text written as an escape, is one the
    # parser reads.
    assert guess.MAX_FOUND * (guess.MAX_URL + 6 * (guess.MAX_REDIRECT + guess.MAX_TYPE) + 600) < parse.MAX_INPUT


def test_a_cut_run_is_noted_on_the_record_and_never_reads_as_whole():
    document = json.loads((ROOT / "tests/fixtures/ffuf_guess/cut.json").read_bytes())
    records, summary = parsers.parse_summarized("ffuf_guess_v1", json.dumps(document).encode())
    assert records == [] and (summary["cut"], summary["why"]) == (159, "changed")
    extra: dict = {}
    assert run_loop.note_summary(extra, records, summary, "ffuf_guess_v1") == [] and extra == {"path_guess": summary}


def test_ffuf_gets_an_empty_home_and_no_settings_of_anyones(guess, site, ffuf, capsys, monkeypatch, tmp_path):
    # ffuf reads ffufrc in its settings folder, or else .ffufrc in its home, before it reads its flags.
    planted = 'os.environ.get("XDG_CONFIG_HOME", os.environ["HOME"] + "/.config") + "/ffuf/ffufrc", os.environ["HOME"] + "/.ffufrc"'
    ran = ffuf(before=f"if any(os.path.exists(path) for path in ({planted})):\n    sys.exit(1)")
    server = site(pages(admin=(200, {}, b"yes")))
    home = Path(guess.TMP)
    for place in (home / ".ffufrc", home / ".config/ffuf/ffufrc", tmp_path / "settings/ffuf/ffufrc"):
        place.parent.mkdir(parents=True, exist_ok=True)
        place.write_text("[http]\nproxyurl = \"http://lab-canary.lab.test\"\n", encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "settings"))
    monkeypatch.setenv("http_proxy", "http://lab-canary.lab.test")
    code, document, _ = run(guess, capsys, server.port)
    assert code == 0 and [row["word"] for row in document["found"]] == ["admin"]
    got = ran()
    own = got["env"]["HOME"]
    assert got["stdin"] == "" and got["cwd"] == own and Path(own).parent.parent == home and got["home"] == ["config"]
    assert {name: value for name, value in got["env"].items() if name not in ("LC_CTYPE", "PWD", "SHLVL", "_")} == {
        "PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": own, "XDG_CONFIG_HOME": own + "/config"}


def test_parameters_that_change_a_page_are_found(guess, site, ffuf, capsys):
    def answer(path):
        return (200, {}, b"debug output of the page" if "debug=1" in path else b"the page")
    ffuf()
    server = site(answer)
    code, document, _ = run(guess, capsys, server.port, PARAMS, page="/item?a=b")
    assert code == 0 and document["cut"] == 0
    assert [row["url"] for row in document["found"]] == [f"http://{TARGET}:{server.port}/item?a=b&debug=1"]
    assert document["alike"] == len(guess.words_of("parameters")[0]) - 1


ALIKE = {
    "one page": lambda path: (200, {}, b"hello"),
    "a page that repeats the name": lambda path: (200, {}, b"you asked for " + path.encode() + b"\nsorry"),
    "a redirect to one place": lambda path: (302, {"Location": "/login"}, os.urandom(4).hex().encode()),
    "a redirect that repeats the name": lambda path: (302, {"Location": "/login?next=" + path}, path.encode()),
    "forbidden": lambda path: (403, {}, b"no"),
    "an error": lambda path: (500, {}, b"at " + str(time.time_ns()).encode() + b" oh no"),
    "one page for each ending": lambda path: (200, {}, b"page" + path.rpartition(".")[2].encode() if "." in path else b"x"),
    "a page packed by gzip": lambda path: (200, {"Content-Encoding": "gzip"}, gzip.compress(b"hello " + path.encode())),
}


@pytest.mark.parametrize("answer", ALIKE.values(), ids=ALIKE)
@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_a_site_that_answers_everything_alike_gives_no_page(guess, site, ffuf, capsys, answer, method):
    ffuf()
    code, document, _ = run(guess, capsys, site(answer).port, method=method)
    assert code == 0
    assert document["found"] == [] and document["alike"] + document["unjudged"] + document["cut"] == document["words"]


def test_a_site_whose_answers_share_nothing_ends_as_not_calibrated_and_ffuf_never_runs(guess, site, ffuf, capsys):
    ran, turn = ffuf(), iter(range(1, 1000))

    def answer(path):
        n = next(turn)
        return (200, {}, b"a " * n + b"\n" * (2 * n))
    code, document, said = run(guess, capsys, site(answer).port)
    assert (code, document) == (2, None)
    assert said == ("not calibrated: three names no server has got answers that share nothing, so a real page could not "
                    "be told from them\n")
    assert ran() is None


def test_a_site_that_gives_no_answer_ends_as_not_calibrated_and_ffuf_never_runs(guess, site, ffuf, capsys):
    ran, server = ffuf(), site(lambda path: None)
    assert run(guess, capsys, server.port) == (2, None, "not calibrated: a request for a name no server has got no answer\n")
    # Asked twice, then given up.
    assert len(server.seen) == 2 and ran() is None


@pytest.mark.parametrize("status", sorted(parse.GATEWAY))
def test_a_gateway_that_answers_in_the_targets_place_ends_as_not_calibrated_and_ffuf_never_runs(guess, site, ffuf, capsys, status):
    """A finished call reads as a target that answered (asked.FAILS_WHEN_DEAD). Failed before: the run finished with no find and read so."""
    assert guess.GATEWAY == parse.GATEWAY
    ran = ffuf()
    code, document, said = run(guess, capsys, site(lambda path: (status, {}, b"no")).port)
    assert (code, document) == (2, None) and ran() is None
    assert said == f"not calibrated: a gateway or a limit on the caller answered in the target's place, with status {status}\n"


@pytest.mark.parametrize("name", ["dir", "params"])
def test_a_finished_run_with_no_find_reads_as_a_site_that_answered(name):
    """Failed before: with no row and no count on record the coverage map said that the site gave no answer."""
    data = {"lane": "web", "tool": "ffuf", "profile": name}
    assert asked.answered(data, {"paths": []}) and not asked.answered({**data, "tool": "smugglex", "profile": "scan"}, {"paths": []})


def test_answers_of_different_statuses_do_not_calibrate(guess):
    one = guess.Answer(200, 5, 1, 1, "")
    assert guess.kind_of([("a", one), ("b", one), ("c", one._replace(status=503))], True) is None


def test_names_of_one_form_are_judged_by_nonsense_of_that_form(guess, site, ffuf, capsys):
    # This server answers 200 to every name ending in .php and 403 to every name that starts with a dot. Plain
    # nonsense gets 404, so without nonsense of the same form each of those would be a find.
    def answer(path):
        if path.endswith(".php"):
            return (200, {}, b"front controller")
        if path.startswith("/."):
            return (403, {}, b"no")
        return (200, {}, b"the login page") if path == "/login" else (404, {}, b"")
    ffuf()
    code, document, _ = run(guess, capsys, site(answer).port)
    assert code == 0 and [row["word"] for row in document["found"]] == ["login"]
    words = guess.words_of("common")[0]
    assert document["alike"] == sum(1 for word in words if word.endswith(".php") or word.startswith("."))


def test_forms_past_the_cap_are_left_out_and_counted(guess, site, ffuf, capsys, monkeypatch):
    monkeypatch.setattr(guess, "MAX_PLACES", 0)
    ffuf()
    server = site(pages(admin=(200, {}, b"yes"), robots_txt=(200, {}, b"User-agent: *")))
    code, document, _ = run(guess, capsys, server.port)
    assert code == 0 and [row["word"] for row in document["found"]] == ["admin"]
    assert document["unjudged"] == 1


def test_the_two_times_are_held_against_the_targets_own_time(guess, site, ffuf, capsys, listed):
    listed("fast", "slow")

    def answer(path):
        if path == "/slow":
            time.sleep(0.4)
        return (200, {}, path.encode()) if path in ("/fast", "/slow") else (404, {}, b"")
    ffuf()
    # At four requests a second the proxy waits longer than either limit before most of them; the wait is not counted.
    for over, kept in (({"match_slower": "200"}, ["slow"]), ({"filter_slower": "200"}, ["fast"])):
        code, document, _ = run(guess, capsys, site(answer).port, list="mine", rate="4", **over)
        assert code == 0 and [row["word"] for row in document["found"]] == kept and document["by_time"] == 1


# --- a run that ended early --------------------------------------------------------------------------------------------


def test_a_site_that_forbids_everything_from_the_hundredth_word_on_gives_a_cut_run(guess, site, ffuf, capsys):
    turn = iter(range(10 ** 6))

    def answer(path):
        if next(turn) >= 100:
            return (403, {}, b"blocked")
        return (200, {}, b"the admin page") if path == "/admin" else (404, {}, b"")
    ffuf()
    server = site(answer)
    code, document, _ = run(guess, capsys, server.port)
    assert code == 0 and [row["word"] for row in document["found"]] == ["admin"]
    # What was asked since the last good check does not count as asked, and ffuf was stopped soon after.
    assert document["why"] == "changed" and document["cut"] == document["words"] - 50
    assert len(server.seen) < 200


def test_a_site_that_changes_after_the_last_check_is_seen_once_ffuf_has_ended(guess, site, ffuf, capsys, listed):
    listed("admin", "b", "c", "users")
    turn = iter(range(10 ** 6))
    ffuf()
    server = site(lambda path: (403, {}, b"blocked") if next(turn) >= 8 else (200, {}, b"yes") if path == "/admin" else (404, {}, b""))
    code, document, _ = run(guess, capsys, server.port, list="mine")
    assert code == 0 and (document["found"], document["cut"], document["why"]) == ([], 4, "changed")


@pytest.mark.parametrize(("notice", "why"), [
    ("Maximum running time for entire process reached, exiting.", "time"),
    ("Adding a new job to the queue: http://10.0.0.1/a/FUZZMaximum running time for this job reached, continuing with next job if one exists.", "job_time"),
    ("Getting an unusual amount of 403 responses, exiting.", "forbidden"),
    ("Receiving spurious errors, exiting.", "errors"),
    ("", "unasked"),
])
def test_an_ffuf_that_ended_in_the_middle_gives_a_cut_run_with_its_reason(guess, site, ffuf, capsys, notice, why):
    ffuf(each=f"if asked == 20:\n                sys.stderr.write({notice!r}); break")
    code, document, _ = run(guess, capsys, site(pages(admin=(200, {}, b"yes"))).port)
    assert code == 0 and (document["cut"], document["why"]) == (document["words"] - 20, why)


def test_a_limit_met_with_every_word_answered_is_no_cut(guess, site, ffuf, capsys):
    ffuf(after="sys.stderr.write('Maximum running time for entire process reached, exiting.')")
    _, document, _ = run(guess, capsys, site(pages()).port)
    assert (document["cut"], document["why"]) == (0, "")


def test_words_that_got_no_answer_are_missing(guess, site, ffuf, capsys):
    ffuf()
    _, document, _ = run(guess, capsys, site(lambda path: None if path in ("/admin", "/login") else (404, {}, b"")).port)
    assert (document["cut"], document["why"]) == (2, "unanswered")


def test_folders_ffuf_never_came_to_are_missing_whole(guess, site, ffuf, capsys, listed):
    listed("a", "b", "c")
    ffuf(each="if asked == 3:\n                queue.clear(); sys.stderr.write('Maximum running time for entire process reached')")
    server = site(lambda path: (200, {}, path.encode()) if path in ("/a", "/c") else (404, {}, b""))
    _, document, _ = run(guess, capsys, server.port, list="mine", recursion="greedy", depth="2")
    # The stand-in finds /c after its queue was cleared, so one folder is asked and one is not.
    assert (document["folders"], document["cut"], document["why"]) == (2, 3, "time")


def test_an_error_line_that_quotes_the_server_does_not_say_how_the_run_ended(guess):
    assert guess.ended("Encountered an error while executing autocalibration request: malformed MIME header line: "
                       "Skipping strategy Receiving spurious errors\n") == ""


# --- folders below folders ---------------------------------------------------------------------------------------------


@pytest.mark.parametrize("place", ["http://{name}{path}/", "http://{upper}{path}/", "{path}/"])
def test_a_folder_two_levels_down_is_found_when_the_server_writes_its_own_name(guess, site, ffuf, capsys, listed, place):
    listed("admin", "backup", "users")

    def answer(path):
        if path in ("/admin", "/admin/backup"):
            name = f"{TARGET}:{server.port}"
            return (301, {"Location": place.format(name=name, upper=name.upper(), path=path)}, b"")
        return (200, {}, b"users") if path == "/admin/backup/users" else (404, {}, b"")
    ffuf()
    server = site(answer)
    code, document, _ = run(guess, capsys, server.port, list="mine", recursion="default", depth="2")
    origin = f"http://{TARGET}:{server.port}"
    assert code == 0 and (document["folders"], document["cut"]) == (3, 0)
    assert [row["url"] for row in document["found"]] == [
        origin + "/admin", origin + "/admin/backup", origin + "/admin/backup/users"]
    assert document["found"][0]["redirect"] == place.format(name=f"{TARGET}:{server.port}", upper=f"{TARGET}:{server.port}".upper(), path="/admin")


def test_a_redirect_to_another_origin_is_reported_and_never_followed(guess, site, ffuf, capsys, listed):
    listed("admin", "users")
    other = site(pages())
    ffuf()
    place = f"http://127.0.0.1:{other.port}/admin/"
    server = site(lambda path: (302, {"Location": place}, b"") if path == "/admin" else (404, {}, b""))
    code, document, _ = run(guess, capsys, server.port, list="mine", recursion="default", depth="2")
    assert code == 0 and [row["redirect"] for row in document["found"]] == [place]
    assert other.seen == [] and document["folders"] == 1


def test_pages_found_below_a_folder_are_judged_in_that_folder(guess, site, ffuf, capsys, listed):
    listed("admin", "api", "users")
    ffuf()

    def answer(path):
        if path.startswith("/api/"):
            return (200, {}, b"the users" if path == "/api/users" else b"same")
        return (200, {}, b"the api") if path == "/api" else (404, {}, b"")
    server = site(answer)
    code, document, _ = run(guess, capsys, server.port, list="mine", recursion="greedy", depth="1")
    assert code == 0
    assert [row["url"].rpartition(str(server.port))[2] for row in document["found"]] == ["/api", "/api/users"]
    assert document["alike"] == 2


# --- https -------------------------------------------------------------------------------------------------------------


@pytest.fixture
def authority(tmp_path):
    from tlsstandin import Authority
    (tmp_path / "authority").mkdir()
    return Authority(tmp_path / "authority")


def test_https_is_asked_under_the_targets_name_and_its_own_redirects_are_followed(guess, authority, ffuf, capsys, listed, monkeypatch):
    from tlsstandin import TLSStandIn
    monkeypatch.setattr(guess, "BUNDLE", str(authority.bundle))
    listed("admin", "backup")
    context, _ = authority.leaf(TARGET)
    names: list[str | None] = []
    context.sni_callback = lambda sock, name, ctx: names.append(name)

    def answer(message, raw):
        path = raw.split(b" ")[1].decode()
        if path == "/admin":
            return f"HTTP/1.1 301 Moved\r\nLocation: https://{TARGET}:{server.port}/admin/\r\nContent-Length: 0\r\n\r\n".encode()
        body = b"a backup" if path == "/admin/backup" else b""
        return f"HTTP/1.1 {200 if body else 404} Answered\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body
    ran, server = ffuf(), TLSStandIn(context, answer)
    try:
        code, document, _ = run(guess, capsys, server.port, scheme="https", list="mine", recursion="default", depth="1")
    finally:
        server.close()
    origin = f"https://{TARGET}:{server.port}"
    assert code == 0 and document["origin"] == origin and document["cut"] == 0
    assert [(row["url"], row["redirect"]) for row in document["found"]] == [
        (origin + "/admin", origin + "/admin/"), (origin + "/admin/backup", "")]
    assert set(names) == {TARGET} and all(f"\r\nHost: {TARGET}:{server.port}\r\n".encode() in raw for raw in server.requests)
    # ffuf itself was given the http form.
    assert ran()["argv"][1] == f"http://{TARGET}:{server.port}/FUZZ"


@pytest.mark.parametrize("case", ["another authority", "another name", "out of date", "the pinned bundle"])
def test_a_wrong_certificate_gets_no_question(guess, authority, ffuf, capsys, monkeypatch, tmp_path, case):
    from tlsstandin import Authority, TLSStandIn
    monkeypatch.setattr(guess, "BUNDLE", str(authority.bundle))
    signer, name = authority, TARGET
    if case == "another authority":
        (tmp_path / "other").mkdir()
        signer = Authority(tmp_path / "other", label="Another authority")
    elif case == "another name":
        name = "other.lab.test"
    elif case == "the pinned bundle":
        monkeypatch.setattr(guess, "BUNDLE", str(ROOT / "config/authorization/cacert.pem"))
        monkeypatch.setenv("SSL_CERT_FILE", str(authority.bundle))
    context, _ = signer.leaf(name, expired=case == "out of date")
    ran, server = ffuf(), TLSStandIn(context, lambda message, raw: b"HTTP/1.1 404 No\r\nContent-Length: 0\r\n\r\n")
    try:
        got = run(guess, capsys, server.port, scheme="https")
    finally:
        server.close()
    assert got == (2, None, "guess: the server's certificate does not check against the pinned bundle for the target's name\n")
    assert server.requests == [] and server.handshakes == 0 and ran() is None


def test_the_https_context_is_built_from_the_bundle_alone_with_the_checks_on(guess, authority, monkeypatch):
    assert guess.BUNDLE == "/opt/knight/cacert.pem"
    monkeypatch.setattr(guess, "BUNDLE", str(authority.bundle))
    context = guess.tls_context()
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2 and len(context.get_ca_certs()) == 1


# --- an ffuf that asks for something else ------------------------------------------------------------------------------

ASKS = {
    "another host": ("raw(b'GET http://lab-canary.lab.test/admin HTTP/1.1\\r\\nHost: lab-canary.lab.test\\r\\n\\r\\n')", "another host"),
    "another port": ("raw(f'GET http://{name}1/admin HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\n'.encode())", "another host"),
    "another Host line": ("raw(f'GET http://{name}/admin HTTP/1.1\\r\\nHost: lab-canary.lab.test\\r\\n\\r\\n'.encode())", "another host"),
    "two Host lines": ("raw(f'GET http://{name}/admin HTTP/1.1\\r\\nHost: {name}\\r\\nHost: {name}\\r\\n\\r\\n'.encode())", "another host"),
    "no Host line": ("raw(f'GET http://{name}/admin HTTP/1.1\\r\\n\\r\\n'.encode())", "another host"),
    "CONNECT": ("raw(f'CONNECT {name} HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\n'.encode())", "CONNECT"),
    "a body": ("raw(f'GET http://{name}/admin HTTP/1.1\\r\\nHost: {name}\\r\\nContent-Length: 1\\r\\n\\r\\na'.encode())", "a body"),
    "a body in chunks": ("raw(f'GET http://{name}/admin HTTP/1.1\\r\\nHost: {name}\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n'.encode())", "a body"),
    "a second request": ("raw(f'GET http://{name}/admin HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\nGET /'.encode())", "a body"),
    "another method": ("raw(f'POST http://{name}/admin HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\n'.encode())", "another method"),
    "a path with no host": ("raw(f'GET /admin HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\n'.encode())", "another host"),
    "a word not given": ("ask(first.replace('FUZZ', 'lab-canary'))", "a path none of the words make"),
    "a folder no answer opened": ("ask(first.replace('FUZZ', 'api/admin'))", "a path none of the words make"),
    "a path above the start": ("ask(first.replace('app/FUZZ', 'admin'))", "a path none of the words make"),
    # Only the characters a word may hold are read back from two digits: no dot segment and no second folder.
    "a dot segment in digits": ("raw(f'GET http://{name}/app/%2e%2e/admin HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\n'.encode())", "a path none of the words make"),
    "a letter in digits": ("raw(f'GET http://{name}/app/%61dmin HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\n'.encode())", "a path none of the words make"),
    "a head too long": ("raw(b'GET http://x/' + b'a' * 100000)", "a head too long"),
    "a header off its form": ("raw(f'GET http://{name}/app/admin HTTP/1.1\\r\\nHost: {name}\\r\\n folded\\r\\n\\r\\n'.encode())", "a header off its form"),
    "another protocol": ("raw(f'GET http://{name}/app/admin HTTP/1.0\\r\\nHost: {name}\\r\\n\\r\\n'.encode())", "a request line off its form"),
}


@pytest.mark.parametrize(("line", "reason"), ASKS.values(), ids=ASKS)
def test_an_ffuf_that_asks_for_anything_else_ends_the_call_and_the_target_hears_nothing(guess, site, ffuf, capsys, line, reason):
    server = site(pages())
    ffuf(before=f"try:\n    {line}\nexcept OSError:\n    pass")
    code, document, said = run(guess, capsys, server.port, base="/app/")
    assert (code, document) == (2, None)
    assert said == f"guess: ffuf asked for something this call does not allow ({reason}); nothing it found is used\n"
    # The three names the wrapper asked first and the call's own folder, and nothing after them.
    assert [re.sub(r"[a-z][a-z0-9]{8,20}$", "NAME", path) for path in paths(server)] == ["/app/NAME"] * 3 + ["/app/"]


def test_a_connection_ffuf_leaves_without_a_request_is_no_offence(guess, site, ffuf, capsys):
    ffuf(before="socket.create_connection(proxy).close()")
    code, document, _ = run(guess, capsys, site(pages(admin=(200, {}, b"yes"))).port)
    assert code == 0 and document["cut"] == 0


# --- what ffuf says and leaves -----------------------------------------------------------------------------------------


def test_a_skipped_calibration_is_the_end_of_the_call(guess, site, ffuf, capsys):
    ffuf(before='sys.stderr.write(\'Skipping strategy "basic" because of error: no such file\\n\')')
    assert run(guess, capsys, site(pages(admin=(200, {}, b"yes"))).port) == (
        2, None, "guess: ffuf skipped its calibration; nothing it found is used\n")


def test_ffuf_past_its_time_is_stopped_with_everything_it_started(guess, tmp_path):
    child = tmp_path / "child"
    slow = tmp_path / "slow"
    slow.write_text(f"#!{sys.executable} -I\nimport subprocess, sys, time\n"
                    f"p = subprocess.Popen([sys.executable, '-I', '-S', '{tmp_path / 'sleep.py'}'])\n"
                    f"open('{child}.part', 'w').write(str(p.pid))\nimport os\nos.rename('{child}.part', '{child}')\ntime.sleep(60)\n", encoding="utf-8")
    (tmp_path / "sleep.py").write_text("import time\ntime.sleep(60)\n", encoding="utf-8")
    slow.chmod(0o755)
    started = time.monotonic()
    with pytest.raises(guess.Refused, match="ran past its time"):
        guess.run_ffuf([str(slow)], str(tmp_path), 3, threading.Event())
    assert time.monotonic() - started < 20
    pid = int(child.read_text(encoding="utf-8"))
    for _ in range(100):
        try:
            state = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8").rpartition(")")[2].split()[0]
        except OSError:
            return
        if state == "Z":
            return
        time.sleep(0.05)
    os.kill(pid, 9)
    pytest.fail("a process ffuf started outlived it")


def test_what_ffuf_says_is_capped_and_never_holds_it_up(guess, tmp_path, monkeypatch):
    monkeypatch.setattr(guess, "MAX_NOTICES", 1000)
    loud = tmp_path / "loud"
    loud.write_text(f"#!{sys.executable} -I\nimport sys\nsys.stderr.write('a' * 3_000_000)\n", encoding="utf-8")
    loud.chmod(0o755)
    assert guess.run_ffuf([str(loud)], str(tmp_path), 30, threading.Event()) == "a" * 1000


def test_an_ffuf_that_does_not_end_when_told_is_killed(guess, tmp_path, monkeypatch):
    monkeypatch.setattr(guess, "GRACE", 1)
    deaf = tmp_path / "deaf"
    deaf.write_text(f"#!{sys.executable} -I\nimport signal, time\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\nopen({str(tmp_path / 'deafened')!r}, 'w').close()\ntime.sleep(60)\n", encoding="utf-8")
    deaf.chmod(0o755)
    told, started = threading.Event(), time.monotonic()

    def tell() -> None:
        # Told to end only once it no longer listens.
        while not (tmp_path / "deafened").exists() and time.monotonic() - started < 20:
            time.sleep(0.02)
        told.set()

    threading.Thread(target=tell, daemon=True).start()
    with pytest.raises(guess.Refused, match="ran past its time"):
        guess.run_ffuf([str(deaf)], str(tmp_path), 60, told)
    assert time.monotonic() - started < 30


def test_a_result_file_past_the_cap_is_refused_and_says_so(guess, site, ffuf, capsys, monkeypatch):
    monkeypatch.setattr(guess, "MAX_REPORT", 2000)
    ffuf(after='doc["commandline"] = "a" * 3000')
    assert run(guess, capsys, site(pages()).port) == (
        2, None, "guess: ffuf's result file is larger than 2000 bytes; nothing in it is used\n")


def test_results_past_the_cap_are_counted(guess, site, ffuf, capsys, monkeypatch):
    monkeypatch.setattr(guess, "MAX_FOUND", 1)
    ffuf()
    server = site(pages(admin=(200, {}, b"yes"), login=(200, {}, b"the login"), users=(200, {}, b"x")))
    _, document, _ = run(guess, capsys, server.port)
    assert [row["word"] for row in document["found"]] == ["admin"] and document["left_out"] == 2


def test_a_find_whose_address_is_too_long_for_the_record_is_counted(guess, site, ffuf, capsys, monkeypatch):
    server = site(pages(admin=(200, {}, b"yes"), users=(200, {}, b"the users")))
    monkeypatch.setattr(guess, "MAX_URL", len(f"http://{TARGET}:{server.port}/admi"))
    ffuf()
    _, document, _ = run(guess, capsys, server.port)
    assert document["found"] == [] and document["left_out"] == 2


FORM = "ffuf's result file is not in the form it writes"
FOREIGN = "ffuf's result file names a word or a URL it was not given"


@pytest.mark.parametrize(("after", "words"), [
    ("raise SystemExit(1)", "ffuf left no result file"),
    ("os.symlink('/etc/hostname', value('-o')); raise SystemExit(0)", "ffuf left no result file"),
    ("os.mkfifo(value('-o')); raise SystemExit(0)", "ffuf left no result file"),
    ("doc = []", FORM),
    ("doc['results'] = {}", FORM),
    ("doc['results'][0] = 7", FORM),
    ("doc['results'][0]['input'] = 'admin'", FORM),
    ("doc['results'][0]['url'] = None", FORM),
    ("doc['results'][0]['input']['FUZZ'] = 'lab-canary'", FOREIGN),
    ("doc['results'][0]['input']['FUZZ'] = 'login'", FOREIGN),
    ("doc['results'][0]['url'] = 'http://lab-canary.lab.test/admin'", FOREIGN),
    ("doc['results'][0]['url'] = first.replace('FUZZ', 'lab-canary/admin')", FOREIGN),
    ("doc['results'][0]['url'] = first.replace('FUZZ', 'api/admin')", FOREIGN),
    ("doc['results'][0]['url'] = first.replace('FUZZ', 'my-admin')", FOREIGN),
])
def test_a_result_file_out_of_form_is_refused_whole(guess, site, ffuf, capsys, after, words):
    ffuf(after=after)
    assert run(guess, capsys, site(pages(admin=(200, {}, b"yes"))).port) == (2, None, f"guess: {words}\n")


def test_what_ffuf_writes_of_an_answer_is_not_believed(guess, site, ffuf, capsys):
    ffuf(after="doc['results'][0].update(status=500, length=9, redirectlocation='http://lab-canary.lab.test/')")
    _, document, _ = run(guess, capsys, site(pages(admin=(200, {}, b"yes"))).port)
    row = document["found"][0]
    assert (row["status"], row["length"], row["redirect"]) == (200, 3, "")


def test_a_program_that_cannot_start_is_refused(guess, site, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(guess, "BINARY", str(tmp_path / "none"))
    assert run(guess, capsys, site(pages()).port) == (2, None, "guess: ffuf could not be started\n")


# --- the wrapper's own client ------------------------------------------------------------------------------------------


def client_for(guess, server: Site, limit: int = 100, **over: str):
    call = guess.parse_flags(flags(address="127.0.0.1", port=str(server.port), **{"rate": "10000", **over}))
    return guess.Client(call, time.monotonic() + 60, limit)


def test_every_request_keeps_the_scopes_rate_ffufs_and_the_wrappers_alike(guess, site, ffuf, capsys, listed):
    listed("admin", "b", "c", "d")
    ffuf()
    server = site(pages(admin=(200, {}, b"yes")))
    code, document, _ = run(guess, capsys, server.port, list="mine", rate="20")
    times = [at for at, *_ in server.seen]
    # The thirteenth is the found page, asked again by the last check: held to the rate and counted as every other.
    assert paths(server).count("/admin") == 2 and document["requests_sent"] == 13
    assert code == 0 and len(times) == 13 and times[-1] - times[0] >= 12 / 20 - 0.03


def test_a_check_sends_four_requests_at_most_and_the_most_a_call_may_send_counts_them(guess, site):
    # The dearest check: the first found page is gone, the second still opens, one missing name gets no answer and the next one does.
    silent = iter([None])

    def answer(path):
        return (200, {}, b"yes") if path == "/there" else (404, {}, b"") if path == "/gone" else next(silent, (404, {}, b""))
    server = site(answer)
    client = client_for(guess, server)
    proxy = guess.Proxy(client.call, client, guess.Kind(404, "status", None), {"gone", "there"}, [])
    proxy.witnesses = [("/gone", "gone", True), ("/there", "there", True)]
    try:
        assert proxy.same_as_before() is True
        assert client.sent == len(server.seen) == 4 and proxy.witnesses == [("/there", "there", True)]
        # A client that has none left sends nothing more, for a found page either.
        client.limit = client.sent
        assert proxy.same_as_before() is False and len(server.seen) == 4
    finally:
        proxy._listener.close()
    # Fifty words more are fifty requests, five asked again and one check of four.
    call = guess.parse_flags(flags())
    words = [f"w{n}" for n in range(2 * guess.CHECK_EVERY)]
    assert guess.requests_at_most(call, words) - guess.requests_at_most(call, words[:guess.CHECK_EVERY]) == guess.CHECK_EVERY + 5 + 4


def test_the_client_measures_a_body_as_ffuf_does(guess, site):
    server = site(lambda path: (200, {"Content-Encoding": "gzip"} if path == "/z" else {}, gzip.compress(b"a b\nc") if path == "/z" else b"a b\nc"))
    client = client_for(guess, server)
    assert client.ask("/z").answer == client.ask("/p").answer == guess.Answer(200, 5, 2, 2, "")
    assert client_for(guess, server, ignore_body="on").ask("/p").answer == guess.Answer(200, 5, 0, 0, "")


def test_the_client_never_reads_past_the_body_cap(guess, site, monkeypatch):
    monkeypatch.setattr(guess, "MAX_BODY", 1000)
    bomb = gzip.compress(b"a" * 500_000)
    assert len(bomb) < 1000
    server = site(lambda path: (200, {"Content-Encoding": "gzip"}, bomb) if path == "/z" else (200, {}, b"a" * 2000))
    client = client_for(guess, server)
    plain = client.ask("/p")
    assert plain.answer == guess.Answer(200, 2000, 0, 0, "") and plain.body == b""
    assert client.ask("/z").answer == guess.Answer(200, 0, 0, 0, "") and client.ask("/z").body == b""


def test_a_body_whose_length_the_server_never_says_is_read_to_the_cap_and_no_further(guess, monkeypatch):
    monkeypatch.setattr(guess, "MAX_BODY", 1000)
    most, taken = 64 * 1024 * 1024, 0
    listener = socket.create_server(("127.0.0.1", 0))

    def serve():
        nonlocal taken
        conn, _ = listener.accept()
        with conn:
            conn.recv(65536)
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
                while taken < most:
                    taken += conn.send(b"a" * 65536)
            except OSError:
                pass
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        call = guess.parse_flags(flags(address="127.0.0.1", port=str(listener.getsockname()[1]), timeout="20"))
        reply = guess.Client(call, time.monotonic() + 60, 10).ask("/a", tries=1)
        thread.join(timeout=30)
        assert reply.answer == guess.Answer(200, 0, 0, 0, "") and reply.body == b""
        # What the two sockets hold between them went out as well; the rest of the 64 MiB did not.
        assert not thread.is_alive() and taken < most // 2
    finally:
        listener.close()


def test_an_answer_with_no_body_by_its_status_is_an_answer(guess, site):
    client = client_for(guess, site(lambda path: (int(path[1:]), {}, b"")))
    assert client.ask("/204").answer == guess.Answer(204, 0, 0, 0, "") and client.ask("/304").answer.status == 304


def test_the_client_sends_nothing_past_the_calls_deadline_or_its_number(guess, site):
    server = site(pages())
    client = client_for(guess, server, limit=1)
    assert client.ask("/a") is not None and client.ask("/b") is None
    client = client_for(guess, server)
    client.deadline = time.monotonic() - 1
    assert client.ask("/c") is None and paths(server) == ["/a"]


def test_a_server_that_drips_its_answer_is_given_up_at_the_timeout(guess):
    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    done = threading.Event()

    def drip(conn):
        with conn:
            try:
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n")
                while not done.wait(0.2):
                    conn.sendall(b"a")
            except OSError:
                pass

    def serve():
        while not done.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            threading.Thread(target=drip, args=(conn,), daemon=True).start()
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        call = guess.parse_flags(flags(address="127.0.0.1", port=str(listener.getsockname()[1]), timeout="1"))
        started = time.monotonic()
        assert guess.Client(call, started + 60, 10).ask("/a") is None
        assert time.monotonic() - started < 10
    finally:
        done.set()
        thread.join()
        listener.close()


# --- the image ----------------------------------------------------------------------------------------------------------

MODULE = "github.com/ffuf/ffuf/v2"
ENTRY = "/opt/knight/guess.py"
LISTS_IN_IMAGE = "/opt/knight/lists"
# Each module containers/ffuf/go.mod raises, with the version the go.mod of ffuf 2.3.0 requires. A module raised later is
# one more entry here, one more line of the Dockerfile's stop, and one more line of the README and of known-gaps.md.
RELEASE_PINS = {"github.com/andybalholm/brotli": "v1.0.5", "golang.org/x/net": "v0.7.0", "golang.org/x/sys": "v0.5.0"}


def _semver(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.removeprefix("v").split("."))


def _requires(folder: str) -> dict[str, str]:
    return dict(re.findall(r"(?m)^\s*(?:require\s+)?(\S+) (v\S+)(?:\s|$)", (ROOT / "containers" / folder / "go.mod").read_text(encoding="utf-8")))


def _dockerfile() -> list[str]:
    text = re.sub(r"\\\n", " ", (FOLDER / "Dockerfile").read_text(encoding="utf-8"))
    return [" ".join(line.split()) for line in text.splitlines() if line and not line.startswith("#")]


def test_the_module_file_names_the_release_as_a_tool_and_raises_each_module_past_the_releases_pin():
    mod = (FOLDER / "go.mod").read_text(encoding="utf-8")
    assert mod.startswith("module knight/ffuf\n") and f"\ntool {MODULE}\n" in mod
    requires = _requires("ffuf")
    assert requires[MODULE] == "v2.3.0"
    for module, pin in RELEASE_PINS.items():
        assert _semver(requires[module]) > _semver(pin), module
    assert requires["golang.org/x/net"] == _requires("wcvs")["golang.org/x/net"]


def test_the_build_stops_once_the_release_pins_the_raised_versions_itself():
    # The Dockerfile reads the go.mod of the ffuf it downloaded and stops unless it still requires each module at the
    # release's own pin. A bump to a release that raised them itself stops the build, and this test then fails until the
    # raise is dropped or moved past the new pin.
    text = (FOLDER / "Dockerfile").read_text(encoding="utf-8").replace("\\.", ".")
    assert dict(re.findall(r"\^\[\[:space:\]\]\+([a-zA-Z0-9./_-]+) (v[0-9.]+)\(", text)) == RELEASE_PINS


def test_the_pages_name_every_raised_module_with_the_versions_it_goes_from_and_to():
    requires = _requires("ffuf")
    for page in (FOLDER / "README.md", ROOT / "docs" / "engineering" / "known-gaps.md"):
        text = " ".join(page.read_text(encoding="utf-8").split())
        for module, pin in RELEASE_PINS.items():
            assert f"`{module}` from {pin} to {requires[module]}" in text, (page.name, module)


def test_nothing_reads_ffufs_version_from_the_program(guess):
    # The binary built from the module at v2.3.0 calls itself 2.1.0-dev. The version Knight states comes from the files
    # that pin the build; the program is never asked for one, and what it says of itself changes nothing.
    versions = {yaml.safe_load((ROOT / "profiles/web" / f"ffuf.{name}.yaml").read_text(encoding="utf-8"))["version"] for name in ("dir", "params")}
    assert {f"v{version}" for version in versions} == {_requires("ffuf")[MODULE]}
    assert "-V" not in guess.command(guess.parse_flags(flags()), 4711, "/w/words.txt", "/w/result.json", ["n1", "n2", "n3"])
    assert guess.ended("ffuf version: 2.1.0-dev\n") == ""
    assert not [key for key in parse.FFUF_GUESS_KEYS if "version" in key]
    readers = [*(ROOT / "src").rglob("*.py"), *(ROOT / "scripts").rglob("*.py"), FOLDER / "guess.py", FOLDER / "Dockerfile"]
    assert [path.name for path in readers if "2.1.0-dev" in path.read_text(encoding="utf-8")] == []


def test_the_image_builds_from_source_offline_after_one_checked_download():
    lines = _dockerfile()
    froms = [line for line in lines if line.startswith("FROM ")]
    theirs = [line for line in (ROOT / "containers/wcvs/Dockerfile").read_text(encoding="utf-8").splitlines() if line.startswith("FROM ")]
    # The two bases of the other Go build, by the same digests.
    assert froms == theirs
    assert not [line for line in lines if line.startswith("ADD ")]
    runs = [line for line in lines if line.startswith("RUN ")]
    assert [line for line in runs if "--network=none" not in line] == ["RUN go mod download"]
    assert runs[runs.index("RUN go mod download") + 1] == "RUN --network=none cmp go.sum /knight/go.sum && go mod verify"
    [build] = [line for line in runs if "go build" in line]
    assert "GOPROXY=off" in build and build.endswith(f" {MODULE}") and "-trimpath" in build


def test_the_image_holds_every_word_list_and_the_pinned_bundle(guess):
    lines = _dockerfile()
    [copied] = [line for line in lines if line.endswith(f" {LISTS_IN_IMAGE}/")]
    assert copied.split()[2:-1] == [f"lists/{row.file}" for row in guess.LISTS.values()]
    bundle = (FOLDER / "cacert.pem").read_bytes()
    assert bundle == (ROOT / "config/authorization/cacert.pem").read_bytes()
    assert f'echo "{hashlib.sha256(bundle).hexdigest()}  {guess.BUNDLE}" | /usr/bin/sha256sum -c -' in (FOLDER / "Dockerfile").read_text(encoding="utf-8")
    assert f"COPY guess.py {ENTRY}" in [line.replace("--chmod=0555 ", "") for line in lines] and f'ENTRYPOINT ["{ENTRY}"]' in lines


def test_the_trust_row_is_the_go_checksum_database_off_the_exempt_list():
    [row] = [row for row in supply.trust_rows() if row.tool == "ffuf"]
    [naabu] = [row for row in supply.trust_rows() if row.tool == "naabu"]
    assert (row.kind, row.identity, row.hosts) == ("gosumdb", naabu.identity, naabu.hosts)
    assert "ffuf" not in supply.NO_IDENTITY_EXEMPT and "ffuf" not in supply.EXEMPT_WORDS
    assert "ffuf" not in supply.PROPOSED_AGREED


# --- the two profiles ---------------------------------------------------------------------------------------------------

SLOTS = {"resolved_ip": "10.89.0.23", "target": TARGET, "limits.requests_per_second_per_target": "5"}


@pytest.mark.parametrize("name, inputs", [
    ("dir", {}), ("params", {"page": "/item?id=1"}),
    ("dir", {"scheme": "https", "port": 443, "list": "pages", "extensions": ["php", "zip"], "filter_size": 12, "match_slower": 900}),
    ("dir", {"recursion": "greedy", "depth": 3, "max_requests": 9000, "ignore_body": "on", "method": "HEAD"}),
])
def test_the_wrapper_takes_the_command_line_each_profile_writes(guess, name, inputs):
    spec = profile.load("web", "ffuf", ROOT, name)
    argv = spec.argv(inputs, SLOTS)
    assert argv[0] == "ffuf"
    call = guess.parse_flags(argv[1:])
    words, _ = guess.words_of(call.words)
    assert (call.find, call.address, call.target, call.rate) == (name, "10.89.0.23", TARGET, 5)
    # The number the approval names covers the call.
    assert guess.requests_at_most(call, guess.guesses(call, words)) <= call.max_requests


def test_each_profile_offers_what_the_wrapper_has_and_names_the_number_of_requests(guess):
    for name, path in (("dir", DIR_PROFILE), ("params", PARAMS_PROFILE)):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        inputs = data["inputs"]
        assert inputs["list"]["values"] == [key for key, row in guess.LISTS.items() if row.find == name]
        assert data["estimate"] == {"requests_at_most": "max_requests"} and inputs["max_requests"]["max"] == guess.MAX_REQUESTS
        assert (inputs["seconds"]["min"], inputs["seconds"]["max"]) == (guess.MIN_SECONDS, guess.MAX_SECONDS)
        assert inputs["timeout"]["max"] == guess.MAX_TIMEOUT
        for key, table in (("match_status", guess.MATCH_STATUS), ("filter_status", guess.FILTER_STATUS), ("method", guess.METHODS)):
            assert set(inputs[key]["values"]) == set(table), key
        assert set(data["argv_when_set"]) == {number.replace("-", "_") for number in guess.NUMBERS}
        assert data["timeout_seconds"] == guess.WALL_SECONDS + 60
        assert data["parser"] == "ffuf_guess_v1" and data["class"] == "exploit" and data["egress_port"] == "port"
    extensions = yaml.safe_load(DIR_PROFILE.read_text(encoding="utf-8"))["inputs"]["extensions"]
    assert extensions["values"] == ["none", *guess.EXTENSIONS] and extensions["max_items"] == guess.MAX_EXTENSIONS


def test_the_target_reads_who_asks(guess):
    # Every client of Knight's says that it is an authorized test, so the owner of a log knows whom to ask.
    assert guess.USER_AGENT == "knight-ffuf (authorized security test)"


@pytest.mark.parametrize("place", ["/a\x00b", "\x00", "/login\x00"])
def test_the_sign_that_stands_for_the_asked_word_is_in_no_location(guess, place):
    # The three first answers are compared with the word they were asked by written as MARK, so a server that sends the sign
    # itself would have its own text taken for the word.
    class Response:
        status = 302

        def getheader(self, name):
            return {"Location": place, "Content-Length": "0"}.get(name)

        def read(self, most):
            return b""

    client = types.SimpleNamespace(call=types.SimpleNamespace(reads_body=True))
    assert guess.MARK not in guess.Client._measure(client, Response(), 1).answer.place


def test_no_body_is_kept_once_ffuf_has_it(guess, site, ffuf, capsys, monkeypatch):
    # The proxy kept every page until the run ended: 143 words answered by a page of 2 MB took 309 MB.
    made = []

    class Kept(guess.Proxy):
        def __init__(self, *given):
            super().__init__(*given)
            made.append(self)

    monkeypatch.setattr(guess, "Proxy", Kept)
    ffuf()
    server = site(lambda path: (200, {}, b"x" * (50_000 if "=1" not in path or "debug=1" in path else 40_000)))
    code, document, _ = run(guess, capsys, server.port, PARAMS)
    assert code == 0 and [(row["word"], row["length"]) for row in document["found"]] == [("debug", 50_000)]
    assert len(made[0].heard) == document["words"] and {heard.reply.body for heard in made[0].heard.values()} == {b""}


def test_a_site_that_answers_everything_with_not_found_from_the_hundredth_request_on_gives_a_cut_run(guess, site, ffuf, capsys):
    # Nonsense gets 404 before and after such a block, so the call's own folder, which was there, is asked again as well.
    turn = iter(range(10 ** 6))

    def answer(path):
        there = next(turn) < 100 and path in ("/", "/admin")
        return (200, {}, b"a page") if there else (404, {}, b"")
    ffuf()
    server = site(answer)
    code, document, _ = run(guess, capsys, server.port)
    assert code == 0 and document["why"] == "changed" and document["words"] - 100 <= document["cut"] < document["words"]
    assert [row["word"] for row in document["found"]] == ["admin"] and len(server.seen) < 200


def test_a_block_is_seen_by_a_page_the_run_found_when_the_folder_itself_is_answered_as_nonsense_is(guess, site, ffuf, capsys):
    # The folder gets 404 from the start, so it says nothing of a block. The page a word opened is asked again in its place.
    turn = iter(range(10 ** 6))

    def answer(path):
        return (200, {}, b"a page") if next(turn) < 100 and path == "/admin" else (404, {}, b"")
    ffuf()
    server = site(answer)
    code, document, _ = run(guess, capsys, server.port)
    assert code == 0 and document["why"] == "changed" and document["words"] - 100 <= document["cut"] < document["words"]
    assert [row["word"] for row in document["found"]] == ["admin"] and 1 <= document["unwatched"] < 100 and len(server.seen) < 200


@pytest.mark.parametrize(("known", "nonsense", "unwatched"), [
    ({}, 404, 4), ({"/b": 200}, 404, 1), ({"/b": 403}, 404, 4), ({"/a": 403, "/c": 200}, 404, 2), ({"/a": 301, "/c": 200}, 404, 2), ({"/a": 301}, 404, 4), ({"/b": 503}, 404, 4), ({"/": 200}, 404, 0), ({}, 200, 4), ({"/b": 301}, 200, 4)],
    ids=["nothing-there", "a-page", "a-refusal", "a-page-behind-a-refusal", "a-page-behind-a-redirect", "a-redirect", "a-gateway", "the-folder", "every-name-opens", "a-redirect-beside-names-that-open"])
def test_a_run_counts_the_words_asked_before_a_block_could_be_seen(guess, site, ffuf, capsys, listed, known, nonsense, unwatched):
    # A site that answers every name like a missing one is seen by an answer that was another before. Until there is one, nothing tells of it, and a
    # refusal by a rule of the server's own can outlast the block, so the words are counted until a page opens.
    listed("a", "b", "c", "d")
    ffuf()
    server = site(lambda path: (known.get(path, nonsense), {}, b"an answer"))
    code, document, _ = run(guess, capsys, server.port, list="mine")
    assert code == 0 and (document["cut"], document["unwatched"]) == (0, unwatched)


@pytest.mark.parametrize(("again", "cut"), [(200, False), (404, True)], ids=["another-still-opens", "none-does"])
def test_a_page_that_opened_once_ends_no_run_while_another_still_opens(guess, site, ffuf, capsys, listed, again, cut):
    listed("a", "b", "c")
    ffuf()
    asked = []

    def answer(path):
        asked.append(path)
        first = asked.count(path) == 1
        return ({"/a": 200 if first else 404, "/b": 200 if first else again}.get(path, 404), {}, b"an answer")
    server = site(answer)
    code, document, _ = run(guess, capsys, server.port, list="mine")
    assert code == 0 and (document["why"], document["cut"] > 0) == (("changed", True) if cut else ("", False))


@pytest.mark.parametrize("rule", [403, 301], ids=["refused", "sent-elsewhere"])
def test_a_page_that_opens_takes_the_place_of_a_rule_that_outlasts_a_block(guess, site, ffuf, capsys, rule):
    # A server's own rule answers .git alike before and after the block, so that name alone would say that nothing changed.
    turn = iter(range(10 ** 6))

    def answer(path):
        there = next(turn) < 100
        return (rule if path == "/.git" else 200 if there and path == "/admin" else 404, {}, b"an answer")
    ffuf()
    server = site(answer)
    code, document, _ = run(guess, capsys, server.port)
    assert code == 0 and document["why"] == "changed" and len(server.seen) < 200


def test_a_parameter_run_on_a_page_that_opens_counts_no_word_since_a_block_shows_in_nonsense_itself(guess, site, ffuf, capsys):
    ffuf()
    server = site(lambda path: (200, {}, b"the page"))
    code, document, _ = run(guess, capsys, server.port, PARAMS)
    assert code == 0 and (document["cut"], document["unwatched"], document["found"]) == (0, 0, [])


def test_a_folder_answered_as_nonsense_is_from_the_start_says_nothing_and_is_asked_once(guess, site, ffuf, capsys, listed):
    listed("admin", "b")
    ffuf()
    server = site(pages(admin=(200, {}, b"yes")))
    code, document, _ = run(guess, capsys, server.port, list="mine")
    assert code == 0 and (document["cut"], document["why"]) == (0, "") and paths(server).count("/") == 1


def test_the_time_of_one_request_begins_before_its_connection(guess, site, monkeypatch):
    # A slow connection had the whole time and the answer had it once more, so one request could take twice as long.
    held = threading.Event()
    server = site(lambda path: held.wait(20) and None)
    connect = socket.create_connection

    def slow(*given, **named):
        time.sleep(2)
        return connect(*given, **named)

    monkeypatch.setattr(guess.socket, "create_connection", slow)
    call = guess.parse_flags(flags(address="127.0.0.1", port=str(server.port), timeout="3"))
    began = time.monotonic()
    assert guess.Client(call, began + 60, 5).ask("/a", tries=1) is None
    took = time.monotonic() - began
    held.set()
    assert 2.9 < took < 4.5


def test_the_page_says_from_where_ffuf_leaves_the_practice_lab():
    # Exploit class web work runs on knight-net alone, and the relay that takes a call of knight-net's off the lab runs on macOS alone.
    page = " ".join((ROOT / "docs" / "tools" / "web.md").read_text(encoding="utf-8").split("### ffuf", 1)[1].split("\n### ", 1)[0].split())
    assert "**Off the practice lab it runs from a Mac alone.**" in page and "it reaches the practice lab alone" not in page
    assert "runs only beside knight-net on macOS" in run_loop.NET_OFF_LAB_STAND_IN
