"""Knight's wrapper around graphql-cop (containers/graphql-cop/ask.py): what it sends, where, and what it says of an answer that never
came. graphql-cop itself is not in the repository, so stand-in checks that call the network as its lib/utils.py does take its place;
the in-image proof is the image's own."""

import importlib.util
import json
import sys
import threading
import types
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

import knight.parsers as parsers
from knight import profile, tools

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers" / "graphql-cop"
HOST = "shop.lab.test"
GOOD = {"data": {"__typename": "Query"}}


@pytest.fixture
def ask(monkeypatch):
    spec = importlib.util.spec_from_file_location("graphql_cop_ask", FOLDER / "ask.py")
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    # Bytecode left in a build folder would keep the folder from being hashed and built.
    before, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = before
    monkeypatch.setattr(sys, "path", list(sys.path))
    for name in ("requests", "simplejson", "lib", "lib.tests", "lib.utils"):
        monkeypatch.setitem(sys.modules, name, types.ModuleType(name))
    return module


@pytest.fixture
def site():
    """A server on the loopback that keeps each request; `answers` gives (status, headers, body) by the request's number."""
    seen, answers = [], {}
    found = types.SimpleNamespace(seen=seen, answers=answers, page=None)

    class Handler(BaseHTTPRequestHandler):
        def _any(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            seen.append((self.command, self.path, dict(self.headers), body))
            page = found.page if self.headers.get("Accept") == "text/html" else None
            status, headers, out = answers.get(len(seen), (200, {}, page or json.dumps(GOOD).encode()))
            if status is None:
                self.close_connection = True
                return
            self.send_response(status)
            for name, value in {"Content-Length": str(len(out)), **headers}.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(out)

        do_GET = do_POST = _any  # noqa: N815 - the server's own names

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    found.port = server.server_port
    yield found
    server.shutdown()
    server.server_close()


def upstream(ask, called):
    """graphql-cop's lib, stood in for: each check sends one request through `requests`, as lib/utils.py does, and reads the answer."""
    def is_graphql(url, proxies, headers, debug_mode):
        try:
            response = sys.modules["requests"].post(url, headers=headers, cookies=None, verify=False, allow_redirects=True, timeout=60, proxies=proxies, json={"query": "q"})
        except Exception:
            return False
        try:
            body = response.json()
        except sys.modules["simplejson"].JSONDecodeError:
            return False
        # As upstream's: an error counts by its "locations", and "extensions" is looked for among the keys of the whole answer.
        if body.get("data") is not None:
            return body["data"]["__typename"] == "Query"
        return bool(body.get("errors") and (any("locations" in e for e in body["errors"]) or any("extensions" in key for key in body)))

    def check(name):
        def one(url, proxies, headers, debug_mode):
            called.append(name)
            said = {"result": False, "title": name.title(), "severity": "LOW", "curl_verify": "curl -H 'X: secret'"}
            try:
                if name == "detect_graphiql":  # as upstream's: it asks for a page, and that is the whole check
                    headers["Accept"] = "text/html"
                    response = sys.modules["requests"].request("GET", url=url, params=None, headers=headers, data=None)
                    del headers["Accept"]
                    said["result"] = bool(response and "GraphiQL" in response.text)
                    return said
                if name in ("get_method_support", "get_based_mutation"):
                    response = sys.modules["requests"].request("GET", url=url, params={"query": "query cop {__typename}"}, headers=headers, data=None)
                elif name == "post_based_csrf":
                    response = sys.modules["requests"].request("POST", url=url, params=None, headers=headers, data={"query": "q"})
                else:
                    response = sys.modules["requests"].post(url, headers=headers, json={"query": "q"})
                said["result"] = bool(response and response.json()["data"]["__typename"])
            except Exception:
                pass
            return said
        return one

    loads = ("alias_overloading", "batch_query", "directive_overloading", "circular_query_introspection")
    sys.modules["lib.tests"].tests = {name: check(name) for name in (*ask.CHECKS, *loads)}
    sys.modules["lib.utils"].is_graphql = is_graphql


def called_with(ask, site, *more, monkeypatch, capsys):
    called = []
    upstream(ask, called)
    monkeypatch.setattr(ask, "modules", lambda asker, real=ask.modules: real(asker))
    code = ask.main(["--address", "127.0.0.1", "--host", HOST, "--port", str(site.port), "--scheme", "http", "--path", "/graphql",
                     "--rate", "1000", "--timeout", "300", *more])
    said = capsys.readouterr()
    return code, (json.loads(said.out) if said.out else None), said.err, called


def test_it_asks_the_eight_checks_once_each_and_never_one_that_loads_a_server(ask, site, monkeypatch, capsys):
    code, said, _, called = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert code == 0 and called == list(ask.CHECKS) and len(ask.CHECKS) == 8
    assert not [name for name in called if "overload" in name or "batch" in name or "circular" in name]
    assert (said["requests"], said["unanswered"], len(site.seen)) == (10, 0, 10) and ask.MAX_REQUESTS == 10
    assert (said["graphql_before"], said["graphql_after"]) == (True, True)
    # The stand-in service shows no GraphiQL page, and the rest of the stand-in checks find what they look for.
    assert {c["check"]: c["result"] for c in said["checks"]} == {name: "not_found" if name == "detect_graphiql" else "found" for name in ask.CHECKS}
    assert {c["status"] for c in said["checks"]} == {200} and said["said"] == "8 of 8 checks were looked at"
    # Its curl line repeats every header sent, so nothing of it is printed.
    assert "secret" not in json.dumps(said) and "curl" not in json.dumps(said)


def test_each_request_goes_to_the_approved_address_with_the_targets_name(ask, site, monkeypatch, capsys):
    called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert {headers["Host"] for _, _, headers, _ in site.seen} == {f"{HOST}:{site.port}"}
    assert {headers["User-Agent"] for _, _, headers, _ in site.seen} == {ask.USER_AGENT}
    assert {path.partition("?")[0] for _, path, _, _ in site.seen} == {"/graphql"}
    form = [body for method, _, headers, body in site.seen if headers.get("Content-Type") == "application/x-www-form-urlencoded"]
    assert [urllib.parse.parse_qs(body.decode()) for body in form] == [{"query": ["q"]}]


def test_a_redirect_is_counted_and_never_followed(ask, site, monkeypatch, capsys):
    site.answers[4] = (302, {"Location": "http://203.0.113.9/"}, b"")
    code, said, _, _ = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert code == 0 and said["redirects_not_followed"] == 1 and len(site.seen) == 10


def test_a_check_with_no_answer_reads_not_looked_at_and_never_not_found(ask, site, monkeypatch, capsys):
    # graphql-cop answers False for it, the word it has for a service that is fine.
    site.answers[2] = (None, {}, b"")
    site.answers[3] = (200, {"Content-Length": "999"}, b"cut")
    monkeypatch.setattr(ask, "REQUEST_SECONDS", 1)
    code, said, _, _ = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert code == 0 and said["unanswered"] == 2
    assert [c for c in said["checks"] if c["result"] == "not_looked_at"] == [{"check": name, "result": "not_looked_at", "status": None} for name in ask.CHECKS[:2]]
    assert said["said"] == "6 of 8 checks were looked at"


def test_the_page_a_check_asks_for_is_asked_for(ask, site, monkeypatch, capsys):
    # Failed before: every request said Accept: */*, so a server that shows GraphiQL to a browser alone read as not_found.
    site.page = b"<title>GraphiQL</title>"
    _, said, _, _ = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert {c["check"]: c["result"] for c in said["checks"]}["detect_graphiql"] == "found"
    assert [headers["Accept"] for _, _, headers, _ in site.seen].count("text/html") == 1


def test_no_other_header_of_a_check_goes_out(ask, site, monkeypatch, capsys):
    asker = ask.Asker(ask.parse_args(["--address", "127.0.0.1", "--host", HOST, "--port", str(site.port), "--scheme", "http", "--path", "/graphql", "--rate", "1000", "--timeout", "300"]))
    asker.request("GET", url=f"http://{HOST}/graphql", headers={"Accept": "a\r\nX: y", "Cookie": "s=1", "Host": "evil.example.com"})
    [(_, _, headers, _)] = site.seen
    assert headers["Accept"] == "*/*" and headers["Host"] == f"{HOST}:{site.port}" and not {"Cookie", "X"} & set(headers)


@pytest.mark.parametrize("status", [302, 429, 502, 503, 504])
def test_an_answer_that_is_not_the_services_own_is_never_not_found(ask, site, monkeypatch, capsys, status):
    # Failed before: a limit or a gateway in front of the service read as a check that was tested and fine.
    site.answers[4] = (status, {}, b"slow down")
    _, said, _, _ = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert said["checks"][2] == {"check": ask.CHECKS[2], "result": "not_looked_at", "status": status} and said["unanswered"] == 0


@pytest.mark.parametrize("status", [400, 404, 500])
def test_an_error_of_the_services_own_is_its_answer(ask, site, monkeypatch, capsys, status):
    site.answers[4] = (status, {}, b'{"errors":[]}')
    _, said, _, _ = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert (said["checks"][2]["result"], said["checks"][2]["status"]) == ("not_found", status)


@pytest.mark.parametrize("answer, ended, words", [((200, {}, b"<html>"), 0, "no GraphQL service answered"), ((404, {}, b"{}"), 0, "no GraphQL service answered at this path (status 404)"),
                                                  ((429, {}, b"slow down"), 0, "status 429, which says nothing of a GraphQL service"),
                                                  ((302, {}, b""), 0, "status 302, which says nothing of a GraphQL service"),
                                                  ((None, {}, b""), 3, "nothing came back whole")], ids=["html", "404", "429", "302", "nothing"])
def test_a_target_with_no_graphql_service_is_asked_once_and_the_output_says_so(ask, site, monkeypatch, capsys, answer, ended, words):
    # A call that ended in 0 is a finished one, whose output knight output shows; a target that gave nothing at all fails it.
    site.answers[1] = answer
    code, said, _, called = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert code == ended and words in said["said"] and called == [] and len(site.seen) == 1 and said["first_status"] == answer[0]
    assert (said["graphql_before"], said["graphql_after"], said["checks"]) == (False, None, [])


SIGN_IN = {"errors": [{"message": "sign in first", "extensions": {"code": "UNAUTHENTICATED"}}]}


@pytest.mark.parametrize("status, body", [
    (200, SIGN_IN), (401, SIGN_IN), (400, SIGN_IN | {"data": None}), (200, {"errors": [{"message": "sign in first", "locations": [{"line": 1, "column": 1}]}]}),
], ids=["200", "401", "data null", "with locations"])
def test_a_service_that_wants_a_sign_in_is_a_graphql_service_and_its_refusals_are_no_all_clear(ask, site, monkeypatch, capsys, status, body):
    # Failed before: graphql-cop knows an error by its "locations" alone, so the output said that no GraphQL service answered. With
    # them, every check asked was refused too, and read not_found.
    site.answers.update({n: (status, {}, json.dumps(body).encode()) for n in range(1, 11)})
    code, said, _, called = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert code == 0 and called == list(ask.CHECKS) and said["requests"] == 10
    assert (said["graphql_before"], said["graphql_after"], said["first_refused"], said["first_status"]) == (True, True, True, status)
    assert {(c["result"], c["status"]) for c in said["checks"]} == {("not_looked_at", status)}
    assert said["said"] == f"a GraphQL service refused the plain question (status {status}), as one that wants a sign-in does; 0 of 8 checks were looked at"


def test_what_a_check_finds_behind_a_refused_question_is_found(ask, site, monkeypatch, capsys):
    site.answers[1] = (401, {}, json.dumps(SIGN_IN).encode())
    _, said, _, _ = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert {c["check"]: c["result"] for c in said["checks"]} == {name: "not_looked_at" if name == "detect_graphiql" else "found" for name in ask.CHECKS}
    assert said["said"].endswith("7 of 8 checks were looked at")


@pytest.mark.parametrize("status, body", [
    (404, SIGN_IN), (405, SIGN_IN), (200, SIGN_IN | {"message": "Validation Failed"}), (200, {"errors": []}), (200, {"errors": ["no"]}), (200, {"errors": [{"title": "no"}]}),
    (200, {"errors": {"message": "no"}}), (200, [SIGN_IN]), (200, {"errors": [{"message": 7}]}),
], ids=["404", "405", "another key", "no error", "a text", "no message", "no list", "a list", "a number"])
def test_an_error_of_another_kind_of_service_is_not_taken_for_graphql(ask, site, monkeypatch, capsys, status, body):
    site.answers[1] = (status, {}, json.dumps(body).encode())
    _, said, _, called = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert called == [] and said["graphql_before"] is False and "no GraphQL service answered" in said["said"] and said["first_refused"] is False


@pytest.mark.parametrize("extensions, result", [({"tracing": {"version": 1}}, "found"), ({"cost": 1}, "not_found"), (["tracing"], "not_found")], ids=["tracing", "other", "a list"])
def test_tracing_beside_the_data_is_found_in_the_answer_that_is_there(ask, site, monkeypatch, capsys, extensions, result):
    # Failed before: graphql-cop looks inside an error alone, and its question makes none.
    place = ask.CHECKS.index("trace_mode")
    site.answers[place + 2] = (200, {}, json.dumps({"data": {}, "extensions": extensions}).encode())
    _, said, _, _ = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert (said["checks"][place]["check"], said["checks"][place]["result"]) == ("trace_mode", result) and said["requests"] == 10
    # It is a word of that check alone.
    site.seen.clear()
    site.answers.clear()
    site.answers[2] = (200, {}, json.dumps({"data": {}, "extensions": {"tracing": {}}}).encode())
    _, said, _, _ = called_with(ask, site, monkeypatch=monkeypatch, capsys=capsys)
    assert said["checks"][0]["result"] == "not_found"


def test_the_rate_is_kept_between_two_requests(ask, site, monkeypatch, capsys):
    now, slept = [100.0], []
    monkeypatch.setattr(ask, "time", types.SimpleNamespace(monotonic=lambda: now[0], sleep=lambda s: (slept.append(s), now.__setitem__(0, now[0] + s))))
    called_with(ask, site, "--rate", "4", monkeypatch=monkeypatch, capsys=capsys)
    assert slept == pytest.approx([0.25] * 9)


def test_a_call_that_cannot_end_in_its_time_sends_nothing(ask, site, monkeypatch, capsys):
    code, said, err, _ = called_with(ask, site, "--timeout", "200", monkeypatch=monkeypatch, capsys=capsys)
    assert code == ask.REFUSED and said is None and "refused: 10 requests" in err and site.seen == []


@pytest.mark.parametrize("flag, value", [("--path", "//evil.example.com/"), ("--path", "/a/../b"), ("--path", "graphql"), ("--path", "/graphql?x=1"),
                                         ("--scheme", "https"), ("--port", "0"), ("--rate", "0"), ("--rate", "nan"), ("--host", "a b"), ("--address", "shop.lab.test")])
def test_a_value_off_its_form_is_refused_before_a_request(ask, site, monkeypatch, capsys, flag, value):
    with pytest.raises(SystemExit) as stop:
        called_with(ask, site, flag, value, monkeypatch=monkeypatch, capsys=capsys)
    assert stop.value.code == 2 and site.seen == []


def test_the_profile_runs_the_wrapper_and_names_the_reader_that_keeps_nothing():
    entry, prof = tools.catalog()["graphql-cop"], profile.load("web", "graphql-cop", catalog_profile="checks")
    assert (entry["status"], entry["class"], entry["single_port"]) == ("current", "scan", ["checks"]) and prof.data["class"] == "scan"
    assert prof.data["parser"] == "kept_output_v1" and parsers.REGISTRY["kept_output_v1"].record_field == "kept_output"
    values = prof.values({})
    assert values["scheme"] == "http" and values["path"] == "/graphql"
    # Ten requests of twenty seconds each at one a second, and the margin, end inside the profile's time.
    assert 10 * 21 + 30 <= prof.data["timeout_seconds"]


def test_the_build_fetches_one_file_by_its_sum_and_installs_no_package():
    lock = json.loads((FOLDER / "tool.lock").read_text())
    [one] = lock["artifacts"]
    text = (FOLDER / "Dockerfile").read_text()
    assert [line for line in text.splitlines() if line.startswith("ADD ")] == [f"ADD --checksum=sha256:{one['sha256']} {one['url']} /tmp/graphql-cop.tar.gz"]
    assert "pip install" not in text and all("--network=none" in line for line in text.splitlines() if line.startswith("RUN "))
