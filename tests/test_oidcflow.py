"""containers/oidcflow/oidcflow.py, Knight's own sign-in walk: one OpenID Connect (OIDC)
authorization code flow on one issuer's origin, with no browser, each check printed as a closed word, and the sign-in,
the one request that is not a GET, made only when a check needs the issuer's tokens.

The walk's pure part takes a `send(method, target, form)` that returns `(status, headers, body)`, header names lower
case and the target a path of the issuer's own origin. In the image the tool sends each request itself to the one
address and port the gate approved, and follows no redirect; here the lab issuer's own `server.answer`
(lab/identity/server.py) answers, so the walk is held to the lab it is built for, with no network. A stand-in that
checks the redirect whole, drops the state, asks for a Proof Key for Code Exchange (PKCE) challenge, changes a claim
or answers with a page shows the walk tells each case apart.

The job is three plain text inputs, the client, its registered redirect and the checks as one comma-joined word, so a
finished walk is a job knight/graph.py reads like any other.

Each test failed before the change: containers/oidcflow/oidcflow.py and profile.flow_refusal did not exist. Each loads them in its
own body, so the file collects on the tree before them and each test fails alone. The later tests failed on the first
code for the reason each names.
"""

import ast
import base64
import hashlib
import http.server
import importlib.util
import json
import socket
import ssl
import subprocess
import sys
import threading
import urllib.parse
from pathlib import Path

import pytest
from childenv import child_env

from knight import advisor, cli, graph, lab, parse, profile, run

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "containers/oidcflow" / "oidcflow.py"
ISSUER = ROOT / "lab" / "identity" / "server.py"
TABLE = ROOT / "tests" / "fixtures" / "oidcflow" / "jobs.json"
CHECKS = ["redirect", "state", "pkce", "nonce", "audience"]
RECORD_KEYS = {"check", "variant", "outcome", "status"}
DISCOVERY = "/.well-known/openid-configuration"
ARGV = ["--address", "10.20.30.40", "--target", "idp.lab.test", "--port", "8080", "--scheme", "http"]
PAGE = (200, {"content-type": "text/html"}, b"<form action=/login method=post><input name=user></form>")


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


def _tool():
    return _load("oidcflow_under_test", TOOL)


def _issuer():
    """A fresh issuer for each use, so no test sees another's held codes."""
    return _load("oidcflow_issuer_under_test", ISSUER)


def _job(server, checks=CHECKS, client=None):
    """The job the walk reads: the checks as a list."""
    return {"client_id": client or server.CLIENT_ID, "redirect": server.REDIRECT, "checks": list(checks)}


def _inputs(server, checks=CHECKS):
    """The same job as a call carries it: three plain text inputs, the checks one comma-joined word."""
    return {"client_id": server.CLIENT_ID, "redirect": server.REDIRECT, "checks": ",".join(checks)}


def _argv(server, checks=CHECKS):
    given = _inputs(server, checks)
    return [*ARGV, "--client-id", given["client_id"], "--redirect", given["redirect"], "--checks", given["checks"]]


def _sender(server, sent):
    """server.answer as the walk's send: the form encoded as /token reads it, the body as the issuer writes it."""

    def send(method, target, form=None):
        sent.append((method, target, dict(form) if form is not None else None))
        body = b"" if form is None else urllib.parse.urlencode(form).encode("ascii")
        done = server.answer(method, target, body)
        headers = {name.lower(): value for name, value in done.headers.items()}
        data = b"" if done.body is None else json.dumps(done.body).encode()
        return done.status, headers, data

    return send


def _seen(tool, records):
    for record in records:
        assert set(record) == RECORD_KEYS
        assert record["outcome"] in tool.OUTCOMES
    return {(r["check"], r["variant"]): (r["outcome"], r["status"]) for r in records}


def _walk(server, checks=CHECKS, send=None, sent=None, client=None):
    tool = _tool()
    sent = [] if sent is None else sent
    records = tool.walk(send or _sender(server, sent), _job(server, checks, client), server.ISSUER)
    return _seen(tool, records), sent


def _location(headers):
    return urllib.parse.urlsplit(headers["location"])


def _without(headers, name):
    """The Location with one query parameter taken out."""
    url = _location(headers)
    kept = [(k, v) for k, v in urllib.parse.parse_qsl(url.query) if k != name]
    return {**headers, "location": urllib.parse.urlunsplit(url._replace(query=urllib.parse.urlencode(kept)))}


def _secrets(sent, replies):
    """Every code, token, token part, state, nonce, challenge and verifier the walk sent or was sent."""
    found = set()
    for _, target, form in sent:
        query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(target).query))
        found |= {query[k] for k in ("state", "nonce", "code_challenge") if k in query}
        found |= {form[k] for k in ("code", "code_verifier") if form and k in form}
    for status, headers, body in replies:
        if "location" in headers:
            found |= {v for k, v in urllib.parse.parse_qsl(_location(headers).query) if k in ("code", "state")}
        # By its key and not by the word: the discovery document names id_token_signing_alg_values_supported.
        tokens = json.loads(body) if status == 200 else {}
        if "id_token" in tokens:
            for name in ("id_token", "access_token"):
                found |= {tokens[name], *tokens[name].split(".")}
    return found


def test_the_walk_on_the_lab_issuer_finds_its_prefix_redirect_and_signs_in():
    seen, _ = _walk(_issuer())
    assert seen == {
        ("redirect", "registered"): ("accepted", 302),
        # Weakness 1 of the lab issuer: the redirect is checked by its prefix alone.
        ("redirect", "lookalike_host"): ("accepted", 302),
        ("redirect", "other_path"): ("accepted", 302),
        ("redirect", "other_scheme"): ("refused", 400),
        ("state", None): ("returned", 302),
        # The words say what was looked at: /authorize did not ask; whether /token checks a verifier is not tried.
        ("pkce", None): ("not_asked_at_authorize", 302),
        ("nonce", None): ("matches", 200),
        ("audience", None): ("matches", 200),
    }


def test_the_variants_change_one_part_of_the_registered_redirect_and_stay_test_names():
    tool = _tool()
    assert tool.VARIANTS == ("lookalike_host", "other_path", "other_scheme")
    assert tool.variants("http://app.lab.test/callback") == {
        "lookalike_host": "http://app.lab.test.evil.test/callback",
        "other_path": "http://app.lab.test/x",
        "other_scheme": "https://app.lab.test/callback",
    }
    assert tool.variants("https://app.lab.test:8443/cb")["other_scheme"] == "http://app.lab.test:8443/cb"
    for redirect in tool.variants("http://app.lab.test/callback").values():
        assert urllib.parse.urlsplit(redirect).hostname.endswith(".test")


@pytest.mark.parametrize("checks", [CHECKS, ("redirect",), ("state",), ("pkce", "nonce"), ("audience", "redirect")], ids=",".join)
@pytest.mark.parametrize("client", [None, "nobody-registered-this"])
def test_every_walk_the_tool_makes_answers_the_checks_it_was_asked(checks, client):
    # The run loop's hold (parse.oidcflow_check) on the tool's own answers, for a client the issuer knows and for one it refuses.
    seen, _ = _walk(_issuer(), checks, client=client)
    records = [{"check": check, "variant": variant, "error": None} for check, variant in seen]
    parse.oidcflow_check(records, ",".join(checks))
    for wrong in (records[:-1], [*records, {"check": "state", "variant": None, "error": None}] if "state" not in checks else records[1:]):
        with pytest.raises(parse.ParseError, match="does not answer the checks the call asked"):
            parse.oidcflow_check(wrong, ",".join(checks))
    parse.oidcflow_check([{"check": "discovery", "variant": None, "error": None}], ",".join(checks))
    parse.oidcflow_check([{"check": None, "variant": None, "error": "timeout"}], ",".join(checks))


def test_an_issuer_that_checks_the_redirect_whole_refuses_every_variant(monkeypatch):
    server = _issuer()
    monkeypatch.setattr(server, "REDIRECT_PREFIX", server.REDIRECT)
    seen, _ = _walk(server, ["redirect"])
    assert seen == {
        ("redirect", "registered"): ("accepted", 302),
        ("redirect", "lookalike_host"): ("refused", 400),
        ("redirect", "other_path"): ("refused", 400),
        ("redirect", "other_scheme"): ("refused", 400),
    }


def test_a_state_the_issuer_drops_or_changes_is_told_apart():
    def changed(headers):
        dropped = _without(headers, "state")
        return {**dropped, "location": dropped["location"] + "&state=other"}

    for change, word in ((lambda h: _without(h, "state"), "absent"), (changed, "changed")):
        server = _issuer()
        plain = _sender(server, [])

        def send(method, target, form=None, plain=plain, change=change):
            status, headers, body = plain(method, target, form)
            return (status, change(headers), body) if status == 302 else (status, headers, body)

        seen, _ = _walk(server, ["state"], send=send)
        assert seen[("state", None)] == (word, 302), word


def test_an_issuer_that_asks_for_a_challenge_reads_asked_at_authorize():
    server = _issuer()
    plain = _sender(server, [])

    def send(method, target, form=None):
        url = urllib.parse.urlsplit(target)
        if url.path == "/authorize" and "code_challenge" not in dict(urllib.parse.parse_qsl(url.query)):
            return 400, {"content-type": "application/json"}, b'{"error": "invalid_request"}'
        return plain(method, target, form)

    seen, _ = _walk(server, ["redirect", "pkce"], send=send)
    assert seen[("pkce", None)] == ("asked_at_authorize", 400)
    # The walk's own authorize requests carry a challenge, so the base case still holds.
    assert seen[("redirect", "registered")] == ("accepted", 302)


def test_a_nonce_or_audience_the_issuer_changes_is_told_apart(monkeypatch):
    server = _issuer()
    take = server.CODES.take
    monkeypatch.setattr(server.CODES, "take", lambda code, now: (lambda i: i and server.Issued(i.redirect, "other-nonce", i.until))(take(code, now)))
    seen, _ = _walk(server, ["nonce", "audience"])
    assert seen[("nonce", None)] == ("differs", 200)
    assert seen[("audience", None)] == ("matches", 200)

    server = _issuer()
    signed = server.signed
    monkeypatch.setattr(server, "signed", lambda claims, typ: signed({**claims, "aud": "another-app"}, typ))
    seen, _ = _walk(server, ["nonce", "audience"])
    assert seen[("nonce", None)] == ("matches", 200)
    assert seen[("audience", None)] == ("differs", 200)


def test_a_refused_exchange_reads_unread_and_claims_nothing():
    server = _issuer()
    plain = _sender(server, [])

    def send(method, target, form=None):
        if method == "POST":
            return 400, {"content-type": "application/json"}, b'{"error": "invalid_grant"}'
        return plain(method, target, form)

    seen, _ = _walk(server, ["nonce", "audience"], send=send)
    assert seen[("nonce", None)] == ("unread", 400)
    assert seen[("audience", None)] == ("unread", 400)


# Failed on the first code: with a wrong client every variant read refused and the challenge
# check read asked_at_authorize, so an issuer nobody reached looked like one that checks its redirects and asks for PKCE.
def test_nothing_after_a_base_case_that_got_no_code_counts_and_nothing_more_is_sent():
    server = _issuer()
    seen, sent = _walk(server, ["redirect", "pkce"], client="another-app")
    assert seen == {
        ("redirect", "registered"): ("refused", 400),
        ("redirect", "lookalike_host"): ("unread", None),
        ("redirect", "other_path"): ("unread", None),
        ("redirect", "other_scheme"): ("unread", None),
        ("pkce", None): ("unread", None),
    }
    assert [urllib.parse.urlsplit(t).path for _, t, _ in sent] == [DISCOVERY, "/authorize"]


def test_a_base_case_answered_with_a_page_or_a_server_error_is_unread():
    # A sign-in page (200) is no refusal, and a 500 or 503 reads unread for the registered redirect as for a variant.
    for answer, status in ((PAGE, 200), ((500, {}, b""), 500), ((503, {}, b""), 503)):
        server = _issuer()
        plain = _sender(server, [])

        def send(method, target, form=None, plain=plain, answer=answer):
            return answer if urllib.parse.urlsplit(target).path == "/authorize" else plain(method, target, form)

        seen, _ = _walk(server, ["redirect", "state", "pkce"], send=send)
        assert seen[("redirect", "registered")] == ("unread", status), status
        assert {k: v for k, v in seen.items() if k != ("redirect", "registered")} == {
            ("redirect", "lookalike_host"): ("unread", None), ("redirect", "other_path"): ("unread", None),
            ("redirect", "other_scheme"): ("unread", None), ("state", None): ("unread", None), ("pkce", None): ("unread", None)}, status


def test_a_variant_answered_with_a_page_is_unread_and_one_sent_back_with_an_error_is_refused():
    server = _issuer()
    plain = _sender(server, [])

    def send(method, target, form=None):
        url = urllib.parse.urlsplit(target)
        query = dict(urllib.parse.parse_qsl(url.query))
        if url.path == "/authorize" and query.get("redirect_uri") == "http://app.lab.test.evil.test/callback":
            return PAGE
        if url.path == "/authorize" and query.get("redirect_uri") == "http://app.lab.test/x":
            return 302, {"location": server.REDIRECT + "?error=invalid_request&state=" + query["state"]}, b""
        if url.path == "/authorize" and "code_challenge" not in query:
            return PAGE
        return plain(method, target, form)

    seen, _ = _walk(server, ["redirect", "pkce"], send=send)
    assert seen[("redirect", "lookalike_host")] == ("unread", 200)
    assert seen[("redirect", "other_path")] == ("refused", 302)
    assert seen[("redirect", "other_scheme")] == ("refused", 400)
    # A page where the challenge was left out is no sign that the issuer asks for one.
    assert seen[("pkce", None)] == ("unread", 200)


# Failed on the code before: any 4xx read refused, so a 429 or a 408 from a limit met in five
# requests in a row read as an issuer that checks its redirects, or one that asks for a challenge.
def test_a_limit_or_a_timeout_answer_is_unread_and_never_a_refusal():
    for limit in (429, 408):
        server = _issuer()
        plain = _sender(server, [])

        def send(method, target, form=None, plain=plain, limit=limit, registered=server.REDIRECT):
            url = urllib.parse.urlsplit(target)
            query = dict(urllib.parse.parse_qsl(url.query))
            if url.path == "/authorize" and (query.get("redirect_uri") != registered or "code_challenge" not in query):
                return limit, {"retry-after": "1"}, b""
            return plain(method, target, form)

        seen, _ = _walk(server, ["redirect", "pkce"], send=send)
        assert seen == {
            ("redirect", "registered"): ("accepted", 302),
            ("redirect", "lookalike_host"): ("unread", limit), ("redirect", "other_path"): ("unread", limit),
            ("redirect", "other_scheme"): ("unread", limit), ("pkce", None): ("unread", limit)}, limit


# Failed on the code before: with checks state alone and a base case that got no code, the one
# record said unread with no status, and the 500 that made it so stood nowhere.
def test_the_base_case_is_recorded_whatever_the_checks_so_an_unread_walk_says_why():
    server = _issuer()
    plain = _sender(server, [])

    def send(method, target, form=None):
        return (500, {}, b"") if urllib.parse.urlsplit(target).path == "/authorize" else plain(method, target, form)

    seen, _ = _walk(server, ["state"], send=send)
    assert seen == {("redirect", "registered"): ("unread", 500), ("state", None): ("unread", None)}
    seen, _ = _walk(_issuer(), ["pkce"])
    assert seen == {("redirect", "registered"): ("accepted", 302), ("pkce", None): ("not_asked_at_authorize", 302)}


def test_the_challenge_check_asks_the_base_case_first():
    server = _issuer()
    _, sent = _walk(server, ["pkce"])
    asked = [dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(t).query)) for _, t, _ in sent if urllib.parse.urlsplit(t).path == "/authorize"]
    assert len(asked) == 2 and "code_challenge" in asked[0] and "code_challenge" not in asked[1]


def test_the_walk_signs_in_once_and_only_when_a_check_needs_the_tokens():
    tool = _tool()
    server = _issuer()
    _, sent = _walk(server)
    posts = [s for s in sent if s[0] == "POST"]
    assert len(posts) == 1
    assert urllib.parse.urlsplit(posts[0][1]).path == "/token"
    assert posts[0][2]["grant_type"] == "authorization_code"
    assert posts[0][2]["redirect_uri"] == server.REDIRECT
    # The verifier answers the challenge a base case sent: the registered redirect, with a challenge.
    queries = [dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(t).query)) for m, t, _ in sent if m == "GET"]
    challenges = {q["code_challenge"] for q in queries if q.get("redirect_uri") == server.REDIRECT and "code_challenge" in q}
    verifier = posts[0][2]["code_verifier"]
    assert base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode() in challenges
    authorize = [s for s in sent if urllib.parse.urlsplit(s[1]).path == "/authorize"]
    assert 1 <= len(authorize) <= tool.MAX_AUTHORIZE == 5
    for method, target, _ in sent:
        assert method in ("GET", "POST")
        assert target.startswith("/") and not target.startswith("//")
        assert urllib.parse.urlsplit(target).path in (DISCOVERY, "/authorize", "/token")

    for checks in (["redirect"], ["state"], ["pkce"], ["redirect", "state", "pkce"]):
        _, sent = _walk(_issuer(), checks)
        assert [s for s in sent if s[0] == "POST"] == [], checks


def test_an_endpoint_off_the_issuers_origin_stops_the_walk_before_any_authorize():
    server = _issuer()
    plain = _sender(server, [])
    sent = []

    def send(method, target, form=None):
        sent.append((method, target))
        status, headers, body = plain(method, target, form)
        if target == DISCOVERY:
            doc = json.loads(body)
            doc["token_endpoint"] = "http://idp.lab.test.evil.test:8080/token"
            body = json.dumps(doc).encode()
        return status, headers, body

    records = _tool().walk(send, _job(server), server.ISSUER)
    assert records == [{"check": "discovery", "variant": None, "outcome": "off_origin", "status": 200}]
    assert sent == [("GET", DISCOVERY)]


def test_an_endpoint_python_would_not_send_reads_unread_and_stops_the_walk():
    # Failed on the first code: a space in an endpoint's path reached the request line, Python
    # refused to send it, and the walk said network, as if the issuer had not answered.
    for endpoint in ("http://idp.lab.test:8080/auth orize", "http://idp.lab.test:8080/autho\u0301rize", "http://idp.lab.test:8080/au\tth"):
        server = _issuer()
        plain = _sender(server, [])
        sent = []

        def send(method, target, form=None, plain=plain, sent=sent, endpoint=endpoint):
            sent.append((method, target))
            status, headers, body = plain(method, target, form)
            if target == DISCOVERY:
                body = json.dumps({**json.loads(body), "authorization_endpoint": endpoint}).encode()
            return status, headers, body

        records = _tool().walk(send, _job(server), server.ISSUER)
        assert records == [{"check": "discovery", "variant": None, "outcome": "unread", "status": 200}], endpoint
        assert sent == [("GET", DISCOVERY)]


def _printed(monkeypatch, capsys, tool):
    """What the tool printed on both streams for one whole walk, the checks of its line, and every secret the walk held."""
    server = _issuer()
    sent, replies = [], []
    plain = _sender(server, sent)

    def send(method, target, form=None):
        reply = plain(method, target, form)
        replies.append(reply)
        return reply

    monkeypatch.setattr(tool, "sender", lambda arguments: send)
    assert tool.main(_argv(server)) == 0
    out, err = capsys.readouterr()
    printed = json.loads(out.splitlines()[-1])
    assert printed["error"] is None
    return out, err, printed["checks"], _secrets(sent, replies)


def _places(out, err, records, found):
    """The places that hold a secret: a stream, or a word of the record."""
    held = {"stdout": out, "stderr": err, "the record": "\n".join(v for r in records for v in r.values() if isinstance(v, str))}
    return {place for place, text in held.items() if any(secret in text for secret in found)}


def test_no_code_token_state_nonce_or_verifier_reaches_standard_output_standard_error_or_the_record(monkeypatch, capsys):
    # Each value searched for alone, in every place the tool writes.
    out, err, records, found = _printed(monkeypatch, capsys, _tool())
    assert len(out.splitlines()) == 1
    assert {(r["check"], r["variant"]) for r in records} >= {("redirect", "lookalike_host"), ("nonce", None)}
    assert len(found) >= 12
    assert _places(out, err, records, found) == set()


@pytest.mark.parametrize("place", ["stdout", "stderr", "the record"])
@pytest.mark.parametrize("secret", ["code", "access_token", "id_token", "a token's own middle part"])
def test_a_walk_that_did_print_a_code_or_a_token_is_seen(monkeypatch, capsys, secret, place):
    # The search above had never looked: its helper stopped at the discovery document. So one
    # value is planted in one place at a time, by a tool changed for this test alone, and the search names that place.
    tool = _tool()
    real, held = tool.walk, {}

    def walk(send, job, issuer):
        def heard(method, target, form=None):
            reply = send(method, target, form)
            if form and "code" in form:
                held.update(json.loads(reply[2]), code=form["code"])
            return reply

        records = real(heard, job, issuer)
        value = held["id_token"].split(".")[1] if secret.startswith("a token") else held[secret]
        if place == "the record":
            return [{**records[0], "outcome": value}, *records[1:]]
        print(value, file=sys.stdout if place == "stdout" else sys.stderr)
        return records

    monkeypatch.setattr(tool, "walk", walk)
    # A value in the record stands on standard output too, since the record is what the tool prints.
    assert _places(*_printed(monkeypatch, capsys, tool)) == ({"stdout", place} if place == "the record" else {place})


def test_the_tool_as_its_own_program_walks_the_lab_issuer_over_a_real_socket(tmp_path):
    # Every other test here swaps the sender, so nothing had shown the tool's own requests.
    server = _issuer()
    listening = http.server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    server.PORT = listening.server_address[1]
    server.ISSUER = f"http://{server.HOST}:{server.PORT}"
    thread = threading.Thread(target=listening.serve_forever, daemon=True)
    thread.start()
    try:
        argv = ["--address", "127.0.0.1", "--target", server.HOST, "--port", str(server.PORT), "--scheme", "http", *_argv(server)[len(ARGV):]]
        ran = subprocess.run([sys.executable, "-B", str(TOOL), *argv], env=child_env(tmp_path), capture_output=True, text=True, timeout=60, check=False)
    finally:
        listening.shutdown()
        listening.server_close()
        thread.join(10)
    assert (ran.returncode, ran.stderr) == (0, "")
    printed = json.loads(ran.stdout)
    want, _ = _walk(_issuer())
    assert printed["error"] is None and {(r["check"], r["variant"]): (r["outcome"], r["status"]) for r in printed["checks"]} == want


def _pair(folder, pem):
    """The two files a lab service reads, from one slot's pair."""
    folder.mkdir()
    blocks = ["-----BEGIN" + part for part in pem.decode("ascii").split("-----BEGIN")[1:]]
    for name, wanted in (("cert.pem", "CERTIFICATE"), ("key.pem", "PRIVATE KEY")):
        (block,) = [b for b in blocks if wanted in b.splitlines()[0]]
        (folder / name).write_text(block, encoding="ascii")
    return folder


# Failed before: the tool took --scheme http alone, and the lab's issuer had no https listener.
@pytest.mark.parametrize("scheme", ["https", "http"])
def test_the_walk_reads_the_same_of_the_lab_issuer_over_https_and_http(tmp_path, scheme):
    tool, server = _tool(), _issuer()
    authority, pairs = lab.make_https_pairs()
    (tmp_path / "ca.pem").write_bytes(authority)
    tool.BUNDLE = str(tmp_path / "ca.pem")
    context = server.https_context(str(_pair(tmp_path / "idp", pairs["idp"])))
    listening = server.HttpsServer(("127.0.0.1", 0), context) if scheme == "https" else http.server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    origin = f"{scheme}://{server.HOST}:{listening.server_port}"
    (server.HttpsHandler if scheme == "https" else server.Handler).issuer = origin
    threading.Thread(target=listening.serve_forever, daemon=True).start()
    try:
        # A peer that never starts its handshake holds up nobody.
        with socket.create_connection(("127.0.0.1", listening.server_port)):
            sent = {"address": "127.0.0.1", "target": server.HOST, "port": listening.server_port, "scheme": scheme}
            records = tool.walk(tool.sender(sent), _job(server), origin)
    finally:
        listening.shutdown()
        listening.server_close()
    assert [(r["check"], r["variant"], r["outcome"]) for r in records] == [
        ("redirect", "registered", "accepted"), ("redirect", "lookalike_host", "accepted"), ("redirect", "other_path", "accepted"), ("redirect", "other_scheme", "refused"),
        ("state", None, "returned"), ("pkce", None, "not_asked_at_authorize"), ("nonce", None, "matches"), ("audience", None, "matches")]


# Each case is one the certificate check must stop. Failed before: there was no https to check.
@pytest.mark.parametrize(("slot", "target", "newest", "said"), [
    ("ledgerline", "ledgerline.lab.test", None, 404), ("tlsbad-name", "ledgerline.lab.test", None, "tls_failed"), ("tlsbad-expired", lab.TLSBAD_HOST, None, "tls_failed"),
    ("tlsbad-untrusted", lab.TLSBAD_HOST, None, "tls_failed"), ("ledgerline", "ledgerline.lab.test", ssl.TLSVersion.TLSv1_1, "tls_failed"),
], ids=["good", "another-name", "expired", "no-authority", "old-tls"])
@pytest.mark.filterwarnings("ignore:ssl.TLSVersion:DeprecationWarning")
def test_nothing_is_sent_to_an_issuer_whose_certificate_does_not_pass(tmp_path, slot, target, newest, said):
    tool, heard = _tool(), []
    authority, pairs = lab.make_https_pairs()
    (tmp_path / "ca.pem").write_bytes(authority)
    tool.BUNDLE = str(tmp_path / "ca.pem")
    folder = _pair(tmp_path / "slot", pairs[slot])
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "cert.pem", folder / "key.pem")
    if newest is not None:
        context.minimum_version, context.maximum_version = ssl.TLSVersion.MINIMUM_SUPPORTED, newest
    listening = socket.create_server(("127.0.0.1", 0))

    def serve():
        peer, _ = listening.accept()
        peer.settimeout(5)
        try:
            with context.wrap_socket(peer, server_side=True) as wrapped:
                heard.append(wrapped.recv(4096))
                wrapped.sendall(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
        except OSError:
            return

    serving = threading.Thread(target=serve, daemon=True)
    serving.start()
    send = tool.sender({"address": "127.0.0.1", "target": target, "port": listening.getsockname()[1], "scheme": "https"})
    try:
        got = send("GET", DISCOVERY, None)[0]
    except tool.Stop as stop:
        got = stop.word
    serving.join(10)
    listening.close()
    assert got == said and [h[:4] for h in heard if h] == ([b"GET "] if said == 404 else [])


def test_the_https_context_trusts_the_pinned_bundle_alone_and_a_missing_one_ends_in_fault(tmp_path):
    tool = _tool()
    assert tool.BUNDLE == "/opt/knight/cacert.pem"
    tool.BUNDLE = str(ROOT / "containers/oidcflow" / "cacert.pem")
    context = tool.tls_context()
    assert context.check_hostname and context.verify_mode is ssl.CERT_REQUIRED and context.minimum_version is ssl.TLSVersion.TLSv1_2
    tool.BUNDLE = str(tmp_path / "gone.pem")
    with pytest.raises(tool.Stop) as stopped:
        tool.tls_context()
    assert stopped.value.word == "fault"


# Runs the tool's own main with a hook on every name lookup and every connection the process makes, in Python or below it, and writes
# each to standard error. A hook stays for the life of a process, so it runs in a child.
WATCHED = """
import json, runpy, sys
def heard(event, args):
    if event in ("socket.connect", "socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyaddr", "socket.sendto", "subprocess.Popen", "os.system"):
        at = args[1] if event in ("socket.connect", "socket.sendto") else args[:2]
        sys.stderr.write(json.dumps([event, [str(x) for x in at]]) + "\\n")
sys.addaudithook(heard)
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


# The redirect may be a client's own name now. Failed before: the rule took a .test name alone, so the call was refused.
@pytest.mark.parametrize("answers", ["the lab's own", "every reply a redirect there", "endpoints there"])
def test_the_redirects_name_is_never_looked_up_and_never_connected_to_whatever_the_issuer_answers(tmp_path, answers):
    server, asked = _issuer(), []
    redirect = "https://app.example.com/callback"
    server.REDIRECT = redirect
    server.REDIRECT_PREFIX = "https://app.example.com"

    class Lure(server.Handler):
        def _send(self, done):
            asked.append(self.path.split("?")[0])
            if answers == "every reply a redirect there":
                done = server.Answer(302, None, {"Location": redirect + "?code=abc&state=x"})
            elif answers == "endpoints there" and self.path == DISCOVERY:
                done = server.Answer(200, {"authorization_endpoint": "https://app.example.com/authorize", "token_endpoint": "https://app.example.com/token"})
            super()._send(done)

        do_GET = do_POST = server.Handler._serve

    listening = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Lure)
    port = str(listening.server_port)
    Lure.issuer = f"http://{server.HOST}:{port}"
    threading.Thread(target=listening.serve_forever, daemon=True).start()
    try:
        ran = subprocess.run([sys.executable, "-B", "-c", WATCHED, str(TOOL), "--address", "127.0.0.1", "--target", server.HOST, "--port", port, "--scheme", "http",
                              "--client-id", server.CLIENT_ID, "--redirect", redirect, "--checks", ",".join(CHECKS)],
                             capture_output=True, text=True, timeout=60, env=child_env(tmp_path), check=False)
    finally:
        listening.shutdown()
        listening.server_close()
    assert ran.returncode == 0, ran.stderr[-600:]
    line = json.loads(ran.stdout)
    told = {(c["check"], c["variant"]): c["outcome"] for c in line["checks"]}
    assert line["error"] is None and told == {
        "the lab's own": {("redirect", "registered"): "accepted", ("redirect", "lookalike_host"): "accepted", ("redirect", "other_path"): "accepted", ("redirect", "other_scheme"): "refused",
                          ("state", None): "returned", ("pkce", None): "not_asked_at_authorize", ("nonce", None): "matches", ("audience", None): "matches"},
        "every reply a redirect there": {("discovery", None): "unread"}, "endpoints there": {("discovery", None): "off_origin"}}[answers], line
    events = [json.loads(row) for row in ran.stderr.splitlines()]
    # Every lookup is of the approved address itself and every connection goes to it, one for each request the issuer heard.
    assert {tuple(at[:2]) for _event, at in events} == {("127.0.0.1", port)}, events
    assert {event for event, _at in events} == {"socket.connect", "socket.getaddrinfo"}
    assert sum(event == "socket.connect" for event, _at in events) == len(asked) >= 1
    assert "app.example.com" not in ran.stdout and "app.example.com" not in ran.stderr


def test_the_host_leaves_out_the_schemes_own_port_alone():
    tool = _tool()
    said = {(scheme, port): tool.host_of({"target": "idp.lab.test", "port": port, "scheme": scheme}) for scheme in ("http", "https") for port in (80, 443, 8443)}
    assert said == {("http", 80): "idp.lab.test", ("http", 443): "idp.lab.test:443", ("http", 8443): "idp.lab.test:8443",
                    ("https", 80): "idp.lab.test:80", ("https", 443): "idp.lab.test", ("https", 8443): "idp.lab.test:8443"}


def test_a_token_of_one_listener_of_the_lab_issuer_is_refused_at_the_other():
    server = _issuer()
    claims = {"iss": server.HTTPS_ISSUER, "aud": server.CLIENT_ID, "sub": "x", "exp": 2**40}
    bearer = "Bearer " + server.signed(claims, server.ACCESS_TYPE)
    assert server.answer("GET", "/userinfo", authorization=bearer).status == 401
    assert server.answer("GET", "/userinfo", authorization=bearer, issuer=server.HTTPS_ISSUER).status == 200


def test_the_profile_offers_both_schemes_and_a_call_names_one():
    walk = profile.load("identity", "oidcflow", catalog_profile="flow")
    assert walk.data["inputs"]["scheme"] == {"type": "enum", "values": ["http", "https"]}
    rows = walk.data["argv_by_profile"]
    assert sorted(rows) == ["http", "https"] and [word for word in rows["https"] if word not in rows["http"]] == ["https"]


def test_an_error_is_a_word_of_a_fixed_list_and_never_the_text_that_raised_it(monkeypatch, capsys):
    tool = _tool()
    server = _issuer()
    held = "c0de-7f3a-held-in-the-error"
    plain = _sender(server, [])

    def send(method, target, form=None):
        if method == "POST":
            raise ConnectionResetError(f"reset while sending code={held} to {target}")
        return plain(method, target, form)

    monkeypatch.setattr(tool, "sender", lambda arguments: send)
    # As signin.py does, every path that prints its line exits 0, so the harness classes the run by the line's word alone.
    code = tool.main(_argv(server))
    out, err = capsys.readouterr()
    printed = json.loads(out)
    assert code == 0 and printed["error"] == "network" and printed["checks"] == []
    assert held not in out and held not in err and "reset while" not in out + err


def test_a_job_the_tool_refuses_sends_nothing(monkeypatch, capsys):
    tool = _tool()
    called = []
    monkeypatch.setattr(tool, "sender", lambda arguments: called.append(arguments) or (lambda *a: (500, {}, b"")))
    code = tool.main([*ARGV, "--client-id", "lab-app", "--redirect", "http://app.lab.test/callback", "--checks", "saml"])
    printed = json.loads(capsys.readouterr().out)
    assert code == 0 and list(printed) == ["checks", "error", "nonce"]
    assert printed["checks"] == [] and printed["error"] == "bad_argument"
    assert len(printed["nonce"]) == 64 and set(printed["nonce"]) <= set("0123456789abcdef")
    assert called == []


def test_the_profile_and_the_tool_refuse_the_same_flow_jobs():
    tool = _tool()
    table = json.loads(TABLE.read_text())
    assert any(row["ok"] for row in table) and any(not row["ok"] for row in table)
    for row in table:
        assert (profile.flow_refusal(row["job"]) is None) is row["ok"], row["why"]
        assert (tool.job_refusal(row["job"]) is None) is row["ok"], row["why"]
    long = {"client_id": "lab-app", "redirect": "http://app.lab.test/" + "a" * 2048, "checks": "redirect"}
    assert profile.flow_refusal(long) is not None
    assert tool.job_refusal(long) is not None
    assert tool.CHECKS == tuple(CHECKS) == profile.FLOW_CHECKS
    assert "saml" not in tool.CHECKS


# Failed on the first code: the job was one object, graph._done_job takes text, whole numbers and
# lists of whole numbers alone, so one finished walk made graph.build raise and every later plan of the engagement was
# refused. The walk's inputs are three plain texts.
def test_a_finished_walk_is_a_job_the_graph_reads_so_later_plans_still_build():
    prof = profile.load("identity", "oidcflow", catalog_profile="flow")
    server = _issuer()
    given = {"scheme": "http", "port": 8080, **_inputs(server, ["redirect", "state"]), "flow": _job(server, ["redirect", "state"])}
    inputs = {name: given[name] for name in prof.data["inputs"]}
    prof.values(inputs)
    call = {"lane": "identity", "tool": "oidcflow", "target": "idp.lab.test", "inputs": inputs}
    job = graph._done_job(call, "r1", "flow")
    assert job["inputs"] == dict(sorted(inputs.items()))
    assert all(isinstance(v, str) or type(v) is int for v in inputs.values())


# Failed on the first code: the signer was shown a browser's step list and nothing of a walk,
# whose client and redirect the signature binds by hash alone.
def test_the_signer_is_shown_the_walks_client_redirect_and_checks():
    call = {"lane": "identity", "tool": "oidcflow", "profile": "flow", "target": "idp.lab.test",
            "inputs": {"scheme": "http", "port": 8080, "client_id": "lab-app", "redirect": "http://app.lab.test/callback", "checks": "redirect,state"}}
    assert cli._steps_shown(call) == "  checks redirect,state  client_id lab-app  redirect http://app.lab.test/callback"
    refused = {**call, "inputs": {**call["inputs"], "checks": "saml"}}
    assert cli._steps_shown(refused) == ""


# The walk's job is a person's, so the advisor never proposes any of its three inputs.
def test_the_walks_inputs_are_person_written():
    assert set(profile.FLOW_TYPES) == {"flow_client", "flow_redirect", "flow_checks"}
    assert advisor.PERSON_WRITTEN >= {"steps", *profile.FLOW_TYPES}
    prof = profile.load("identity", "oidcflow", catalog_profile="flow")
    assert {spec["type"] for name, spec in prof.data["inputs"].items() if name in ("client_id", "redirect", "checks")} == set(profile.FLOW_TYPES)


# An error word fails the call. The words are one closed set in the tool, the parser and the run
# loop; Knight's own two (bad_argument, fault) are the harness's, the other three the tool's.
def test_the_walk_error_words_are_one_closed_set_in_the_tool_the_parser_and_the_run_loop():
    tree = ast.parse(TOOL.read_text(encoding="utf-8"))
    (value,) = [n.value for n in tree.body if isinstance(n, ast.Assign) and [getattr(t, "id", None) for t in n.targets] == ["ERRORS"]]
    assert ast.literal_eval(value) == parse.OIDCFLOW_ERRORS == tuple(run.WALK_FAILURES)
    assert {w for w, (_, kind, _) in run.WALK_FAILURES.items() if kind == "harness"} == {"bad_argument", "fault"}
    assert {w for w, (_, kind, _) in run.WALK_FAILURES.items() if kind == "tool_exit"} == {"timeout", "network", "tls_failed", "bad_reply"}
    assert all("sign-in walk" in sentence for sentence, _, _ in run.WALK_FAILURES.values())
    # A break can come after the one POST, so the three words of a walk that reached the issuer
    # say it may have signed in; the two that sent nothing, or failed in the tool's own code, do not.
    for word in ("timeout", "network", "bad_reply"):
        assert run.WALK_FAILURES[word][0].endswith(run.WALK_MAY_HAVE_SIGNED_IN) and "may have signed in" in run.WALK_MAY_HAVE_SIGNED_IN, word
    assert all("signed in" not in run.WALK_FAILURES[word][0] for word in ("bad_argument", "fault"))
    # The POST is the last request, so a certificate that failed on its connection means it was never sent.
    assert "nobody was signed in" in run.WALK_FAILURES["tls_failed"][0] and run.WALK_MAY_HAVE_SIGNED_IN not in run.WALK_FAILURES["tls_failed"][0]
    # Only a walk asked for the nonce or the audience sends the POST, so the words say so, and no more.
    assert "a walk asked for the nonce or the audience may have signed in first" in run.WALK_MAY_HAVE_SIGNED_IN
    assert "; it may have signed in" not in run.WALK_MAY_HAVE_SIGNED_IN
    nonce = "ab" * 32
    broke = parse.oidcflow_v1(json.dumps({"checks": [], "error": "timeout", "nonce": nonce}).encode() + b"\n")
    assert run.signin_failure(broke, "sign_in_walks") == run.WALK_FAILURES["timeout"]
    whole = parse.oidcflow_v1(json.dumps({"checks": [{"check": "redirect", "variant": "registered", "outcome": "accepted", "status": 302}],
                                          "error": None, "nonce": nonce}).encode() + b"\n")
    assert run.signin_failure(whole, "sign_in_walks") is None


# The parser's own test: what oidcflow_v1 keeps of a line, and that a refusal names a key, never a value.
def test_the_parser_keeps_the_walks_words_and_refuses_what_disagrees_naming_no_value():
    nonce = "ab" * 32
    base = {"check": "redirect", "variant": "registered", "outcome": "accepted", "status": 302}

    def line(**fields):
        return json.dumps({"checks": [base], "error": None, "nonce": nonce, **fields}).encode() + b"\n"

    assert parse.oidcflow_v1(line()) == [{**base, "error": None, "nonce": nonce}]
    assert parse.oidcflow_v1(line(checks=[], error="bad_reply")) == [
        {"check": None, "variant": None, "outcome": None, "status": None, "error": "bad_reply", "nonce": nonce}]
    held = "lab-canary-0123456789abcdef"
    for refused in (line(checks=[{**base, "outcome": held}]), line(checks=[{**base, "status": held}]), line(checks=[{**base, "code": held}]),
                    line(error=held), line(nonce=held), line(checks=[{**base, "variant": None}]),
                    line(checks=[{"check": "pkce", "variant": None, "outcome": "returned", "status": 302}]),
                    line(checks=[base, base]), line(checks=[]), line(error="network"),
                    line()[:-1], line() + b"\n", b"\xef\xbb\xbf" + line(), line().replace(b"\n", b"\r\n")):
        try:
            parse.oidcflow_v1(refused)
        except parse.ParseError as exc:
            assert held not in str(exc), str(exc)
        else:
            raise AssertionError(f"kept {refused[:120]!r}")
