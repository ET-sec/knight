#!/usr/local/bin/python
"""Knight's sign-in walk: one OpenID Connect (OIDC) authorization code flow on one issuer.

It sends at most seven kinds of request to the one address and port the gate approved, follows no redirect, and prints
one line: a closed word for each check it was asked, an error word or null, and the run's random nonce. It never prints
or logs a header, a body, a code, a token, a state, a nonce it sent or a verifier, and an error is a word of ERRORS,
never the text of what raised it. It walks no browser and runs no page script: every step is one request and a look at
the status, the Location header or the token.

The walk, in order (walk):

1. `GET /.well-known/openid-configuration`. Both endpoints must be printable text with no space, or the walk stops as
   `unread`, and on the issuer's own origin, or it stops as `off_origin`, before any authorize request.
2. `GET` the authorization endpoint with the registered redirect, a code challenge of Proof Key for Code Exchange
   (PKCE), S256, a state and a nonce: the base case, asked and recorded whatever the checks. Nothing after it counts unless
   it hands a code to that redirect: with no code, every other word is `unread` and nothing more is sent.
3. The same with each variant of the redirect (variants), when `redirect` is asked: a look-alike host, another path,
   the other scheme. A code sent to a variant is `accepted`; the tool never dials it.
4. The base case's state: `returned`, `changed` or `absent`.
5. The same request with no challenge, when `pkce` is asked: a code handed out is `not_asked_at_authorize`. Whether
   the token endpoint checks a verifier is not tried, so the word says no more than that.
6. The sign-in, only when `nonce` or `audience` is asked: one `POST` of the base case's code and its verifier to the
   token endpoint. It is the one request that is not a GET, and the walk makes it once.
7. The id token's claims, read with no check of its signature, which is jwt_tool's: nonce `matches`, `differs` or
   `absent`; audience `matches` or `differs`. The words say what the issuer's token says.

A request is `refused` only by a 4xx or by a redirect that carries an `error`; any other answer that hands no code, a
sign-in page (2xx), a server error (5xx) or a redirect with neither, is `unread` (answer), so an issuer nobody reached
never reads as one that checks its redirects or asks for a challenge.

At most MAX_AUTHORIZE authorize requests and one exchange, so an issuer's held codes are never filled. The job is a
person's: three plain text arguments, the client, its registered redirect and the checks as one comma-joined word,
checked here before anything is sent by the grammar knight/profile.py checks too, from one table
(tests/fixtures/oidcflow/jobs.json). They are plain text so that a finished walk is a job knight/graph.py reads like any
other. --scheme is http or https. Over https the issuer's certificate is checked against BUNDLE and for the name of --target before
a byte of the request is written, on every connection, and a check that fails ends the walk as `tls_failed`. Standard library only.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import http.client
import ipaddress
import json
import re
import secrets
import socket
import ssl
import sys
import urllib.parse
from typing import Any, Callable

CHECKS = ("redirect", "state", "pkce", "nonce", "audience")
VARIANTS = ("lookalike_host", "other_path", "other_scheme")
OUTCOMES = ("accepted", "refused", "returned", "changed", "absent", "asked_at_authorize", "not_asked_at_authorize",
            "matches", "differs", "unread", "off_origin")
ERRORS = ("bad_argument", "timeout", "network", "tls_failed", "bad_reply", "fault")
SCHEMES = {"http": 80, "https": 443}  # each scheme's default port, which a Host header and an origin leave out
# The trust list an https issuer's certificate is checked against, and the only one: Mozilla's bundle, which the Dockerfile checks
# (scripts/check_repo.py check_tool_trust). On the lab network alone the harness mounts the lab's bundle in its place (run._lab_bundle).
BUNDLE = "/opt/knight/cacert.pem"
KEYS = ("checks", "error", "nonce")
FLAGS = ("--address", "--target", "--port", "--scheme", "--client-id", "--redirect", "--checks")
MAX_AUTHORIZE = 5
MAX_REPLY = 64 * 1024  # the most bytes of one reply's body the tool reads
MAX_TOKEN = 8 * 1024  # the longest id token whose claims it reads
SOCKET_SECONDS = 10  # one socket operation
NONCE_BYTES = 32
USER_AGENT = "knight-oidcflow (authorized security test)"
DISCOVERY = "/.well-known/openid-configuration"
LOOKALIKE = ".evil.test"
OTHER_PATHS = ("/x", "/y")
# The job's grammar, written again in knight/profile.py (FLOW_*), which tests/test_oidcflow.py holds to this.
CLIENT = re.compile(r"[A-Za-z0-9._-]{1,128}")
CHECKS_WORD = re.compile(r"[a-z]+(,[a-z]+)*")
REDIRECT_MAX = 2048
LABEL = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?"
# A DNS name of two labels or more whose last starts with a letter, so no IP address, and short enough that LOOKALIKE after it is one too.
# The tool looks no redirect up and connects to none: it is text for the issuer, and text to compare with the issuer's answer.
REDIRECT = re.compile(rf"(https?)://((?=[^:/]{{1,243}}[:/])({LABEL}\.)+[a-z]([a-z0-9-]{{0,61}}[a-z0-9])?)(:(?P<port>[1-9][0-9]{{0,4}}))?(/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*)")
NAME = re.compile(rf"(?=.{{1,253}}$){LABEL}(\.{LABEL})*")
PORT = re.compile(r"[1-9][0-9]{0,4}")
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
# The two 4xx answers that say nothing of the request: the issuer timed it out (408) or holds a limit (429), which up to
# five requests in a row can meet. Each is `unread`, never a refusal.
NOT_REFUSALS = frozenset({408, 429})

Send = Callable[[str, str, "dict[str, str] | None"], "tuple[int, dict[str, str], bytes]"]


class Stop(Exception):
    """The run ends with this word of ERRORS, and nothing of what raised it."""

    def __init__(self, word: str) -> None:
        super().__init__(word)
        self.word = word


def job_refusal(value: Any) -> str | None:
    """Why the tool would refuse the job `value`, its three plain text inputs, in fixed words that quote nothing of it,
    or None."""
    if not isinstance(value, dict) or set(value) != {"client_id", "redirect", "checks"}:
        return "the job is client_id, redirect and checks, and nothing else"
    client = value["client_id"]
    if not (isinstance(client, str) and CLIENT.fullmatch(client)):
        return "client_id is 1 to 128 letters, digits, dots, hyphens and underscores"
    redirect = value["redirect"]
    if not (isinstance(redirect, str) and len(redirect) <= REDIRECT_MAX and redirect.isascii()):
        return f"redirect is ASCII of at most {REDIRECT_MAX} characters"
    match = REDIRECT.fullmatch(redirect)
    if match is None or (match.group("port") is not None and int(match.group("port")) > 65535):
        return "redirect is an http or https URL of a DNS name, with a path and no user info, query or fragment"
    checks = value["checks"]
    words = checks.split(",") if isinstance(checks, str) and CHECKS_WORD.fullmatch(checks) else []
    if not (1 <= len(words) <= len(CHECKS) and len(set(words)) == len(words) and all(w in CHECKS for w in words)):
        return f"checks is one to {len(CHECKS)} of {', '.join(CHECKS)}, each once, joined by commas with no space"
    return None


def variants(redirect: str) -> dict[str, str]:
    """The three redirects the walk tries besides the registered one, each changing one part of it: the host with
    LOOKALIKE after it, which still starts with the registered host's text; another path on the same host; and the
    other of http and https. The look-alike is a .test name, which never resolves, and the tool looks up and dials none of them."""
    url = urllib.parse.urlsplit(redirect)
    host = url.hostname or ""
    port = f":{url.port}" if url.port is not None else ""
    other = OTHER_PATHS[1] if url.path == OTHER_PATHS[0] else OTHER_PATHS[0]
    flipped = "https" if url.scheme == "http" else "http"
    return {
        "lookalike_host": f"{url.scheme}://{host}{LOOKALIKE}{port}{url.path}",
        "other_path": f"{url.scheme}://{host}{port}{other}",
        "other_scheme": f"{flipped}://{host}{port}{url.path}",
    }


def _origin(url: str) -> tuple[str, str, int] | None:
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
        return None
    return parts.scheme, parts.hostname.lower(), port if port is not None else (443 if parts.scheme == "https" else 80)


def _printable(text: Any) -> bool:
    """Text of printable ASCII with no space, which a request line carries as it is."""
    return isinstance(text, str) and bool(text) and all(0x21 <= ord(c) <= 0x7E for c in text)


def _path_on(url: str, origin: str) -> str | None:
    """The path of the printable `url` when it is a plain endpoint on `origin`, else None."""
    mine = _origin(origin)
    if mine is None or _origin(url) != mine:
        return None
    parts = urllib.parse.urlsplit(url)
    if parts.query or parts.fragment or "#" in url or not parts.path.startswith("/") or parts.path.startswith("//"):
        return None
    return parts.path


def _json(body: bytes) -> Any:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


def _record(check: str, variant: str | None, outcome: str, status: int | None) -> dict[str, Any]:
    return {"check": check, "variant": variant, "outcome": outcome, "status": status}


def _sent_to(status: int, headers: dict[str, str], redirect: str) -> dict[str, str] | None:
    """The query a redirect reply hands to `redirect`, when it carries a code there; else None. Only the Location's own
    scheme, host, port and path are held to the redirect's; the tool follows it nowhere."""
    location = headers.get("location")
    if status not in REDIRECT_STATUSES or not isinstance(location, str):
        return None
    try:
        sent, wanted = urllib.parse.urlsplit(location), urllib.parse.urlsplit(redirect)
        same = (sent.scheme, sent.netloc, sent.path) == (wanted.scheme, wanted.netloc, wanted.path)
    except ValueError:
        return None
    query = dict(urllib.parse.parse_qsl(sent.query, keep_blank_values=True)) if same else {}
    return query if query.get("code") else None


def _carries_error(status: int, headers: dict[str, str]) -> bool:
    """Whether a redirect reply sends an `error` back, to wherever it points: an issuer's refusal of the request."""
    location = headers.get("location")
    if status not in REDIRECT_STATUSES or not isinstance(location, str):
        return False
    try:
        return "error" in dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(location).query, keep_blank_values=True))
    except ValueError:
        return False


def answer(status: int, headers: dict[str, str], redirect: str) -> str:
    """`accepted` when a reply hands a code to `redirect`; `refused` for a 4xx, or a redirect that carries an error;
    `unread` for anything else, a sign-in page (2xx), a server error (5xx), a redirect with neither,
    or a 4xx of NOT_REFUSALS, so an answer that says nothing of the request never reads as its
    refusal."""
    if _sent_to(status, headers, redirect) is not None:
        return "accepted"
    refused = (400 <= status <= 499 and status not in NOT_REFUSALS) or _carries_error(status, headers)
    return "refused" if refused else "unread"


def _challenge(verifier: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")


def _claims(token: Any) -> dict[str, Any] | None:
    """The claims of a JSON Web Token, read with no check of its signature, or None for one out of shape."""
    if not isinstance(token, str) or len(token) > MAX_TOKEN or token.count(".") != 2:
        return None
    part = token.split(".")[1]
    try:
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8"))
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None
    return claims if isinstance(claims, dict) else None


def walk(send: Send, job: dict[str, Any], origin: str) -> list[dict[str, Any]]:
    """The records of one walk of `job` on the issuer at `origin`, each send a path of that origin (module docstring)."""
    checks, client, redirect = job["checks"], job["client_id"], job["redirect"]
    status, headers, body = send("GET", DISCOVERY, None)
    doc = _json(body) if status == 200 else None
    endpoints = [doc.get(k) for k in ("authorization_endpoint", "token_endpoint")] if isinstance(doc, dict) else []
    if len(endpoints) != 2 or not all(_printable(e) for e in endpoints):
        return [_record("discovery", None, "unread", status)]
    authorize, token = _path_on(str(endpoints[0]), origin), _path_on(str(endpoints[1]), origin)
    if authorize is None or token is None:
        return [_record("discovery", None, "off_origin", status)]

    def ask(query: dict[str, str]) -> tuple[int, dict[str, str]]:
        got, heard, _ = send("GET", authorize + "?" + urllib.parse.urlencode(query), None)
        return got, heard

    records: list[dict[str, Any]] = []
    verifier, state, nonce = secrets.token_urlsafe(48), secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    base = {"response_type": "code", "client_id": client, "redirect_uri": redirect, "state": state, "nonce": nonce,
            "code_challenge": _challenge(verifier), "code_challenge_method": "S256"}
    # The base case, whatever the checks, and its own record, so the answer that every other word rests on always stands
    # in the line: without a code from it nothing below counts, and nothing more is sent.
    base_status, base_headers = ask(base)
    handed = _sent_to(base_status, base_headers, redirect)
    records.append(_record("redirect", "registered", answer(base_status, base_headers, redirect), base_status))
    if handed is None:
        if "redirect" in checks:
            records += [_record("redirect", name, "unread", None) for name in VARIANTS]
        return records + [_record(check, None, "unread", None) for check in CHECKS[1:] if check in checks]
    if "redirect" in checks:
        for name, other in variants(redirect).items():
            got, heard = ask({**base, "redirect_uri": other})
            records.append(_record("redirect", name, answer(got, heard, other), got))
    if "state" in checks:
        back = handed.get("state")
        records.append(_record("state", None, "absent" if back is None else ("returned" if back == state else "changed"), base_status))
    if "pkce" in checks:
        got, heard = ask({k: v for k, v in base.items() if not k.startswith("code_challenge")})
        said = {"accepted": "not_asked_at_authorize", "refused": "asked_at_authorize", "unread": "unread"}[answer(got, heard, redirect)]
        records.append(_record("pkce", None, said, got))
    wanted = [c for c in ("nonce", "audience") if c in checks]
    if wanted:
        records += _signed_in(send, token, client, redirect, verifier, nonce, handed, wanted)
    return records


def _signed_in(send: Send, token: str, client: str, redirect: str, verifier: str, nonce: str, handed: dict[str, str],
               wanted: list[str]) -> list[dict[str, Any]]:
    """The sign-in, once: the base case's code and verifier to the token endpoint, and the id token's claims."""
    form = {"grant_type": "authorization_code", "code": handed["code"], "redirect_uri": redirect, "client_id": client,
            "code_verifier": verifier}
    status, _, body = send("POST", token, form)
    doc = _json(body) if status == 200 else None
    claims = _claims(doc.get("id_token")) if isinstance(doc, dict) else None
    if claims is None:
        return [_record(check, None, "unread", status) for check in wanted]
    words = {
        "nonce": "absent" if "nonce" not in claims else ("matches" if claims["nonce"] == nonce else "differs"),
        "audience": "matches" if claims.get("aud") in (client, [client]) else "differs",
    }
    return [_record(check, None, words[check], status) for check in wanted]


def arguments(argv: list[str]) -> dict[str, Any]:
    """Each flag of FLAGS once, with its one value, and nothing else; Stop("bad_argument") otherwise."""
    if len(argv) != 2 * len(FLAGS):
        raise Stop("bad_argument")
    pairs = dict(zip(argv[::2], argv[1::2], strict=True))
    if sorted(pairs) != sorted(FLAGS) or len(pairs) != len(FLAGS):
        raise Stop("bad_argument")
    try:
        address = ipaddress.ip_address(pairs["--address"])
    except ValueError:
        raise Stop("bad_argument") from None
    target, port = pairs["--target"], pairs["--port"]
    if not NAME.fullmatch(target) or not PORT.fullmatch(port) or int(port) > 65535 or pairs["--scheme"] not in SCHEMES:
        raise Stop("bad_argument")
    given = {"client_id": pairs["--client-id"], "redirect": pairs["--redirect"], "checks": pairs["--checks"]}
    if job_refusal(given) is not None:
        raise Stop("bad_argument")
    job = {**given, "checks": given["checks"].split(",")}
    return {"address": str(address), "target": target, "port": int(port), "scheme": pairs["--scheme"], "job": job}


def tls_context() -> ssl.SSLContext:
    """The context of an https walk: BUNDLE alone as its trust list, never the machine's store or a setting, TLS 1.2 or later, and the
    certificate and the name checked, as PROTOCOL_TLS_CLIENT sets them and nothing here unsets. An unreadable BUNDLE ends the run in fault."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_verify_locations(cafile=BUNDLE)
    except OSError:
        raise Stop("fault") from None
    return context


def host_of(a: dict[str, Any]) -> str:
    """The issuer's name as a Host header and an origin write it: with its port, but for the scheme's own."""
    return a["target"] if a["port"] == SCHEMES[a["scheme"]] else f"{a['target']}:{a['port']}"


def sender(a: dict[str, Any]) -> Send:
    """A send to the gate's address and port alone, naming the call's target as the Host, following no redirect. Over https each
    connection is wrapped before anything is written to it, its certificate checked for the call's target."""
    host = host_of(a)
    context = tls_context() if a["scheme"] == "https" else None

    def send(method: str, target: str, form: dict[str, str] | None) -> tuple[int, dict[str, str], bytes]:
        body = b"" if form is None else urllib.parse.urlencode(form).encode("ascii")
        conn = http.client.HTTPConnection(a["address"], a["port"], timeout=SOCKET_SECONDS)
        try:
            conn.connect()
            if context is not None:
                try:
                    conn.sock = context.wrap_socket(conn.sock, server_hostname=a["target"])
                except TimeoutError:
                    raise
                except OSError:
                    raise Stop("tls_failed") from None
            conn.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            conn.putheader("Host", host)
            conn.putheader("User-Agent", USER_AGENT)
            conn.putheader("Accept", "application/json")
            conn.putheader("Connection", "close")
            if form is not None:
                conn.putheader("Content-Type", "application/x-www-form-urlencoded")
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body if form is not None else None)
            reply = conn.getresponse()
            heard: dict[str, str] = {}
            for name, value in reply.getheaders():
                key = name.lower()
                if key == "location" and key in heard:
                    raise Stop("bad_reply")
                heard.setdefault(key, value)
            data = reply.read(MAX_REPLY + 1)
            if len(data) > MAX_REPLY:
                raise Stop("bad_reply")
            return reply.status, heard, data
        finally:
            conn.close()

    return send


def main(argv: list[str] | None = None) -> int:
    """Print one line of KEYS and return 0, whatever its word, as signin.py does: the harness classes the run by the
    line alone. The nonce is made first, and every line carries it. Any failure of the tool itself is the one word
    `fault`, so no text of it reaches an output."""
    argv = sys.argv[1:] if argv is None else argv
    nonce = secrets.token_hex(NONCE_BYTES)
    out: dict[str, Any] = {"checks": [], "error": None, "nonce": nonce}
    try:
        a = arguments(argv)
        out["checks"] = walk(sender(a), a["job"], f"{a['scheme']}://{a['target']}:{a['port']}")
    except Stop as stop:
        out = {"checks": [], "error": stop.word, "nonce": nonce}
    except (socket.timeout, TimeoutError):
        out = {"checks": [], "error": "timeout", "nonce": nonce}
    except (OSError, http.client.HTTPException):
        out = {"checks": [], "error": "network", "nonce": nonce}
    except Exception:
        out = {"checks": [], "error": "fault", "nonce": nonce}
    sys.stdout.write(json.dumps(out, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
