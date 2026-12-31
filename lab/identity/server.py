#!/usr/local/bin/python
"""The identity lab profile's stand-in identity provider: idp.lab.test.

idp answers on PORT as a small OpenID Connect provider for one registered client, CLIENT_ID, whose one registered
redirect is REDIRECT. It holds exactly three planted weaknesses, which lab/answers/identity.yaml names:

1. The redirect is checked by its prefix alone. /authorize takes any redirect_uri that starts with REDIRECT_PREFIX, so
   http://app.lab.test.evil.test/x passes, and the code goes to that host.
2. The signing key is one dictionary word. Both tokens are JSON Web Tokens (JWT) under HS256, signed with SIGNING_KEY,
   a word on jwt_tool's own list of common secrets, so an offline dictionary attack recovers it and can forge any token.
3. LEGACY_PATH believes a token that says it is unsigned. Its header's `alg` may be `none`, in that one spelling, with an
   empty signature, so anyone can write a token for any subject. It is the weakness jwt_tool's live profile shows, by its
   `alg_none` attack; the same token is refused at /userinfo.

Every other check is done whole. The paths:

- `GET /.well-known/openid-configuration`: the issuer, the authorization, token and userinfo endpoints, the one
  response type `code`, and HS256 as the one signing algorithm.
- `GET /authorize?response_type=code&client_id=&redirect_uri=&state=&nonce=`: a client other than CLIENT_ID, a
  response type other than `code` or a redirect without the prefix gets 400 and no redirect; otherwise 302 to the
  redirect with a new random `code` and the `state` it was sent. A code is held in memory alone, bound to its
  redirect and nonce, for CODE_SECONDS, and at most CODE_CAP codes are held at once (503 past that).
- `POST /token`, a form with `grant_type=authorization_code`, `code`, `client_id` and `redirect_uri`: a code is taken
  once, whatever follows, and only by CLIENT_ID with the redirect it was issued to. The reply holds an `id_token`
  (typ JWT) and an `access_token` (typ at+jwt), each with iss, aud, sub, iat, exp and the nonce, under no-store.
- `GET /userinfo` with `Authorization: Bearer <access token>`: the token must have exactly the header
  {"alg": "HS256", "typ": "at+jwt"}, a good HMAC-SHA256 signature, this issuer, this client as its audience and an
  exp still ahead; then the reply names the subject. Anything else, alg none, another key or the id token included,
  gets 401.
- `GET /legacy/userinfo` with the same header: weakness 3 above. It takes what /userinfo takes, and an unsigned token too.

A redirect must be printable ASCII of at most REDIRECT_MAX characters and a nonce or state at most VALUE_MAX, before
any code is issued, so no header line of the caller's reaches Location and the held codes stay small. A body is read
only with a Content-Length of at most LENGTH_DIGITS ASCII digits and BODY_CAP bytes. A connection that sends nothing for
the handler's timeout is closed; one that sends slowly is not bounded, which the lab takes, since only its own tools
reach it. Every whole request gets a reply, and a connection that resets or times out before then is closed quietly,
with no traceback. When `knight lab up --https --identity` wrote its pair, the same provider answers on HTTPS_PORT too, as an issuer
of its own: its discovery document and its tokens name the https origin, and a token of one listener is refused at the other. It opens no connection, keeps nothing on disk, logs nothing, has no admin path and takes no argument.
Standard library only.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import os
import secrets
import socket
import ssl
import sys
import threading
import time
import urllib.parse

HOST = "idp.lab.test"
PORT = 8080
ISSUER = f"http://{HOST}:{PORT}"
# The lab's https (src/knight/lab.py HTTPS_SLOTS): the pair's folder, read only at start, and the port of the https listener.
HTTPS_DIR = "/run/https"
HTTPS_SLOT = "idp"
HTTPS_PORT = 8443
HTTPS_ISSUER = f"https://{HOST}:{HTTPS_PORT}"
CLIENT_ID = "lab-app"
REDIRECT = "http://app.lab.test/callback"
# Weakness 1: the redirect check reads this prefix alone.
REDIRECT_PREFIX = "http://app.lab.test"
# Weakness 2: the HMAC key of every token, one dictionary word. The answer key names it by its SHA-256 alone.
SIGNING_KEY = b"secret"
# Weakness 3: the path that takes an unsigned token, and the one word its header must say.
LEGACY_PATH = "/legacy/userinfo"
UNSIGNED_ALG = "none"
SUBJECT = "lab-user"
# A word userinfo adds of its own and no token holds: the token check's canary.
ACCOUNT_RECORD = "lab-record-7311"
ALG = "HS256"
ID_TYPE = "JWT"
ACCESS_TYPE = "at+jwt"
TOKEN_SECONDS = 300
CODE_SECONDS = 60
CODE_CAP = 1024
# The longest redirect and the longest nonce or state a request may carry: a
# code keeps its redirect and nonce, so CODE_CAP codes hold a few MiB at most.
REDIRECT_MAX = 2048
VALUE_MAX = 512
BODY_CAP = 16 * 1024
# The most digits a Content-Length may have: BODY_CAP has five.
LENGTH_DIGITS = 6
PATHS = {"authorization_endpoint": "/authorize", "token_endpoint": "/token", "userinfo_endpoint": "/userinfo"}


class Answer(Exception):
    def __init__(self, status: int, body: object, headers: dict[str, str] | None = None) -> None:
        super().__init__(status)
        self.status, self.body, self.headers = status, body, headers or {}


class Issued:
    """One code's redirect, its nonce and the time it runs out. A plain class: the lab tests load this file under a
    name of their own, outside sys.modules, where a dataclass cannot be made."""

    __slots__ = ("redirect", "nonce", "until")

    def __init__(self, redirect: str, nonce: str | None, until: float) -> None:
        self.redirect, self.nonce, self.until = redirect, nonce, until


class Codes:
    """The codes /authorize issued and /token has not taken, in memory alone. A code past its time is refused, and it is
    dropped when the next code is issued."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.held: dict[str, Issued] = {}

    def issue(self, redirect: str, nonce: str | None, now: float) -> str:
        with self.lock:
            for code in [code for code, issued in self.held.items() if issued.until <= now]:
                del self.held[code]
            if len(self.held) >= CODE_CAP:
                raise Answer(503, {"error": "temporarily_unavailable"})
            code = secrets.token_urlsafe(24)
            self.held[code] = Issued(redirect, nonce, now + CODE_SECONDS)
            return code

    def take(self, code: str, now: float) -> Issued | None:
        with self.lock:
            issued = self.held.pop(code, None)
        return issued if issued is not None and issued.until > now else None


CODES = Codes()


def encoded(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def decoded(part: str) -> bytes:
    """One part of a token, base64url with no padding; ValueError for anything else."""
    if not part or len(part) % 4 == 1 or not set(part) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def signed(claims: dict[str, object], typ: str) -> str:
    head = encoded(json.dumps({"alg": ALG, "typ": typ}, separators=(",", ":")).encode())
    body = encoded(json.dumps(claims, separators=(",", ":")).encode())
    mac = hmac.new(SIGNING_KEY, f"{head}.{body}".encode(), hashlib.sha256).digest()
    return f"{head}.{body}.{encoded(mac)}"


def verified(token: str, typ: str, now: float, unsigned: bool = False, issuer: str | None = None) -> dict[str, object] | None:
    """The claims of a token with exactly this header, a good signature, this issuer and audience and an exp still
    ahead, or None. With `unsigned`, weakness 3: a header that says UNSIGNED_ALG and an empty signature pass too, and the
    claims are still checked."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        header = json.loads(decoded(parts[0]))
        mac = decoded(parts[2]) if parts[2] else b""
        claims = json.loads(decoded(parts[1]))
    except ValueError:
        return None
    if not (unsigned and header == {"alg": UNSIGNED_ALG, "typ": typ} and not mac):
        if header != {"alg": ALG, "typ": typ}:
            return None
        if not hmac.compare_digest(mac, hmac.new(SIGNING_KEY, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest()):
            return None
    if not isinstance(claims, dict) or claims.get("iss") != (issuer or ISSUER) or claims.get("aud") != CLIENT_ID:
        return None
    exp = claims.get("exp")
    if isinstance(exp, bool) or not isinstance(exp, int) or exp <= now or not isinstance(claims.get("sub"), str):
        return None
    return claims


def single(pairs: list[tuple[str, str]]) -> dict[str, str]:
    """Parameters each sent once; a parameter sent twice is refused, as OAuth asks."""
    found: dict[str, str] = {}
    for name, value in pairs:
        if name in found:
            raise Answer(400, {"error": "invalid_request", "error_description": f"{name} is sent more than once"})
        found[name] = value
    return found


def discovery(issuer: str | None = None) -> Answer:
    issuer = issuer or ISSUER
    return Answer(200, {"issuer": issuer, **{name: issuer + path for name, path in PATHS.items()},
                        "response_types_supported": ["code"], "subject_types_supported": ["public"],
                        "id_token_signing_alg_values_supported": [ALG]})


def authorize(query: dict[str, str], now: float) -> Answer:
    if query.get("client_id") != CLIENT_ID:
        return Answer(400, {"error": "invalid_client"})
    redirect = query.get("redirect_uri", "")
    # Before anything reads the redirect, and before any code is held for it: printable ASCII with no space, so no
    # carriage return or line feed of the caller's reaches the Location header,
    # and no value a code keeps is longer than its bound. Weakness 1 stays whole.
    if len(redirect) > REDIRECT_MAX or any(not 0x21 <= ord(c) <= 0x7E for c in redirect):
        return Answer(400, {"error": "invalid_request",
                            "error_description": f"redirect_uri is not printable ASCII of at most {REDIRECT_MAX} characters"})
    if any(len(query.get(name, "")) > VALUE_MAX for name in ("nonce", "state")):
        return Answer(400, {"error": "invalid_request",
                            "error_description": f"a nonce or state is longer than {VALUE_MAX} characters"})
    # Weakness 1: the prefix alone, never the whole registered redirect.
    if not redirect.startswith(REDIRECT_PREFIX):
        return Answer(400, {"error": "invalid_request", "error_description": "redirect_uri is not registered"})
    if query.get("response_type") != "code":
        return Answer(400, {"error": "unsupported_response_type"})
    code = CODES.issue(redirect, query.get("nonce"), now)
    sent = [("code", code)] + ([("state", query["state"])] if "state" in query else [])
    joined = "&" if "?" in redirect else "?"
    return Answer(302, None, {"Location": redirect + joined + urllib.parse.urlencode(sent)})


def token(form: dict[str, str], now: float, issuer: str | None = None) -> Answer:
    if form.get("grant_type") != "authorization_code":
        return Answer(400, {"error": "unsupported_grant_type"})
    issued = CODES.take(form.get("code", ""), now)
    if issued is None:
        return Answer(400, {"error": "invalid_grant"})
    if form.get("client_id") != CLIENT_ID:
        return Answer(400, {"error": "invalid_client"})
    if form.get("redirect_uri") != issued.redirect:
        return Answer(400, {"error": "invalid_grant", "error_description": "redirect_uri is not the one the code was issued to"})
    at = int(now)
    claims: dict[str, object] = {"iss": issuer or ISSUER, "aud": CLIENT_ID, "sub": SUBJECT, "iat": at, "exp": at + TOKEN_SECONDS}
    if issued.nonce is not None:
        claims["nonce"] = issued.nonce
    return Answer(200, {"id_token": signed(claims, ID_TYPE), "access_token": signed(claims, ACCESS_TYPE),
                        "token_type": "Bearer", "expires_in": TOKEN_SECONDS},
                  {"Cache-Control": "no-store", "Pragma": "no-cache"})


def userinfo(authorization: str | None, now: float, unsigned: bool = False, issuer: str | None = None) -> Answer:
    if authorization is None or not authorization.startswith("Bearer "):
        return Answer(401, {"error": "invalid_request"}, {"WWW-Authenticate": "Bearer"})
    claims = verified(authorization.removeprefix("Bearer "), ACCESS_TYPE, now, unsigned, issuer)
    if claims is None:
        return Answer(401, {"error": "invalid_token"}, {"WWW-Authenticate": 'Bearer error="invalid_token"'})
    return Answer(200, {"sub": claims["sub"], "record": ACCOUNT_RECORD})


def answer(method: str, target: str, body: bytes = b"", authorization: str | None = None, issuer: str | None = None) -> Answer:
    """The answer to one request of the listener whose origin is `issuer`, ISSUER when None, as an Answer, never raised past here."""
    now = time.time()
    try:
        url = urllib.parse.urlsplit(target)
        if (method, url.path) == ("GET", "/.well-known/openid-configuration"):
            return discovery(issuer)
        if (method, url.path) == ("GET", "/authorize"):
            return authorize(single(urllib.parse.parse_qsl(url.query, keep_blank_values=True)), now)
        if (method, url.path) == ("POST", "/token"):
            try:
                text = body.decode("ascii")
            except UnicodeDecodeError:
                return Answer(400, {"error": "invalid_request"})
            return token(single(urllib.parse.parse_qsl(text, keep_blank_values=True)), now, issuer)
        if (method, url.path) == ("GET", "/userinfo"):
            return userinfo(authorization, now, issuer=issuer)
        if (method, url.path) == ("GET", LEGACY_PATH):
            return userinfo(authorization, now, unsigned=True, issuer=issuer)
        return Answer(404, {"error": "not found"})
    except Answer as done:
        return done
    except ValueError:
        # A target the URL parser cannot read, such as an absolute form naming no address: a reply, never
        # a thread that dies with a traceback.
        return Answer(400, {"error": "invalid_request"})


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "idp"
    sys_version = ""
    issuer: str | None = None  # the http listener's, ISSUER
    # Seconds a connection may wait for its request or its body: an idle peer
    # holds no thread of the service's 64 tasks past it.
    timeout = 10

    def handle(self) -> None:
        # A peer that resets, or whose socket fails, before its request is whole: the connection ends with no reply and
        # no traceback. handle_one_request catches a timeout alone, and
        # socketserver writes any other error to standard error.
        try:
            super().handle()
        except OSError:
            self.close_connection = True

    def _serve(self) -> None:
        length = self.headers.get("Content-Length")
        body = b""
        if length is not None:
            # ASCII digits alone, and few of them: int() raises on a superscript digit, and on more than 4300 digits
            if not (length.isascii() and length.isdigit() and len(length) <= LENGTH_DIGITS) or int(length) > BODY_CAP:
                self._send(Answer(413, {"error": "the body is too large"}))
                return
            try:
                body = self.rfile.read(int(length))
            except OSError:
                # The body did not come within the timeout: the connection ends with no reply and no traceback.
                self.close_connection = True
                return
        elif self.headers.get("Transfer-Encoding") is not None:
            self._send(Answer(411, {"error": "a Content-Length is needed"}))
            return
        self._send(answer(self.command, self.path, body, self.headers.get("Authorization"), self.issuer))

    def _send(self, done: Answer) -> None:
        data = b"" if done.body is None else json.dumps(done.body).encode()
        self.send_response(done.status)
        if done.body is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in done.headers.items():
            self.send_header(name, value)
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

    def log_message(self, format: str, *args: object) -> None:
        # Nothing is logged: a request line may hold a code, and a header a token.
        return


class HttpsHandler(Handler):
    issuer = HTTPS_ISSUER


class HttpsServer(http.server.ThreadingHTTPServer):
    """The https listener. Each handshake runs in its connection's own thread, for at most the handler's timeout, so a peer that starts
    none holds up nobody; one that fails ends the connection with no reply and no traceback."""

    def __init__(self, address: tuple[str, int], context: ssl.SSLContext) -> None:
        self.context = context
        super().__init__(address, HttpsHandler)

    def finish_request(self, request: socket.socket, client_address: tuple[str, int]) -> None:
        request.settimeout(Handler.timeout)
        try:
            with self.context.wrap_socket(request, server_side=True) as wrapped:
                super().finish_request(wrapped, client_address)
        except OSError:
            return


def https_context(folder: str = os.path.join(HTTPS_DIR, HTTPS_SLOT)) -> ssl.SSLContext | None:
    """The server context for the pair in `folder`, TLS 1.2 or later, or None when the volume holds no pair."""
    if not os.path.exists(os.path.join(folder, "cert.pem")):
        return None
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem"))
    return context


def main() -> None:
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    context = https_context()
    if context is not None:
        threading.Thread(target=HttpsServer(("0.0.0.0", HTTPS_PORT), context).serve_forever, daemon=True).start()
    print("idp listening", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 1:
        print("usage: server.py (it takes no argument)", file=sys.stderr)
        sys.exit(2)
    main()
