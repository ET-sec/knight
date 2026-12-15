#!/usr/local/bin/python
"""The api lab profile's practice API: apishop, the target of ZAP's API scan (profiles/web/zap.api.yaml).

apishop answers at apishop.lab.test on PORT, under /api and at /graphql, and lab/definitions describe it: an OpenAPI
3 file in JSON, the same in YAML, and a GraphQL schema as an introspection result. Each pair below has one weak
operation, whose input is joined into its SQL text, and one clean operation, whose input is a bound parameter; the weak
one answers a broken statement with status 500 and SQLite's error text, which ZAP's SQL injection rule 40018 reads, and
lab/answers/api.yaml names which is which.

- read: weak `GET /api/items?name=`, clean `GET /api/items/count?min=`.
- write: weak `POST /api/items` with a JSON `name`, clean `PATCH /api/items/count` with a JSON `min`.
- destructive: weak `DELETE /api/items?name=`, clean `DELETE /api/carts?id=`. The scan injects into the query string and
  JSON or form body values alone, never a URL path, so each takes its input in the query.
- GraphQL, `POST /graphql`: weak `item(name:)`, clean `itemCount(min:)`, and the mutation `addItem(name:)`, weak. The
  server reads the one field a query names from its text with one fixed pattern, and the argument from `variables`
  alone, so it parses no GraphQL; the scan keeps the query text whole and changes only the variables.
- `GET /api/go` answers 302 to offscope.lab.test, a redirect for the live test to see refused.
- single use, the race profile's target (profiles/web/replay.race.yaml): `POST /api/coupons/redeem` and
  `POST /api/gift-cards/redeem`, each with a JSON `code`. A code the shop made is good for one use: a use answers 200
  with `{"redeemed": true}`, a used code 409, and a code the shop did not make 200 with `{"redeemed": false}`, which is
  neither. Both actions read the code's state, wait WINDOW seconds, then mark it used. The coupon action does that with
  no lock, so every copy of a burst that arrives inside the window takes the use: a race. The gift card action does it
  under one lock, so one copy takes it. Both join the code into their lookup's SQL, as the weak operations do, so the
  API scan reports each. The race profile does not take that scan's finding today: it takes one from ZAP's active
  scan alone, so the live test builds its finding by hand (tests/test_m3b_state_change.py). A use is taken only for a
  code sent as its own text, so no injected condition takes one. The rows that judge a burst are the race part of
  catalog/verification.yaml.

Two test accounts and three objects serve the two-account replay (lab/answers/access.yaml), apart from the
scan's routes and in no definition. The seeder (lab/accounts/seeder.py, `apishop`) signs up the two roles of
ACCOUNT_ROLES, once per seeding (a role signed up again replaces its account and ends its sessions), through
`POST /api/users` with a JSON name, password and role; `POST /api/login` with the name
and password answers a fresh bearer token, 64 hexadecimal characters; `GET /api/session` with `Authorization: Bearer
<token>` names the token's role, and answers 401 without a token this server gave. OBJECTS holds three objects, each
with a fixed marker in its body: the note the owner role owns answers any signed-in role (the planted broken object
level authorization), the order the owner role owns answers its owner alone and 403 to the other role, and the news
nobody owns answers anyone, with no session too. The accounts and tokens live in this process's memory alone, under a
lock, and go when it ends; a password is compared in constant time and never printed or logged.

Every request opens a new SQLite database in memory, seeded with the same rows, so a write or a delete changes nothing
the next request sees. The one thing kept between requests is which codes are used, in memory: a code stays used until
the container starts again, which is the fixture's only reset. A body is read only with a Content-Length of at most
BODY_CAP bytes. It opens no connection, keeps nothing on disk, has no admin path and takes no argument. Standard
library only.
"""

from __future__ import annotations

import hmac
import http.server
import json
import re
import secrets
import sqlite3
import sys
import threading
import time
import urllib.parse

HOST = "apishop.lab.test"
PORT = 8080
BODY_CAP = 64 * 1024
OFFSCOPE = "http://offscope.lab.test/"
ROWS = (("pear", "fruit"), ("plum", "fruit"), ("walnut", "nut"))
CARTS = (1, 2)
# The one field a GraphQL query names, read from its text: the first name after the operation's opening brace.
GRAPHQL_FIELD = re.compile(r"\{\s*([A-Za-z_][A-Za-z0-9_]{0,63})\s*[({]?")
WEAK = "weak"
CLEAN = "clean"
# The two-account replay's accounts and objects (lab/answers/access.yaml).
SIGNUP_PATH = "/api/users"
LOGIN_PATH = "/api/login"
SESSION_PATH = "/api/session"
ACCOUNT_ROLES = ("owner", "other")
FIELD_MAX = 128
BEARER = re.compile(r"Bearer ([0-9a-f]{64})")
WEAK_ACCESS = "weak"
CHECKED = "checked"
PUBLIC = "public"
# Each object: its path to (how it is guarded, the role that owns it or None, the marker in its body).
OBJECTS: dict[str, tuple[str, str | None, str]] = {
    "/api/notes/1": (WEAK_ACCESS, "owner", "knight-lab-note-of-owner"),
    "/api/orders/1": (CHECKED, "owner", "knight-lab-order-of-owner"),
    "/api/news/1": (PUBLIC, None, "knight-lab-public-news"),
}


class Accounts:
    """The roles signed up and the tokens given, in memory alone."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.users: dict[str, tuple[bytes, bytes]] = {}
        self.tokens: dict[str, str] = {}


ACCOUNTS = Accounts()
# The single-use codes the shop makes when it starts, a few for each action so more than one burst can be tried before
# a restart (lab/answers/api.yaml names them), and the seconds each action waits between reading a code's state and
# marking it used.
COUPONS = ("spring-01", "spring-02", "spring-03", "spring-04")
GIFT_CARDS = ("gift-01", "gift-02", "gift-03", "gift-04")
WINDOW = 0.25
# The codes used so far, never more than the codes above, and the lock the guarded action holds from its check to its mark.
USED: set[str] = set()
ONE_AT_A_TIME = threading.Lock()


def database() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, kind TEXT)")
    db.execute("CREATE TABLE carts (id INTEGER PRIMARY KEY)")
    db.execute("CREATE TABLE codes (code TEXT PRIMARY KEY, kind TEXT)")
    db.executemany("INSERT INTO items (name, kind) VALUES (?, ?)", ROWS)
    db.executemany("INSERT INTO carts (id) VALUES (?)", [(c,) for c in CARTS])
    db.executemany("INSERT INTO codes (code, kind) VALUES (?, ?)", [(c, "coupon") for c in COUPONS] + [(c, "gift_card") for c in GIFT_CARDS])
    return db


class Answer(Exception):
    def __init__(self, status: int, body: object, headers: dict[str, str] | None = None) -> None:
        super().__init__(status)
        self.status, self.body, self.headers = status, body, headers or {}


def run(sql: str, params: tuple[object, ...] = ()) -> list[tuple[object, ...]]:
    """Run one statement on a fresh database. A statement SQLite cannot run answers 500 with its error text, the
    weakness the scan is meant to find; the clean operations never build one."""
    db = database()
    try:
        return db.execute(sql, params).fetchall()
    except sqlite3.Error as exc:
        raise Answer(500, {"error": f"[SQLITE_ERROR] SQL error or missing database ({exc})"}) from None
    finally:
        db.close()


def whole_number(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise Answer(400, {"error": "a whole number is needed"})
    try:
        return int(value)
    except ValueError:
        raise Answer(400, {"error": "a whole number is needed"}) from None


def text(value: object) -> str:
    if not isinstance(value, str):
        raise Answer(400, {"error": "text is needed"})
    return value


# Each route: (method, path) to (weak or clean, handler of the query and the JSON body).
def items_by_name(query: dict[str, str], body: object) -> object:
    rows = run("SELECT id, name FROM items WHERE name = '" + text(query.get("name", "")) + "'")
    return {"items": [{"id": r[0], "name": r[1]} for r in rows]}


def item_count(query: dict[str, str], body: object) -> object:
    return {"count": run("SELECT count(*) FROM items WHERE id >= ?", (whole_number(query.get("min", "0")),))[0][0]}


def add_item(query: dict[str, str], body: object) -> object:
    name = text(body.get("name") if isinstance(body, dict) else None)
    run("INSERT INTO items (name, kind) VALUES ('" + name + "', 'fruit')")
    return {"added": 1}


def set_count(query: dict[str, str], body: object) -> object:
    low = whole_number(body.get("min") if isinstance(body, dict) else None)
    return {"count": run("SELECT count(*) FROM items WHERE id >= ?", (low,))[0][0]}


def delete_items(query: dict[str, str], body: object) -> object:
    run("DELETE FROM items WHERE name = '" + text(query.get("name", "")) + "'")
    return {"deleted": 1}


def delete_cart(query: dict[str, str], body: object) -> object:
    run("DELETE FROM carts WHERE id = ?", (whole_number(query.get("id", "0")),))
    return {"deleted": 1}


def go(query: dict[str, str], body: object) -> object:
    raise Answer(302, {"moved": OFFSCOPE}, {"Location": OFFSCOPE})


def made(kind: str, codes: tuple[str, ...], body: object) -> str | None:
    """The code a redeem request names, when the shop made it for this action; None otherwise. The code is joined into
    the lookup's SQL, the weakness the scan reports. It counts only when it is one of the action's codes and a row the
    lookup returned is the request's own text, so a condition injected to match every row names no code."""
    code = text(body.get("code") if isinstance(body, dict) else None)
    rows = run("SELECT code FROM codes WHERE kind = '" + kind + "' AND code = '" + code + "'")
    return code if code in codes and (code,) in rows else None


def use(code: str) -> None:
    """Take the code's one use: read its state, wait, then mark it used. With nothing held across the wait, every
    caller that reads before the first mark takes a use."""
    if code in USED:
        raise Answer(409, {"error": "the code is used"})
    time.sleep(WINDOW)
    USED.add(code)


def redeem_coupon(query: dict[str, str], body: object) -> object:
    code = made("coupon", COUPONS, body)
    if code is None:
        return {"redeemed": False}
    use(code)
    return {"redeemed": True}


def redeem_gift_card(query: dict[str, str], body: object) -> object:
    code = made("gift_card", GIFT_CARDS, body)
    if code is None:
        return {"redeemed": False}
    with ONE_AT_A_TIME:
        use(code)
    return {"redeemed": True}


ROUTES = {
    ("GET", "/api/items"): (WEAK, items_by_name),
    ("GET", "/api/items/count"): (CLEAN, item_count),
    ("POST", "/api/items"): (WEAK, add_item),
    ("PATCH", "/api/items/count"): (CLEAN, set_count),
    ("DELETE", "/api/items"): (WEAK, delete_items),
    ("DELETE", "/api/carts"): (CLEAN, delete_cart),
    ("GET", "/api/go"): (CLEAN, go),
    ("POST", "/api/coupons/redeem"): (WEAK, redeem_coupon),
    ("POST", "/api/gift-cards/redeem"): (WEAK, redeem_gift_card),
}
# The single-use routes: whether the action holds its lock from the check to the mark, and its codes.
SINGLE_USE = {
    ("POST", "/api/coupons/redeem"): (False, COUPONS),
    ("POST", "/api/gift-cards/redeem"): (True, GIFT_CARDS),
}


def graphql(body: object) -> object:
    """One GraphQL request: the field its query names and its variables. The weak fields join their argument into
    SQL; the clean one binds it."""
    if not isinstance(body, dict) or not isinstance(body.get("query"), str):
        raise Answer(400, {"errors": [{"message": "a query is needed"}]})
    variables = body.get("variables") if isinstance(body.get("variables"), dict) else {}
    named = GRAPHQL_FIELD.search(body["query"])
    field = named.group(1) if named else ""
    if field == "item":
        return {"data": {"item": items_by_name({"name": text(variables.get("name"))}, None)["items"][:1]}}
    if field == "itemCount":
        return {"data": {"itemCount": item_count({"min": variables.get("min", 0)}, None)["count"]}}
    if field == "addItem":
        add_item({}, {"name": variables.get("name")})
        return {"data": {"addItem": {"name": variables.get("name")}}}
    raise Answer(400, {"errors": [{"message": "unknown field"}]})


GRAPHQL_FIELDS = {"item": WEAK, "itemCount": CLEAN, "addItem": WEAK}


def field(body: object, name: str) -> bytes:
    value = body.get(name) if isinstance(body, dict) else None
    if not isinstance(value, str) or not 0 < len(value) <= FIELD_MAX or not value.isprintable():
        raise Answer(400, {"error": f"a {name} of 1 to {FIELD_MAX} printable characters is needed"})
    return value.encode()


def signup(body: object) -> Answer:
    role = body.get("role") if isinstance(body, dict) else None
    if role not in ACCOUNT_ROLES:
        raise Answer(400, {"error": "the role is owner or other"})
    name, password = field(body, "name"), field(body, "password")
    # A role signed up again takes the new name and password, and every session of the old one ends: the seeder runs
    # once per lab.up(api=True, accounts=True), and the lab stays up between tests and runs.
    with ACCOUNTS.lock:
        for token in [t for t, held in ACCOUNTS.tokens.items() if held == role]:
            del ACCOUNTS.tokens[token]
        ACCOUNTS.users[role] = (name, password)
    return Answer(201, {"data": {"role": role}})


def login(body: object) -> Answer:
    name, password = field(body, "name"), field(body, "password")
    with ACCOUNTS.lock:
        for role, (known, secret) in ACCOUNTS.users.items():
            if hmac.compare_digest(known, name) & hmac.compare_digest(secret, password):
                token = secrets.token_hex(32)
                ACCOUNTS.tokens[token] = role
                return Answer(200, {"token": token})
    raise Answer(401, {"error": "the name or the password is wrong"})


def role_of(authorization: str | None) -> str | None:
    given = BEARER.fullmatch(authorization or "")
    with ACCOUNTS.lock:
        return ACCOUNTS.tokens.get(given.group(1)) if given else None


def account_answer(method: str, path: str, body: object, authorization: str | None) -> Answer | None:
    """The answer to an account or object request, or None when the request is none of them."""
    if (method, path) == ("POST", SIGNUP_PATH):
        return signup(body)
    if (method, path) == ("POST", LOGIN_PATH):
        return login(body)
    role = role_of(authorization)
    if method in ("GET", "HEAD") and path == SESSION_PATH:
        return Answer(200, {"role": role}) if role else Answer(401, {"error": "sign in first"})
    if method not in ("GET", "HEAD") or path not in OBJECTS:
        return None
    access, owner, marker = OBJECTS[path]
    if access != PUBLIC and role is None:
        return Answer(401, {"error": "sign in first"})
    if access == CHECKED and role != owner:
        return Answer(403, {"error": "this object is not yours"})
    return Answer(200, {"path": path, "owner": owner, "text": marker})


def answer(method: str, target: str, body: bytes | None, authorization: str | None = None) -> Answer:
    """The answer to one request, as an Answer, never raised past here."""
    try:
        url = urllib.parse.urlsplit(target)
        parsed: object = None
        if body:
            try:
                parsed = json.loads(body)
            except ValueError:
                raise Answer(400, {"error": "the body is not JSON"}) from None
        if (method, url.path) == ("POST", "/graphql"):
            return Answer(200, graphql(parsed))
        account = account_answer(method, url.path, parsed, authorization)
        if account is not None:
            return account
        route = ROUTES.get((method, url.path))
        if route is None:
            raise Answer(404, {"error": "not found"})
        query = dict(urllib.parse.parse_qsl(url.query, keep_blank_values=True))
        return Answer(200, route[1](query, parsed))
    except Answer as done:
        return done


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "apishop"
    sys_version = ""

    def _serve(self) -> None:
        length = self.headers.get("Content-Length")
        body = b""
        if length is not None:
            if not length.isdigit() or int(length) > BODY_CAP:
                self._send(Answer(413, {"error": "the body is too large"}))
                return
            body = self.rfile.read(int(length))
        elif self.headers.get("Transfer-Encoding") is not None:
            self._send(Answer(411, {"error": "a Content-Length is needed"}))
            return
        self._send(answer(self.command, self.path, body, self.headers.get("Authorization")))

    def _send(self, done: Answer) -> None:
        data = json.dumps(done.body).encode()
        self.send_response(done.status)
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
        # Nothing is logged: a request line may hold an attack value, and no test reads this server's log.
        return


def main() -> None:
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print("apishop listening", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 1:
        print("usage: server.py (it takes no argument)", file=sys.stderr)
        sys.exit(2)
    main()
