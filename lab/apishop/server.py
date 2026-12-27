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
  API scan reports each, and the race profile takes that finding (tests/test_m3b_state_change.py). A use is taken only for a
  code sent as its own text, so no injected condition takes one. The rows that judge a burst are the race part of
  catalog/verification.yaml. Each action also keeps its own count of the uses it took, which `GET /api/coupons/uses`
  and `GET /api/gift-cards/uses` answer as `{"uses": n}` (USES_PATHS): the read each race row names, which the race
  tool sends one second before a burst and one second after it, so a verdict rests on the action's record as well as
  on the replies. These two take no input and are in no definition.

Two test accounts and three objects serve the two-account replay (lab/answers/access.yaml), apart from the
scan's routes and in no definition. The seeder (lab/accounts/seeder.py, `apishop`) signs up the two roles of
ACCOUNT_ROLES, once per seeding (a role signed up again replaces its account and ends its sessions), through
`POST /api/users` with a JSON name, password and role; `POST /api/login` with the name
and password answers a fresh bearer token, 64 hexadecimal characters; `GET /api/session` with `Authorization: Bearer
<token>` names the token's role, and answers 401 without a token this server gave. OBJECTS holds three objects, each
with a fixed marker in its body: the note the owner role owns answers any signed-in role (the planted broken object
level authorization), the order the owner role owns answers its owner alone and 403 to the other role, and the news
nobody owns answers anyone, with no session too. The accounts and tokens live in this process's memory alone, under a
lock, and go when it ends; a password is compared in constant time and never printed or logged. An object's owner may
set one member of it with a PATCH of one JSON member (SEEDS, the seeded read), which every read
the object's guard lets through then serves; the object nobody owns takes no write.

A cookie session and two WebSocket endpoints behind it serve the upgrade mode of the sign-in tool
(lab/answers/websocket.yaml), apart from the scan's routes and in no definition like the accounts. `POST
/api/login/cookie` takes the same name and password as the bearer sign-in and answers `{"signed_in": true}` with one
Set-Cookie of COOKIE_NAME, a fresh 64 hexadecimal value, `Path=/; SameSite=None; HttpOnly` and no Secure, as the lab
is http; `GET /api/session/cookie` names the role of that cookie, read from the Cookie header alone. Cookie sessions
are kept apart from bearer tokens, so neither stands for the other, and a role signed up again ends both. Each socket
path takes a version 13 opening handshake (RFC 6455) of GET in HTTP/1.1 with the session cookie: `/ws/open` from any
Origin, and `/ws/checked` from ORIGIN alone, the lab's own, answering any other Origin, none or two with 403. A socket
path reads no body and keeps no body gate: its order (handshake()) starts at the head. A method the server has no
handler for (`OPTIONS`, `TRACE`, `CONNECT` or any other) gets http.server's own 501 before that order begins. A
handshake it takes is answered 101 with the key's accept value and the connection is closed at once: no frame is read
or written and nothing is kept. Every refusal is a fixed body that names nothing from the request.

A checkout of three pages serves the signed-in workflow map (lab/answers/workflow.yaml), apart from the
scan's routes and in no definition. `POST /shop/login` takes the same name and password as the other sign-ins and
answers `{"signed_in": true}` with one Set-Cookie of CHECKOUT_COOKIE, a fresh 64 hexadecimal value,
CHECKOUT_ATTRIBUTES: `Path=/shop; SameSite=Lax; HttpOnly`, since a browser neither sets nor sends a SameSite=None
cookie over http and the lab is http; `GET /shop/session` names its role. Checkout sessions are kept apart from the
bearer tokens and the upgrade cookie, and a role signed up again ends them too. Each flow of CHECKOUT_FLOWS has three
HTML pages, `/shop/<flow>/cart`, `/pay` and `/confirm`, each a GET that shows one form and a POST of that form, which
holds no field: the cart's adds one item and answers 303 to the pay page; the pay's marks the cart paid, or 409 for an
empty cart, and answers 303 to the confirm page; the confirm's places the order and empties the cart. Each session has
its own cart, so a fresh sign-in starts an empty one. The weak flow's confirm places any cart that holds an item, paid
or not, and answers 200 with CONFIRMED_MARKER: the pay step can be skipped. The held flow's confirm places a paid cart
alone, and answers an unpaid one 200 with a page that says payment is required and holds no marker, the page a workflow
judge must not take for a placed order. An empty cart's confirm is 409 in both. The script flow is
the held one but for its confirm page, whose one script sends the POST and writes the answer into the page: JSON, 200
with the marker for a paid cart, 402 for an unpaid one and 409 for an empty one. That page's own status stays 200 and it
holds no marker before the order, so the refusal is in the order's own answer and nowhere in the page's status. The kept
flow is the held one but for its payment, which it keeps on the account: a role that paid once has paid in every later
session, until it is signed up again. It checks the payment and is sound, and a flow run in full and then without its pay
step reads in it as in the weak one, which is what it is here to show. Every page is
fixed HTML, with no script but that one, that names nothing from the request, 401 with no checkout session.

Three pages serve the parameter finder (lab/answers/params.yaml), apart from the scan's routes
and in no definition, each a GET of a small JSON document that echoes nothing from the request. PARAM_HIDDEN_PATH
answers its page with one more member, PARAM_MARKER, when the query holds HIDDEN_PARAM, whatever its value: the one
undocumented parameter a finder must report. PARAM_CLEAN_PATH answers alike whatever the query holds: a finder must
report nothing there. PARAM_DRIFT_PATH answers a count that grows by one on every request, so its reply changes by
itself and a finder must say it was not tested. Any other method on them is 405.

Every request opens a new SQLite database in memory, seeded with the same rows, so a write or a delete changes nothing
the next request sees. Three things are kept between requests, in memory: which codes are used, each single-use
action's count of the uses it took, and each member an owner wrote into its object. A code stays used, a count stays
and a member stays written until the container starts again, which is the fixture's only reset. A body is read only
with a Content-Length of at most BODY_CAP bytes. It opens no connection, keeps nothing on disk, has no admin path and
takes no argument. Standard library only.
"""

from __future__ import annotations

import base64
import hashlib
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
from email.message import Message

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
# The cookie session and the two WebSocket endpoints of the upgrade mode (lab/answers/websocket.yaml).
COOKIE_LOGIN_PATH = "/api/login/cookie"
COOKIE_SESSION_PATH = "/api/session/cookie"
COOKIE_NAME = "shop_session"
COOKIE_ATTRIBUTES = "Path=/; SameSite=None; HttpOnly"
# Each pair of a Cookie header that names COOKIE_NAME, at the start or after ";" and spaces, with its value up to the
# next ";"; a session is the one such pair whose value is exactly 64 lowercase hexadecimal characters.
COOKIE_PAIR = re.compile(r"(?:^|;) *" + COOKIE_NAME + r"=([^;]*)")
SESSION_VALUE = re.compile(r"[0-9a-f]{64}")
# The checkout of the signed-in workflow map (lab/answers/workflow.yaml): its sign-in, session path and
# cookie, each flow with whether its confirm checks the payment, and the marker an order's confirmation holds.
CHECKOUT_LOGIN_PATH = "/shop/login"
CHECKOUT_SESSION_PATH = "/shop/session"
CHECKOUT_COOKIE = "shop_checkout"
CHECKOUT_ATTRIBUTES = "Path=/shop; SameSite=Lax; HttpOnly"
CHECKOUT_PAIR = re.compile(r"(?:^|;) *" + CHECKOUT_COOKIE + r"=([^;]*)")
CHECKOUT_FLOWS = {"weak": False, "held": True, "script": True, "kept": True}
# The flows whose payment is kept on the account and not on the session's cart: a role that paid once has paid.
CHECKOUT_KEPT = frozenset({"kept"})
# The flows whose confirm page sends its order by script and loads no page for the answer.
CHECKOUT_SCRIPTED = frozenset({"script"})
CHECKOUT_PAGE = re.compile(r"/shop/([a-z]+)/(cart|pay|confirm)")
CONFIRMED_MARKER = "knight-lab-order-confirmed"
# Each page: its heading, its button, and the page its POST answers 303 to (None: the confirm answers itself).
CHECKOUT_STEPS = {"cart": ("Your cart", "Add to cart", "pay"), "pay": ("Payment", "Pay", "confirm"), "confirm": ("Confirm", "Confirm order", None)}
SOCKET_OPEN = "/ws/open"
SOCKET_CHECKED = "/ws/checked"
# Each socket path: whether it takes ORIGIN alone.
SOCKETS = {SOCKET_OPEN: False, SOCKET_CHECKED: True}
ORIGIN = f"http://{HOST}:{PORT}"
ACCEPT_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"  # RFC 6455 section 1.3
WEAK_ACCESS = "weak"
CHECKED = "checked"
PUBLIC = "public"
# Each object: its path to (how it is guarded, the role that owns it or None, the marker in its body).
OBJECTS: dict[str, tuple[str, str | None, str]] = {
    "/api/notes/1": (WEAK_ACCESS, "owner", "knight-lab-note-of-owner"),
    "/api/orders/1": (CHECKED, "owner", "knight-lab-order-of-owner"),
    "/api/news/1": (PUBLIC, None, "knight-lab-public-news"),
}
# The seeded two-account read (the sign-in tool's seed profile): an object's owner may set one
# member of it with a PATCH of a JSON object of exactly that member, a name of the seed profile's pattern that is none of
# the object's fixed fields and a printable value of at most FIELD_MAX characters. The server keeps it in memory, under
# ACCOUNTS's lock, until the container starts again, and every read the object's guard lets through serves it beside the
# fixed fields. No fixed field can be written, so a write never changes who owns the object; the object nobody owns
# takes no write.
SEED_MEMBER = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
FIXED_MEMBERS = ("path", "owner", "text")
SEEDS: dict[str, dict[str, str]] = {}


class Accounts:
    """The roles signed up, the bearer tokens and the cookie sessions given, each to its role, in memory alone."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.users: dict[str, tuple[bytes, bytes]] = {}
        self.tokens: dict[str, str] = {}
        self.cookies: dict[str, str] = {}
        self.checkouts: dict[str, str] = {}
        # Each checkout session's cart: [the items it holds, whether it is paid].
        self.carts: dict[str, list[int | bool]] = {}
        # Each flow of CHECKOUT_KEPT a role has paid in, as (role, flow).
        self.paid: set[tuple[str, str]] = set()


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
# Each single-use action's own record of the uses it took: one count per action,
# which a GET of the action's uses path answers as {"uses": n}. It is the read the action's race row names
# (catalog/verification.yaml), which the race tool sends one second before a burst and one second after its last
# reply. USES_LOCK is held for the add alone, never across the wait, so the weak action's race stays a race.
USES_PATHS = {"/api/coupons/uses": "coupon", "/api/gift-cards/uses": "gift_card"}
USES = dict.fromkeys(USES_PATHS.values(), 0)
USES_LOCK = threading.Lock()
# The parameter finder's pages (lab/answers/params.yaml): the page whose reply HIDDEN_PARAM changes, its clean twin, and
# the page that changes by itself, with its count under its own lock.
PARAM_HIDDEN_PATH = "/params/hidden"
PARAM_CLEAN_PATH = "/params/clean"
PARAM_DRIFT_PATH = "/params/drift"
PARAM_PATHS = (PARAM_HIDDEN_PATH, PARAM_CLEAN_PATH, PARAM_DRIFT_PATH)
HIDDEN_PARAM = "debug"
PARAM_MARKER = "knight-lab-debug-on"
DRIFT = {"count": 0}
DRIFT_LOCK = threading.Lock()


def database() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, kind TEXT)")
    db.execute("CREATE TABLE carts (id INTEGER PRIMARY KEY)")
    db.execute("CREATE TABLE codes (code TEXT PRIMARY KEY, kind TEXT)")
    db.executemany("INSERT INTO items (name, kind) VALUES (?, ?)", ROWS)
    db.executemany("INSERT INTO carts (id) VALUES (?)", [(c,) for c in CARTS])
    db.executemany("INSERT INTO codes (code, kind) VALUES (?, ?)", [(c, "coupon") for c in COUPONS] + [(c, "gift_card") for c in GIFT_CARDS])
    return db


class Page(str):
    """An HTML page body, sent as text/html; any other Answer body is sent as JSON."""


def page(heading: str, text: str, form: tuple[str, str] | None = None) -> Page:
    """A fixed page: a heading, a line of text, and at most one form of no field with one submit button."""
    body = f"<!doctype html><html><head><title>{heading}</title></head><body><h1>{heading}</h1><p>{text}</p>"
    if form is not None:
        body += f'<form method="post" action="{form[0]}"><button type="submit">{form[1]}</button></form>'
    return Page(body + "</body></html>")


def scripted(heading: str, text: str, action: str, button: str) -> Page:
    """A fixed page as `page` writes one, whose one button sends its POST by script: a taken order's words go into the
    page, a refused one's do not."""
    return Page(page(heading, text).removesuffix("</body></html>") + (
        f'<button type="button" data-post="{action}">{button}</button><p id="said"></p><script>'
        'document.querySelector("button").addEventListener("click", async (event) => {'
        ' const reply = await fetch(event.target.dataset.post, {method: "POST"});'
        ' const answer = await reply.json();'
        ' document.getElementById("said").textContent = reply.ok ? answer.said : "The order was not placed.";'
        ' });</script></body></html>'))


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


def use(code: str, kind: str) -> None:
    """Take the code's one use: read its state, wait, then mark it used and count the use under its action (USES).
    With nothing held across the wait, every caller that reads before the first mark takes a use, and each is
    counted."""
    if code in USED:
        raise Answer(409, {"error": "the code is used"})
    time.sleep(WINDOW)
    USED.add(code)
    with USES_LOCK:
        USES[kind] += 1


def redeem_coupon(query: dict[str, str], body: object) -> object:
    code = made("coupon", COUPONS, body)
    if code is None:
        return {"redeemed": False}
    use(code, "coupon")
    return {"redeemed": True}


def redeem_gift_card(query: dict[str, str], body: object) -> object:
    code = made("gift_card", GIFT_CARDS, body)
    if code is None:
        return {"redeemed": False}
    with ONE_AT_A_TIME:
        use(code, "gift_card")
    return {"redeemed": True}


def uses_answer(method: str, path: str) -> Answer | None:
    """The answer to a read of a single-use action's count (USES_PATHS), or None when the request is not one. It
    takes no input and is in no definition, so a scan never sends it."""
    if method not in ("GET", "HEAD") or path not in USES_PATHS:
        return None
    with USES_LOCK:
        return Answer(200, {"uses": USES[USES_PATHS[path]]})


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


def params_answer(method: str, path: str, query: str) -> Answer | None:
    """The answer to a request for one of the parameter finder's pages (PARAM_PATHS), or None when it is not one. None
    of them echoes anything from the request."""
    if path not in PARAM_PATHS:
        return None
    if method not in ("GET", "HEAD"):
        return Answer(405, {"error": "GET only"})
    if path == PARAM_DRIFT_PATH:
        with DRIFT_LOCK:
            DRIFT["count"] += 1
            return Answer(200, {"page": "drift", "count": DRIFT["count"]})
    page: dict[str, object] = {"page": path.rsplit("/", 1)[1], "items": ["one", "two", "three"]}
    names = {name for name, _ in urllib.parse.parse_qsl(query, keep_blank_values=True)}
    if path == PARAM_HIDDEN_PATH and HIDDEN_PARAM in names:
        page["debug"] = PARAM_MARKER
    return Answer(200, page)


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
        for given in (ACCOUNTS.tokens, ACCOUNTS.cookies, ACCOUNTS.checkouts):
            for token in [t for t, held in given.items() if held == role]:
                del given[token]
                ACCOUNTS.carts.pop(token, None)
        ACCOUNTS.paid -= {(role, flow) for flow in CHECKOUT_KEPT}
        ACCOUNTS.users[role] = (name, password)
    return Answer(201, {"data": {"role": role}})


def login(body: object, given: dict[str, str]) -> str:
    """A fresh session for the role whose name and password `body` holds, put in `given`, the bearer tokens or the
    cookie sessions. Raises 401 when no account matches."""
    name, password = field(body, "name"), field(body, "password")
    with ACCOUNTS.lock:
        for role, (known, secret) in ACCOUNTS.users.items():
            if hmac.compare_digest(known, name) & hmac.compare_digest(secret, password):
                token = secrets.token_hex(32)
                given[token] = role
                return token
    raise Answer(401, {"error": "the name or the password is wrong"})


def role_of(authorization: str | None) -> str | None:
    given = BEARER.fullmatch(authorization or "")
    with ACCOUNTS.lock:
        return ACCOUNTS.tokens.get(given.group(1)) if given else None


def cookie_role(cookie: str | None) -> str | None:
    """The role of the cookie session one Cookie header carries, or None: two values of the name, or a value of any
    other shape, is no session."""
    values = COOKIE_PAIR.findall(cookie or "")
    if len(values) != 1 or SESSION_VALUE.fullmatch(values[0]) is None:
        return None
    with ACCOUNTS.lock:
        return ACCOUNTS.cookies.get(values[0])


def checkout_session(cookie: str | None) -> str | None:
    """The checkout session one Cookie header carries, or None, read as cookie_role reads the upgrade cookie."""
    values = CHECKOUT_PAIR.findall(cookie or "")
    if len(values) != 1 or SESSION_VALUE.fullmatch(values[0]) is None:
        return None
    with ACCOUNTS.lock:
        return values[0] if values[0] in ACCOUNTS.checkouts else None


def checkout_answer(method: str, path: str, cookie: str | None) -> Answer | None:
    """The answer to a checkout page request, or None when the path is no checkout page. The body is never read: each
    form holds no field."""
    found = CHECKOUT_PAGE.fullmatch(path)
    if found is None or found.group(1) not in CHECKOUT_FLOWS:
        return None
    flow, step = found.groups()
    if method not in ("GET", "POST"):
        return Answer(405, page("Not allowed", "This page takes GET and POST."), {"Allow": "GET, POST"})
    session = checkout_session(cookie)
    if session is None:
        return Answer(401, page("Sign in", "Sign in to the shop first."))
    heading, button, then = CHECKOUT_STEPS[step]
    here = f"/shop/{flow}/{step}"
    by_script = flow in CHECKOUT_SCRIPTED and step == "confirm"
    with ACCOUNTS.lock:
        cart = ACCOUNTS.carts.setdefault(session, [0, False])
        account = (ACCOUNTS.checkouts.get(session, ""), flow)
        if method == "GET" and by_script:
            return Answer(200, scripted(heading, f"Your cart holds {int(cart[0])} items.", here, button))
        if method == "GET":
            return Answer(200, page(heading, f"Your cart holds {int(cart[0])} items.", (here, button)))
        if step == "cart":
            cart[0] = int(cart[0]) + 1
        elif by_script and not (cart[0] and cart[1]):
            return Answer(402, {"error": "payment required"}) if cart[0] else Answer(409, {"error": "your cart is empty"})
        elif not cart[0]:
            return Answer(409, page("Your cart is empty", "There is nothing to pay for or to confirm."))
        elif step == "pay":
            cart[1] = True
            if flow in CHECKOUT_KEPT:
                ACCOUNTS.paid.add(account)
        elif CHECKOUT_FLOWS[flow] and not cart[1] and account not in ACCOUNTS.paid:
            return Answer(200, page("Payment required", "Pay for your cart before you confirm the order."))
        else:
            cart[0], cart[1] = 0, False
            if by_script:
                return Answer(200, {"said": f"Thank you. Your order is confirmed: {CONFIRMED_MARKER}."})
            return Answer(200, page("Order placed", f"Thank you. Your order is confirmed: {CONFIRMED_MARKER}."))
    return Answer(303, page(heading, "See the next page."), {"Location": f"/shop/{flow}/{then}"})


def account_answer(method: str, path: str, body: object, authorization: str | None,
                   cookie: str | None = None) -> Answer | None:
    """The answer to an account or object request, or None when the request is none of them."""
    if (method, path) == ("POST", SIGNUP_PATH):
        return signup(body)
    if (method, path) == ("POST", LOGIN_PATH):
        return Answer(200, {"token": login(body, ACCOUNTS.tokens)})
    if (method, path) == ("POST", COOKIE_LOGIN_PATH):
        token = login(body, ACCOUNTS.cookies)
        return Answer(200, {"signed_in": True}, {"Set-Cookie": f"{COOKIE_NAME}={token}; {COOKIE_ATTRIBUTES}"})
    if method in ("GET", "HEAD") and path == COOKIE_SESSION_PATH:
        held = cookie_role(cookie)
        return Answer(200, {"role": held}) if held else Answer(401, {"error": "sign in first"})
    if (method, path) == ("POST", CHECKOUT_LOGIN_PATH):
        token = login(body, ACCOUNTS.checkouts)
        return Answer(200, {"signed_in": True}, {"Set-Cookie": f"{CHECKOUT_COOKIE}={token}; {CHECKOUT_ATTRIBUTES}"})
    if method in ("GET", "HEAD") and path == CHECKOUT_SESSION_PATH:
        session = checkout_session(cookie)
        with ACCOUNTS.lock:
            held = ACCOUNTS.checkouts.get(session) if session else None
        return Answer(200, {"role": held}) if held else Answer(401, {"error": "sign in first"})
    role = role_of(authorization)
    if method in ("GET", "HEAD") and path == SESSION_PATH:
        return Answer(200, {"role": role}) if role else Answer(401, {"error": "sign in first"})
    if method == "PATCH" and path in OBJECTS:
        return seed_write(path, body, role)
    if method not in ("GET", "HEAD") or path not in OBJECTS:
        return None
    access, owner, marker = OBJECTS[path]
    if access != PUBLIC and role is None:
        return Answer(401, {"error": "sign in first"})
    if access == CHECKED and role != owner:
        return Answer(403, {"error": "this object is not yours"})
    with ACCOUNTS.lock:
        seeded = dict(SEEDS.get(path, {}))
    return Answer(200, {"path": path, "owner": owner, "text": marker, **seeded})


def seed_write(path: str, body: object, role: str | None) -> Answer:
    """An owner's write of one member of its object (SEEDS): 200 once kept, 401 with no session, 403 for anyone but
    the object's owner and for the object nobody owns, and 400 for a body that is not one plain member."""
    _, owner, _ = OBJECTS[path]
    if role is None:
        return Answer(401, {"error": "sign in first"})
    if owner is None or role != owner:
        return Answer(403, {"error": "this object is not yours to write"})
    member = next(iter(body.items())) if isinstance(body, dict) and len(body) == 1 else None
    if member is None or not SEED_MEMBER.fullmatch(member[0]) or member[0] in FIXED_MEMBERS or not isinstance(member[1], str) \
            or not 0 < len(member[1]) <= FIELD_MAX or not member[1].isprintable():
        return Answer(400, {"error": "one member of a plain name and a short printable value is needed"})
    with ACCOUNTS.lock:
        SEEDS.setdefault(path, {})[member[0]] = member[1]
    return Answer(200, {"path": path, "written": member[0]})


def handshake(method: str, path: str, headers: Message, version: tuple[int, int]) -> Answer | str:
    """The answer to a request for one of SOCKETS, sent in HTTP `version`: the accept value of a 101, or the refusal.
    In order: 405 for `HEAD`, `POST`, `PUT`, `PATCH` and `DELETE`; a request that is not an opening handshake is 400
    (HTTP older than 1.1, which RFC 6455 section 4.2.1 does not take and in which RFC 9110 section 7.8 has Upgrade
    ignored, Upgrade not websocket, no upgrade token in Connection, or not one Sec-WebSocket-Key that is the base64 of
    16 bytes); a version other than 13 is 426; no cookie session is 401; and on a path that checks the Origin, any
    Origin header other than exactly one of ORIGIN is 403. Each body is fixed. A method the server has no handler for
    gets http.server's own 501 before this order."""
    if method != "GET":
        return Answer(405, {"error": "a socket is asked for with GET"}, {"Allow": "GET"})
    upgrades = headers.get_all("Upgrade") or []
    tokens = [t.strip().lower() for line in headers.get_all("Connection") or [] for t in line.split(",")]
    keys = headers.get_all("Sec-WebSocket-Key") or []
    try:
        key = base64.b64decode(keys[0].strip(), validate=True) if len(keys) == 1 else b""
    except ValueError:
        key = b""
    if (version < (1, 1) or [u.strip().lower() for u in upgrades] != ["websocket"] or "upgrade" not in tokens
            or len(key) != 16):
        return Answer(400, {"error": "this is not a WebSocket opening handshake"})
    if [v.strip() for v in headers.get_all("Sec-WebSocket-Version") or []] != ["13"]:
        return Answer(426, {"error": "the WebSocket version taken is 13"}, {"Sec-WebSocket-Version": "13"})
    cookies = headers.get_all("Cookie") or []
    if len(cookies) != 1 or cookie_role(cookies[0]) is None:
        return Answer(401, {"error": "sign in first"})
    if SOCKETS[path] and (headers.get_all("Origin") or []) != [ORIGIN]:
        return Answer(403, {"error": "this origin may not open a socket"})
    return base64.b64encode(hashlib.sha1(keys[0].strip().encode() + ACCEPT_GUID, usedforsecurity=False).digest()).decode()


def answer(method: str, target: str, body: bytes | None, authorization: str | None = None,
           cookie: str | None = None) -> Answer:
    """The answer to one request, as an Answer, never raised past here."""
    try:
        url = urllib.parse.urlsplit(target)
        # A checkout page reads no body, so its form's url-encoded post is never parsed as JSON.
        shop = checkout_answer(method, url.path, cookie)
        if shop is not None:
            return shop
        parsed: object = None
        if body:
            try:
                parsed = json.loads(body)
            except ValueError:
                raise Answer(400, {"error": "the body is not JSON"}) from None
        if (method, url.path) == ("POST", "/graphql"):
            return Answer(200, graphql(parsed))
        counted = uses_answer(method, url.path)
        if counted is not None:
            return counted
        params = params_answer(method, url.path, url.query)
        if params is not None:
            return params
        account = account_answer(method, url.path, parsed, authorization, cookie)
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
        path = urllib.parse.urlsplit(self.path).path
        if path in SOCKETS:
            # A socket path reads no body, so no Content-Length or Transfer-Encoding moves its order or holds it
            # waiting. http.server has checked the version's form: two whole numbers.
            major, _, minor = self.request_version.removeprefix("HTTP/").partition(".")
            done = handshake(self.command, path, self.headers, (int(major), int(minor)))
            if isinstance(done, str):
                self._switch(done)
            else:
                self._send(done)
            return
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
        cookies = self.headers.get_all("Cookie") or []
        self._send(answer(self.command, self.path, body, self.headers.get("Authorization"),
                          cookies[0] if len(cookies) == 1 else None))

    def _switch(self, accept: str) -> None:
        """The 101 for a handshake handshake() took, the one answer in HTTP/1.1, then the connection's end: nothing
        is read or written after the head."""
        self.protocol_version = "HTTP/1.1"
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True

    def _send(self, done: Answer) -> None:
        html = isinstance(done.body, Page)
        data = done.body.encode() if isinstance(done.body, Page) else json.dumps(done.body).encode()
        self.send_response(done.status)
        self.send_header("Content-Type", "text/html; charset=utf-8" if html else "application/json")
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
