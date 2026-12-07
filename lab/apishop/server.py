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

Every request opens a new SQLite database in memory, seeded with the same rows, so a write or a delete changes nothing
the next request sees and the lab needs no reset. A body is read only with a Content-Length of at most BODY_CAP bytes.
It opens no connection, keeps nothing on disk, has no admin path and takes no argument. Standard library only.
"""

from __future__ import annotations

import http.server
import json
import re
import sqlite3
import sys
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


def database() -> sqlite3.Connection:
    db = sqlite3.connect(":memory:")
    db.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, kind TEXT)")
    db.execute("CREATE TABLE carts (id INTEGER PRIMARY KEY)")
    db.executemany("INSERT INTO items (name, kind) VALUES (?, ?)", ROWS)
    db.executemany("INSERT INTO carts (id) VALUES (?)", [(c,) for c in CARTS])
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


ROUTES = {
    ("GET", "/api/items"): (WEAK, items_by_name),
    ("GET", "/api/items/count"): (CLEAN, item_count),
    ("POST", "/api/items"): (WEAK, add_item),
    ("PATCH", "/api/items/count"): (CLEAN, set_count),
    ("DELETE", "/api/items"): (WEAK, delete_items),
    ("DELETE", "/api/carts"): (CLEAN, delete_cart),
    ("GET", "/api/go"): (CLEAN, go),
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


def answer(method: str, target: str, body: bytes | None) -> Answer:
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
        self._send(answer(self.command, self.path, body))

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
