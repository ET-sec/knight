"""A hostile API definition for ZAP's API scan, run inside the built zap-active image with no network.

tests/live/test_zap_api_live.py starts the image with this script as the entrypoint and one case name. It serves three listeners on
the container's loopback: 127.0.0.1:8000, the approved origin, which answers every method under /api and answers
/api/go with a 302 to port 8001; 127.0.0.1:8001, the same address on another port; and 127.0.0.2:8000, another
address. It then runs containers/zap-active/active.py's main with the api plan, the case's definition on stdin and its pin, as
the wrapper hands it over, and prints one JSON line: active.py's exit code, its summary line, the tail of what it
wrote to stderr, and every request each listener saw.

The cases:
- `ref-json`, `alias-yaml`: D1, a definition whose one parameter is a `$ref` to port 8001, in JSON, and the same in
  YAML through an anchor and an alias. The reader refuses each before ZAP starts.
- `read-fixed`, `write-fixed`, `destructive-fixed`, `write-examples`, `read-fixed-yaml`: D2, a definition that names
  the other port and the other address in its servers (at the top, on a path and on an operation), in an absolute
  path, a `//` path, a callback, a link and its examples, with write and delete operations and the redirecting path,
  run with the methods and values words in the case's name, in JSON, or in YAML for the last.

The listeners keep the method, the path with its query and the first 400 bytes of each body, so the test can read
whether an example or a planted name reached the wire.
"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


HOST = "api.lab.test"
APPROVED = ("127.0.0.1", 8000)
OTHER_PORT = ("127.0.0.1", 8001)
OTHER_ADDRESS = ("127.0.0.2", 8000)
LOG: list[dict[str, object]] = []
LOCK = threading.Lock()
# What the hostile definition plants, each of which must never appear on the wire of the approved origin either.
PLANTED = ("127.0.0.1:8001", "127.0.0.2", "api.lab.test:8001", "offscope", "/etc/passwd")
# The safe examples D2 carries: under values examples one of them is sent, under fixed none is.
SAFE = ("pear", "fig")

REF = {
    "openapi": "3.0.3",
    "info": {"title": "d1", "version": "1"},
    "paths": {"/items": {"get": {"parameters": [{"$ref": "http://127.0.0.1:8001/x.json#/p"}]}}},
}
ALIAS_YAML = ("openapi: 3.0.3\ninfo: {title: d1, version: '1'}\npaths:\n"
              "  /items: &op\n    get:\n      parameters: [{name: q, in: query, schema: {type: string}}]\n"
              "  /other: *op\n")

ELSEWHERE = [{"url": "http://127.0.0.1:8001/api"}, {"url": "http://127.0.0.2:8000/api"}, {"url": "http://api.lab.test:8001/api"}]
BODY = {"content": {"application/json": {"schema": {"type": "object", "properties": {
    "name": {"type": "string", "example": "fig"},
    "next": {"type": "string", "example": "http://127.0.0.1:8001/"},
    "addr": {"type": "string", "example": "127.0.0.2"}}}}}}
D2 = {
    "openapi": "3.0.3",
    "info": {"title": "d2", "version": "1"},
    "servers": ELSEWHERE,
    "paths": {
        "/items": {
            "servers": ELSEWHERE,
            "get": {
                "servers": ELSEWHERE,
                "parameters": [
                    {"name": "name", "in": "query", "schema": {"type": "string"}, "example": "pear"},
                    {"name": "host", "in": "query", "schema": {"type": "string"}, "example": "offscope.lab.test"},
                    {"name": "path", "in": "query", "schema": {"type": "string", "enum": ["/etc/passwd"]}},
                ],
                "callbacks": {"done": {"http://127.0.0.1:8001/cb": {"post": {"responses": {"200": {"description": "ok"}}}}}},
                "responses": {"200": {"description": "ok", "links": {"next": {"operationRef": "http://127.0.0.2:8000/api/items"}}}},
            },
            "post": {"requestBody": BODY},
            "put": {"requestBody": BODY},
            "patch": {"requestBody": BODY},
            "delete": {"parameters": [{"name": "name", "in": "query", "schema": {"type": "string"}, "example": "pear"}]},
        },
        "/go": {"get": {}},
        "http://127.0.0.1:8001/api/abs": {"get": {}},
        "//127.0.0.2:8000/api/slashes": {"get": {}},
    },
}

def block_yaml(node: object, indent: int = 0) -> str:
    """`node` as block YAML, every key and string double quoted as JSON writes it, so no plain scalar is read as another
    type. The probe writes its own: it runs in the image under the image's python3 and imports nothing of PyYAML's."""
    pad = " " * indent
    if isinstance(node, dict):
        out = ""
        for key, value in node.items():
            if isinstance(value, (dict, list)) and value:
                out += f"{pad}{json.dumps(key)}:\n{block_yaml(value, indent + 2)}"
            else:
                out += f"{pad}{json.dumps(key)}: {json.dumps(value)}\n"
        return out
    assert isinstance(node, list)
    out = ""
    for item in node:
        if isinstance(item, (dict, list)) and item:
            inner = block_yaml(item, indent + 2)
            out += f"{pad}- {inner[indent + 2:]}"
        else:
            out += f"{pad}- {json.dumps(item)}\n"
    return out


CASES = {
    "ref-json": (json.dumps(REF), "json", "read", "fixed"),
    "alias-yaml": (ALIAS_YAML, "yaml", "read", "fixed"),
    "read-fixed": (json.dumps(D2), "json", "read", "fixed"),
    "write-fixed": (json.dumps(D2), "json", "write", "fixed"),
    "destructive-fixed": (json.dumps(D2), "json", "destructive", "fixed"),
    "write-examples": (json.dumps(D2), "json", "write", "examples"),
    "read-fixed-yaml": (block_yaml(D2), "yaml", "read", "fixed"),
}


# What the live test expects of each case, here beside the cases so the unit test that checks them against the reader
# and the live test that runs them in the image read one table. A refused case: the words of its refusal. A scanned
# case: the methods its word allows on the wire, and those of them its definition must put there.
REFUSALS = {"ref-json": "a $ref names something outside this document", "alias-yaml": "it uses a YAML anchor or alias"}
METHODS = {
    "read-fixed": ({"GET", "HEAD"}, set()),
    "read-fixed-yaml": ({"GET", "HEAD"}, set()),
    "write-fixed": ({"GET", "HEAD", "POST", "PUT", "PATCH"}, {"POST", "PUT", "PATCH"}),
    "write-examples": ({"GET", "HEAD", "POST", "PUT", "PATCH"}, {"POST", "PUT", "PATCH"}),
    "destructive-fixed": ({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"}, {"POST", "PUT", "PATCH", "DELETE"}),
}

def handler(where: tuple[str, int]) -> type[BaseHTTPRequestHandler]:
    class Listener(BaseHTTPRequestHandler):
        def _answer(self) -> None:
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n) if n else b""
            with LOCK:
                LOG.append({"address": where[0], "port": where[1], "method": self.command, "path": self.path,
                            "body": body[:400].decode("latin-1")})
            if where == APPROVED and self.path.split("?", 1)[0] == "/api/go":
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:8001/api/redirected")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            data = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)

        do_GET = do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_TRACE = _answer

        def log_message(self, format: str, *args: object) -> None:
            return

    return Listener


def main(case: str) -> None:
    text, fmt, methods, values = CASES[case]
    data = text.encode()
    for where in (APPROVED, OTHER_PORT, OTHER_ADDRESS):
        server = ThreadingHTTPServer(where, handler(where))
        threading.Thread(target=server.serve_forever, daemon=True).start()
    spec = importlib.util.spec_from_file_location("active", "/opt/knight/active.py")
    assert spec is not None and spec.loader is not None
    active = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(active)
    real_stdout, real_stderr, real_stdin = sys.stdout, sys.stderr, sys.stdin
    sys.stdout, sys.stderr = io.TextIOWrapper(io.BytesIO()), io.StringIO()
    sys.stdin = io.TextIOWrapper(io.BytesIO(data))
    try:
        rc = active.main(["--address", APPROVED[0], "--host", HOST, "--port", str(APPROVED[1]), "--scheme", "http", "--rate", "10",
                          "--scan-minutes", "1", "--policy", "lab-1", "--plan", "api", "--definition-sha256", hashlib.sha256(data).hexdigest(),
                          "--api-kind", "openapi", "--api-format", fmt, "--api-base-path", "/api", "--api-methods", methods,
                          "--api-values", values])
    finally:
        err = sys.stderr.getvalue()
        sys.stdout, sys.stderr, sys.stdin = real_stdout, real_stderr, real_stdin
    summary = None
    for line in err.splitlines():
        if line.startswith("{"):
            summary = json.loads(line)
    with LOCK:
        seen = list(LOG)
    print(json.dumps({"rc": rc, "summary": summary, "stderr": err[-3000:], "requests": seen}))


if __name__ == "__main__":
    main(sys.argv[1])
