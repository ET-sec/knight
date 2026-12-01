"""A target that notes the time of every request, for Knight's ZAP active scan, run inside the built zap-active image.

tests/test_zap.py starts the image with no network and this script as the
entrypoint, with two arguments: the host active.py is given (a name or an
IPv6 literal) and the address that host stands for (127.0.0.1 or ::1). The
script serves port 8000 on that loopback address, a home page whose links
carry GET query parameters for the SQL injection rule to work on, and every
other path as a short page. It runs active.py against the host, with the
scope's rate at RATE requests a second, and prints one JSON line: the
wrapper's exit code, the summary active.py wrote, the address family of the
target's server socket, and for every request the target saw its clock
time counted from the first, its method, its path and the address it came
from.
"""

import importlib.util
import io
import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

RATE = 2
PORT = 8000
HOME = b"""<html><body>
<a href="/item?id=1">item</a>
<a href="/search?q=apple">search</a>
<a href="/list?page=1&amp;sort=name">list</a>
</body></html>"""
SEEN: list[tuple[float, str, str, str]] = []
LOCK = threading.Lock()


class Target(BaseHTTPRequestHandler):
    def answer(self) -> None:
        with LOCK:
            SEEN.append((time.monotonic(), self.command, self.path.split("?", 1)[0][:200], str(self.client_address[0])))
        body = HOME if self.path == "/" else b"<html><body>ok</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = answer

    def log_message(self, format: str, *args: object) -> None:
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True


def main(host: str, address: str) -> None:
    Server.address_family = socket.AF_INET6 if ":" in address else socket.AF_INET
    server = Server((address, PORT), Target)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    spec = importlib.util.spec_from_file_location("active", "/opt/knight/active.py")
    assert spec is not None and spec.loader is not None
    active = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(active)
    real_stdout, real_stderr = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = io.TextIOWrapper(io.BytesIO()), io.StringIO()
    try:
        rc = active.main(["--address", address, "--host", host, "--port", str(PORT), "--scheme", "http", "--spider-minutes", "1",
                          "--max-depth", "3", "--rate", str(RATE), "--scan-minutes", "1", "--policy", "lab-1"])
    finally:
        err = sys.stderr.getvalue()
        sys.stdout, sys.stderr = real_stdout, real_stderr
    server.shutdown()
    real_stderr.write(err[-4000:])
    summary = None
    for line in err.splitlines():
        if line.startswith("{"):
            summary = json.loads(line)
    with LOCK:
        start = SEEN[0][0] if SEEN else 0.0
        sends = [[round(t - start, 4), method, path, peer] for t, method, path, peer in SEEN]
    family = socket.AddressFamily(server.socket.family).name
    print(json.dumps({"rc": rc, "rate": RATE, "summary": summary, "family": family, "sends": sends}))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
