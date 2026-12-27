#!/usr/local/bin/python
"""The lab's bot check page, for the disguised crawl's live test (tests/live/test_stealth_live.py).

It listens on TCP port 8080 at botcheck.lab.test, inside the internal lab network, and judges each visitor twice, by
the signs lab/answers/botcheck.yaml names:

- On the server, by the request's own headers (SERVER_SIGNS): a user agent that is not a browser's, one that names
  HeadlessChrome, a client hint that names it, or no Accept-Language. A page asked for with any of them is answered 403
  with the title REFUSED.
- In the page, by a script (CLIENT_SIGNS): navigator.webdriver set, or a navigator.userAgent that names
  HeadlessChrome. The page is served with the title UNCHECKED; the script sets HUMAN or BOT, then reports what it saw
  with one GET of /verdict, so it passes the recording relay, which refuses any body, cookie or method but GET.

A client that runs no script never leaves UNCHECKED, so only a browser that passes both checks reads HUMAN. Each
request from another address prints one JSON line to stdout, before it is answered: the time, the path, the server
signs it showed, whether it carried a Cookie header (never the cookie), and the status it got, and for /verdict the
page and the client signs the script reported, so a test reads what each visitor showed with docker logs. Requests
from loopback are the compose healthcheck and print nothing.

Three more pages, for the crawl's live cases (CASES), each served as a page is, after the signs:
/many names MANY_IMAGES images on another origin, past the crawl's request cap; /cookie sets one cookie, so the next
request shows whether a cookie left; /hung waits HUNG_SECONDS before it answers, longer than one step of the crawl.
Two pages are LARGE bytes, past the recording relay's cap on one reply: /long says its length, /endless does not.

It is a lab stand-in with fixed rules, not a real bot detector: the key makes no claim about any real site's check.
Standard library only, no state on disk.
"""

from __future__ import annotations

import html
import ipaddress
import json
import sys
import time
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

PORT = 8080
# The pages the check serves; any other path is 404.
PAGES = ("/", "/login")
# The live cases' pages: past the cap, a cookie, a page that hangs.
CASES = {"cap": "/many", "cookie": "/cookie", "hung": "/hung", "long": "/long", "endless": "/endless"}
LARGE = 33 * 1024 * 1024  # sandbox/proxy/relay.py REPLY_MAX and 1 MiB more
FILLER = b"<!-- " + b"." * 65526 + b" -->\n"
MANY_IMAGES = 600
# The one origin the images name, which no lab host serves: the crawl fails each one, and each counts toward its cap.
ELSEWHERE = "http://elsewhere.lab.test"
COOKIE = "botcheck_seen=1; Path=/; SameSite=Lax"
HUNG_SECONDS = 45
TITLE = "botcheck: "
UNCHECKED, REFUSED, HUMAN, BOT = TITLE + "unchecked", TITLE + "refused", TITLE + "human", TITLE + "bot"
SERVER_SIGNS = ("not_a_browser", "headless_agent", "headless_hint", "no_language")
CLIENT_SIGNS = ("webdriver", "headless_agent")
# The longest query the verdict line keeps of each field, so a visitor cannot fill the log.
MAX_FIELD = 256

SCRIPT = """
(function () {
  var signs = [];
  if (navigator.webdriver === true) signs.push("webdriver");
  if (/HeadlessChrome/.test(navigator.userAgent)) signs.push("headless_agent");
  document.title = signs.length ? %(bot)s : %(human)s;
  var q = "page=" + encodeURIComponent(location.pathname) + "&signs=" + encodeURIComponent(signs.join(","));
  fetch("/verdict?" + q, {credentials: "omit"});
})();
"""


def server_signs(headers: Any) -> list[str]:
    """The server's signs a request's headers show, in SERVER_SIGNS order."""
    agent = headers.get("User-Agent") or ""
    hint = headers.get("Sec-CH-UA") or ""
    signs = []
    if not agent.startswith("Mozilla/5.0 "):
        signs.append("not_a_browser")
    if "HeadlessChrome" in agent:
        signs.append("headless_agent")
    if "HeadlessChrome" in hint:
        signs.append("headless_hint")
    if not (headers.get("Accept-Language") or "").strip():
        signs.append("no_language")
    return signs


def page(title: str, script: bool) -> bytes:
    """A page with `title`, and the check's script when `script`."""
    body = f"<p>{html.escape(title)}</p>"
    if script:
        body += "<script>" + SCRIPT % {"bot": json.dumps(BOT), "human": json.dumps(HUMAN)} + "</script>"
    return f"<!doctype html><html><head><meta charset=utf-8><title>{html.escape(title)}</title></head><body>{body}</body></html>".encode()


def case_page(path: str) -> bytes:
    """The page of one live case: the many images, or a plain page for the cookie and the hung page."""
    if path in (CASES["long"], CASES["endless"]):
        return page(HUMAN, False)  # its human title comes first, then the filler (Handler._serve)
    if path == CASES["cap"]:
        images = "".join(f'<img src="{ELSEWHERE}/i/{n}.png" alt="">' for n in range(MANY_IMAGES))
        return f"<!doctype html><html><head><title>{html.escape(UNCHECKED)}</title></head><body>{images}</body></html>".encode()
    return page(UNCHECKED, False)


def answer(method: str, target: str, headers: Any) -> tuple[int, bytes, dict[str, Any]]:
    """The status, the body and the log line's fields for one request."""
    parts = urlsplit(target)
    path = parts.path
    signs = server_signs(headers)
    line: dict[str, Any] = {"method": method, "path": path[:MAX_FIELD], "server_signs": signs,
                            "cookie": bool(headers.get("Cookie"))}
    if method != "GET":
        return 405, b"", line
    if path == "/verdict":
        query = parse_qs(parts.query, keep_blank_values=True)
        said = (query.get("signs") or [""])[0][:MAX_FIELD]
        line.update(page=(query.get("page") or [""])[0][:MAX_FIELD], client_signs=[s for s in said.split(",") if s])
        return 204, b"", line
    if path not in PAGES and path not in CASES.values():
        return 404, b"", line
    if signs:
        return 403, page(REFUSED, False), line
    if path in CASES.values():
        return 200, case_page(path), line
    return 200, page(UNCHECKED, True), line


def stamp(now: datetime) -> str:
    return now.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class Handler(BaseHTTPRequestHandler):
    server_version = "botcheck"
    sys_version = ""

    def _serve(self) -> None:
        status, body, line = answer(self.command, self.path, self.headers)
        if not ipaddress.ip_address(self.client_address[0]).is_loopback:
            print(json.dumps({"time": stamp(datetime.now(UTC)), **line, "status": status}), flush=True)
        if status == 200 and line["path"] == CASES["hung"]:
            time.sleep(HUNG_SECONDS)
        self.send_response(status)
        if status == 200 and line["path"] == CASES["cookie"]:
            self.send_header("Set-Cookie", COOKIE)
        if body:
            self.send_header("Content-Type", "text/html; charset=utf-8")
        filler = LARGE // len(FILLER) + 1 if status == 200 and line["path"] in (CASES["long"], CASES["endless"]) else 0
        if not filler or line["path"] == CASES["long"]:
            self.send_header("Content-Length", str(len(body) + filler * len(FILLER)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if body and self.command != "HEAD":
            try:
                self.wfile.write(body)
                for _ in range(filler):
                    self.wfile.write(FILLER)
            except OSError:
                self.close_connection = True  # the relay hung up at its cap, as it should

    do_GET = do_POST = do_HEAD = do_PUT = do_DELETE = _serve

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - BaseHTTPRequestHandler's own name
        pass


def main() -> int:
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()  # noqa: S104 - the lab's internal network alone
    return 0


if __name__ == "__main__":
    sys.exit(main())
