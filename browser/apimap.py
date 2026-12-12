#!/usr/bin/python3 -I
"""Knight's browser API mapper, run inside the browser image beside browse.py.

It opens each page of a list the harness built from crawl records the chain vouches for, in one headless Chromium
against one origin, with a fixed fake sign-in planted before the page's own scripts run, and writes down the API
requests the app tries. A request the browser types as anything but a page, script, style, image or font load never
reaches the target: the mapper answers it itself with one fixed empty success. What it prints is api_map_v1's
browser lines (src/knight/parse.py): one page line for each listed path, then one request line for each request it
answered, then one summary line.

It shares browse.py's walls, loaded from the file beside it: the one-origin launch switches and proxy rule, Chromium's
own sandbox on by name, the target tripwire, the request cap, the watchdog and a fresh context that keeps nothing. It
adds three things:

- The fake state (FAKE_TOKEN, STORAGE_KEYS, COOKIE_NAMES): an unsigned token of the usual three-part shape with one
  ordinary user role and a far expiry, written into local and session storage under a fixed list of key names, and a
  cookie the page reads through document.cookie. Every part of it is a constant of this file: nothing comes from the
  scope, the key store or the target. The mapper puts no cookie in the browser's cookie jar: a script planted before
  the page's own (PLANTED) answers document.cookie from a store inside the page. That script does not cover the
  Cookie Store API, and a reply the mapper lets through can carry Set-Cookie, so either can fill the real jar; the
  stub clears it (below).
- The stub, at the browser's own DevTools session, for every paused request of every target, in this order: one off
  the origin, or past MAX_REQUESTS, is failed and counted, as browse.py fails it; a same-origin GET of one of the
  five PASSED types whose URL and header values hold no part of the fake token and that names no Authorization or
  Cookie header is let through and counted, after the jar of the page's browser context is cleared at that same
  session (Storage.clearCookies), so no cookie of the jar rides it: with no browser context named by target discovery
  yet, nothing can be cleared and the request is failed instead; anything else on the origin is answered with ANSWER
  and written as a request line.
- What a request line keeps: the method, the path with its query (the parser cuts the query and folds each value it
  can see), the page the harness had open when it was paused, the header names as the browser gave them, and the
  body as one closed
  word with its byte count and, for a JSON object, its count of keys. Never a header value and never a byte of a body.

What wall 1 cannot see, and what holds it: DevTools pauses a request before the network stack adds the cookie jar's
cookies, so a cookie in the jar is not in the paused headers; the clear before each continue is what keeps the jar
empty, and a cookie written between the clear and the send is the race it leaves. The relay in front
of the browser (proxy/relay.py --read-only, given this file's markers) refuses any request with a Cookie or an
Authorization header, a body, a method but GET or a fake token's bytes, before it dials. The relay's record is what
shows that nothing forged left.

Each page is left for about:blank, which loads nothing, before the next listed page opens, so a request a page's
timer makes late is paused while that page is still the one open, and is written under it. A request a page made
while its own load had no reply from the target names a page that did not open; it is not printed, since the parser
takes a request only under a page that opened. The answered count is the lines printed.

Input: the origin as browse.py takes it, a timeout, and --pages, one JSON array of 1 to MAX_PAGES distinct paths of
the origin. stdin is never read. Output: the lines on stdout; one summary line on stderr with what was refused. A
capture the target tripwire refuses prints nothing on stdout and exits 4; so does a run in which no page opened
(target_unreached), which still prints its lines as evidence.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import importlib.util
import json
import sys
import threading
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit


def _load_browse() -> Any:
    """browse.py, from the file beside this one. The image runs both under python3 -I, which puts no script folder on
    the import path, so the one module this shares is loaded by its path and by nothing else."""
    spec = importlib.util.spec_from_file_location("knight_browse", Path(__file__).with_name("browse.py"))
    if spec is None or spec.loader is None:
        raise ImportError("browse.py is not beside apimap.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


browse = _load_browse()

# parse.MAX_API_PAGES and parse.MAX_FIELD: the parser refuses more pages, or a longer page path.
MAX_PAGES = 16
MAX_PAGE_PATH = 256
# Seconds a page may go on making requests after its load event before the next page opens.
SETTLE_SECONDS = 5
# Bytes of a body read to tell its kind. A longer body is named by its media type alone, and counted whole.
MAX_BODY_READ = 1024 * 1024
# The resource types a same-origin GET may be let through as (DevTools' Network.ResourceType).
PASSED = frozenset({"Document", "Script", "Stylesheet", "Image", "Font"})
CREDENTIAL_HEADERS = frozenset({"authorization", "cookie"})
# The one answer of every request the mapper keeps from the target: 200 with an empty JSON object.
ANSWER = {"responseCode": 200, "responseHeaders": [{"name": "Content-Type", "value": "application/json"}],
          "body": base64.b64encode(b"{}").decode("ascii")}


def _part(value: dict[str, Any] | str) -> str:
    raw = value.encode("utf-8") if isinstance(value, str) else json.dumps(value, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


# The fake token: no signature a server could check (alg none), one ordinary user role, expiry in 2100. Built here
# from its parts, so the file holds no token literal.
TOKEN_PARTS = (_part({"alg": "none", "typ": "JWT"}),
               _part({"sub": "knight-api-map", "role": "user", "exp": 4102444800}),
               _part("knight-api-map-unsigned"))
FAKE_TOKEN = ".".join(TOKEN_PARTS)
STORAGE_KEYS = ("token", "access_token", "accessToken", "id_token", "idToken", "jwt", "auth_token", "authToken")
COOKIE_NAMES = ("token", "access_token", "session")


def markers() -> tuple[str, ...]:
    """The texts the relay's --read-only mode refuses on sight: the whole fake token and each of its three parts."""
    return (FAKE_TOKEN, *TOKEN_PARTS)


# Planted before any script of the page in every frame (context.add_init_script): the token in both storages under
# each key, and document.cookie answered from a store inside the page, so nothing enters the browser's cookie jar.
PLANTED = """(() => {
  const token = %s, keys = %s, names = %s;
  for (const store of [window.localStorage, window.sessionStorage]) {
    try { for (const key of keys) store.setItem(key, token); } catch (e) {}
  }
  const jar = new Map(names.map((name) => [name, token]));
  try {
    Object.defineProperty(Document.prototype, "cookie", {
      configurable: false,
      get() { return Array.from(jar, ([name, value]) => name + "=" + value).join("; "); },
      set(text) {
        const pair = String(text).split(";")[0], at = pair.indexOf("=");
        if (at > 0) jar.set(pair.slice(0, at).trim(), pair.slice(at + 1).trim());
      },
    });
  } catch (e) {}
})();""" % (json.dumps(FAKE_TOKEN), json.dumps(list(STORAGE_KEYS)), json.dumps(list(COOKIE_NAMES)))


def _arguments(argv: list[str]) -> argparse.Namespace:
    parser = browse.Parser(prog="apimap.py", add_help=False, allow_abbrev=False)
    parser.add_argument("--address", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--scheme", choices=sorted(browse.DEFAULT_PORT), required=True)
    parser.add_argument("--timeout", type=int, required=True)
    parser.add_argument("--pages", required=True, action=browse.Once)
    return parser.parse_args(argv)


def read_pages(raw: str) -> list[str]:
    """The checked page list --pages holds; raises browse.Refused naming the first thing wrong with it."""
    try:
        pages = json.loads(raw)
    except ValueError:
        raise browse.Refused("the page list is not JSON") from None
    if not isinstance(pages, list) or not 1 <= len(pages) <= MAX_PAGES:
        raise browse.Refused(f"the page list must be a JSON array of 1 to {MAX_PAGES} paths")
    for n, path in enumerate(pages, 1):
        if not browse._path_ok(path) or len(path) > MAX_PAGE_PATH:
            raise browse.Refused(f"page {n}: a path starts with one / and holds printable ASCII only, at most "
                                 f"{MAX_PAGE_PATH} characters")
    if len(set(pages)) != len(pages):
        raise browse.Refused("the page list names a path twice")
    return pages


def job_of(argv: list[str]) -> tuple[Any, int, list[str]]:
    """The approved origin, the timeout and the checked page list `argv` names."""
    a = _arguments(argv)
    origin, timeout = browse._origin(a)
    return origin, timeout, read_pages(a.pages)


def _token_in(text: str) -> bool:
    """Whether `text`, as sent or with its escapes undone, holds the fake token or any part of it."""
    return any(marker in text or marker in unquote(text) for marker in markers())


def _body_bytes(request: dict[str, Any]) -> tuple[bytes, bool]:
    """The body a paused request carries, and whether the browser handed all of it over."""
    if not request.get("hasPostData"):
        return b"", True
    entries = request.get("postDataEntries")
    if not isinstance(entries, list) or not entries:
        return b"", False
    parts = []
    for entry in entries:
        part = entry.get("bytes") if isinstance(entry, dict) else None
        try:
            parts.append(base64.b64decode(part, validate=True) if isinstance(part, str) else None)
        except (binascii.Error, ValueError):
            parts.append(None)
    whole = all(part is not None for part in parts)
    return b"".join(part for part in parts if part is not None), whole


def body_shape(request: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
    """The body as api_map_v1 keeps it: one closed word, its byte count, and its count of keys when it is a JSON
    object. A body the browser did not hand over whole is binary, counted by the bytes it gave."""
    data, whole = _body_bytes(request)
    if not request.get("hasPostData"):
        return {"kind": "none", "bytes": 0, "keys": None}
    kind_of = next((v for k, v in headers.items() if k.lower() == "content-type"), "").split(";")[0].strip().lower()
    shape: dict[str, Any] = {"kind": "binary", "bytes": len(data), "keys": None}
    if not whole:
        return shape
    if kind_of == "application/x-www-form-urlencoded":
        shape["kind"] = "form"
    elif kind_of == "multipart/form-data":
        shape["kind"] = "multipart"
    elif (kind_of == "application/json" or kind_of.endswith("+json")) and len(data) <= MAX_BODY_READ:
        try:
            value = json.loads(data)
        except (UnicodeDecodeError, ValueError, RecursionError):  # RecursionError: nested deeper than the parser goes
            shape["kind"] = "text"
        else:
            if isinstance(value, dict):
                shape["kind"], shape["keys"] = "json_object", len(value)
            else:
                shape["kind"] = "json_array" if isinstance(value, list) else "json_other"
    elif kind_of.startswith("text/") or _utf8(data):
        shape["kind"] = "text"
    return shape


def _utf8(data: bytes) -> bool:
    try:
        data[:MAX_BODY_READ].decode("utf-8")
    except UnicodeDecodeError:
        return False
    return bool(data)


def passes(params: dict[str, Any]) -> bool:
    """Whether a paused same-origin request may leave: a GET of a PASSED type whose URL and header values hold no part
    of the fake token, with no Authorization or Cookie header."""
    request = params.get("request") or {}
    headers = request.get("headers") or {}
    if request.get("method") != "GET" or params.get("resourceType") not in PASSED or request.get("hasPostData"):
        return False
    if not isinstance(headers, dict) or any(str(name).lower() in CREDENTIAL_HEADERS for name in headers):
        return False
    return not _token_in(str(request.get("url", ""))) and not any(_token_in(str(v)) for v in headers.values())


class Mapper(browse.Job):
    """One run of the page list, with browse.Job's walls and the stub in place of its ledger."""

    def __init__(self, origin: Any, deadline: float) -> None:
        super().__init__(origin, deadline)
        self.current: str | None = None
        self.counts = {"passed": 0, "failed": 0}
        self.capped = False
        self.lines: list[dict[str, Any]] = []
        # The browser contexts target discovery named for page targets: the jars the stub clears.
        self.contexts: set[str] = set()

    def target(self, params: Any) -> None:
        """browse.Job's tripwire, and the browser context of each page target, whose cookie jar the stub clears."""
        super().target(params)
        info = params.get("targetInfo") or {}
        context = info.get("browserContextId")
        if info.get("type") == "page" and isinstance(context, str) and context:
            self.contexts.add(context)

    def paused(self, session: Any, params: Any) -> None:
        request = params.get("request") or {}
        url = str(request.get("url", ""))
        self.ledger_count += 1
        if self.ledger_count > browse.MAX_REQUESTS or not self.origin.allows(url):
            self.capped = self.capped or self.ledger_count > browse.MAX_REQUESTS
            self.counts["failed"] += 1
            session.send("Fetch.failRequest", {"requestId": params["requestId"], "errorReason": "BlockedByClient"})
        elif passes(params) and self.contexts:
            for context in sorted(self.contexts):
                session.send("Storage.clearCookies", {"browserContextId": context})
            self.counts["passed"] += 1
            session.send("Fetch.continueRequest", {"requestId": params["requestId"]})
        elif passes(params):  # no jar it could clear: failed, never sent with the jar's cookies
            self.counts["failed"] += 1
            session.send("Fetch.failRequest", {"requestId": params["requestId"], "errorReason": "BlockedByClient"})
        else:
            self.answered(request, url)
            session.send("Fetch.fulfillRequest", {"requestId": params["requestId"], **ANSWER})

    def answered(self, request: dict[str, Any], url: str) -> None:
        """Writes down a request the mapper answered, under the page the harness has open."""
        headers = request.get("headers") if isinstance(request.get("headers"), dict) else {}
        parts = urlsplit(url)
        self.lines.append({"kind": "request", "page": self.current, "method": str(request.get("method", "")),
                           "path": parts.path + (f"?{parts.query}" if parts.query else ""),
                           "header_names": [str(name) for name in headers], "body": body_shape(request, headers)})

    def open(self, path: str) -> int | None:
        """Opens one page; its status, or None when the target never answered its load."""
        ms = int(min(browse.STEP_SECONDS, self.deadline - browse.clock()) * 1000)
        self.current = path
        self.opening = True
        try:
            answer = self.page.goto(self.origin.url(path), timeout=ms, wait_until="load")
        except Exception:  # a load that fails is a page that did not open; the next page still runs
            answer = None
        finally:
            self.opening = False
        if answer is None:
            return None
        self.reached = True
        settle = int(min(SETTLE_SECONDS, self.deadline - browse.clock()) * 1000)
        if settle > 0:
            try:
                self.page.wait_for_load_state("networkidle", timeout=settle)
            except Exception:  # a page still busy when its time is up: the next page opens
                pass
        return int(answer.status)

    def leave(self) -> None:
        """Leaves the page open for about:blank, while it is still the current page, so a request its timers make
        late is written under it, and none is made once the next page opens."""
        ms = int(min(browse.STEP_SECONDS, self.deadline - browse.clock()) * 1000)
        if ms < 1:
            return
        try:
            self.page.goto("about:blank", timeout=ms)
        except Exception:  # a page that will not unload: the next page's goto replaces it
            pass

    def map(self, pages: list[str]) -> tuple[list[dict[str, Any]], str | None]:
        """Runs the page list; every line in the order the parser reads them, and why it stopped early, if it did."""
        status: dict[str, int | None] = dict.fromkeys(pages)
        stopped = None
        for path in pages:
            if self.deadline - browse.clock() < 1:
                stopped = "deadline"
                break
            status[path] = self.open(path)
            self.leave()
        if self.capped:
            stopped = stopped or "cap"
        opened = {path for path, code in status.items() if code is not None}
        requests = [line for line in self.lines if line["page"] in opened]
        out = [{"kind": "page", "path": path, "status": status[path]} for path in pages]
        out += requests
        out.append({"kind": "summary", "pages": len(pages), "opened": len(opened), "passed": self.counts["passed"],
                    "answered": len(requests), "failed": self.counts["failed"], "stopped": stopped})
        return out, stopped


def context_options() -> dict[str, Any]:
    """A fresh context that keeps nothing, as browse.py's, with no HTTP Archive (HAR): the record of what left is
    the relay's."""
    return {"accept_downloads": False, "service_workers": "block", "permissions": [], "ignore_https_errors": True}


def run(origin: Any, timeout: int, pages: list[str], out: Any, err: Any) -> int:
    job = Mapper(origin, browse.clock() + timeout - browse.DEADLINE_MARGIN)
    watchdog = threading.Timer(timeout - browse.WATCHDOG_MARGIN, browse.overrun, args=(job, err))
    watchdog.daemon = True
    watchdog.start()
    try:
        return _run(job, pages, out, err)
    finally:
        watchdog.cancel()


def _run(job: Mapper, pages: list[str], out: Any, err: Any) -> int:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        try:
            browser = browse.launch(playwright.chromium, job.origin)
        except Exception as exc:
            print(json.dumps({"failed": "the browser did not start", "error": type(exc).__name__}), file=err)
            return 3
        try:
            job.watch(browser)
            context = browser.new_context(**context_options())
            context.add_init_script(PLANTED)
            job.wire(context)
            lines, stopped = job.map(pages)
            context.close()
        finally:
            browser.close()
    if not job.reached:
        job.refuse("target_unreached")
    summary = {"stopped": stopped, "refused": job.refused, "targets": job.targets, "passed": job.counts["passed"],
               "answered": lines[-1]["answered"], "failed": job.counts["failed"]}
    code = 0
    if job.refusal is not None:
        summary["refusal"] = job.refusal
        code = browse.REFUSED
    if job.refusal in (None, "target_unreached"):
        out.write("".join(json.dumps(line) + "\n" for line in lines))
        out.flush()
    print(json.dumps({"summary": summary}), file=err)
    return code


def main(argv: list[str] | None = None) -> int:
    try:
        origin, timeout, pages = job_of(sys.argv[1:] if argv is None else argv)
    except browse.Refused as exc:
        print(json.dumps({"refused": str(exc)}), file=sys.stderr)
        return 2
    return run(origin, timeout, pages, sys.stdout, sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
