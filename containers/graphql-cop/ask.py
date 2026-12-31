#!/usr/bin/env python3
"""Knight's wrapper around graphql-cop: eight of its checks on one GraphQL endpoint of one address and one port.

graphql-cop reaches the network through two functions of its lib/utils.py, which call the requests package: they follow a
redirect to any host, check no certificate, keep no pace and turn a request that failed into an empty answer. So its command
line is never run, and requests is not in the image. This file hands graphql-cop a small stand-in under that name, `Asker`,
which sends each request itself: to the approved address alone, with the target as the Host header, one at a time at the
scope's rate, each held to a time and a size, and no redirect followed. The checks are graphql-cop's own code, unchanged. It
speaks http alone: the image holds no trust store, so it could check no certificate.

- The eight checks are named here (CHECKS). The five that load a server (alias, batch, directive and field overloading and
  the circular introspection) are never called.
- graphql-cop answers False alike for "tested and fine", for "nothing came back" and for an answer that is not the service's
  own, so this file prints the status of each check's answer and says "not_looked_at" for a check that found nothing and was
  answered by nobody, by a redirect or by one of NOT_ITS_OWN. It asks graphql-cop's own question, whether a
  GraphQL service answers here, before the first check and after the last, and runs no check when the first says no.
- graphql-cop knows a service that answers with an error by the error's "locations" alone, so one that wants a sign-in first and
  gives none read as no service at all. This file reads the same answer once more (_refusal). Where the plain question was
  refused, a check that found nothing says "not_looked_at": it was refused the same way.
- trace_mode looks for tracing inside an error alone, and its question makes none. This file looks beside the data of the same answer.
- Of the headers a check sets, its Accept alone is taken over: detect_graphiql asks for a page (text/html), and many a server
  shows GraphiQL to nobody else.
- graphql-cop's curl_verify repeats every header it sent, so it is dropped.

It prints one JSON line, whose "said" tells in words what was looked at. Exit 0: the target answered, a GraphQL service or not, so
the operator can read which. 3: nothing came back whole. 2: refused.
Standard library only.
"""

from __future__ import annotations

import argparse
import http.client
import ipaddress
import json
import math
import re
import socket
import sys
import threading
import time
import types
import urllib.parse
from typing import Any

SOURCE = "/opt/graphql-cop"
CHECKS = ("field_suggestions", "introspection", "detect_graphiql", "get_method_support", "trace_mode", "get_based_mutation",
          "post_based_csrf", "unhandled_error_detection")
SEVERITIES = ("HIGH", "MEDIUM", "LOW", "INFO")
MAX_REQUESTS = len(CHECKS) + 2
MAX_BODY = 4 * 1024 * 1024
REQUEST_SECONDS = 20
MARGIN = 30
USER_AGENT = "knight-graphql-cop (authorized security test)"
# The answers of something in front of the service, a limit, a gateway or a maintenance page: they say nothing of the service. A
# GraphQL service gives its own errors as 400 or 500, so those count as its word.
NOT_ITS_OWN = (429, 502, 503, 504)
# No page here, or none for a POST: an error of these is no word of a GraphQL service, whatever its form.
NO_PAGE = (404, 405, 410)
# The GraphQL specification lets the answer hold these keys and no other.
ANSWER_KEYS = {"data", "errors", "extensions"}
ACCEPT = re.compile(r"[A-Za-z0-9*+./;=, -]{1,200}")
PATH = re.compile(r"(?!.*//)(?!.*/\.\.?(?:/|$))/[A-Za-z0-9._~/-]{0,512}")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
NOTHING, REFUSED = 3, 2


class NoAnswer(Exception):
    """A request that brought no whole answer. graphql-cop catches it and goes on; Asker has counted it."""


class Answer:
    """What graphql-cop reads of a requests response: the text, json() and the request it answers."""

    def __init__(self, status: int, body: bytes, request: types.SimpleNamespace) -> None:
        self.status_code, self.text, self.request = status, body.decode("utf-8", "replace"), request

    def __bool__(self) -> bool:
        return self.status_code < 400

    def json(self) -> Any:
        try:
            return json.loads(self.text)
        except (ValueError, RecursionError):
            # The one error graphql-cop catches for an answer that is no JSON (lib/utils.py is_graphql).
            raise json.JSONDecodeError("the answer is no JSON", "", 0) from None


class Asker:
    """The stand-in for the requests package: `post` and `request`, as lib/utils.py calls them."""

    status: int | None  # of the last request's answer; None when none came whole

    def __init__(self, args: argparse.Namespace) -> None:
        self.args, self.sent, self.unanswered, self.redirects, self.status, self.last = args, 0, 0, 0, None, -math.inf
        self.answer: Answer | None = None  # the last request's, as `status` is

    def post(self, url: str, headers: dict[str, str] | None = None, json: Any = None, **_: Any) -> Answer:  # noqa: A002 - requests' own name for it
        return self._send("POST", url, headers, _dumps(json), "application/json")

    def request(self, verb: str, url: str, params: dict[str, str] | None = None, headers: dict[str, str] | None = None,
                data: dict[str, str] | None = None, **_: Any) -> Answer:
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        body = urllib.parse.urlencode(data).encode() if data else None
        return self._send(verb, url, headers, body, "application/x-www-form-urlencoded" if data else None)

    def _send(self, verb: str, url: str, headers: dict[str, str] | None, body: bytes | None, kind: str | None) -> Answer:
        self.status = self.answer = None
        if self.sent >= MAX_REQUESTS:
            self.unanswered += 1
            raise NoAnswer
        wait = self.last + 1 / self.args.rate - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        self.sent, self.last = self.sent + 1, time.monotonic()
        parts = urllib.parse.urlsplit(url)
        sent = {"Host": self.args.netloc, "User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity", "Connection": "close"}
        asked = (headers or {}).get("Accept")
        if isinstance(asked, str) and ACCEPT.fullmatch(asked):
            sent["Accept"] = asked
        if body is not None:
            sent |= {"Content-Type": str(kind), "Content-Length": str(len(body))}
        try:
            status, data = self._exchange(verb, f"{parts.path or '/'}{'?' + parts.query if parts.query else ''}", sent, body)
        except (OSError, http.client.HTTPException, ValueError):
            self.unanswered += 1
            raise NoAnswer from None
        self.status = status
        self.redirects += 300 <= status < 400
        self.answer = Answer(status, data, types.SimpleNamespace(method=verb, url=url, headers={}, body=None))
        return self.answer

    def _exchange(self, verb: str, target: str, headers: dict[str, str], body: bytes | None) -> tuple[int, bytes]:
        """One request and its whole answer within REQUEST_SECONDS, or an error."""
        held: list[socket.socket] = []
        late = threading.Event()

        def cut() -> None:
            late.set()
            for sock in held:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        watchdog = threading.Timer(REQUEST_SECONDS, cut)
        conn = http.client.HTTPConnection(self.args.address, self.args.port, timeout=REQUEST_SECONDS)
        watchdog.start()
        try:
            sock = socket.create_connection((self.args.address, self.args.port), timeout=REQUEST_SECONDS)
            held.append(sock)
            conn.sock = sock
            conn.putrequest(verb, target, skip_host=True, skip_accept_encoding=True)
            for name, value in headers.items():
                conn.putheader(name, value)
            conn.endheaders(body)
            response = conn.getresponse()
            data = response.read(MAX_BODY + 1)
            if late.is_set() or response.length or len(data) > MAX_BODY:
                raise TimeoutError("the answer did not come whole")
            return response.status, data
        finally:
            watchdog.cancel()
            conn.close()


def _dumps(value: Any) -> bytes:
    return json.dumps(value).encode()


def modules(asker: Asker) -> dict[str, types.ModuleType]:
    """The two packages lib/utils.py imports, as small as it uses them."""
    requests, simplejson = types.ModuleType("requests"), types.ModuleType("simplejson")
    vars(requests).update(post=asker.post, request=asker.request, packages=types.SimpleNamespace(
        urllib3=types.SimpleNamespace(disable_warnings=lambda: None)))
    vars(simplejson).update(JSONDecodeError=json.JSONDecodeError)
    return {"requests": requests, "simplejson": simplejson}


def _body(answer: Answer | None) -> dict[str, Any]:
    """The answer as a JSON object, or an empty one for anything else."""
    try:
        body = answer.json() if answer is not None else None
    except json.JSONDecodeError:
        body = None
    return body if isinstance(body, dict) else {}


def _refusal(answer: Answer | None) -> bool:
    """Whether the answer to the plain question is a GraphQL service's refusal of it: errors in the specification's form, each with
    a message, and no data."""
    body = _body(answer)
    errors = body.get("errors")
    if answer is None or 300 <= answer.status_code < 400 or answer.status_code in (*NOT_ITS_OWN, *NO_PAGE) or body.get("data"):
        return False
    return set(body) <= ANSWER_KEYS and isinstance(errors, list) and bool(errors) and all(isinstance(e, dict) and isinstance(e.get("message"), str) for e in errors)


def run(args: argparse.Namespace, asker: Asker) -> dict[str, Any]:
    """graphql-cop's own question, its eight checks and the question again, as the one document this file prints."""
    sys.path.insert(0, SOURCE)
    sys.modules.update(modules(asker))
    from lib.tests import tests  # type: ignore[import-not-found]
    from lib.utils import is_graphql  # type: ignore[import-not-found]

    url = f"{args.scheme}://{args.netloc}{args.path}"

    def asked() -> bool:
        try:
            known = is_graphql(url, {}, {}, False) is True
        except Exception:  # noqa: BLE001 - an answer of a shape graphql-cop does not expect
            known = False
        return known or _refusal(asker.answer)

    before = asked()
    first, refused = asker.status, _refusal(asker.answer)
    checks = [_check(name, tests[name], url, asker, refused) for name in CHECKS] if before else []
    after = asked() if before else None
    looked = sum(one["result"] != "not_looked_at" for one in checks)
    if before:
        said = f"{looked} of {len(CHECKS)} checks were looked at"
        if refused:
            said = f"a GraphQL service refused the plain question (status {first}), as one that wants a sign-in does; {said}"
    elif first is None:
        said = "nothing came back whole, so no check was sent"
    elif 300 <= first < 400 or first in NOT_ITS_OWN:
        said = f"the first question was answered with status {first}, which says nothing of a GraphQL service, so no check was sent"
    else:
        said = f"no GraphQL service answered at this path (status {first}), so no check was sent"
    return {"tool": "graphql-cop", "said": said, "path": args.path, "first_status": first, "first_refused": refused, "graphql_before": before, "graphql_after": after, "checks": checks,
            "requests": asker.sent, "unanswered": asker.unanswered, "redirects_not_followed": asker.redirects}


def _check(name: str, test: Any, url: str, asker: Asker, refused: bool) -> dict[str, Any]:
    missed, sent = asker.unanswered, asker.sent
    try:
        said = test(url, {}, {}, False)
    except Exception:  # noqa: BLE001 - most of the checks read the answer outside their own try, so a missing one raises here
        said = None
    status, found = asker.status, said is not None and said.get("result") is True
    if said is None or asker.unanswered != missed or asker.sent != sent + 1:
        return {"check": name, "result": "not_looked_at", "status": None}
    if name == "trace_mode" and not found:
        beside = _body(asker.answer).get("extensions")
        found = isinstance(beside, dict) and "tracing" in beside
    if not found and (refused or status is None or 300 <= status < 400 or status in NOT_ITS_OWN):
        return {"check": name, "result": "not_looked_at", "status": status}
    severity = said.get("severity")
    return {"check": name, "result": "found" if found else "not_found", "status": status, "title": str(said.get("title"))[:120],
            "severity": severity if severity in SEVERITIES else None}


def target_name(value: str) -> str:
    """The target as the Host header names it: lower case, no trailing dot, an address in its one form."""
    name = value.lower().removesuffix(".")
    try:
        ip = ipaddress.ip_address(name)
    except ValueError:
        if len(name) > 253 or not all(LABEL.fullmatch(label) for label in name.split(".")):
            raise argparse.ArgumentTypeError("not a host name or an IP address") from None
        return name
    return (getattr(ip, "ipv4_mapped", None) or ip).compressed


def rate(value: str) -> float:
    number = float(value)
    if not 0 < number < math.inf:
        raise argparse.ArgumentTypeError("a rate above 0")
    return number


def port(value: str) -> int:
    if re.fullmatch(r"[1-9][0-9]{0,4}", value) is None or int(value) > 65535:
        raise argparse.ArgumentTypeError("a port from 1 to 65535")
    return int(value)


def path(value: str) -> str:
    # graphql-cop guesses five paths when it is given none; here the path is always named.
    if PATH.fullmatch(value) is None:
        raise argparse.ArgumentTypeError("not a path of the origin")
    return value


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="ask.py", allow_abbrev=False)
    p.add_argument("--address", type=lambda v: str(ipaddress.ip_address(v)), required=True)
    p.add_argument("--host", type=target_name, required=True)
    p.add_argument("--port", type=port, required=True)
    p.add_argument("--scheme", choices=("http",), required=True)
    p.add_argument("--path", type=path, required=True)
    p.add_argument("--rate", type=rate, required=True, help="requests per second, at most")
    p.add_argument("--timeout", type=int, required=True, help="the profile's timeout in seconds")
    args = p.parse_args(argv)
    host = f"[{args.host}]" if ":" in args.host else args.host
    args.netloc = host if args.port == 80 else f"{host}:{args.port}"
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    need = MAX_REQUESTS * (REQUEST_SECONDS + 1 / args.rate) + MARGIN
    if need > args.timeout:
        print(f"graphql-cop: refused: {MAX_REQUESTS} requests at {args.rate:g} a second may need {need:.0f} seconds, and the run has {args.timeout}", file=sys.stderr)
        return REFUSED
    asker = Asker(args)
    said = run(args, asker)
    sys.stdout.write(json.dumps(said, separators=(",", ":")) + "\n")
    sys.stdout.flush()
    return 0 if asker.sent > asker.unanswered else NOTHING


if __name__ == "__main__":
    sys.exit(main())
