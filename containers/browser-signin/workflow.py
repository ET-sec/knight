#!/usr/bin/python3 -I
"""Knight's signed-in workflow browser, the one program of its own image,
containers/browser-signin/, which carries a test account's password and so ships the pinned trust bundle.

It runs one typed workflow step list (browse.read_steps with workflow=True: sign_in first and once, an open next, then
open, click, fill and capture) against one origin, signed in as one test account the signed scope lists, behind the
recording relay (sandbox/proxy/relay.py --pass-credentials --workflow), and writes a record of what the steps made the browser
send. It shares browse.py's walls and the browser map's launch, the parts of containers/browser/browse.py and containers/browser/apimap.py
that the two files beside this one hold word for word (tests/test_browser_signin.py): every http URL to the relay
beside the browser and every other scheme to the dead proxy, nothing direct, Chromium's own sandbox on by name, the
target tripwire, the request ledger and its compare with the HTTP Archive (HAR), the request cap, the watchdog, and a
fresh context that keeps no saved state but the session this call signs in. It takes http alone: the relay ends no TLS,
so an https origin is refused before anything starts, no certificate is read, and no switch here turns a check of one
off.

Input, all read and checked before Chromium starts: browse.py's origin and timeout, the step list in --steps, the
signed scope's sign-in step (--signin-kind, --signin-path, --username-field, --password-field, --session-kind and
--session-name, each the scope's text, never a secret) and an optional --marker, a word the operator knows the flow's
final page holds, of the swap's grammar. Then standard input, two frames and no byte after them, each a four byte
big-endian length and its bytes: the account, `<user name>:<password>` in signin.py's shape (signin.read_frame), and the
call's key, KEY_BYTES the harness made, which it feeds the relay too and never puts in an argument, the environment, a
file, a record or a chain entry. A frame out of shape refuses the call as bad_frame before Chromium starts, and a
bearer session as session_kind_unsupported: the workflow mode carries cookie sessions alone.

The sign-in: before any page opens and before anything records, one POST of the sign-in
path with the two fields, built as signin.py builds its body, in a request context of its own, through the relay (its
own proxy option, since Playwright's driver sends it and reads none of Chromium's switches), following no redirect
(max_redirects 0), with no HAR and no trace, then one GET of the scope's --check-path in the same context, which
carries the session, following no redirect. A redirect, a status outside 2xx on either, an
error or a timeout on the way, or no cookie of --session-name in what it kept that the browser would send with the
first open (one not Secure, since this mode is http alone, whose domain and path cover it) ends the call as
signin_failed before any page opens. The context's storage state, its cookie jar, is handed to
the one browser context the steps run in, in memory. So the password never enters a page, the HAR or a trace. The frame
and the body buffer are zeroed once the POST is sent; what zeroing cannot reach is the copy Python hands Playwright and
the copy Playwright's driver holds as text while the call runs (LIMITATIONS.md). The sign_in step is that sign-in.

The steps: open, click and capture as browse.py runs them; fill types its value into the field its role and accessible
name find, exactly. No trace is started in this mode, and the screenshots' digests are keyed.

The record is written from an allow-list, never by taking keys out of Playwright's HAR. Per request: the step that
made it (the ledger's step for the HAR entry of the same method, URL and body, in order), the method, the path with its
query and fragment cut, the status, whether one of the relay's own fixed answers gave it, the request's and the reply's
header names (never a value), and each body as an HMAC-SHA256 under the call's key and a length. Per step: its type,
whether it ran whole, and, for one that did, whether a reply from the target came while it ran; on the final step, marker_seen when a --marker
was given: whether the page's content held it once the final step ran, read again for a few seconds while it does not, since
a script writes its reply into the page after the click returned. Nothing else of the HAR is copied: no cookie
list, query string, URL with a query, redirect URL, page title, header value or body. A method, a path and a header's
name are still text the page or the target chose, so each is searched for the session's value, as written and
percent-decoded, before anything is written: one that holds it refuses the call as session_in_record, with no record
and no unrecorded request shown. The value is the one the sign-in kept; one the target
sets later is not known here (LIMITATIONS.md). The HAR Playwright writes to the
container's temporary folder holds the session's Cookie headers until the folder is removed, before the script exits.

The variant: with --skip k, a whole number from 3 to one below the last step, the call runs the flow twice,
the signed steps in full and then without step k, each run a browser, a sign-in and a cookie jar of its own, within one
timeout, the first held to half of it. The second runs only when the first saw the marker, which --skip therefore
needs: a flow that did not reach its end in full shows nothing by failing with a step left out, and is not sent again.
Nor does it when the first run's own record already says nothing could be judged (worth_a_second): its last page was not
2xx, or its last step or step k only reads, or changed nothing at the target but by a request another step had taken too.
A second run changes the target again, so it is sent only where it can show something. It is read for a
late marker SECOND_WAITS times as long as the first: a marker that is only slow there must not read as one that is not there.
In each run the page before the last step is read as long as the page after it, so text a script writes in late, such as a
list of recent orders, is not taken for what the last step brought.
The whole list is checked before the step is dropped. The record is then one object of the two runs, full and skipped
(null when it was not run), each the record above with four keys before it: final_status, the status of the last page
the main frame loaded from the origin, null when the relay answered it; final_page, whether the last step loaded that
page, which a step whose request a script sends does not; marker_before, whether the page held the marker before the
last step ran, true too when it could not be read at the end of the wait; and check_status, null but for a second run whose every step ran and
whose page then did not hold the marker: the status of one more GET of the scope's --check-path, sent after that run's
last step in a request context of its own with the cookies the run's browser holds by then, through the relay, no
redirect followed and nothing of it recorded but the status. A target that ended the session on the way answers the
order with its sign-in page, a 200 without the marker, or refuses it, and this tells either from an answer to the step
left out. It is null too when no answer of the target's came or no second was left. A full run whose page held it already shows nothing by holding it at
the end, so it sends no second run either. A run that is refused refuses the call.

Output: the record on stdout, one JSON document; on stderr, one keyed digest line a screenshot, then one summary line,
whose ledger shows an unrecorded request by its method and path alone, both cut as the record's are. A refused call writes no record and exits 4 as
browse.py's does; target_unreached keeps its record as evidence, a variant's with each run it had made.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import importlib.util
import json
import os
import re
import sys
import threading
from collections import defaultdict, deque
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit


def _load(name: str, file: str) -> Any:
    """A module of this image, from the file beside this one. The image runs each under python3 -I, which puts
    no script folder on the import path, so each is loaded by its path and by nothing else."""
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(file))
    if spec is None or spec.loader is None:
        raise ImportError(f"{file} is not beside workflow.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


apimap = _load("knight_apimap", "apimap.py")
browse = apimap.browse

KEY_BYTES = 32  # sandbox/proxy/relay.py KEY_BYTES; the harness makes it, 32 random bytes a call
FRAME_HEADER = 4  # signin.py FRAME_HEADER
MAX_FRAME = 4096  # signin.py MAX_FRAME: the most bytes of <user name>:<password>
# The scope's sign-in step, as signin.py holds its flags (SIGNIN_PATH, FIELD, MAX_SIGNIN_PATH).
SIGNIN_PATH = r"/(\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*(/\.*[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?)?"
MAX_SIGNIN_PATH = 256
FIELD = r"[A-Za-z0-9_.-]{1,64}"
MARKER = r"[A-Za-z0-9_-]{8,64}"  # knight.profile.MARKER, the swap's grammar
UNRESERVED = frozenset(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
HEX = b"0123456789ABCDEF"
CONTENT_TYPES = {"json": "application/json", "form": "application/x-www-form-urlencoded"}
# signin.py's COOKIE_VALUE (RFC 6265 cookie-octets) and MAX_SESSION: the session cookie it would take.
COOKIE_VALUE = re.compile(r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+")
MAX_SESSION = 4096
# The fewest characters of the session's value that count at the end of a text a cut may have ended there.
SESSION_PART = 8
# The shortest session value a sign-in may keep. The record is searched for the value whole (shows_session), and one of a
# character or two is in every path, so each call would be refused as session_in_record after its steps had changed the target.
SESSION_MIN = 8
MAX_METHOD = 16
NO_ANSWER = -1  # the status the HTTP Archive gives a request that got no answer, the lowest the parser takes
FIRST_SKIP = 3  # the sign-in and the open after it are never left out: a list without either is no workflow's
# How often a page that does not hold the marker yet is read again after the last step, and the milliseconds between: 5 s.
MARKER_READS, MARKER_PAUSE = 20, 250
SECOND_WAITS = 4  # a variant's second run is read this many times as often: 20 s
# The step types that only read, and the methods that change no state (knight.verify.workflow.READS, parse.SAFE_METHODS).
READS = ("open", "capture")
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")
# What of a cookie the browser holds goes into the request context that asks for the check path again: a storage state's keys.
COOKIE_KEYS = ("name", "value", "domain", "path", "expires", "httpOnly", "secure", "sameSite")
REFUSED_BEFORE = 2  # the exit code of a call refused before Chromium starts, as browse.py's


class Stop(Exception):
    """The call is refused before Chromium starts, by one word."""


def _arguments(argv: list[str]) -> argparse.Namespace:
    # Each flag at most once: argparse keeps a second one's value in silence, and the step list and the sign-in step
    # have one way in. browse.py's Once does this by writing an attribute by a built name, which a tool folder may not.
    seen: set[str] = set()
    for flag in (word.split("=", 1)[0] for word in argv if word.startswith("--")):
        if flag in seen:
            raise browse.Refused(f"{flag} is given more than once")
        seen.add(flag)
    parser = browse.Parser(prog="workflow.py", add_help=False, allow_abbrev=False)
    parser.add_argument("--address", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--scheme", choices=["http"], required=True)
    parser.add_argument("--timeout", type=int, required=True)
    parser.add_argument("--steps", required=True)
    parser.add_argument("--signin-kind", choices=sorted(CONTENT_TYPES), required=True)
    parser.add_argument("--signin-path", required=True)
    parser.add_argument("--check-path", required=True)
    parser.add_argument("--username-field", required=True)
    parser.add_argument("--password-field", required=True)
    parser.add_argument("--session-kind", choices=["cookie", "bearer"], required=True)
    parser.add_argument("--session-name", required=True)
    parser.add_argument("--marker")
    parser.add_argument("--skip")
    return parser.parse_args(argv)


def job_of(argv: list[str]) -> tuple[Any, int, list[dict[str, str]], argparse.Namespace]:
    """The approved origin, the timeout, the checked workflow step list and the sign-in step `argv` names. Raises
    browse.Refused for anything out of form, and Stop("session_kind_unsupported") for a bearer session."""
    a = _arguments(argv)
    origin, timeout = browse._origin(a)
    if not (len(a.signin_path) <= MAX_SIGNIN_PATH and re.fullmatch(SIGNIN_PATH, a.signin_path)):
        raise browse.Refused("--signin-path is not the scope's sign-in path")
    if not (len(a.check_path) <= MAX_SIGNIN_PATH and re.fullmatch(SIGNIN_PATH, a.check_path)):
        raise browse.Refused("--check-path is not the scope's check path")
    for flag, value in (("--username-field", a.username_field), ("--password-field", a.password_field),
                        ("--session-name", a.session_name)):
        if not re.fullmatch(FIELD, value):
            raise browse.Refused(f"{flag} is not a field name")
    if a.marker is not None and not re.fullmatch(MARKER, a.marker):
        raise browse.Refused("--marker is not 8 to 64 letters, digits, _ and -")
    steps = browse.read_steps(os.fsencode(a.steps), workflow=True)
    # A page can echo back what a step typed or opened (a fill's value in its own field, a path in a link), so a marker
    # any step holds would read as seen on a page that never confirmed anything.
    if a.marker is not None and echoed(a.marker, *(str(step.get(key, "")) for step in steps for key in ("path", "name", "value"))):
        raise browse.Refused("--marker is text a step types or opens, so a page could echo it back")
    # And the words the sign-in and every request carry, which a page can echo as well.
    if a.marker is not None and echoed(a.marker, origin.host, a.signin_path, a.check_path, a.username_field, a.password_field,
                                       a.session_name):
        raise browse.Refused("--marker is text the sign-in or a request sends, so a page could echo it back")
    if a.skip is not None:
        if a.marker is None:
            raise browse.Refused("--skip is taken only with --marker, which says whether each run reached the flow's end")
        if not re.fullmatch(r"[1-9][0-9]?", a.skip) or not FIRST_SKIP <= int(a.skip) < len(steps):
            raise browse.Refused(f"--skip is not a step from {FIRST_SKIP} to one before the last")
    if a.session_kind != "cookie":
        raise Stop("session_kind_unsupported")
    return origin, timeout, steps, a


def echoed(marker: str, *sent: str) -> bool:
    """Whether `marker` is in a text the call sends, letter case aside, as written or percent-decoded: the run loop's
    test of a swap's marker (knight.verify.access.echoed), with each text read unquoted too, since a page shows a path
    it decoded."""
    wanted = marker.lower()
    return any(wanted in form.lower() for text in sent for form in (text, unquote(text)))


def zero(buffer: bytearray) -> None:
    buffer[:] = bytes(len(buffer))


def _fill(stream: Any, buffer: bytearray) -> int:
    got = 0
    with memoryview(buffer) as view:
        while got < len(buffer):
            count = stream.readinto(view[got:])
            if not count:
                break
            got += count
    return got


def read_frames(stream: Any) -> tuple[bytearray, bytearray]:
    """The account frame, <user name>:<password> in signin.py's shape, and the key frame of KEY_BYTES, and no byte
    after them, in buffers the caller zeroes. Raises Stop("bad_frame"); every byte read is zeroed first."""
    held: list[bytearray] = []
    try:
        account = _frame(stream, held, 1, MAX_FRAME)
        if any(not 0x20 <= byte <= 0x7E for byte in account) or not 0 < account.find(b":") < len(account) - 1:
            raise Stop("bad_frame")
        key = _frame(stream, held, KEY_BYTES, KEY_BYTES)
        after = bytearray(1)
        held.append(after)
        if _fill(stream, after):
            raise Stop("bad_frame")
    except BaseException:
        for buffer in held:
            zero(buffer)
        raise
    return account, key


def _frame(stream: Any, held: list[bytearray], low: int, high: int) -> bytearray:
    header = bytearray(FRAME_HEADER)
    if _fill(stream, header) != FRAME_HEADER:
        raise Stop("bad_frame")
    length = int.from_bytes(header, "big")
    if not low <= length <= high:
        raise Stop("bad_frame")
    data = bytearray(length)
    held.append(data)
    if _fill(stream, data) != length:
        raise Stop("bad_frame")
    return data


def _joined(parts: list[bytes | bytearray | memoryview]) -> bytearray:
    """`parts` copied into one buffer made at their total size, so a secret among them is copied once, into memory the
    caller zeroes: signin.py's _joined."""
    out = bytearray(sum(len(part) for part in parts))
    at = 0
    for part in parts:
        out[at:at + len(part)] = part
        at += len(part)
    return out


def _json_escaped(view: memoryview) -> bytearray:
    """`view` as the inside of a JSON string: printable ASCII, so only the quote and the backslash take a backslash.
    signin.py's _json_escaped: one buffer at its size, written into."""
    out = bytearray(len(view) + sum(1 for byte in view if byte in b'"\\'))
    at = 0
    for byte in view:
        if byte in b'"\\':
            out[at] = 0x5C
            at += 1
        out[at] = byte
        at += 1
    return out


def _form_escaped(view: memoryview) -> bytearray:
    """`view` percent-encoded for a form body: every byte but the unreserved ones, as urllib's quote with safe=''.
    signin.py's _form_escaped: one buffer at its size, written into."""
    out = bytearray(len(view) + 2 * sum(1 for byte in view if byte not in UNRESERVED))
    at = 0
    for byte in view:
        if byte in UNRESERVED:
            out[at] = byte
            at += 1
        else:
            out[at], out[at + 1], out[at + 2] = 0x25, HEX[byte >> 4], HEX[byte & 15]
            at += 3
    return out


def signin_body(a: argparse.Namespace, frame: bytearray) -> bytearray:
    """The POST body from the frame, as signin.py's signin_body builds it, in a buffer the caller zeroes: a compact JSON
    object of the two fields for json, a form of them for form. The escaped user name and password are zeroed once
    copied in."""
    cut = frame.find(b":")
    user, password = memoryview(frame)[:cut], memoryview(frame)[cut + 1:]
    field_user, field_pass = a.username_field.encode(), a.password_field.encode()
    escape = _json_escaped if a.signin_kind == "json" else _form_escaped
    u, p = escape(user), escape(password)
    try:
        if a.signin_kind == "json":
            return _joined([b'{"', field_user, b'":"', u, b'","', field_pass, b'":"', p, b'"}'])
        return _joined([field_user, b"=", u, b"&", field_pass, b"=", p])
    finally:
        user.release()
        password.release()
        zero(u)
        zero(p)


def keyed(key: bytearray, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


class Flow(browse.Job):
    """browse.Job with the workflow's steps: sign_in (done before the context opens), fill, and the step each request
    the ledger keeps was made in. A reply from the target is browse.Job's, which one of the relay's own fixed answers is
    not (apimap.relay_answered)."""

    def __init__(self, origin: Any, deadline: float, key: bytearray, marker: str | None) -> None:
        super().__init__(origin, deadline)
        self.key = key
        self.marker = marker
        self.step = 0
        self.ledger_steps: list[int] = []
        self.step_reached: dict[int, bool] = {}
        self.marker_seen: bool | None = None if marker is None else False
        # The status of the last page the main frame loaded from the origin, None when the relay answered it (variant).
        self.final_status: int | None = None
        # The number of the last step, whether it loaded such a page, and whether the page held the marker before it
        # (variant). marker_before is read only where a variant asks for it.
        self.last = 0
        self.final_page = False
        self.compares = False
        self.marker_before = False
        self.reads = MARKER_READS
        # The check path's status after a variant's second run (check_again), None when it was not asked or not answered.
        self.check_status: int | None = None
        # The session cookie's value the sign-in kept, quotes off (_run), and in a variant's second run the first's too.
        self.sessions: list[str] = []

    def shows_session(self, text: str, cut: bool) -> bool:
        """Whether `text` holds a session's value, letter case aside, as written or percent-decoded; with `cut`, for a
        text its length limit may have ended, also whether it ends in the value's first SESSION_PART characters or
        more."""
        forms = (text.lower(), unquote(re.sub(r"%[0-9A-Fa-f]?$", "", text)).lower())
        for value in (session.lower() for session in self.sessions):
            if any(value in form or (cut and any(form.endswith(value[:n]) for n in range(SESSION_PART, len(value)))) for form in forms):
                return True
        return False

    def record_shows_session(self, record: dict[str, Any]) -> bool:
        """Whether a text the page or the target chose, in a record about to be written, holds the session's value."""
        texts: set[tuple[str, int]] = set()
        for request in record["requests"]:
            texts.add((request["method"], MAX_METHOD))
            texts.add((request["path"] or "", browse.MAX_PATH))
            texts.update((name, browse.MAX_NAME) for name in (*request["request_headers"], *request["response_headers"]))
        return any(self.shows_session(text, len(text) >= limit) for text, limit in texts)

    def paused(self, session: Any, params: Any) -> None:
        """browse.Job's ledger, and the step running now for each request it keeps, written before browse.Job sends
        the browser its answer: the sync client's send lets the next queued event run before it returns, so a request
        paused while this one waits, or the next step beginning meanwhile, must not move the step written for this
        one. The test is browse.Job's own: the ledger has room and the origin allows the URL."""
        request = params.get("request") or {}
        if self.ledger_count < browse.MAX_REQUESTS and self.origin.allows(str(request.get("url", ""))):
            self.ledger_steps.append(self.step)
        super().paused(session, params)

    def landed(self, response: Any, status: int | None) -> None:
        """Keeps `status` as the last page's when `response` answers a navigation of the page's main frame to the
        origin. Each hop of a redirect is a response of its own, so the page the flow ends on is the last kept."""
        try:
            if (self.page is not None and response.frame is self.page.main_frame and response.request.is_navigation_request()
                    and self.origin.allows(str(response.url))):
                self.final_status = status
                if self.step and self.step == self.last:
                    self.final_page = status is not None
        except Exception:  # a response whose frame is gone: no page this job can name
            pass

    def response(self, response: Any) -> None:
        try:
            if apimap.relay_answered(response):
                self.landed(response, None)
                return
            self.landed(response, _status({"status": response.status}))
        except Exception:  # a response whose fields cannot be read: not one this job can count
            return
        if self.step and self.origin.allows(str(getattr(response, "url", ""))):
            self.step_reached[self.step] = True
        super().response(response)

    def settle(self) -> None:
        """Waits, within a step's time and the deadline, for the page the last click led to: a click returns once that page
        has begun to arrive. One still loading then is read as it stands."""
        ms = int(min(browse.STEP_SECONDS, self.deadline - browse.clock()) * 1000)
        try:
            self.page.wait_for_load_state("load", timeout=max(ms, 1))
        except Exception:  # not loaded in time, or gone: the read after this says what is there
            pass

    def shows_marker(self, unread: bool) -> bool:
        """Whether the page's content holds the marker now; `unread` when it cannot be read."""
        try:
            return self.marker in str(self.page.content())
        except Exception:  # gone, or on its way to another page
            return unread

    def marker_came(self, unread: bool = False, leave: float = 1) -> bool:
        """Whether the page holds the marker, read up to `reads` times more, MARKER_PAUSE milliseconds apart, while
        it does not; `unread` when the last of those reads could not be made. The wait ends while `leave` seconds are left
        before the deadline. A last step whose request a script sends
        loads no page, so there is no load to wait for."""
        for _ in range(self.reads):
            if self.shows_marker(False):
                return True
            if self.deadline - browse.clock() < leave:
                break
            try:
                self.page.wait_for_timeout(MARKER_PAUSE)
            except Exception:  # the page is gone
                break
        return self.shows_marker(unread)

    def run(self, steps: list[dict[str, str]]) -> dict[str, Any]:
        summary: dict[str, Any] = {"steps": len(steps), "steps_run": 0, "stopped": None, "failed_step": None}
        self.last = len(steps)
        for n, step in enumerate(steps, 1):
            if self.compares and n == self.last:
                # Before the last step is named, so a page the step before it led to is that step's own.
                self.settle()
                # Never out of the last step's own time: the steps before it have changed the target by now.
                self.marker_before = self.marker_came(unread=True, leave=browse.STEP_SECONDS)
            if step["type"] == "sign_in":  # signed in before the context opened
                self.step = n
                self.step_reached[n] = True
                summary["steps_run"] += 1
                continue
            ms = int(min(browse.STEP_SECONDS, self.deadline - browse.clock()) * 1000)
            if ms < 1000:
                summary["stopped"] = "deadline"
                break
            # Named once the step is sure to run, so a late request or reply never reads as a step's that the deadline
            # stopped.
            self.step = n
            try:
                if step["type"] == "open":
                    url = self.origin.url(step["path"])
                    if not self.origin.allows(url):
                        raise browse.Refused("the path leaves the origin")
                    self.opening = True
                    try:
                        answer = self.page.goto(url, timeout=ms, wait_until="load")
                    finally:
                        self.opening = False
                    if answer is not None and not _answered_by_relay(answer):
                        self.reached = True
                elif step["type"] == "click":
                    before = dict(self.waiting)
                    self.page.get_by_role(step["role"], name=step["name"], exact=True).click(timeout=ms)
                    self.await_answers(before)
                elif step["type"] == "fill":
                    self.page.get_by_role(step["role"], name=step["name"], exact=True).fill(step["value"], timeout=ms)
                else:
                    self.shots.append(self.page.screenshot(timeout=ms, type="png"))
            except Exception as exc:  # a step that fails ends the job, which still reports what it has
                summary["failed_step"] = {"step": n, "error": type(exc).__name__}
                break
            summary["steps_run"] += 1
        if self.reached:
            self.await_answers({})
        self.still_open = len(self.waiting)
        if self.marker is not None and summary["steps_run"] == len(steps):
            self.settle()
            self.marker_seen = self.marker_came()
        return summary

    def record(self, data: dict[str, Any], steps: list[dict[str, str]], ran: int) -> dict[str, Any]:
        """The workflow record of a checked HAR, written from the allow-list alone."""
        made: dict[tuple[str, str, str], deque[int]] = defaultdict(deque)
        for (method, key, body, _), step in zip(self.ledger, self.ledger_steps, strict=True):
            made[(method, key, body)].append(step)
        requests = []
        for entry in data["log"]["entries"]:
            request = entry.get("request") if isinstance(entry.get("request"), dict) else {}
            response = entry.get("response") if isinstance(entry.get("response"), dict) else {}
            url, method = str(request.get("url", "")), str(request.get("method", ""))
            sent = browse._recorded(request)
            queue = made.get((method, browse._key(url), sent)) if sent is not None else None
            # A request off the origin keeps no path, which would read as the origin's own, and each segment of a
            # path is cut at its semicolon, so a ;jsessionid= session is not kept.
            path = _path(url) if self.origin.allows(url) else None
            requests.append({
                "step": queue.popleft() if queue else None, "method": method[:MAX_METHOD], "path": path,
                "status": _status(response, NO_ANSWER), "relay_answer": _relay_answer(response),
                "blocked": str(response.get("_failureText") or "").startswith(browse.BLOCKED),
                "request_headers": _names(request), "response_headers": _names(response),
                "request_body": self._body(_request_bytes(request)), "response_body": self._body(_reply_bytes(response))})
        out_steps: list[dict[str, Any]] = []
        for n, step in enumerate(steps, 1):
            # reached only where the step ran whole: a failed step's reply is no step done.
            out_steps.append({"step": n, "type": step["type"], "ran": n <= ran,
                              "reached": n <= ran and self.step_reached.get(n, False)})
        out_steps[-1]["marker_seen"] = self.marker_seen
        # The capture gives a reply its status when its head comes, so the job's own count stands where it is more.
        replies = [entry.get("response") or {} for entry in data["log"]["entries"]]
        unanswered = sum(1 for r in replies if r.get("status", NO_ANSWER) == NO_ANSWER and "_failureText" not in r)
        return {"workflow": 1, "steps": out_steps, "requests": requests, "pending": min(max(unanswered, self.still_open), len(requests))}

    def _body(self, body: bytes | None) -> dict[str, Any]:
        return {"hmac_sha256": None if body is None else keyed(self.key, body), "bytes": None if body is None else len(body)}


def _answered_by_relay(response: Any) -> bool:
    """apimap.relay_answered, and a reply whose fields cannot be read counted as the relay's, which claims less."""
    try:
        return bool(apimap.relay_answered(response))
    except Exception:  # a reply whose fields cannot be read: not one this job can count as the target's
        return True


def _path(url: str) -> str:
    """The path of `url` with its query and fragment cut and each segment cut at its first semicolon."""
    return "/".join(segment.split(";", 1)[0] for segment in urlsplit(url).path.split("/"))[:browse.MAX_PATH]


def _status(response: dict[str, Any], low: int = 100) -> int | None:
    """The status of a response, or None for one outside `low` to 599: a target may answer 999, and the parser, which
    takes no such number, would refuse the whole call for it."""
    status = response.get("status")
    return status if isinstance(status, int) and not isinstance(status, bool) and low <= status <= 599 else None


def _relay_answer(response: dict[str, Any]) -> bool:
    """Whether a HAR reply is one of the relay's own fixed answers (apimap.relay_answered, read from the HAR)."""
    headers = response.get("headers") if isinstance(response.get("headers"), list) else []
    pairs = {str(h.get("name", "")).lower(): str(h.get("value", "")) for h in headers if isinstance(h, dict)}
    return (apimap.RELAY_ANSWERS.get(response.get("status")) == response.get("statusText")
            and pairs == apimap.RELAY_ANSWER_HEADERS)


def _names(part: dict[str, Any]) -> list[str]:
    headers = part.get("headers") if isinstance(part.get("headers"), list) else []
    return [str(h["name"])[:browse.MAX_NAME] for h in headers if isinstance(h, dict) and isinstance(h.get("name"), str)]


def _request_bytes(request: dict[str, Any]) -> bytes | None:
    post = request.get("postData")
    if post is None:
        return b""
    text = post.get("text") if isinstance(post, dict) else None
    return text.encode("utf-8", "surrogatepass") if isinstance(text, str) else None


def _reply_bytes(response: dict[str, Any]) -> bytes | None:
    import base64
    import binascii

    content = response.get("content") if isinstance(response.get("content"), dict) else {}
    text = content.get("text")
    if text is None:
        return b""
    if not isinstance(text, str):
        return None
    if content.get("encoding") == "base64":
        try:
            return base64.b64decode(text, validate=True)
        except (binascii.Error, ValueError):
            return None
    return text.encode("utf-8", "surrogatepass")


def sign_in(playwright: Any, origin: Any, a: argparse.Namespace, frame: bytearray, ms: int, first: str,
            keep: bool = False) -> tuple[dict[str, Any], list[str]] | None:
    """The sign-in POST through the relay in a request context of its own, no redirect followed, nothing recorded; the
    storage state it kept after the check and each value the session had on the way, or None when it did not sign in for
    the `first` path opened. The frame and the body buffer are zeroed once it is sent; with `keep`, a variant's first
    run, the frame stays for the second sign-in, which zeroes it."""
    body = signin_body(a, frame)
    try:
        if not keep:
            zero(frame)
        # Made inside the try, so the body is zeroed on every path, a context that cannot be made included.
        api = playwright.request.new_context(proxy={"server": f"http://{apimap.RELAY}"})
        try:
            reply = api.post(origin.url(a.signin_path), data=bytes(body), timeout=ms, max_redirects=0,
                             fail_on_status_code=False, headers={"Content-Type": CONTENT_TYPES[a.signin_kind]})
            zero(body)
            status = int(reply.status)
            reply.dispose()
            if not 200 <= status < 300:
                return None
            state = api.storage_state()
            session = session_cookie(state, a.session_name, origin.host, first) if isinstance(state, dict) else None
            if session is None:
                return None
            # The sign-in is held to the scope's check path, as signin.py's account profile holds
            # it: one GET in the same context, which carries the session the POST set, no redirect followed, and
            # signin_failed unless 2xx. So a wrong password's 200 with a cookie every visitor gets never maps the flow
            # signed out as the account.
            check = api.get(origin.url(a.check_path), timeout=ms, max_redirects=0, fail_on_status_code=False)
            checked = int(check.status)
            check.dispose()
            if not 200 <= checked < 300:
                return None
            # Read again: a target may give a new session on the check, and the flow rides the one it has now. Both values
            # are searched for in the record.
            state = api.storage_state()
            now = session_cookie(state, a.session_name, origin.host, first) if isinstance(state, dict) else None
            if now is None:
                return None
        finally:
            api.dispose()
    finally:
        zero(body)
    return dict(state), sorted({session, now})


def sent_with(cookie: dict[str, Any], host: str, path: str) -> bool:
    """Whether the browser sends `cookie` with an http request to `host` and `path` (RFC 6265 5.1.3, 5.1.4 and 5.4): it
    is not Secure, its domain is the host or, written with a leading dot, one the host is under, and its path covers
    the request's. A cookie the browser would not send leaves the flow signed out under the account's name."""
    domain, held = cookie.get("domain"), cookie.get("path")
    if cookie.get("secure") or not isinstance(domain, str) or not isinstance(held, str):
        return False
    domain, host = domain.lower(), host.lower()
    if not (host == domain.removeprefix(".") or (domain.startswith(".") and host.endswith(domain))):
        return False
    return path == held or (path.startswith(held) and (held.endswith("/") or path[len(held):].startswith("/")))


def session_cookie(state: dict[str, Any], name: str, host: str, path: str) -> str | None:
    """The value, quotes taken off, of the one session cookie of `name` that signin.py's take_session would take: one
    cookie of the name, SESSION_MIN to MAX_SESSION cookie octets (COOKIE_VALUE) (signin.py takes a shorter one too), that the browser sends with the first open
    (sent_with); None for any other."""
    cookies = state.get("cookies")
    named = [c for c in cookies if isinstance(c, dict) and c.get("name") == name] if isinstance(cookies, list) else []
    if len(named) != 1 or not isinstance(named[0].get("value"), str):
        return None
    value = str(named[0]["value"])
    if len(value) >= 2 and value[0] == value[-1] == '"':
        value = value[1:-1]
    if not (SESSION_MIN <= len(value) <= MAX_SESSION and COOKIE_VALUE.fullmatch(value)) or not sent_with(named[0], host, path):
        return None
    return value


def check_again(playwright: Any, context: Any, job: Flow, path: str) -> int | None:
    """The status the target gives the scope's check path now, asked with the cookies `context` holds, or None when it
    gave none in time or the relay answered. A request context of its own, as the sign-in's: the recorded context would
    write the request into the HAR, where the ledger has no such request."""
    ms = int(min(browse.STEP_SECONDS, job.deadline - browse.clock()) * 1000)
    if ms < 1000:
        return None
    try:
        cookies = [{key: cookie[key] for key in COOKIE_KEYS if key in cookie} for cookie in context.cookies()]
        api = playwright.request.new_context(proxy={"server": f"http://{apimap.RELAY}"},
                                             storage_state={"cookies": cookies, "origins": []})
        try:
            reply = api.get(job.origin.url(path), timeout=ms, max_redirects=0, fail_on_status_code=False)
            status = None if _answered_by_relay(reply) else _status({"status": reply.status})
            reply.dispose()
            return status
        finally:
            api.dispose()
    except Exception:  # no answer, or a context already gone: the session is not shown to hold
        return None


def context_options(har: Path, state: dict[str, Any]) -> dict[str, Any]:
    """containers/browser/browse.py's fresh context less its one switch that lets a bad certificate pass, with the signed-in storage
    state as the one thing that goes in: nothing is downloaded, no service worker, no permission, and the HAR embeds each
    request body the ledger is matched on."""
    return {"accept_downloads": False, "service_workers": "block", "permissions": [], "record_har_path": str(har),
            "record_har_content": "embed", "record_har_mode": "full", "storage_state": state}


def run(origin: Any, timeout: int, steps: list[dict[str, str]], a: argparse.Namespace, frame: bytearray,
        key: bytearray, out: Any, err: Any) -> int:
    start = browse.clock()
    end = start + timeout - browse.DEADLINE_MARGIN
    # A variant's first run is held to half the time, so the second has as long.
    jobs = [Flow(origin, end if a.skip is None else start + (end - start) / 2, key, a.marker)]
    watchdog = threading.Timer(timeout - browse.WATCHDOG_MARGIN, lambda: browse.overrun(jobs[-1], err))
    watchdog.daemon = True
    watchdog.start()
    try:
        if a.skip is None:
            code, record = _run(jobs[0], steps, a, frame, err)
        else:
            code, record = _variant(jobs, end, steps, a, frame, err)
        if record is not None:
            text = json.dumps(record)
            if len(text.encode()) > browse.MAX_HAR:  # two runs, each under it
                print(json.dumps({"summary": {"refusal": "har_over_max"}}), file=err)
                return int(browse.REFUSED)
            out.write(text)
            out.flush()
        return code
    finally:
        watchdog.cancel()
        zero(frame)
        zero(key)


def _variant(jobs: list[Flow], end: float, steps: list[dict[str, str]], a: argparse.Namespace, frame: bytearray,
             err: Any) -> tuple[int, dict[str, Any] | None]:
    """The signed steps in full, then without step --skip when the full run saw the marker and left something to show
    (worth_a_second): the call's exit code and its record of both, none for a refused run but one that never reached the
    target, whose record is kept as evidence. `jobs` gains the second run's Flow, which the watchdog then names."""
    skip = int(a.skip)
    jobs[0].compares = True
    code, full = _run(jobs[0], steps, a, frame, err, "full", keep=True)
    if full is None:
        return code, None
    record: dict[str, Any] = {"workflow_variant": 1, "skip": skip,
                              "full": {**_ended(jobs[0]), **full}, "skipped": None}
    if code:
        return code, record
    if jobs[0].marker_seen is True and not jobs[0].marker_before and worth_a_second(jobs[0], full, skip):
        jobs.append(Flow(jobs[0].origin, end, jobs[0].key, a.marker))
        jobs[1].sessions += jobs[0].sessions
        jobs[1].compares, jobs[1].reads = True, SECOND_WAITS * MARKER_READS
        code, skipped = _run(jobs[1], [*steps[:skip - 1], *steps[skip:]], a, frame, err, "skipped")
        if skipped is None:
            return code, None
        record["skipped"] = {**_ended(jobs[1]), **skipped}
    return code, record


def worth_a_second(job: Flow, record: dict[str, Any], skip: int) -> bool:
    """Whether the full run's `record` leaves anything for a run without step `skip` to show: its last page was 2xx, and its
    last step and step `skip` each changed something, as the judge reads it (verify/workflow._changes) but on whole paths, so
    a run is held back only where the judge would call it inconclusive too."""
    took: dict[int, set[tuple[str, str]]] = defaultdict(set)
    for r in record["requests"]:
        status = r["status"]
        if r["step"] and r["method"].upper() not in SAFE_METHODS and not (r["relay_answer"] or r["blocked"]) and status is not None and 200 <= status <= 399:
            took[r["step"]].add((r["method"], r["path"] or ""))
    types = [step["type"] for step in record["steps"]]
    ended = job.final_status is not None and 200 <= job.final_status <= 299
    pages = {name for n, names in list(took.items()) if types[n - 1] in READS for name in names}
    return ended and all(types[n - 1] not in READS and took[n] - pages for n in (skip, len(types)))


def _ended(job: Flow) -> dict[str, Any]:
    """How a variant's run ended: its last page's status, whether its last step loaded it, whether the page held the
    marker before that step, and what the check path answered after it."""
    return {"final_status": job.final_status, "final_page": job.final_page, "marker_before": job.marker_before,
            "check_status": job.check_status}


def _run(job: Flow, steps: list[dict[str, str]], a: argparse.Namespace, frame: bytearray, err: Any, name: str | None = None,
         keep: bool = False) -> tuple[int, dict[str, Any] | None]:
    """One run of `steps` in a browser of its own: its exit code and its record, None for a refused one, but for
    target_unreached, whose record is kept as evidence. `name`, a variant's run, is on its summary line."""
    import tempfile

    from playwright.sync_api import sync_playwright

    origin = job.origin
    named = {} if name is None else {"run": name}
    with tempfile.TemporaryDirectory(prefix="workflow-") as folder:
        har = Path(folder) / "workflow.har"
        with sync_playwright() as playwright:
            try:
                browser = apimap.launch(playwright.chromium, origin)
            except Exception as exc:
                print(json.dumps({"failed": "the browser did not start", "error": type(exc).__name__}), file=err)
                return 3, None
            full = False
            try:
                job.watch(browser)
                ms = int(min(browse.STEP_SECONDS, job.deadline - browse.clock()) * 1000)
                try:
                    signed = sign_in(playwright, origin, a, frame, ms, urlsplit(origin.url(steps[1]["path"])).path, keep)
                except Exception:  # a sign-in that timed out or failed on the way: not signed in
                    signed = None
                if signed is None:
                    job.refuse("signin_failed")
                else:
                    state, sessions = signed
                    job.sessions += sessions
                    context = browser.new_context(**context_options(har, state))
                    job.wire(context)
                    summary = job.run(steps)
                    # What a run without the marker says rests on a session that held, so only there is it asked for again.
                    if name == "skipped" and summary["steps_run"] == len(steps) and job.marker_seen is False:
                        job.check_status = check_again(playwright, context, job, a.check_path)
                    try:
                        context.close()
                    except Exception as exc:
                        if not browse._full(exc):
                            raise
                        full = True
            finally:
                try:
                    browser.close()
                except Exception as exc:
                    if not browse._full(exc):
                        raise
                    full = True
        # On signed, not on the word: the tripwire may have refused first, and no archive was written then either.
        # The summary names the first refusal.
        if signed is None:
            print(json.dumps({"summary": {**named, "refusal": job.refusal, "refused": job.refused}}), file=err)
            return browse.REFUSED, None
        for shot in job.shots:
            print(json.dumps({"hmac_sha256": keyed(job.key, shot), "bytes": len(shot)}), file=err)
        made: dict[str, Any] | None = None
        if full:
            job.refuse("tmp_full")
        else:
            data = json.loads(har.read_bytes().decode("utf-8"))
            job.checked(data)
            made = job.record(data, steps, summary["steps_run"])
            if job.record_shows_session(made):
                made = None
                job.refuse("session_in_record")
            elif len(json.dumps(made).encode()) > browse.MAX_HAR:
                summary["record"] = f"over {browse.MAX_HAR} bytes, not written"
                job.refuse("har_over_max")
    # browse.Job keeps a URL's first characters, so any of these may be one a cut ended.
    first = [[method[:MAX_METHOD], _path(shown)] for method, shown in job.unrecorded[:3]]
    if any(job.shows_session(word, True) for pair in first for word in pair):
        first, made = [], None
        job.refuse("session_in_record")
    if not job.reached:
        job.refuse("target_unreached")
    code = 0
    summary["refused"] = job.refused
    summary["targets"] = job.targets
    summary["ledger"] = {"requests": job.ledger_count, "unrecorded": None if full else len(job.unrecorded),
                         "first": first}
    if job.refusal is not None:
        summary["refusal"] = job.refusal
        code, made = browse.REFUSED, made if job.refusal == "target_unreached" else None
    print(json.dumps({"summary": {**named, **summary}}), file=err)
    return code, made


def main(argv: list[str] | None = None, stdin: Any = None) -> int:
    try:
        origin, timeout, steps, a = job_of(sys.argv[1:] if argv is None else argv)
        # The raw stream, as signin.py reads it: a buffered reader would hold the frames in its own buffer past their
        # zeroing.
        frame, key = read_frames(sys.stdin.buffer.raw if stdin is None else stdin)
    except browse.Refused as exc:
        print(json.dumps({"refused": str(exc)}), file=sys.stderr)
        return REFUSED_BEFORE
    except Stop as exc:
        print(json.dumps({"refused": str(exc)}), file=sys.stderr)
        return REFUSED_BEFORE
    return run(origin, timeout, steps, a, frame, key, sys.stdout, sys.stderr)


if __name__ == "__main__":
    sys.exit(main())
