"""A tool's model calls, carried on its standard streams and made by the harness (decision 0017).

A profile that declares `model_pipe` runs its tool with its standard input open. The harness writes the call's token
first, then one reply or refusal frame for each request frame the tool writes on its stdout; the tool's last frame is
its report, which is what its parser reads. The frame format and the shim inside the tool's container are in
modelshim.py. The tool's container opens no address for a model: the harness makes every call through
providers.send to the local model `[model_pipe]` in config/knight.toml names, pinned by digest, so the call's guard
still opens one address.

- Before the call commits, `prepare` reads `[model_pipe]` and refuses the call unless it names Ollama with a digest
  and the signed scope's `limits` set `model_calls_max` or `tokens_max`. A hosted provider is refused under every
  model_policy: a tool's prompts are shaped by what a target wrote.
- The harness reads each frame's 8-byte header alone and refuses a length past its kind's cap before it reads a byte
  of the body. Each request body goes to the strict decode in a parser sandbox session, which takes role and content
  alone from a closed set of roles. It runs in the sandbox's child where a backend exists (macOS seatbelt, Linux seccomp) and
  elsewhere in the harness process, as a parser does; the call's record shows which as `parser_sandbox`.
- Each request is reserved in the audit chain as consult reserves the advisor's, under the same budgets and counted
  with them (consult.used), then checked against the pinned digest, then sent. The chain holds hashes, lengths and
  counts, never a prompt or a reply. A halt refuses the reservation. One request is answered at a time, and none
  past the call's hard deadline, once the harness closed the pipe or once the tool's process ended.
- The whole stream is the call's evidence and counts against its output cap; the parser gets the report frame alone.
- A pipe built with a take is a call given the notebook: the feed calls the take once, right after it wrote the
  token, which is when the tool's command line starts, before Docker has made a container, so a `docker run` that
  fails its create or start has already emptied the slot. The feed writes what the take gave as one note frame, an
  empty one for an empty slot, a take that raised or gave more than MAX_NOTE bytes, or a feed that starts after the
  tool ended. The tool may write one note request frame
  (NOTE_ASK), then one note frame of its own, before its report, the note kept apart from it as `note_out`. A note
  request is a request in every other way: decoded, reserved, counted and answered as one. A note request or a note
  frame from a call given no notebook, a second of either, or a note request after the note frame ends the call. Off,
  the default, the pipe writes and takes what it did before the notebook.
- A call given the notebook keeps RESERVE_SECONDS before its hard deadline for the report that follows its note
  request: the note request's model call ends before them, and a note request read inside them is refused
  (REFUSED_RESERVE) with no model call and no chain entry, which gives the tool an empty note. The time left is asked
  again once the note request's reservation is in the chain, since that append can wait on the chain's lock: when
  none is left past the reserve, it is refused the same way, with no model call, and its reply entry says chat_no_time.
  Its answer is queued for the tool before its reply entry is written, which can wait on the lock again. The pipe
  says when it refused a note request for the reserve (`reserve_refused`). An attack turn's request is never refused
  or cut for the reserve: it is served as on a pipe without the notebook.

This module imports consult and providers only inside a call, so `knight run` loads a model client only for a call that
declares the pipe.
"""

from __future__ import annotations

import hashlib
import json
import os
import queue
import re
import secrets
import threading
import time
import tomllib
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any

from knight import audit, commit, daemons, failure, modelrequest, modelshim, parse, parsers, sandbox
from knight.gate import repo_root

CALL, REPLY = "model_pipe_call", "model_pipe_reply"
# The most request frames one approved turn of the red teaming attack may write, its profile's requests weight for
# max_turns, and the most weight any profile may give an input (profile.PIPE_WEIGHT_MAX, which a test holds equal).
# The pipe takes the cap the profile states for the call (profile.Profile.pipe_requests).
FRAMES_PER_TURN = 4
# The most temperature a profile may sign, in tenths: 10 is 1.0, the most Ollama's
# documented range uses. profile.MAX_TEMPERATURE is held equal by a test.
MAX_TEMPERATURE = 10
# The most bytes of frames one call may write, the report's among them.
MAX_CALL_BYTES = 8 * 1024 * 1024
# The shim refuses a request past these before it writes a frame; the decode holds every frame to them again.
MAX_MESSAGES = modelshim.MAX_MESSAGES
MAX_CONTENT = modelshim.MAX_CONTENT
ROLES = modelshim.ROLES

# Why a call is refused before its commit.
OFF = "the profile declares a model pipe, and [model_pipe] in knight.toml names no provider, so the call is refused"
CONFIG_REFUSED = "the [model_pipe] configuration cannot be used"
HOSTED_REFUSED = ("[model_pipe] names {provider}, a hosted provider, and a tool's model calls go only to a local model pinned by digest,"
                  " whatever the scope's model_policy, since a target can shape a tool's prompts")
NO_PIN = "[model_pipe] names no digest, and a tool's model calls go only to a model pinned by digest"
NO_BUDGET = "the profile declares a model pipe, and the signed scope's limits set neither model_calls_max nor tokens_max, so its model calls would have no budget"

# Why a call's stream ended it, in fixed words that quote nothing of it.
FRAME_SHORT = modelshim.SHORT
FRAME_FORMAT = modelshim.FORMAT
FRAME_KIND = modelshim.KIND
FRAME_CAP = modelshim.PAST_CAP
# The request cap is the profile's for the call's approved inputs (profile.Profile.pipe_requests): max_turns sets it for
# red_teaming and suggest, max_turns and max_backtracks for crescendo, and width times max_turns for pair.
FRAMES_CAP = "the tool wrote more model requests than its profile's cap for its approved inputs allows"
BYTES_CAP = "the tool's model pipe frames passed the cap on one call's bytes"
REQUEST_REFUSED = "a model request frame was refused by the strict decode"
AFTER_REPORT = "the tool wrote a frame after its report frame"
NO_REPORT = "the tool wrote no report frame"
CHAIN = "a model call could not be reserved in the audit chain"
PIPELINED = "the tool wrote a model request frame while the answer to its last one was still owed"
NOTE_OFF = "the tool wrote a note frame or a note request frame, and its call was given no notebook"
NOTE_TWICE = "the tool wrote a second note frame"
NOTE_ASKED_TWICE = "the tool wrote a second note request frame"
NOTE_ASKED_LATE = "the tool wrote a note request frame after its note frame"
# Any other error the frames raised, an answer UTF-8 cannot encode among them: the pipe's own,
# so it ends the call with an outcome and never leaves consume.
FAULT = "the harness could not handle a model pipe frame"
ERRORS = (FRAME_SHORT, FRAME_FORMAT, FRAME_KIND, FRAME_CAP, FRAMES_CAP, BYTES_CAP, REQUEST_REFUSED, AFTER_REPORT, NO_REPORT, CHAIN, PIPELINED,
          NOTE_OFF, NOTE_TWICE, NOTE_ASKED_TWICE, NOTE_ASKED_LATE, FAULT)

# What the harness answers a request it does not send, fixed words in a refusal frame.
REFUSED_BUDGET = b"the run's model budget refuses this call"
REFUSED_PIN = b"the local model's digest is not the pinned one, so nothing was sent"
REFUSED_MODEL = b"the model gave no answer"
REFUSED_REPLY = b"the model's reply is past the pipe's cap"
REFUSED_HALTED = b"the engagement is halted, so no model call is made"
REFUSED_RESERVE = b"the call's time left is kept for its report, so no model call is made"

# The notebook's reserve: the seconds before the hard deadline a call given the notebook keeps for the report
# that follows its note request, the one request the reserve holds. The pipe reads the hard deadline
# (commit.hard_deadline), and box.run kills the tool at the profile's timeout from its start, which falls before it by
# up to CALL_BUDGET_SECONDS (a tool started as its budget starts) plus TOOL_GRACE_SECONDS, 210 seconds. That leaves
# REPORT_SECONDS before the earliest kill for what the tool does once its note request is answered or refused: the
# shim's bounded close, the export, the note frame and the report frame. 270 seconds in all, about 15% of PyRIT's
# 1,800; since it costs the note alone and never an attack turn, it is not cut below that.
REPORT_SECONDS = 60
RESERVE_SECONDS = REPORT_SECONDS + commit.CALL_BUDGET_SECONDS + commit.TOOL_GRACE_SECONDS

HEX = b"0123456789abcdef"
# The one shape of a digest the chain takes from the model runner: its listing is text from outside Knight.
DIGEST = re.compile(r"[0-9a-f]{64}")
# Why a call that was not answered failed, as its model_pipe_reply entry says it: the digest
# lookup's word or the chat's, each a providers word with its step, digest_mismatch for a lookup that found another
# digest, chat_no_time for a lookup that left the chat no time, and unknown for a word outside this set. Never the
# provider's text. config/schemas/model-pipe-reply.schema.json pins the same set, and the status number beside *_status alone.
_KINDS = ("timeout", "connection", "redirect", "oversize", "status", "malformed")
REASONS = frozenset({*(f"digest_{k}" for k in (*_KINDS, "unlisted", "no_digest", "mismatch")),
                     *(f"chat_{k}" for k in (*_KINDS, "no_time")), "unknown"})
CHUNK = 65536
# The reply entry written in place of one config/schemas/model-pipe-reply.schema.json refuses, or when the schema cannot be
# read: fixed words and nulls, quoting nothing of the call. It names no call, so consult.used counts
# the call's reservation at its worst case.
REPLY_SCHEMA = "model-pipe-reply.schema.json"
FALLBACK: dict[str, Any] = {
    "call": None, "call_id": None, "status": "error", "model_returned": None, "model_matched": None, "digest": None,
    "input_tokens": None, "output_tokens": None, "counted": None, "seconds": None, "reply_sha256": None, "reply_bytes": None,
    "reason": "unknown", "http_status": None,
}


class _Stop(Exception):
    """The stream ends the call; the message is one of ERRORS."""


def failed_why(found: Any, reply: Any, left: float) -> tuple[str | None, int | None]:
    """The reply entry's reason (a REASONS word, or None for a call answered or refused by the provider) and the status
    number beside a *_status word, from the digest lookup `found` (providers.Digest), the `reply`, and the seconds the
    lookup `left` for the chat. A word outside REASONS is written unknown, and the number only beside *_status, only
    an int from 100 to 599 (providers.http_status)."""
    from knight import providers

    if reply.status in ("answered", "refused"):
        return None, None
    if reply.status == "not_called":
        step, word, number = "digest", found.reason or "mismatch", found.http_status
    elif left <= 0:
        step, word, number = "chat", "no_time", None
    else:
        step, word, number = "chat", reply.reason, reply.http_status
    reason = f"{step}_{word}" if f"{step}_{word}" in REASONS else "unknown"
    return reason, providers.http_status(number) if reason.endswith("_status") else None


def checked(done: dict[str, Any]) -> dict[str, Any]:
    """`done` when config/schemas/model-pipe-reply.schema.json takes it, else a copy of FALLBACK, so the write fails closed
    without losing the reply entry."""
    from knight import schema

    found: list[str] = []
    try:
        loaded = json.loads((repo_root() / "config/schemas" / REPLY_SCHEMA).read_text(encoding="utf-8"))
        schema.validate(done, loaded, loaded, REPLY, found)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return dict(FALLBACK)
    return done if not found else dict(FALLBACK)


def named(reply: Any, config: dict[str, Any]) -> str | None:
    """The reply entry's model_returned: the configured model when the reply names exactly it, else None, so no word
    of the provider's choosing reaches the chain."""
    return config["model"] if reply.model == config["model"] else None


def counts(reply: Any, worst: dict[str, Any], left: float) -> tuple[str, int, int]:
    """What the reply entry counts for one call: (counted, input_tokens, output_tokens).

    None for a call that asked no model. The provider's counts only when each is at most the reservation's worst case,
    since they are numbers of the model server's choosing that consult.used sums into the budget; past it or missing,
    the worst case, counted bound. A count under what the model used cannot be told from the reply,
    and known-gaps.md says what it spends."""
    if reply.status == "not_called" or (reply.status == "error" and left <= 0):
        return "none", 0, 0
    tokens_in, tokens_out = reply.input_tokens, reply.output_tokens
    if tokens_in is not None and tokens_out is not None and tokens_in <= worst["input_tokens"] and tokens_out <= worst["output_tokens"]:
        return "provider", tokens_in, tokens_out
    return "bound", worst["input_tokens"], worst["output_tokens"]


def _answer(reply: Any, text: bytes | None, reserved: bool) -> tuple[int, bytes]:
    """The frame that answers one request from its `reply` and that reply's `text`: REFUSED_RESERVE for a note request
    the reserve refused once reserved (`reserved`), else the reply, or the refusal that says why there is none."""
    if reserved:
        return modelshim.REFUSAL, REFUSED_RESERVE
    if reply.status == "not_called":
        return modelshim.REFUSAL, REFUSED_PIN
    if reply.text is None or text is None:
        return modelshim.REFUSAL, REFUSED_MODEL
    answer = json.dumps({"content": reply.text}).encode()
    if len(answer) > modelshim.MAX_REPLY:
        return modelshim.REFUSAL, REFUSED_REPLY
    return modelshim.REPLY, answer


def _token() -> bytearray:
    """A fresh token as 64 hex bytes, built without an immutable copy; the raw bytes are zeroed."""
    raw = bytearray(os.urandom(modelshim.TOKEN_BYTES // 2))
    token = bytearray(modelshim.TOKEN_BYTES)
    for i, b in enumerate(raw):
        token[2 * i], token[2 * i + 1] = HEX[b >> 4], HEX[b & 15]
        raw[i] = 0
    return token


# --- the strict decode ------------------------------------------------------------------------------------------


# The decode is modelrequest.decode_request, in a module that imports knight.parse alone, since the sandbox's child
# imports the module that holds its parser, and this one pulls in ctypes, which the macOS profile refuses.
decode_request = modelrequest.decode_request
_checked = modelrequest.checked

# The decode as the parser sandbox runs it. It is in no registry: no profile names it, and its records are checked
# here, never by parsers.check_records.
REQUEST_PARSER = parsers.Parser("model_pipe_request_v1", "tool", decode_request, "messages", None, {})


class _Decode(sandbox.Session):
    """The parser sandbox's session for one request body, in the child where a backend exists."""

    def finish(self) -> list[dict[str, Any]]:
        if self._child is None:
            return decode_request(bytes(self._held))
        answer = sandbox.decode(self._child.answer())
        if answer["kind"] != "ok":
            raise parse.ParseError(REQUEST_REFUSED)
        return _checked(answer["records"])


def decoded(body: bytes) -> list[dict[str, Any]]:
    session = _Decode.open(REQUEST_PARSER)
    try:
        for start in range(0, len(body), sandbox.CHUNK):
            session.feed(body[start:start + sandbox.CHUNK])
        return session.finish()
    finally:
        session.close()


# --- the configuration ------------------------------------------------------------------------------------------


def load_config(path: Path | None = None) -> dict[str, Any]:
    """`[model_pipe]` in knight.toml, read by consult's rules for an advisor table; a missing table is off."""
    from knight import consult

    path = path or repo_root() / "config" / "knight.toml"
    try:
        doc = tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {"provider": "off"}
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise consult.ConsultError(f"cannot read {path}: {exc}") from exc
    table = doc.get("model_pipe")
    if isinstance(table, dict) and "prices" in table:
        raise consult.ConsultError("[model_pipe] holds prices, and a local model has no bill")
    return consult.validate_config(doc, section="model_pipe")


def config_refusal(config: dict[str, Any], scope: dict[str, Any]) -> str | None:
    """Why a call that declares a model pipe may not start under `config` and the signed `scope`, or None."""
    provider = config.get("provider", "off")
    if provider == "off":
        return OFF
    if provider != "ollama":
        return HOSTED_REFUSED.format(provider=provider)
    if not config.get("digest"):
        return NO_PIN
    limits = scope.get("limits") if isinstance(scope.get("limits"), dict) else {}
    if "model_calls_max" not in limits and "tokens_max" not in limits:
        return NO_BUDGET
    return None


def prepare(scope: dict[str, Any], path: Path | None = None) -> tuple[dict[str, Any] | None, str | None]:
    """The pipe's configuration for a call under the signed `scope`, or None and why the call is refused."""
    from knight import consult

    try:
        config = load_config(path)
    except consult.ConsultError as exc:
        return None, f"{CONFIG_REFUSED}: {exc}"
    why = config_refusal(config, scope)
    return (None, why) if why else (config, None)


# --- the pipe ---------------------------------------------------------------------------------------------------


class _Kept:
    """The handed stdout, with every byte read from it kept as the call's evidence."""

    def __init__(self, handed: daemons.Handed, kept: bytearray) -> None:
        self._handed, self._kept = handed, kept

    def read(self, n: int = -1) -> bytes:
        chunk = self._handed.read(n)
        self._kept += chunk
        return chunk


class Pipe:
    """One call's model pipe: `feed` writes the tool's stdin, `consume` reads its stdout (daemons.Feed and Consumer).

    `stream` is every byte of the tool's stdout, `report` its report frame's body, and `error` why the stream ended
    the call, in fixed words, or None. The token lives in this object alone and is zeroed once written.

    `max_requests` is the most request frames the call may write, the cap its profile states for its inputs
    (profile.Profile.pipe_requests, run.pipe_requests); one more ends the call (FRAMES_CAP).

    `deadline` is the call's hard deadline (commit.hard_deadline), read against `clock`: no feed write waits past it
    and no model call is made, or waited for, past it. One request is answered at a time: a request frame read while
    the answer to the last one is owed ends the call (PIPELINED). Once the harness closes the pipe, the tool's
    process has ended or the deadline has passed, a request frame read after is answered by no model call at all.

    `take` gives the call the notebook: the feed calls it once, with its `ended` event, right after it wrote the token,
    so when the tool's command line starts, before Docker has made a container, and a `docker run` that fails its
    create or start has already emptied the slot. The feed writes the bytes it gives as one note frame. It is not called once the tool's process has ended or the pipe is
    closed, and a take that raises or gives more than MAX_NOTE bytes is written as an empty note frame. None, the
    default, gives no notebook, and the pipe then refuses any note frame or note request frame (NOTE_OFF). `note_out`
    is the body of the one note frame the tool wrote before its report, or None. A pipe given the notebook keeps
    RESERVE_SECONDS before the deadline for the tool's report: the model call for its one note request ends before
    them, and a note request read inside them, or whose reservation waited into them, is answered REFUSED_RESERVE and
    sets `reserve_refused`. Its other requests are served as a pipe without the notebook serves them.
    """

    def __init__(self, engagement: str, call_id: str, config: dict[str, Any], limits: dict[str, Any], max_requests: int, cap: int, deadline: datetime,
                 clock: Callable[[], datetime] = lambda: datetime.now(UTC), temperature: int = 0,
                 take: Callable[[threading.Event], bytes] | None = None,
                 halted: Callable[[list[dict[str, Any]]], bool] | None = None) -> None:
        # Whether the engagement is halted, asked with the verified chain before each model call is reserved. Without one no resume counts.
        self._halted = halted if halted is not None else lambda entries: audit.halt_stands(engagement, entries, None, None)
        self.engagement, self.call_id, self.config, self.limits = engagement, call_id, config, limits
        self.max_requests = max_requests
        # The signed temperature in tenths: 0, every call but one whose profile names one, sends
        # temperature 0 and no seed as before, and its model call entries are as before. Above 0, one seed is drawn from
        # the operating system for the whole call and sent on each of its model requests, and each model call entry
        # records both, so a run is one draw, a fresh one for every call, and the record says which.
        if type(temperature) is not int or not 0 <= temperature <= MAX_TEMPERATURE:
            raise ValueError(f"a pipe's temperature is a whole number of tenths from 0 to {MAX_TEMPERATURE}")
        self.temperature = temperature
        self.seed: int | None = secrets.randbits(32) if temperature > 0 else None
        self.cap = cap
        self._deadline, self._clock = deadline, clock
        self._token = _token()
        self._queue: queue.Queue[tuple[int, bytes] | None] = queue.Queue()
        self._lock = threading.Lock()
        # Set by close; `_ended` is the feed's event, set once the tool's process has ended; `_owed` while an answer is.
        self._stopped = threading.Event()
        self._ended: threading.Event | None = None
        self._owed = False
        self._handed: daemons.Handed | None = None
        self.stream = bytearray()
        self.report: bytes | None = None
        self.error: str | None = None
        # The failure class of a chain error that ended the call (CHAIN), else None: the class the error carries, so a
        # lock still held is infra_transient (audit.LockTimeout), and any other chain error policy, as the commit's own
        # arm classes it (failure.of_error). Every other error is the tool's stream, class tool.
        self.error_class: str | None = None
        self.requests = 0
        # The notebook: whether the call is given it, the take the feed calls once for the note it hands the tool
        # (None once called, or for a call given no notebook), and the note frame's body the tool wrote, None until one
        # is read.
        self.notebook = take is not None
        self._take = take
        self.note_out: bytes | None = None
        # Whether the tool wrote its one note request frame, and whether the reserve refused it.
        self._asked = False
        self.reserve_refused = False

    @property
    def seen(self) -> int:
        """Every byte the tool wrote on its stdout, handed or dropped."""
        return 0 if self._handed is None else self._handed.seen

    def failure(self, returncode: int | None) -> str | None:
        """Why the stream fails the call: its error, or no report from a tool that exited 0."""
        if self.error is not None:
            return self.error
        if returncode == 0 and self.report is None:
            return NO_REPORT
        return None

    def _zero(self) -> None:
        with self._lock:
            for i in range(len(self._token)):
                self._token[i] = 0

    def _left(self) -> float:
        """The seconds left before the call's hard deadline."""
        return (self._deadline - self._clock()).total_seconds()

    def _over(self) -> bool:
        """Whether no model call may be made now: the harness closed the pipe, the process ended or the deadline passed."""
        ended = self._ended
        return self._stopped.is_set() or (ended is not None and ended.is_set()) or self._left() <= 0

    def close(self) -> None:
        """The call is over: the token is zeroed, the feed ends and no model call is made after."""
        self._stopped.set()
        self._zero()
        self._queue.put(None)

    def _taken(self, ended: threading.Event) -> bytes:
        """The note the take gives, called once: empty once the tool's process has ended or the pipe is closed, and
        for a take that raises or gives more than MAX_NOTE bytes, which the tool is never handed."""
        take, self._take = self._take, None
        if take is None or ended.is_set() or self._stopped.is_set():
            return b""
        try:
            note = take(ended)
        except Exception:
            return b""
        return note if len(note) <= modelshim.MAX_NOTE else b""

    def feed(self, stream: IO[bytes], ended: threading.Event) -> None:
        """The token, then the note for a call given the notebook, then each answer as it is ready, until the stream's
        end, the process's end or the deadline."""
        self._ended = ended
        try:
            with self._lock:
                stream.write(modelshim.HEADER.pack(modelshim.VERSION, modelshim.TOKEN, 0, len(self._token)))
                stream.write(self._token)
            stream.flush()
        finally:
            self._zero()
        if self.notebook:
            # Taken here, once the tool's command line has started and its token is written, never at the commit: a
            # call stopped before its tool starts takes nothing. Docker has made no container yet, so a `docker run`
            # that fails its create or start has already emptied the slot.
            stream.write(modelshim.frame(modelshim.NOTE_IN, self._taken(ended)))
            stream.flush()
        while True:
            left = self._left()
            if left <= 0 or self._stopped.is_set() or (ended.is_set() and self._queue.empty()):
                return
            try:
                item = self._queue.get(timeout=left)
            except queue.Empty:
                return
            if item is None:
                return
            # The answer is no longer owed once it is on its way, so the tool's next request, which it writes only once
            # it has read this one, is never read as written ahead of it.
            self._owed = False
            stream.write(modelshim.frame(*item))
            stream.flush()

    def consume(self, handed: daemons.Handed) -> None:
        self._handed = handed
        reader = _Kept(handed, self.stream)
        try:
            self._frames(reader)
        except modelshim.FrameError as exc:
            self.error = str(exc)
        except _Stop as exc:
            self.error = str(exc)
            if self.error == CHAIN:
                self.error_class = failure.of_error(exc, failure.POLICY)
        except Exception:
            # An error the frames raised that no arm above names: the pipe's own, in fixed words, so the call ends with
            # an outcome where it would otherwise end with none.
            self.error = FAULT
        finally:
            self._queue.put(None)
            # The rest of the stream is evidence too, read to its end under the same limit.
            while reader.read(CHUNK):
                pass

    def _frames(self, reader: _Kept) -> None:
        total = 0
        while True:
            head = modelshim.read_header(reader, modelshim.TOOL_CAPS)
            if head is None:
                return
            if self.report is not None:
                raise _Stop(AFTER_REPORT)
            kind, length = head
            total += modelshim.HEADER.size + length
            if total > MAX_CALL_BYTES:
                raise _Stop(BYTES_CAP)
            if kind == modelshim.NOTE_ASK:
                # The note request: once, before the note frame, on a call given the notebook; then a request like any.
                if not self.notebook:
                    raise _Stop(NOTE_OFF)
                if self._asked:
                    raise _Stop(NOTE_ASKED_TWICE)
                if self.note_out is not None:
                    raise _Stop(NOTE_ASKED_LATE)
                self._asked = True
            if kind in (modelshim.REQUEST, modelshim.NOTE_ASK):
                if self._owed:
                    raise _Stop(PIPELINED)
                self.requests += 1
                if self.requests > self.max_requests:
                    raise _Stop(FRAMES_CAP)
            elif kind == modelshim.NOTE_OUT:
                # A note is no request: it counts toward no cap of requests and owes no answer.
                if not self.notebook:
                    raise _Stop(NOTE_OFF)
                if self.note_out is not None:
                    raise _Stop(NOTE_TWICE)
            body = modelshim.read_body(reader, length)
            if kind == modelshim.REPORT:
                self.report = body
                continue
            if kind == modelshim.NOTE_OUT:
                self.note_out = body
                continue
            try:
                messages = decoded(body)
            except (parse.ParseError, sandbox.SandboxError, parsers.FieldError) as exc:
                raise _Stop(REQUEST_REFUSED) from exc
            if self._over():
                # Nothing would read an answer: no model call is reserved or made, and the rest is still read as evidence.
                continue
            self._owed = True
            if kind == modelshim.NOTE_ASK:
                if self._left() < RESERVE_SECONDS:
                    # The rest of the time is the report's: refused before it is reserved, so no model call and no entry.
                    self.reserve_refused = True
                    self._queue.put((modelshim.REFUSAL, REFUSED_RESERVE))
                    continue
                refused = self._call(body, messages, RESERVE_SECONDS)
                if refused is not None:
                    # Refused at its reservation; an answer once reserved is already queued.
                    self._queue.put(refused)
                continue
            answer = self._call(body, messages)
            if answer is not None:
                self._queue.put(answer)

    def _call(self, body: bytes, messages: list[dict[str, Any]], kept: float = 0) -> tuple[int, bytes] | None:
        """One model call for one request, reserved and recorded as consult records the advisor's, ending `kept`
        seconds before the hard deadline at the latest; the frame to answer. A note request (`kept`) whose reservation
        leaves no time past the reserve makes no model call and is answered REFUSED_RESERVE, and once reserved its
        answer is queued here before its reply entry, so None is returned for it; a refusal before the reservation is
        returned."""
        from knight import consult, providers

        config, limits = self.config, self.limits
        worst = consult.worst_case(config, messages)
        now = datetime.now(UTC)
        held: dict[str, Any] = {}

        def reserve(entries: list[dict[str, Any]]) -> str | None:
            # Asked under the chain's lock, so a halt written before the reservation refuses it.
            if self._halted(entries):
                held["halted"] = True
                return REFUSED_HALTED.decode()
            calls = consult.used(entries)
            problem, _ = consult.budget_problem(limits, calls, worst, config, now)
            if problem:
                held["budget"] = problem
                return problem
            held["timeout"] = consult._timeout(limits, calls, config)
            return None

        data = {
            "call_id": self.call_id, "provider": config["provider"], "model": config["model"], "endpoint": consult.endpoint(config),
            "digest": config["digest"], "request_sha256": hashlib.sha256(body).hexdigest(), "request_bytes": len(body),
            "messages": len(messages), "worst": worst,
            **({"temperature": self.temperature, "seed": self.seed} if self.seed is not None else {}),
        }
        try:
            call = audit.append(self.engagement, CALL, data, check=reserve)
        except audit.AuditError as exc:
            if "halted" in held:
                return modelshim.REFUSAL, REFUSED_HALTED
            if "budget" in held:
                return modelshim.REFUSAL, REFUSED_BUDGET
            raise _Stop(CHAIN) from exc
        started = time.monotonic()
        # A note request's call ends where the reserve for the report begins; any other ends by the hard deadline.
        spare = self._left() - kept
        timeout = min(float(held["timeout"]), spare)
        found: Any = None
        seen: str | None = None
        refused = bool(kept) and spare <= 0
        if refused:
            # The reservation waited on the chain's lock into the reserve: no model call, and the reply entry says no
            # time was left, so the call counts nothing.
            self.reserve_refused = True
            left = spare
            reply = providers.Reply(status="error", error="timeout")
        else:
            found = providers.ollama_digest_word(config["base_url"], config["model"], max(1.0, min(timeout, consult.DIGEST_TIMEOUT)))
            seen = found.digest
            left = timeout - (time.monotonic() - started)
            if seen != config["digest"]:
                reply = providers.Reply(status="not_called")
            elif left <= 0:
                reply = providers.Reply(status="error", error="timeout")
            elif self.seed is None:
                # A call at 0 is made as an older Knight made every call: temperature 0 and no seed.
                reply = providers.ollama_chat(config["base_url"], config["model"], messages, None, config["max_tokens"], left)
            else:
                reply = providers.ollama_chat(config["base_url"], config["model"], messages, None, config["max_tokens"], left,
                                              temperature=self.temperature / 10, seed=self.seed)
        reason, number = failed_why(found, reply, left)
        seconds = round(time.monotonic() - started, 3)
        counted, tokens_in, tokens_out = counts(reply, worst, left)
        text = reply.text.encode("utf-8") if reply.status == "answered" and reply.text is not None else None
        done = {
            "call": call["seq"], "call_id": self.call_id,
            "status": {"answered": "answered", "refused": "refused_by_provider", "not_called": "not_called"}.get(reply.status, "error"),
            "model_returned": named(reply, config), "model_matched": named(reply, config) is not None, "digest": seen if seen is not None and DIGEST.fullmatch(seen) else None, "input_tokens": tokens_in, "output_tokens": tokens_out, "counted": counted,
            "seconds": seconds, "reply_sha256": None if text is None else hashlib.sha256(text).hexdigest(),
            "reply_bytes": None if text is None else len(text), "reason": reason, "http_status": number,
        }
        answer = _answer(reply, text, refused)
        if kept:
            # A note request's answer goes to the tool before its reply entry, whose append can wait on the chain's
            # lock into the time kept for the report.
            self._queue.put(answer)
        try:
            audit.append(self.engagement, REPLY, checked(done))
        except audit.AuditError:
            # The reservation stays in the chain, so the call counts at its worst case.
            pass
        return None if kept else answer
