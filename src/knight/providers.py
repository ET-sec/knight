"""Knight's two model clients: Ollama's chat endpoint and Anthropic's Messages API.

Two users call them: the advisor's calls (consult.py), and a tool's model pipe
calls (modelpipe.py), which reach Ollama alone.

Decision 0005 asks for each hosted provider's official software development
kit (SDK) behind a small Knight adapter, and one OpenAI-compatible adapter for
local servers. Knight pins neither the `anthropic` package nor an OpenAI
client, and adding a package to the process that holds the API key is the
trust decision 0005 is about, so both adapters here speak HTTP through the
Python standard library instead. Each one normalizes the same three things the
SDK adapters would: the reply text, refusal detection and usage accounting.

- Ollama is reached at its native `/api/chat`, which takes `format` and
  `think` (off). `format` is sent only when the advisor gives its proposal
  schema, so the runner constrains the reply to it; a model pipe call sends
  none. Its OpenAI-compatible endpoint takes neither in the same form.
- Anthropic is reached at `https://api.anthropic.com/v1/messages` with an API
  key from the environment and nothing else: no Claude.ai sign-in, no server
  side fallback to another model, no retry. Each model is asked in the shape
  ANTHROPIC_MODELS holds for it, and a model that table does not hold is
  never asked. A reply with stop reason `refusal` is a refusal, recorded with
  its category and never retried; a reply that stopped for any reason but
  `end_turn`, a cut off one included, is an error and is never read.

Every request goes through `send`: http or https only, no proxy (the
environment's proxy settings are never read), no redirect followed, Transport
Layer Security (TLS) verified with the system's certificate store, and at most
MAX_BODY bytes read. The timeout covers the whole exchange: the name lookup,
the connection, the TLS handshake, sending the request and every read run in
one worker thread, and `send` waits for it only until the deadline. Past the
deadline the exchange is cancelled and its connection shut down, and `send`
reports a timeout. The thread checks for that after the name lookup and after
connecting, so a request is never sent once `send` has given up, and a server
that answers one byte at a time, or a lookup that hangs, cannot hold the call
past its timeout. Each read is also given only the time left, and a body that
ends before its stated length is an error, never a reply. Tests replace
`send`, so no test reaches the network.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from collections.abc import Mapping
from types import MappingProxyType
from typing import Any, Callable, NamedTuple
from urllib.parse import urlsplit

from knight import output, parse

# The most bytes read from one response. A proposal reply is a few kilobytes; the advisor reads at most 64 KiB of text.
MAX_BODY = 256 * 1024
CHUNK = 16 * 1024
# Statuses that would send the request elsewhere. Knight never follows one.
REDIRECTS = {301, 302, 303, 307, 308}
ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"


class AnthropicShape(NamedTuple):
    """How one Anthropic model is asked: the `thinking` field and `output_config.effort`, each left out when None."""

    thinking: tuple[tuple[str, str], ...] | None
    effort: str | None


# Every Anthropic model the advisor may ask, by exact model ID, with the request shape that model accepts. A model
# this table does not hold is refused by name before any request is sent: no shape is assumed for it, because one
# shape sent to every model is what the live run of 2026-11-14 found broken (Claude Sonnet 5.5 and Claude Opus 5.5
# answered `thinking: disabled` with HTTP 400). Checked against Anthropic's API reference and that run:
# - claude-sonnet-5 and claude-haiku-5-5 accept thinking disabled at their default effort (medium for Haiku 5.5),
#   and both answered so live; effort is left at that default.
# - claude-sonnet-5-5 refuses disabled; `between_tools`, with no other field, is its thinking off, accepted at effort
#   high or below.
# - claude-opus-5-5 cannot turn thinking off at any effort, so `thinking` is left out and effort is set low. Its
#   thinking counts toward max_tokens and is billed as output, so the worst case consult reserves (max_tokens out)
#   still bounds it.
ANTHROPIC_MODELS: Mapping[str, AnthropicShape] = MappingProxyType(
    {
        "claude-sonnet-5": AnthropicShape(thinking=(("type", "disabled"),), effort=None),
        "claude-haiku-5-5": AnthropicShape(thinking=(("type", "disabled"),), effort=None),
        "claude-sonnet-5-5": AnthropicShape(thinking=(("type", "between_tools"),), effort="low"),
        "claude-opus-5-5": AnthropicShape(thinking=None, effort="low"),
    }
)
# The one stop reason whose reply is read as an answer. `refusal` is a refusal; every other stop, `max_tokens` above
# all, is a failed call in fixed words, so a reply cut off by its token cap is never read as a short plan.
ANSWERED_STOP = "end_turn"
# The statuses at which Anthropic refuses a request before any model work and bills nothing, each with the error type
# its documentation gives for it. A reply at one of them counts no tokens and no dollars, but only with Anthropic's own
# error body ({"type": "error", "error": {"type": ..., "message": ...}}) naming that same type. Any other status, a 5xx
# above all, any other type, and any body that does not parse that way may have run, and is counted at its worst case.
# This is an allow list: a status is added here only from the provider's documentation (owner's choice B for D2,
# 2026-11-14).
ANTHROPIC_UNBILLED: Mapping[int, str] = MappingProxyType(
    {
        400: "invalid_request_error",
        401: "authentication_error",
        403: "permission_error",
        404: "not_found_error",
        413: "request_too_large",
        429: "rate_limit_error",
    }
)
# A 400 that says the output was blocked comes after model work: Anthropic's output content filter answers with it once
# the model has written. It is never unbilled.
OUTPUT_BLOCKED = "output blocked"
# A provider's error text is shown, cleaned and cut to this length.
MESSAGE_MAX = 300
# The one shape a digest Ollama lists is read in, as consult.DIGEST takes a pinned one: sha256: or not, then 64
# lower-case hexadecimal digits. Anything else is malformed, in words that quote none of it.
LISTED_DIGEST = re.compile(r"(sha256:)?[0-9a-f]{64}")
DIGEST_MALFORMED = "malformed: Ollama lists a digest for the model that is not 64 hexadecimal digits"

Send = Callable[[str, str, dict[str, str], bytes | None, float], tuple[int, bytes]]


class ProviderError(Exception):
    """The exchange failed before a reply could be read: a timeout, a refused connection, a redirect or an oversized body."""

    def __init__(self, kind: str, message: str):
        super().__init__(message)
        self.kind = kind


@dataclass
class Reply:
    """One model call, normalized. `status` is answered, refused or error, or not_called when consult stopped the call before the model was asked."""

    status: str
    text: str | None = None
    model: str | None = None
    stop: str | None = None
    category: str | None = None
    input_tokens: int | None = None
    output_tokens: int | None = None
    error: str | None = None
    notes: list[str] = field(default_factory=list)
    # True only for an error the provider billed nothing for: a status in its unbilled allow list with the
    # provider's own error body naming that status's error type, and not a blocked output (ANTHROPIC_UNBILLED).
    # consult counts such a call at no tokens and no dollars.
    unbilled: bool = False
    # Why a call that was not answered failed, one word of REASONS, never the provider's text, and the
    # status the HTTP library parsed, 100 to 599, beside the word `status` alone. None for an answer.
    reason: str | None = None
    http_status: int | None = None


# The closed words a Reply or a digest lookup names its failure by: a ProviderError's own kind, a non-200 answer, a
# reply with nothing to read, and Anthropic's own (a model the table does not hold, a cut off or unexpected stop); and
# for the digest lookup, a model Ollama does not list or lists with no digest.
REASONS = frozenset({"timeout", "connection", "redirect", "oversize", "status", "malformed", "unsupported", "cut_off",
                     "unexpected_stop", "unlisted", "no_digest"})


def http_status(status: object) -> int | None:
    """`status` when it is an int from 100 to 599, the range an HTTP status has; else None. A bool is not taken."""
    return status if type(status) is int and 100 <= status <= 599 else None


class Digest(NamedTuple):
    """What a digest lookup found: the digest, or None with why (provider words, for a person) and its REASONS word, and
    the parsed status beside the word `status`."""

    digest: str | None
    why: str | None
    reason: str | None
    http_status: int | None


def _read(resp: Any, deadline: float, sock: socket.socket | None = None) -> bytes:
    """The body, read as it arrives, each read given only the time left before the deadline."""
    data = b""
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise ProviderError("timeout", "the provider did not finish its reply before the timeout")
        if sock is not None:
            sock.settimeout(left)
        chunk = resp.read1(CHUNK)
        if not chunk:
            # A connection closed before the stated Content-Length gives a short read with no error; never take it as the whole reply.
            if isinstance(getattr(resp, "length", None), int) and resp.length > 0:
                raise ProviderError("connection", f"the provider's reply broke off {resp.length} bytes before its stated length")
            return data
        data += chunk
        if len(data) > MAX_BODY:
            raise ProviderError("oversize", f"the provider's reply is longer than {MAX_BODY} bytes, so it is not read")


def _exchange(method: str, url: str, headers: dict[str, str], body: bytes | None, deadline: float, held: dict[str, Any]) -> tuple[int, bytes]:
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ProviderError("connection", "Knight sends advisor requests only over http or https to a named host")

    def left() -> float:
        return max(0.001, deadline - time.monotonic())

    def still_wanted(step: str) -> None:
        # Once send has given up, or the deadline has passed, nothing more goes out: no connection, no request.
        if held.get("cancelled") or time.monotonic() >= deadline:
            raise ProviderError("timeout", f"the exchange was abandoned at the timeout after {step}, so nothing was sent")

    port = parts.port or (443 if parts.scheme == "https" else 80)
    socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)
    still_wanted("the name lookup")
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(parts.hostname, port, timeout=left(), context=ssl.create_default_context())
    else:
        conn = http.client.HTTPConnection(parts.hostname, port, timeout=left())
    held["conn"] = conn
    try:
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        conn.connect()
        still_wanted("the connection")
        conn.request(method, target, body=body, headers=headers)
        if conn.sock is not None:
            conn.sock.settimeout(left())
        resp = conn.getresponse()
        if resp.status in REDIRECTS:
            raise ProviderError("redirect", f"the provider answered with a redirect (HTTP {resp.status}); Knight never follows one")
        return resp.status, _read(resp, deadline, conn.sock)
    finally:
        conn.close()


def _abort(held: dict[str, Any]) -> None:
    """Stop the worker thread's exchange: nothing more is sent, and a connection it holds is shut down so its blocked read ends."""
    held["cancelled"] = True
    sock = getattr(held.get("conn"), "sock", None)
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


def send(method: str, url: str, headers: dict[str, str], body: bytes | None, timeout: float) -> tuple[int, bytes]:
    """One HTTP exchange: the status and at most MAX_BODY bytes of the body, within `timeout` seconds in all, name lookup included."""
    deadline = time.monotonic() + timeout
    held: dict[str, Any] = {}

    def work() -> None:
        try:
            held["result"] = _exchange(method, url, headers, body, deadline, held)
        except BaseException as exc:  # noqa: BLE001 - every failure is handed back to the caller's thread
            held["error"] = exc

    worker = threading.Thread(target=work, name="knight-advisor-exchange", daemon=True)
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()))
    if worker.is_alive():
        _abort(held)
        raise ProviderError("timeout", f"the provider did not finish the exchange within {timeout:g} seconds")
    exc = held.get("error")
    if exc is None:
        return held["result"]
    if isinstance(exc, ProviderError):
        raise exc
    if isinstance(exc, (socket.timeout, TimeoutError)):
        raise ProviderError("timeout", f"the provider did not finish the exchange within {timeout:g} seconds") from exc
    if isinstance(exc, (OSError, http.client.HTTPException, ValueError, UnicodeError)):
        raise ProviderError("connection", f"cannot reach the provider: {type(exc).__name__}: {output.terminal(exc)[:MESSAGE_MAX]}") from exc
    raise exc


def _shown(value: Any) -> str:
    """Provider text for a record or a printout: cleaned, escaped and cut. A lone surrogate, which json.loads makes from
    its escape and no UTF-8 encode carries, is written as that escape, so no printout or file write of it raises."""
    text = LONE_SURROGATE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", str(value))
    return output.terminal(parse.clean(text) or "")[:MESSAGE_MAX]


def _json(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _failed(status: int, raw: bytes, unbilled: Mapping[int, str] = MappingProxyType({})) -> Reply:
    """An error reply, named by its status and the provider's error type and message. It is unbilled only when its
    status is in `unbilled`, its body is the provider's own error shape with a text message, its error type is the one
    `unbilled` gives for that status, and its message does not say the output was blocked."""
    doc = _json(raw)
    detail = ""
    clean = False
    if isinstance(doc, dict):
        err = doc.get("error")
        if isinstance(err, dict):
            detail = ": ".join(_shown(err.get(k)) for k in ("type", "message") if err.get(k))
            clean = doc.get("type") == "error" and isinstance(err.get("type"), str) and bool(err["type"]) and isinstance(err.get("message"), str)
        elif isinstance(err, str):
            detail = _shown(err)
    if clean and isinstance(doc, dict):
        err = doc["error"]
        clean = err["type"] == unbilled.get(status) and OUTPUT_BLOCKED not in err["message"].lower()
    return Reply(status="error", error=f"HTTP {status}" + (f": {detail}" if detail else ""), unbilled=clean and status in unbilled,
                 reason="status", http_status=http_status(status))


# --- Ollama -----------------------------------------------------------------------


# Half of a surrogate pair standing alone, as parsers.SURROGATE: no UTF-8 encode carries one.
LONE_SURROGATE = re.compile(r"[\ud800-\udfff]")


def ollama_chat(base_url: str, model: str, messages: list[dict[str, str]], schema: dict[str, Any] | None, max_tokens: int, timeout: float, transport: Send | None = None,
                temperature: float = 0, seed: int | None = None) -> Reply:
    """One call to Ollama's /api/chat with thinking off, and with `schema` as `format` when one is given: the advisor
    gives its proposal schema, and a tool's model pipe (modelpipe.py) gives none, so its reply is plain text. Every call
    is at temperature 0 with no seed but a pipe call whose signed profile input names a temperature: that
    one sends the temperature and the seed the pipe drew for the call."""
    body: dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": False,
        "think": False,
        "options": {"temperature": temperature, "num_predict": max_tokens, **({"seed": seed} if seed is not None else {})},
    }
    if schema is not None:
        body["format"] = schema
    try:
        status, raw = (transport or send)("POST", base_url + "/api/chat", {"Content-Type": "application/json"}, json.dumps(body).encode(), timeout)
    except ProviderError as exc:
        return Reply(status="error", error=f"{exc.kind}: {exc}", reason=exc.kind)
    if status != 200:
        return _failed(status, raw)
    doc = _json(raw)
    message = doc.get("message") if isinstance(doc, dict) else None
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        return Reply(status="error", error="malformed: Ollama's reply holds no message content", reason="malformed")
    # json.loads makes a lone surrogate from its escape, which no UTF-8 encode of the answer can carry: refused here,
    # where the reply is first read, so it never reaches the model pipe's encode.
    if LONE_SURROGATE.search(message["content"]):
        return Reply(status="error", error="malformed: Ollama's reply content holds a lone surrogate, which UTF-8 cannot encode",
                     reason="malformed")
    notes = []
    if doc.get("done") is not True:
        notes.append("Ollama did not mark the reply done")
    if isinstance(message.get("thinking"), str) and message["thinking"]:
        notes.append("Ollama returned thinking text although think was false; it was not read")
    stop = doc.get("done_reason")
    return Reply(
        status="answered",
        text=message["content"],
        model=_shown(doc.get("model")) if doc.get("model") is not None else None,
        stop=_shown(stop) if stop is not None else None,
        input_tokens=_count(doc.get("prompt_eval_count")),
        output_tokens=_count(doc.get("eval_count")),
        notes=notes,
    )


def ollama_digest(base_url: str, model: str, timeout: float, transport: Send | None = None) -> tuple[str | None, str | None]:
    """The digest Ollama lists for this model at /api/tags, or None and why."""
    found = ollama_digest_word(base_url, model, timeout, transport)
    return found.digest, found.why


def ollama_digest_word(base_url: str, model: str, timeout: float, transport: Send | None = None) -> Digest:
    """The digest Ollama lists for this model at /api/tags, or None with why, its REASONS word, and the parsed status
    beside the word `status`."""
    try:
        status, raw = (transport or send)("GET", base_url + "/api/tags", {}, None, timeout)
    except ProviderError as exc:
        return Digest(None, f"{exc.kind}: {exc}", exc.kind, None)
    if status != 200:
        return Digest(None, _failed(status, raw).error, "status", http_status(status))
    doc = _json(raw)
    models = doc.get("models") if isinstance(doc, dict) else None
    if not isinstance(models, list):
        return Digest(None, "malformed: Ollama's model list is not a list", "malformed", None)
    for m in models:
        if isinstance(m, dict) and model in (m.get("name"), m.get("model")):
            digest = m.get("digest")
            if isinstance(digest, str) and LISTED_DIGEST.fullmatch(digest.lower()):
                return Digest(digest.lower(), None, None, None)
            if isinstance(digest, str):
                return Digest(None, DIGEST_MALFORMED, "malformed", None)
            return Digest(None, "Ollama lists the model with no digest", "no_digest", None)
    return Digest(None, f"Ollama does not list {model}; pull it first", "unlisted", None)


# --- Anthropic --------------------------------------------------------------------


def unsupported(model: str) -> str:
    """Why `model` is never asked: ANTHROPIC_MODELS does not hold it. One sentence for consult's check and the adapter's own."""
    return f"unsupported model: Knight asks Anthropic only for {', '.join(sorted(ANTHROPIC_MODELS))}, each in the request shape that model accepts, so {_shown(model)} was not asked"


def anthropic_messages(model: str, messages: list[dict[str, str]], max_tokens: int, timeout: float, key: str, transport: Send | None = None) -> Reply:
    """One call to Anthropic's Messages API, in the shape ANTHROPIC_MODELS holds for `model`, with no fallback model.

    A model the table does not hold, or a conversation whose last turn is not the user's (a prefill, which these
    models refuse), is `not_called`: nothing is sent. The body never carries temperature, top_p, top_k, tools or
    tool_choice.
    """
    shape = ANTHROPIC_MODELS.get(model)
    if shape is None:
        return Reply(status="not_called", error=unsupported(model), reason="unsupported")
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    turns = [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] != "system"]
    if not turns or turns[-1]["role"] != "user":
        return Reply(status="not_called", error="malformed request: the last turn is not the user's, so nothing was sent", reason="malformed")
    body: dict[str, Any] = {
        "model": model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": turns,
    }
    if shape.thinking is not None:
        body["thinking"] = dict(shape.thinking)
    if shape.effort is not None:
        body["output_config"] = {"effort": shape.effort}
    headers = {"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION, "content-type": "application/json"}
    try:
        status, raw = (transport or send)("POST", ANTHROPIC_URL, headers, json.dumps(body).encode(), timeout)
    except ProviderError as exc:
        return Reply(status="error", error=f"{exc.kind}: {exc}", reason=exc.kind)
    if status != 200:
        return _failed(status, raw, ANTHROPIC_UNBILLED)
    doc = _json(raw)
    if not isinstance(doc, dict) or not isinstance(doc.get("content"), list):
        return Reply(status="error", error="malformed: Anthropic's reply holds no content list", reason="malformed")
    usage = doc.get("usage") if isinstance(doc.get("usage"), dict) else {}
    parts = [_count(usage.get(k)) for k in ("input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens")]
    input_tokens = None if parts[0] is None else sum(p or 0 for p in parts)
    common = {
        "model": _shown(doc.get("model")) if doc.get("model") is not None else None,
        "stop": _shown(doc.get("stop_reason")) if doc.get("stop_reason") is not None else None,
        "input_tokens": input_tokens,
        "output_tokens": _count(usage.get("output_tokens")),
    }
    if doc.get("stop_reason") == "refusal":
        details = doc.get("stop_details") if isinstance(doc.get("stop_details"), dict) else {}
        category = details.get("category")
        return Reply(status="refused", category=_shown(category) if category is not None else None, **common)
    if doc.get("stop_reason") == "max_tokens":
        return Reply(status="error", error="cut off: the reply reached max_tokens before it ended, so it was not read; raise max_tokens in [advisor] or choose a model that spends fewer tokens", reason="cut_off", **common)
    if doc.get("stop_reason") != ANSWERED_STOP:
        return Reply(status="error", error=f"unexpected stop: Anthropic's reply stopped for a reason the advisor does not read ({common['stop'] or 'none given'}), so it was not read", reason="unexpected_stop", **common)
    text = "".join(b["text"] for b in doc["content"] if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str))
    # As ollama_chat's: a lone surrogate no UTF-8 encode can carry is refused where the reply is first read, with its
    # usage kept, so the call is counted.
    if LONE_SURROGATE.search(text):
        return Reply(status="error", error="malformed: Anthropic's reply text holds a lone surrogate, which UTF-8 cannot encode",
                     reason="malformed", **common)
    return Reply(status="answered", text=text, **common)
