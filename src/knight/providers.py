"""The advisor's two model clients: Ollama's chat endpoint and Anthropic's Messages API.

Decision 0005 asks for each hosted provider's official software development
kit (SDK) behind a small Knight adapter, and one OpenAI-compatible adapter for
local servers. Knight pins neither the `anthropic` package nor an OpenAI
client, and adding a package to the process that holds the API key is the
trust decision 0005 is about, so both adapters here speak HTTP through the
Python standard library instead. Each one normalizes the same three things the
SDK adapters would: the reply text, refusal detection and usage accounting.

- Ollama is reached at its native `/api/chat`, which takes `format` (the
  proposal schema, so the runner constrains the reply to it) and `think`
  (off). Its OpenAI-compatible endpoint takes neither in the same form.
- Anthropic is reached at `https://api.anthropic.com/v1/messages` with an API
  key from the environment and nothing else: no Claude.ai sign-in, no server
  side fallback to another model, no retry. A reply with stop reason
  `refusal` is a refusal, recorded with its category and never retried.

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
import socket
import ssl
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlsplit

from knight import output, parse

# The most bytes read from one response. A proposal reply is a few kilobytes; the advisor reads at most 64 KiB of text.
MAX_BODY = 256 * 1024
CHUNK = 16 * 1024
# Statuses that would send the request elsewhere. Knight never follows one.
REDIRECTS = {301, 302, 303, 307, 308}
ANTHROPIC_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_VERSION = "2023-06-01"
# A provider's error text is shown, cleaned and cut to this length.
MESSAGE_MAX = 300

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
    """Provider text for a record or a printout: cleaned, escaped and cut."""
    return output.terminal(parse.clean(str(value)) or "")[:MESSAGE_MAX]


def _json(raw: bytes) -> Any:
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return None


def _count(value: Any) -> int | None:
    return value if type(value) is int and value >= 0 else None


def _failed(status: int, raw: bytes) -> Reply:
    doc = _json(raw)
    detail = ""
    if isinstance(doc, dict):
        err = doc.get("error")
        if isinstance(err, dict):
            detail = ": ".join(_shown(err.get(k)) for k in ("type", "message") if err.get(k))
        elif isinstance(err, str):
            detail = _shown(err)
    return Reply(status="error", error=f"HTTP {status}" + (f": {detail}" if detail else ""))


# --- Ollama -----------------------------------------------------------------------


def ollama_chat(base_url: str, model: str, messages: list[dict[str, str]], schema: dict[str, Any], max_tokens: int, timeout: float, transport: Send | None = None) -> Reply:
    """One call to Ollama's /api/chat with the proposal schema as `format` and thinking off."""
    body = {
        "model": model,
        "messages": messages,
        "stream": False,
        "think": False,
        "format": schema,
        "options": {"temperature": 0, "num_predict": max_tokens},
    }
    try:
        status, raw = (transport or send)("POST", base_url + "/api/chat", {"Content-Type": "application/json"}, json.dumps(body).encode(), timeout)
    except ProviderError as exc:
        return Reply(status="error", error=f"{exc.kind}: {exc}")
    if status != 200:
        return _failed(status, raw)
    doc = _json(raw)
    message = doc.get("message") if isinstance(doc, dict) else None
    if not isinstance(message, dict) or not isinstance(message.get("content"), str):
        return Reply(status="error", error="malformed: Ollama's reply holds no message content")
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
    try:
        status, raw = (transport or send)("GET", base_url + "/api/tags", {}, None, timeout)
    except ProviderError as exc:
        return None, f"{exc.kind}: {exc}"
    if status != 200:
        return None, _failed(status, raw).error
    doc = _json(raw)
    models = doc.get("models") if isinstance(doc, dict) else None
    if not isinstance(models, list):
        return None, "malformed: Ollama's model list is not a list"
    for m in models:
        if isinstance(m, dict) and model in (m.get("name"), m.get("model")):
            digest = m.get("digest")
            return (digest.lower(), None) if isinstance(digest, str) else (None, "Ollama lists the model with no digest")
    return None, f"Ollama does not list {model}; pull it first"


# --- Anthropic --------------------------------------------------------------------


def anthropic_messages(model: str, messages: list[dict[str, str]], max_tokens: int, timeout: float, key: str, transport: Send | None = None) -> Reply:
    """One call to Anthropic's Messages API, with thinking off and no fallback model."""
    system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
    turns = [{"role": m["role"], "content": m["content"]} for m in messages if m["role"] != "system"]
    body = {
        "model": model,
        "max_tokens": max_tokens,
        "system": system,
        "messages": turns,
        # Thinking would spend output tokens the advisor's short answer does not need.
        "thinking": {"type": "disabled"},
    }
    headers = {"x-api-key": key, "anthropic-version": ANTHROPIC_VERSION, "content-type": "application/json"}
    try:
        status, raw = (transport or send)("POST", ANTHROPIC_URL, headers, json.dumps(body).encode(), timeout)
    except ProviderError as exc:
        return Reply(status="error", error=f"{exc.kind}: {exc}")
    if status != 200:
        return _failed(status, raw)
    doc = _json(raw)
    if not isinstance(doc, dict) or not isinstance(doc.get("content"), list):
        return Reply(status="error", error="malformed: Anthropic's reply holds no content list")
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
    text = "".join(b["text"] for b in doc["content"] if isinstance(b, dict) and b.get("type") == "text" and isinstance(b.get("text"), str))
    return Reply(status="answered", text=text, **common)
