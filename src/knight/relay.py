"""A one-time page on localhost that asks the browser for a passkey.

Touch ID on macOS, and any authenticator a browser can reach, is only
available to a browser or a code-signed app. So `knight approve`, `knight
scope sign` and `knight approver add` can serve one page on `localhost`,
open the default browser, and let the page ask for the passkey. A page on
`http://localhost` is a secure context, so Web Authentication (WebAuthn)
works there with the relying party ID `localhost`.

The page is a relay only. The command picked the challenge and verifies the
answer itself, so a process that takes the port can block an approval but
cannot get a different document accepted. The server listens on 127.0.0.1 and
also holds [::1] on the same port so no other program can answer for
`localhost`, answers only at a random one-time path, accepts only requests
whose Host and Origin are its own `localhost` address (so a page on another
site, or a rebound domain name, cannot post to it), takes the first answer
that verifies, and stops.

On Linux the browser is opened with `xdg-open` and the page address, so the
one-time path shows in the process list, which other local users can read.
Knowing it lets them load the page, and end the wait with nothing signed,
never sign for it: only an answer that verifies against the command's
challenge, and that the passkey made on this very page, is taken. For `knight approver add`
it would let them race a passkey of their own, which is why the command
shows the new passkey's model, sync state and credential ID prefix and asks
before using it.
"""

from __future__ import annotations

import errno
import html
import json
import secrets
import socket
import socketserver
import sys
import threading
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from knight.output import terminal
from knight.passkey import PasskeyError, page_origin

TIMEOUT_SECONDS = 180
# How long the page waits for a caller's next bytes, so a program that connects and says nothing holds no thread for long.
READ_SECONDS = 10.0
MAX_BODY = 64 * 1024

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Knight passkey</title>
<style nonce="{nonce}">
body {{ font: 16px/1.5 system-ui, sans-serif; background: #fff; color: #000; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; }}
pre {{ white-space: pre-wrap; overflow-wrap: anywhere; border: 1px solid #000; padding: 1rem; }}
button {{ font: inherit; padding: .5rem 1rem; }}
</style></head><body>
<h1>{title}</h1>
<p>Check that this is what you mean to sign. {note}</p>
<pre id="summary"></pre>
<button id="go" type="button">{button}</button>
<p id="status" role="status"></p>
<script type="application/json" id="request">{request}</script>
<script nonce="{nonce}">
const req = JSON.parse(document.getElementById("request").textContent);
document.getElementById("summary").textContent = req.summary;
const status = document.getElementById("status");
const enc = b => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
const dec = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
async function send(body, done) {{
  let ok = false;
  try {{
    const r = await fetch("result", {{ method: "POST", headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify(body) }});
    ok = r.ok;
  }} catch (e) {{
    ok = false;
  }}
  status.textContent = ok ? done : "Knight did not take this answer. If the terminal asks whether this is your passkey, say no.";
}}
document.getElementById("go").addEventListener("click", async () => {{
  document.getElementById("go").disabled = true;
  try {{
    const o = req.options;
    if (req.kind === "create") {{
      const c = await navigator.credentials.create({{ publicKey: {{
        challenge: dec(o.challenge), rp: o.rp, user: {{ id: dec(o.user.id), name: o.user.name, displayName: o.user.displayName }},
        pubKeyCredParams: o.pubKeyCredParams, authenticatorSelection: o.authenticatorSelection,
        attestation: o.attestation, hints: o.hints, timeout: o.timeout }} }});
      await send({{ attestation_object: enc(c.response.attestationObject), client_data_json: enc(c.response.clientDataJSON) }},
        "Done. Your new passkey's ID starts with " + enc(c.rawId).slice(0, 12) + ". Check that the terminal shows the same, then go back to it.");
    }} else {{
      const a = await navigator.credentials.get({{ publicKey: {{
        challenge: dec(o.challenge), rpId: o.rpId, userVerification: o.userVerification, timeout: o.timeout,
        allowCredentials: o.allowCredentials.map(id => ({{ type: "public-key", id: dec(id) }})) }} }});
      await send({{ credential_id: enc(a.rawId), authenticator_data: enc(a.response.authenticatorData),
        client_data_json: enc(a.response.clientDataJSON), signature: enc(a.response.signature) }},
        "Done. You can close this tab and go back to the terminal.");
    }}
  }} catch (e) {{
    await send({{ error: String(e && e.name || e), page: req.page }}, "Not signed. Go back to the terminal.");
  }}
}});
</script></body></html>
"""


# Windows lets another program bind a port already in use unless the first one asks for it exclusively.
EXCLUSIVE = getattr(socket, "SO_EXCLUSIVEADDRUSE", None)


class _Loopback(ThreadingHTTPServer):
    """One loopback address. No address reuse, and no reverse lookup of the host name on bind."""

    allow_reuse_address = False

    def server_bind(self) -> None:
        if sys.platform == "win32":  # untested on a real Windows host; see docs/passkeys.md
            self.socket.setsockopt(socket.SOL_SOCKET, EXCLUSIVE if EXCLUSIVE is not None else ~socket.SO_REUSEADDR, 1)
        socketserver.TCPServer.server_bind(self)
        self.server_name = "localhost"
        self.server_port = self.server_address[1]


class _Loopback6(_Loopback):
    address_family = socket.AF_INET6

    def server_bind(self) -> None:
        # Only [::1]; never the IPv4 side, which the other server holds.
        self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()


BIND_ATTEMPTS = 20


def _bind_both(handler: type[BaseHTTPRequestHandler]) -> tuple[list[ThreadingHTTPServer], int]:
    """Hold 127.0.0.1 and [::1] on one port.

    `localhost` resolves to both, and browsers try [::1] first, so a page
    served on one of them alone can be answered by any local program that
    takes the other on the same port: it would get the one-time path and a
    passkey signature over its own challenge. When [::1] is taken on the port
    the system picked, another port is tried. A machine with no IPv6
    loopback has nothing to take, so 127.0.0.1 alone is safe there.
    """
    for _ in range(BIND_ATTEMPTS):
        v4 = _Loopback(("127.0.0.1", 0), handler)
        port = v4.server_address[1]
        try:
            v6 = _Loopback6(("::1", port, 0, 0), handler)
        except OSError as exc:
            if exc.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                return [v4], port
            v4.server_close()
            continue
        return [v4, v6], port
    raise PasskeyError(f"could not hold both loopback addresses on one port in {BIND_ATTEMPTS} tries; another program may be taking them")


class Relay:
    """One page, one answer. `url` is what the browser opens; `wait` returns the posted answer.

    `validate`, when given, checks an answer before it is taken, so only an
    answer that verifies against the command's own challenge can win. A
    browser refusal (`{"error": ...}`) is not a signature and is not
    validated; it must carry the second token written only inside the
    served page, and it ends the wait with nothing signed. The first answer
    taken is the only one: a later one gets 409, even one that was sent
    earlier and arrives slowly.
    """

    def __init__(self, kind: str, options: dict[str, Any], summary: str, timeout: int = TIMEOUT_SECONDS, validate: Callable[[dict[str, Any]], Any] | None = None) -> None:
        if kind not in ("create", "get"):
            raise PasskeyError(f"relay kind {kind!r} is not create or get")
        self.kind = kind
        self.timeout = timeout
        self.validate = validate
        self.token = secrets.token_urlsafe(24)
        self.answer: dict[str, Any] | None = None
        self.claimed = False
        self.lock = threading.Lock()
        self.done = threading.Event()
        # A second token, written only inside the page, that a browser refusal must carry; see do_POST.
        self.page_token = secrets.token_urlsafe(24)
        request = json.dumps({"kind": kind, "options": {**options, "timeout": timeout * 1000}, "summary": summary, "page": self.page_token})
        nonce = secrets.token_urlsafe(16)
        title, button, note = (
            ("Add a passkey to Knight", "Create passkey", "Knight keeps the new passkey's public key, credential ID and model identifier in your scope file on this machine. Your fingerprint or face stays on your device.")
            if kind == "create"
            else ("Sign with your passkey", "Sign", "Knight receives only the signature, and checks it on this machine. Your fingerprint or face stays on your device.")
        )
        # Inside a script element only "<" can end it early; JSON escapes it so the summary cannot break out.
        self.page = PAGE.format(nonce=nonce, title=html.escape(title), button=html.escape(button), note=html.escape(note), request=request.replace("<", "\\u003c")).encode("utf-8")
        self.csp = f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        self.servers, self.port = _bind_both(self._handler())
        self.origin = f"http://localhost:{self.port}"
        self.url = f"{self.origin}/{self.token}/"
        self._threads: list[threading.Thread] = []

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        relay = self

        class Handler(BaseHTTPRequestHandler):
            timeout = READ_SECONDS

            def log_message(self, *args: Any) -> None:
                return

            def _send(self, code: int, body: bytes = b"", kind: str = "text/plain; charset=utf-8") -> None:
                self.send_response(code)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Security-Policy", relay.csp)
                self.end_headers()
                self.wfile.write(body)

            def _ours(self) -> bool:
                return self.headers.get("Host") == f"localhost:{relay.port}"

            def _at(self, path: str) -> bool:
                """Whether the request names `path`, which holds the one-time token, compared in constant time."""
                return secrets.compare_digest(self.path.encode("latin-1", "replace"), path.encode("ascii"))

            def do_GET(self) -> None:
                if not self._ours() or not self._at(f"/{relay.token}/") or relay.claimed:
                    return self._send(404)
                self._send(200, relay.page, "text/html; charset=utf-8")

            def do_POST(self) -> None:
                if not self._ours() or not self._at(f"/{relay.token}/result"):
                    return self._send(404)
                if relay.claimed:
                    return self._send(409)
                if self.headers.get("Origin") != relay.origin:
                    return self._send(403)
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    return self._send(400)
                if not 0 < length <= MAX_BODY:
                    return self._send(413)
                try:
                    body = json.loads(self.rfile.read(length).decode("utf-8"))
                except (UnicodeDecodeError, ValueError, RecursionError):
                    return self._send(400)
                if not isinstance(body, dict):
                    return self._send(400)
                if "error" in body:
                    # A refusal ends the wait without a signature, so it must come from the page itself:
                    # it carries the token only the served page holds.
                    if not secrets.compare_digest(str(body.get("page", "")), relay.page_token):
                        return self._send(400)
                elif relay.validate is not None:
                    # The verifier takes any port of localhost, since a stored signature is read long after its page is
                    # gone. Here the page is open, so an answer asked for on another program's page is refused.
                    if page_origin(body) != relay.origin:
                        return self._send(400)
                    try:
                        relay.validate(body)
                    except Exception:
                        # Any failure to verify, even a crash inside a malformed certificate, is a refusal.
                        return self._send(400)
                with relay.lock:
                    if relay.claimed:
                        return self._send(409)
                    relay.claimed = True
                    relay.answer = dict(body)
                # Answer first, then let the command go on: it may close the server and exit (lesson K5).
                self._send(200, b"ok")
                relay.done.set()

        return Handler

    def start(self) -> None:
        for server in self.servers:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
            thread.start()
            self._threads.append(thread)

    def stop(self) -> None:
        for server in self.servers:
            if self._threads:
                server.shutdown()
            server.server_close()
        for thread in self._threads:
            thread.join()
        self._threads = []

    def wait(self, open_browser: Callable[[str], Any] | None = None) -> dict[str, Any]:
        """Serve until the page answers or the time runs out. Nothing is signed on a timeout.

        `open_browser` defaults to the system browser, looked up when called.
        """
        self.start()
        try:
            print(f"opening {self.url} in your browser; open it yourself if nothing appears", flush=True)
            (open_browser or webbrowser.open)(self.url)
            if not self.done.wait(self.timeout):
                # Close the door before the servers stop, so an answer still being checked cannot land afterwards.
                with self.lock:
                    self.claimed = True
                raise PasskeyError(f"no answer from the browser within {self.timeout} seconds; nothing was signed")
        finally:
            self.stop()
        with self.lock:
            answer = dict(self.answer or {})
        if "error" in answer:
            raise PasskeyError(f"the browser did not sign: {terminal(str(answer['error'])[:200])}")
        return answer
