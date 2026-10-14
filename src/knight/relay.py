"""A one-time page on localhost that asks the browser for a passkey.

Touch ID on macOS, and any authenticator a browser can reach, is only
available to a browser or a code-signed app. So `knight approve`, `knight
scope sign` and `knight approver add` can serve one page on `localhost`,
open the default browser, and let the page ask for the passkey. A page on
`http://localhost` is a secure context, so Web Authentication (WebAuthn)
works there with the relying party ID `localhost`.

The page is a relay only. The command picked the challenge and verifies the
answer itself, so a process that takes the port can block an approval but
cannot get a different document accepted. The server listens on 127.0.0.1,
answers only at a random one-time path, accepts only requests whose Host
and Origin are its own `localhost` address (so a page on another site, or a
rebound domain name, cannot post to it), takes one answer, and stops.
"""

from __future__ import annotations

import html
import json
import secrets
import threading
import webbrowser
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from knight.passkey import PasskeyError

TIMEOUT_SECONDS = 180
MAX_BODY = 64 * 1024

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Knight passkey</title>
<style nonce="{nonce}">
body {{ font: 16px/1.5 system-ui, sans-serif; background: #fff; color: #000; max-width: 40rem; margin: 2rem auto; padding: 0 1rem; }}
pre {{ white-space: pre-wrap; border: 1px solid #000; padding: 1rem; }}
button {{ font: inherit; padding: .5rem 1rem; }}
</style></head><body>
<h1>{title}</h1>
<p>Check that this is what you mean to sign. Your fingerprint, face or PIN stays on your device; Knight receives only a signature.</p>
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
async function send(body) {{
  const r = await fetch("result", {{ method: "POST", headers: {{ "Content-Type": "application/json" }}, body: JSON.stringify(body) }});
  status.textContent = r.ok ? "Done. You can close this tab and go back to the terminal." : "Knight refused the answer; see the terminal.";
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
      await send({{ attestation_object: enc(c.response.attestationObject), client_data_json: enc(c.response.clientDataJSON) }});
    }} else {{
      const a = await navigator.credentials.get({{ publicKey: {{
        challenge: dec(o.challenge), rpId: o.rpId, userVerification: o.userVerification, timeout: o.timeout,
        allowCredentials: o.allowCredentials.map(id => ({{ type: "public-key", id: dec(id) }})) }} }});
      await send({{ credential_id: enc(a.rawId), authenticator_data: enc(a.response.authenticatorData),
        client_data_json: enc(a.response.clientDataJSON), signature: enc(a.response.signature) }});
    }}
  }} catch (e) {{
    await send({{ error: String(e && e.name || e) }});
  }}
}});
</script></body></html>
"""


class Relay:
    """One page, one answer. `url` is what the browser opens; `wait` returns the posted answer."""

    def __init__(self, kind: str, options: dict[str, Any], summary: str, timeout: int = TIMEOUT_SECONDS) -> None:
        if kind not in ("create", "get"):
            raise PasskeyError(f"relay kind {kind!r} is not create or get")
        self.kind = kind
        self.timeout = timeout
        self.token = secrets.token_urlsafe(24)
        self.answer: dict[str, Any] | None = None
        self.done = threading.Event()
        request = json.dumps({"kind": kind, "options": {**options, "timeout": timeout * 1000}, "summary": summary})
        nonce = secrets.token_urlsafe(16)
        title, button = ("Add a passkey to Knight", "Create passkey") if kind == "create" else ("Sign with your passkey", "Sign")
        # Inside a script element only "<" can end it early; JSON escapes it so the summary cannot break out.
        self.page = PAGE.format(nonce=nonce, title=html.escape(title), button=html.escape(button), request=request.replace("<", "\\u003c")).encode("utf-8")
        self.csp = f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.port = self.server.server_address[1]
        self.origin = f"http://localhost:{self.port}"
        self.url = f"{self.origin}/{self.token}/"

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        relay = self

        class Handler(BaseHTTPRequestHandler):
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

            def do_GET(self) -> None:
                if not self._ours() or self.path != f"/{relay.token}/" or relay.done.is_set():
                    return self._send(404)
                self._send(200, relay.page, "text/html; charset=utf-8")

            def do_POST(self) -> None:
                if not self._ours() or self.path != f"/{relay.token}/result" or relay.done.is_set():
                    return self._send(404)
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
                relay.answer = body
                self._send(200, b"ok")
                relay.done.set()

        return Handler

    def wait(self, open_browser: Callable[[str], Any] | None = None) -> dict[str, Any]:
        """Serve until the page answers or the time runs out. Nothing is signed on a timeout.

        `open_browser` defaults to the system browser, looked up when called.
        """
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        thread.start()
        try:
            print(f"opening {self.url} in your browser; open it yourself if nothing appears", flush=True)
            (open_browser or webbrowser.open)(self.url)
            if not self.done.wait(self.timeout):
                raise PasskeyError(f"no answer from the browser within {self.timeout} seconds; nothing was signed")
        finally:
            self.server.shutdown()
            self.server.server_close()
            thread.join()
        answer = self.answer or {}
        if "error" in answer:
            raise PasskeyError(f"the browser did not sign: {str(answer['error'])[:200]}")
        return answer
