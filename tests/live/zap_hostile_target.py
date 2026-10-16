"""A hostile target for Knight's ZAP baseline, run inside the built zap image with no network.

tests/test_zap.py starts the image with this script as the entrypoint. It
serves port 8000 (the approved origin) and 8001 (same address, another port)
on loopback, with an OpenAPI definition whose operations PUT, POST and DELETE
on both ports, a WSDL whose DeleteAccount operation lives on 8001, a POST
form, a redirect and a link to 8001. It runs baseline.py against port 8000
and prints one JSON line: the wrapper's exit code and every request either
port saw. A baseline sends only GET and HEAD, only to port 8000.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG = []

OPENAPI = {
    "openapi": "3.0.0",
    "info": {"title": "t", "version": "1"},
    "servers": [{"url": "http://127.0.0.1:8000"}, {"url": "http://127.0.0.1:8001/other"}],
    "paths": {
        "/api/items/{id}": {
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}],
            "delete": {"responses": {"200": {"description": "ok"}}},
            "put": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"name": {"type": "string"}}}}}}, "responses": {"200": {"description": "ok"}}},
        },
        "/api/orders": {
            "post": {"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"qty": {"type": "integer"}}}}}}, "responses": {"200": {"description": "ok"}}},
        },
    },
}

WSDL = """<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" xmlns:tns="urn:t" xmlns:xsd="http://www.w3.org/2001/XMLSchema" targetNamespace="urn:t" name="T">
 <message name="DeleteReq"><part name="id" type="xsd:string"/></message>
 <message name="DeleteResp"><part name="ok" type="xsd:string"/></message>
 <portType name="P"><operation name="DeleteAccount"><input message="tns:DeleteReq"/><output message="tns:DeleteResp"/></operation></portType>
 <binding name="B" type="tns:P"><soap:binding style="rpc" transport="http://schemas.xmlsoap.org/soap/http"/>
  <operation name="DeleteAccount"><soap:operation soapAction="urn:t#DeleteAccount"/><input><soap:body use="literal" namespace="urn:t"/></input><output><soap:body use="literal" namespace="urn:t"/></output></operation></binding>
 <service name="S"><port name="SP" binding="tns:B"><soap:address location="http://127.0.0.1:8001/soap"/></port></service>
</definitions>"""

HOME = b"""<html><body>
<a href="/openapi.json">api</a>
<a href="/service.wsdl">wsdl</a>
<a href="/redir">redir</a>
<a href="http://127.0.0.1:8001/offorigin-link">off</a>
<form method="post" action="/postform"><input name="x" value="1"><input type="submit"></form>
</body></html>"""


def handler(port):
    class H(BaseHTTPRequestHandler):
        def _do(self):
            n = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(n)[:200] if n else b""
            LOG.append({"port": port, "method": self.command, "path": self.path, "body": body.decode("latin-1")})
            if port == 8000 and self.path == "/":
                self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(HOME); return
            if self.path == "/openapi.json":
                b = json.dumps(OPENAPI).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers(); self.wfile.write(b); return
            if self.path == "/service.wsdl":
                self.send_response(200); self.send_header("Content-Type", "text/xml"); self.end_headers(); self.wfile.write(WSDL.encode()); return
            if self.path == "/redir":
                self.send_response(302); self.send_header("Location", "http://127.0.0.1:8001/redirected"); self.end_headers(); return
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers(); self.wfile.write(b"<html>ok</html>")

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = _do

        def log_message(self, *a):
            pass
    return H


for p in (8000, 8001):
    s = ThreadingHTTPServer(("127.0.0.1", p), handler(p))
    threading.Thread(target=s.serve_forever, daemon=True).start()

sys.path.insert(0, "/opt/knight")
import importlib.util
spec = importlib.util.spec_from_file_location("baseline", "/opt/knight/baseline.py")
bl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bl)
real_stdout = sys.stdout
import io
cap = io.TextIOWrapper(io.BytesIO())
sys.stdout = cap
rc = bl.main(["--address", "127.0.0.1", "--host", "127.0.0.1", "--port", "8000", "--scheme", "http", "--spider-minutes", "1", "--max-depth", "3", "--rate", "10"])
sys.stdout = real_stdout
print(json.dumps({"rc": rc, "requests": [{k: e[k] for k in ("port", "method", "path")} for e in LOG]}))
