"""A practice site with one weak page for each rule of a scan policy, for Knight's ZAP active scan, run inside the built
zap-active image.

tests/test_zap.py starts the image with no network and this script as the entrypoint, with one argument: the policy. The
script serves the site on the container's own loopback and runs active.py against it under that policy. Each weak page
(/weak/<rule>) answers the rule's own test the way a server with that hole does, by reading the text the rule sent. No
page runs a command, opens a file or holds a database. Each has a sound twin (/sound/<rule>) that takes the same request
and answers one fixed page. The rules that ask for known addresses find them at the root of the site, and with "bare" as
a second argument the same site is served with none of its holes.

It prints one JSON line: the wrapper's exit code, the summary active.py wrote, the rules that raised an alert with the
paths each named, and the methods the site was sent.
"""

import hashlib
import importlib.util
import io
import json
import re
import struct
import sys
import threading
import time
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, unquote, urlsplit

HOST, ADDRESS, PORT = "policies.lab.test", "127.0.0.1", 8000
SEEN: set[str] = set()
STORED: dict[str, str] = {}
LOCK = threading.Lock()
BARE = False

HTML = "text/html"
PASSWD = "root:x:0:0:root:/root:/bin/none"  # the shape of a password file's first line, of no machine
PHP = '<?php $page = $_GET["page"]; include($page); echo "practice"; ?>'
CIPHER = "q7Zt1Vw9XkLr3Bn8Yc5Hs2Jd6Fg0MpAeTuOiRvWxQzK4s8NbUyGhCjDfElPoSa1m"  # letters that read as an encrypted value
# The pages of the rules that test a value, each by the rule's number, with the value the site's own link gives it.
VALUES = {"6": "a.txt", "40012": "apple", "40009": "apple", "90017": "apple", "90019": "apple", "90020": "apple", "90025": "apple",
          "90035": "apple", "90037": "apple", "40033": "apple", "90021": "apple", "10048": "apple", "20019": "home", "40003": "apple",
          "40008": "apple", "90024": CIPHER, "40018": "apple", "40019": "1", "40020": "1", "40021": "1", "40022": "1", "40027": "1", "90039": "1",
          "30001": "apple", "30002": "apple", "30003": "1", "7": "apple"}


def git_files(name: str, source: bytes) -> dict[str, bytes]:
    """The two files of a Git folder that give `name` away: its index, which holds the file's hash, and the packed file."""
    held = b"blob %d\0" % len(source) + source
    sha = hashlib.sha1(held).digest()  # noqa: S324 - Git names a file by this hash
    entry = struct.pack(">10I", 0, 0, 0, 0, 0, 0, 0o100644, 0, 0, len(source)) + sha + struct.pack(">H", len(name)) + name.encode()
    index = b"DIRC" + struct.pack(">2I", 2, 1) + entry + b"\0" * (8 - len(entry) % 8)
    return {"/.git/index": index + hashlib.sha1(index).digest(),  # noqa: S324
            f"/.git/objects/{sha.hex()[:2]}/{sha.hex()[2:]}": zlib.compress(held)}


def java_class(name: str) -> bytes:
    """The smallest class file that says it is `name`, with no field and no method."""
    words = b"".join(b"\x01" + struct.pack(">H", len(w)) + w for w in (name.encode(), b"java/lang/Object"))
    return b"\xca\xfe\xba\xbe" + struct.pack(">3H", 0, 52, 5) + b"\x07\0\x03\x07\0\x04" + words + struct.pack(">7H", 0x21, 1, 2, 0, 0, 0, 0)


def product(text: str) -> str:
    """`text` with each sum or product in template braces worked out, as a template engine with the hole would do."""
    def work(m: re.Match[str]) -> str:
        left, sign, right = int(m[1]), m[2], int(m[3])
        return str(left * right if sign == "*" else left + right)

    return re.sub(r"(?:\{\{|\$\{|#\{|<%=|\{)\s*(\d{1,7})\s*([*+])\s*(\d{1,7})\s*(?:\}\}|\}|%>)", work, text)


def wait(pattern: str, value: str, unit: float = 1.0) -> None:
    found = re.search(pattern, value, re.IGNORECASE)
    if found:
        time.sleep(min(float(found[1]) * unit, 16.0))


class Reply(Exception):
    def __init__(self, body: str | bytes, status: int = 200, kind: str = HTML, **headers: str) -> None:
        self.body, self.status, self.kind, self.headers = body, status, kind, headers


def page(text: str) -> str:
    return f"<html><head><title>practice</title></head><body>{text}</body></html>"


def weak(rule: str, value: str, names: dict[str, str]) -> Reply:
    """What a server with the hole `rule` tests for answers to `value`."""
    if rule in ("6", "90020") and "etc/passwd" in value and (rule == "6" or "cat " in value):
        return Reply(page(PASSWD))
    if rule == "40012":
        return Reply(page(f"you asked for {value}"))
    if rule == "40009" and "#EXEC" in value and "ls /" in value:
        return Reply(page("bin boot dev etc home root run sbin srv tmp usr var"))
    if rule == "90017" and "system-property('xsl:vendor')" in value:
        return Reply(page("libxslt"))
    if rule == "90019" and "print(chr(122)" in value:
        return Reply(page("zap_token"))
    if rule in ("90025", "90035"):
        return Reply(page(f"hello {product(value)}"))
    if rule == "90037":
        wait(r"sleep(?: -s)? (\d+(?:\.\d+)?)", value)
    if rule == "40033" and "q[$ne]" in names:
        return Reply(page("every row: apple, pear, plum"))
    if rule == "90021" and re.search(r"""['"<!\[]""", value):
        return Reply(page("XPathException: a closing bracket expected in the query"))
    if rule == "10048" and value.startswith("() {") and "echo" in value:
        return Reply(page("ok"), **{"X-Powered-By": "ShellShock-Vulnerable"})
    if rule == "20019" and value != "home":
        return Reply(page("moved"), 302, Location=value)
    if rule == "40003" and re.search(r"[\r\n]Set-cookie", value, re.IGNORECASE):
        return Reply(page("ok"), **{"Set-cookie": value.split(":", 1)[1].strip().split("\r")[0].split("\n")[0]})
    if rule == "40008" and value != "apple":
        return Reply(page("Warning: a value of another type in practice.php on line <b>7</b>"), 500)
    if rule == "90024" and value != CIPHER:
        return Reply(page("the padding is invalid"), 500)
    if rule == "40018" and "'" in value:
        return Reply(page("SQLITE_ERROR: unrecognized token"), 500)
    if rule == "40019":
        wait(r"(?:/|select) sleep\((\d+(?:\.\d+)?)\)", value)  # MySQL's own form, which no other rule here sends
    if rule == "40020":
        wait(r"java\.lang\.Thread\.sleep\"?\((\d+)\)", value, 0.001)
    if rule == "40021":
        wait(r"DBMS_SESSION\.SLEEP\((\d+(?:\.\d+)?)\)", value)
    if rule == "40022":
        wait(r"pg_sleep\((\d+(?:\.\d+)?)\)", value)
    if rule == "40027":
        wait(r"WAITFOR DELAY '0:0:(\d+)", value)
    if rule == "30001" and len(value) >= 2000:
        return Reply(page("stopped"), 500, Connection="close")
    if rule == "30002" and "%n%s" in value:
        return Reply(page("stopped"), 500)
    if rule == "30003" and len(value) > 10 and value.isdigit():
        return Reply(page("the number does not fit"), 500)
    if rule == "7" and "www.google.com" in value:
        return Reply("<html><head><title>Google</title></head><body>as a server that fetched the page would show it</body></html>")
    if rule == "90039":
        wait(r"sleep\((\d+(?:\.\d+)?)\)", value, 0.001)  # MongoDB counts its sleep in thousandths of a second
    return Reply(page("apple"))


# The addresses the rules of look-paths ask for, each with what a server that left it open would answer.
OPEN = {
    "/files/": (page("<h1>Index of /files</h1><h2>Directory listing</h2>Parent Directory"), HTML),
    "/elmah.axd": (page("Error Log for practice"), HTML),
    "/trace.axd": (page("Application Trace, Request Details, Trace Information"), HTML),
    "/.htaccess": ("Options -Indexes\nOrder allow,deny\nDeny from all\n", "text/plain"),
    "/.env": ("# practice settings\nMODE=practice\nCOLOR=green\n", "application/octet-stream"),
    "/actuator/health": ('{"status":"UP"}', "application/json"),
    "/crossdomain.xml": ('<?xml version="1.0"?><cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>', "text/xml"),
    "/server-status": (page("Apache Status"), HTML),
    "/files/list.php.bak": ("a practice copy " * 40, "text/plain"),
    "/files/.svn/text-base/list.php.svn-base": (PHP, "text/plain"),
    "/WEB-INF/web.xml": ("<web-app><servlet-class>app.Practice</servlet-class></web-app>", "text/xml"),
    "/WEB-INF/classes/app/Practice.class": (java_class("app/Practice"), "application/octet-stream"),
    **{path: (data, "application/octet-stream") for path, data in git_files("files/list.php", PHP.encode()).items()},
}
# What each policy's home page links to besides its value pages: address, and the text a visitor sees.
LINKS = {
    "look-paths": ("/files/", "/files/list.php"),
    "look-replies": ("/token", "/replies", "/list.html"),
    "files": ("/show.php?page=menu.php", "/run.php"),
    "xss": ("/store?name=apple", "/shown"),
    "known-holes": ("/spring", "/run.php"),
    "requests": ("/form", "/closed"),
    "methods": ("/dav",),
}


def answer(method: str, target: str, headers: dict[str, str], body: str, policy: str, rules: tuple[str, ...]) -> Reply:
    split = urlsplit(target)
    path, names = split.path, dict(parse_qsl(split.query, keep_blank_values=True))
    if path == "/" and method != "POST":
        links = [f"/{side}/{rule}?q={VALUES[rule]}" for rule in rules if rule in VALUES for side in ("weak", "sound")]
        # A session cookie no page looks at, for the rule that leaves one out.
        cookie = {"Set-Cookie": "session=practice"} if policy == "look-replies" and not BARE else {}
        return Reply(page("".join(f'<p><a href="{a}">{a.split("?")[0]}</a></p>' for a in (*links, *LINKS.get(policy, ())))), **cookie)
    found = re.fullmatch(r"/(weak|sound)/(\d+)", path)
    if found and found[2] in VALUES:
        return weak(found[2], names.get("q", ""), names) if found[1] == "weak" and not BARE else Reply(page("apple"))
    if path == "/shown":
        with LOCK:
            return Reply(page(f"the last name was {'apple' if BARE else STORED.get('name', 'nobody')}"))
    if path == "/store":
        with LOCK:
            STORED["name"] = names.get("name", "")
        return Reply(page("kept"))
    if path == "/files/list.php":
        return Reply(page("practice"))
    if path == "/token":
        return Reply(page('<form method="get"><input type="hidden" name="csrf" value="always-the-same"><input type="submit"></form>')
                     if not BARE else page("no form"))
    if path == "/form":
        # A page that copies the value it got into its next link, as it came, so a doubled value travels on.
        doubled = f"/form?item={unquote(split.query.partition('item=')[2])}" if not BARE else "/form"
        return Reply(page(f'<form method="get" action="/form"><input name="item" value=""></form><a href="{doubled}">again</a>'))
    if path == "/closed":
        return Reply(page("closed"), 403)
    if path == "/list.html":
        return Reply(page("a list"))
    if not BARE:
        if policy == "look-replies" and method in ("TRACE", "OPTIONS"):
            # Two servers in a row: the first answers itself when the request may go no further.
            return Reply(page("ok"), Server="practice-proxy" if headers.get("max-forwards") == "0" else "practice-app")
        if path == "/dav" and method == "OPTIONS":
            return Reply(page("ok"), Allow="GET, OPTIONS, PROPFIND")
        if path == "/dav" and method == "PROPFIND":
            return Reply(page("every file of the folder"))
        if path.startswith("/list.html/"):
            # A server that takes a longer address for the same page, whose style is named by a relative address.
            return Reply('<html><head><title>practice</title><link rel="stylesheet" href="style.css"></head><body>a list</body></html>')
        if "closed" in unquote(path):
            return Reply(page("inside"))
        if path == "/replies":
            agent = headers.get("user-agent", "")
            extra = {"Access-Control-Allow-Origin": headers["origin"], "Access-Control-Allow-Credentials": "true"} if "origin" in headers else {}
            return Reply(page("made for a phone" if "iPhone" in agent or "Googlebot" in agent else "made for all"), **extra)
        if path == "/show.php" and names.get("page", "").endswith("show.php"):
            return Reply(PHP, kind="text/plain")
        if path == "/show.php":
            return Reply(page("soup, bread, cheese and a pot of tea" if names.get("page") == "menu.php" else "Warning: no such file"))
        if path == "/run.php" and split.query == "-s":
            return Reply(page(PHP.replace("<", "&lt;").replace(">", "&gt;")))
        if path == "/run.php" and method == "POST":
            said = re.search(r"echo (\w+)", body)
            return Reply(said[1] if said else "")
        if path == "/spring" and "class.module.classLoader" in unquote(split.query + body):
            return Reply(page("bad request"), 400)
        if policy == "known-holes" and method == "POST" and "next-action" in headers:
            return Reply('0:{"a":"$@1"}\n1:E{"digest":"2971658870"}', 500, "text/x-component")
        if policy == "requests" and path == "/latest/meta-data/" and headers.get("host") == "169.254.169.254":
            return Reply("ami-id\ninstance-id\n", kind="text/plain")
        if policy == "look-paths" and path in OPEN:
            return Reply(*OPEN[path][:1], kind=OPEN[path][1])
    if path in ("/replies", "/show.php", "/run.php", "/spring", "/files/", "/form", "/dav"):
        return Reply(page("practice"))
    return Reply(page("not here"), 404)


class Site(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    policy = "lab-1"
    rules: tuple[str, ...] = ()

    def every(self) -> None:
        length = self.headers.get("Content-Length", "0")
        body = self.rfile.read(min(int(length), 1 << 20)).decode("utf-8", "replace") if length.isdigit() else ""
        with LOCK:
            SEEN.add(self.command)
        out = answer(self.command, self.path, {k.lower(): v for k, v in self.headers.items()}, body, self.policy, self.rules)
        data = out.body if isinstance(out.body, bytes) else out.body.encode()
        if "Server" in out.headers:
            self.send_response_only(out.status)
        else:
            self.send_response(out.status)
        self.send_header("Content-Type", out.kind)
        self.send_header("Content-Length", str(len(data)))
        for name, value in out.headers.items():
            self.send_header(name, re.sub(r"[\r\n]", "", value))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = do_TRACE = do_PROPFIND = every

    def log_message(self, format: str, *args: object) -> None:
        pass


class Server(ThreadingHTTPServer):
    daemon_threads = True


def report_of(out: bytes) -> dict:
    """ZAP's report from what the wrapper printed: all of it but the last line, which is the wrapper's count of its requests."""
    return json.loads(out.rsplit(b"\n", 2)[0])


def main(policy: str, extra: list[str]) -> None:
    spec = importlib.util.spec_from_file_location("active", "/opt/knight/active.py")
    assert spec is not None and spec.loader is not None
    active = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(active)
    Site.policy, Site.rules = policy, active.POLICIES[policy]
    server = Server((ADDRESS, PORT), Site)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    real_stdout, real_stderr = sys.stdout, sys.stderr
    held, sys.stderr = io.BytesIO(), io.StringIO()
    out = sys.stdout = io.TextIOWrapper(held, write_through=True)  # kept, since a wrapper let go closes what it wraps
    try:
        rc = active.main(["--address", ADDRESS, "--host", HOST, "--port", str(PORT), "--scheme", "http", "--spider-minutes", "1", "--max-depth", "3",
                          "--rate", "200", "--scan-minutes", "10", "--policy", policy, *extra])
    finally:
        out.flush()
        report, err = held.getvalue(), sys.stderr.getvalue()
        sys.stdout, sys.stderr = real_stdout, real_stderr
    server.shutdown()
    real_stderr.write(err[-4000:])
    summary = next((json.loads(line) for line in err.splitlines() if line.startswith("{")), None)
    raised: dict[str, list[str]] = {}
    if rc == 0:
        for site in report_of(report)["site"]:
            for alert in site["alerts"]:
                raised.setdefault(alert["pluginid"], []).extend(sorted({urlsplit(i["uri"]).path for i in alert["instances"]}))
    with LOCK:
        print(json.dumps({"rc": rc, "summary": summary, "raised": raised, "methods": sorted(SEEN)}))


if __name__ == "__main__":
    BARE = "bare" in sys.argv[2:]
    main(sys.argv[1], [arg for arg in sys.argv[2:] if arg != "bare"])
