#!/usr/bin/python3
"""Knight's ZAP baseline scan, run inside the hardened ZAP image.

It scans one origin: the in-scope name on one port, which a hosts file
handed to Java resolves to the one address the gate approved. The egress
guard drops traffic to any other address and drops DNS, and ZAP's own scope
(a context holding only this origin, in protected mode) keeps the spider on
it too.

The scan is ZAP's spider plus its passive scanner. The spider never submits
a form with POST, the image holds no active scan rules, and this script
never calls the active scanner. Requests are held to the scope's rate by a
ZAP rate limit rule; if ZAP will not take the rule, nothing is scanned.

Output: ZAP's traditional JSON report on stdout and nothing else. A one-line
JSON summary (spider progress, URLs seen, passive scan backlog) goes to
stderr, which Knight stores as evidence too. ZAP's own log goes to a file in
/tmp and only its last lines reach stderr, and only when the scan fails.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

ZAP_JAR = "/zap/zap-2.17.0.jar"
JAVA = "/usr/bin/java"
HEAP = "-Xmx1g"
USER_AGENT = "knight-zap (authorized security test)"
MAX_MINUTES = 10
MAX_DEPTH = 10
MAX_RATE = 10  # requests a second, whatever the scope allows
START_SECONDS = 240  # ZAP's start on one CPU
PASSIVE_SECONDS = 300  # the passive scanner's backlog after the spider stops
MAX_REPORT = 16 * 1024 * 1024
SKIP_RULES = (10116,)  # passive rules that describe ZAP itself
HOSTNAME = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")


class ScanError(Exception):
    """The scan cannot go on; the message says why."""


def args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="zap")
    p.add_argument("--address", required=True)
    p.add_argument("--host", required=True)
    p.add_argument("--port", type=int, required=True)
    p.add_argument("--scheme", choices=("http", "https"), required=True)
    p.add_argument("--spider-minutes", type=int, required=True)
    p.add_argument("--max-depth", type=int, required=True)
    p.add_argument("--rate", type=int, required=True, help="requests per second, at most")
    return p.parse_args(argv)


def check(a: argparse.Namespace) -> None:
    """Every argument in range and in its one allowed form, before anything starts."""
    try:
        ipaddress.ip_address(a.address)
    except ValueError:
        raise ScanError("--address must be an IP address") from None
    host = a.host.lower()
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        if not HOSTNAME.fullmatch(host):
            raise ScanError("--host must be a DNS name or an IP address") from None
    if not 1 <= a.port <= 65535 or not 1 <= a.spider_minutes <= MAX_MINUTES or not 1 <= a.max_depth <= MAX_DEPTH or not 1 <= a.rate <= 10000:
        raise ScanError(f"out of range: port 1 to 65535, spider minutes 1 to {MAX_MINUTES}, depth 1 to {MAX_DEPTH}, rate 1 to 10000")


def url_host(a: argparse.Namespace) -> str:
    """The host as a URL spells it: lower case, an IPv6 address in brackets."""
    host = a.host.lower().strip("[]")
    try:
        return f"[{host}]" if ipaddress.ip_address(host).version == 6 else host
    except ValueError:
        return host


def default_port(a: argparse.Namespace) -> bool:
    return a.port == (443 if a.scheme == "https" else 80)


def origin(a: argparse.Namespace) -> str:
    return f"{a.scheme}://{url_host(a)}" + ("" if default_port(a) else f":{a.port}")


def scope_regex(a: argparse.Namespace) -> str:
    """This origin and nothing else, with or without its default port spelled out."""
    port = f"(:{a.port})?" if default_port(a) else f":{a.port}"
    return f"^{a.scheme}://{re.escape(url_host(a))}{port}([/?#].*)?$"


def hosts_file(a: argparse.Namespace, folder: str) -> str:
    """Java resolves names from this file alone: the in-scope name to the approved address, and this container's own name."""
    lines = [f"127.0.0.1 localhost {socket.gethostname()}"]
    if HOSTNAME.fullmatch(a.host.lower()):
        lines.append(f"{a.address} {a.host.lower()}")
    path = os.path.join(folder, "hosts")
    with open(path, "w", encoding="ascii") as fh:
        fh.write("\n".join(lines) + "\n")
    return path


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Zap:
    """ZAP's API on the loopback address, with a key made for this run."""

    def __init__(self, port: int, key: str) -> None:
        self.base = f"http://127.0.0.1:{port}"
        self.key = key

    def call(self, kind: str, component: str, name: str, timeout: float = 30, **params: object) -> object:
        query = urllib.parse.urlencode({k: str(v) for k, v in params.items()})
        url = f"{self.base}/{'OTHER' if kind == 'other' else 'JSON'}/{component}/{kind}/{name}/" + (f"?{query}" if query else "")
        req = urllib.request.Request(url, headers={"X-ZAP-API-Key": self.key})
        # The API is on loopback only; no proxy may stand in between.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_REPORT + 1)
        if len(body) > MAX_REPORT:
            raise ScanError("ZAP's answer is larger than the report cap")
        return body if kind == "other" else json.loads(body)

    def action(self, component: str, name: str, **params: object) -> object:
        try:
            out = self.call("action", component, name, **params)
        except urllib.error.HTTPError as exc:
            raise ScanError(f"ZAP refused {component}/{name}: HTTP {exc.code}") from None
        # Actions answer {"Result": "OK"}, or a value of their own such as a context or scan id.
        if isinstance(out, dict) and "Result" in out and out["Result"] != "OK":
            raise ScanError(f"ZAP answered {component}/{name} with {str(out)[:200]}")
        return out

    def view(self, component: str, name: str, **params: object) -> object:
        return self.call("view", component, name, **params)


def wait_up(zap: Zap, proc: subprocess.Popen) -> None:
    deadline = time.monotonic() + START_SECONDS
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise ScanError(f"ZAP exited with {proc.returncode} before its API answered")
        try:
            zap.view("core", "version", timeout=5)
            return
        except (OSError, ValueError):
            time.sleep(1)
    raise ScanError(f"ZAP's API did not answer in {START_SECONDS} seconds")


def scan(a: argparse.Namespace, zap: Zap) -> dict[str, object]:
    url = origin(a) + "/"
    # Protected mode: ZAP refuses anything that could harm a URL outside the context, and the context is this origin.
    zap.action("core", "setMode", mode="protect")
    zap.action("context", "newContext", contextName="knight")
    zap.action("context", "includeInContext", contextName="knight", regex=scope_regex(a))
    rate = min(a.rate, MAX_RATE)
    zap.action("network", "addRateLimitRule", description="knight scope rate", enabled="true", matchRegex="false", matchString=a.host.lower(), requestsPerSecond=rate, groupBy="rule")
    rules = zap.view("network", "getRateLimitRules").get("getRateLimitRules")
    if not any(r.get("matchString") == a.host.lower() and r.get("requestsPerSecond") == rate and r.get("enabled") is True for r in rules or []):
        raise ScanError("ZAP did not keep the rate limit rule; nothing was scanned")
    # "ZAP is Out of Date" speaks about the scanner, not the target, so it never becomes a finding.
    zap.action("pscan", "disableScanners", ids=",".join(str(i) for i in SKIP_RULES))
    zap.action("spider", "setOptionMaxDepth", Integer=a.max_depth)
    zap.action("spider", "setOptionMaxDuration", Integer=a.spider_minutes)
    zap.action("spider", "setOptionThreadCount", Integer=2)
    # GET forms are followed; a form that would POST is never sent, so the baseline changes nothing on the target.
    zap.action("spider", "setOptionPostForm", Boolean="false")
    zap.action("spider", "setOptionParseRobotsTxt", Boolean="true")
    zap.action("spider", "setOptionParseSitemapXml", Boolean="true")
    started = zap.action("spider", "scan", url=url, contextName="knight", recurse="true", subtreeOnly="false")
    scan_id = started.get("scan") if isinstance(started, dict) else None
    if not isinstance(scan_id, str) or not scan_id.isdigit():
        raise ScanError(f"ZAP did not start the spider: {str(started)[:200]}")
    deadline = time.monotonic() + a.spider_minutes * 60 + 30
    progress = 0
    while time.monotonic() < deadline:
        progress = int(zap.view("spider", "status", scanId=scan_id).get("status", 0))
        if progress >= 100:
            break
        time.sleep(2)
    stopped = progress < 100
    if stopped:
        zap.action("spider", "stop", scanId=scan_id)
    deadline = time.monotonic() + PASSIVE_SECONDS
    left = -1
    while time.monotonic() < deadline:
        left = int(zap.view("pscan", "recordsToScan").get("recordsToScan", 0))
        if left == 0:
            break
        time.sleep(2)
    seen = zap.view("core", "numberOfMessages", baseurl=origin(a)).get("numberOfMessages", "0")
    if not str(seen).isdigit() or int(seen) == 0:
        raise ScanError(f"{origin(a)} never answered; nothing to report")
    return {"kind": "zap_baseline_summary", "spider_progress": progress, "spider_stopped_at_limit": stopped, "messages": int(seen), "passive_backlog": left, "rate": rate}


def main(argv: list[str] | None = None) -> int:
    a = args(argv)
    try:
        check(a)
    except ScanError as exc:
        print(exc, file=sys.stderr)
        return 2
    work = tempfile.mkdtemp(prefix="zap-", dir="/tmp")
    home = os.path.join(work, "home")
    log_path = os.path.join(work, "zap.out")
    key = secrets.token_hex(24)
    port = free_port()
    hosts = hosts_file(a, work)
    cmd = [
        JAVA, HEAP, f"-Djdk.net.hosts.file={hosts}", f"-Duser.home={home}", f"-Djava.io.tmpdir={work}",
        "-jar", ZAP_JAR, "-daemon", "-host", "127.0.0.1", "-port", str(port), "-dir", home, "-silent", "-nostdout",
        "-config", f"api.key={key}",
        "-config", "api.addrs.addr.name=127.0.0.1", "-config", "api.addrs.addr.regex=false",
        "-config", f"connection.defaultUserAgent={USER_AGENT}",
        "-config", "database.recoverylog=false",
    ]
    zap = Zap(port, key)
    with open(log_path, "wb") as log:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            wait_up(zap, proc)
            summary = scan(a, zap)
            report = zap.call("other", "core", "jsonreport", timeout=120)
            doc = json.loads(report)
            if not isinstance(doc, dict) or doc.get("@programName") != "ZAP":
                raise ScanError("ZAP's report is not its traditional JSON report")
            sys.stdout.buffer.write(report)
            sys.stdout.flush()
            print(json.dumps(summary), file=sys.stderr)
            return 0
        except (ScanError, OSError, ValueError) as exc:
            print(f"zap baseline: {str(exc)[:500]}", file=sys.stderr)
            with open(log_path, "rb") as fh:
                fh.seek(max(0, os.path.getsize(log_path) - 2048))
                sys.stderr.write(fh.read().decode("utf-8", "replace"))
            return 3
        finally:
            try:
                zap.action("core", "shutdown")
            except Exception:  # noqa: BLE001 - ZAP may already be gone
                pass
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    sys.exit(main())
