"""ZAP in Knight's active image with an oast service forced on by the test, run behind Knight's egress guard.

tests/live/test_zap_oast_live.py starts the built zap-active image in the
network namespace of a guard open to Juice Shop's address on port 3000 and
nothing else, with this script as the entrypoint and four arguments: the
in-scope name, the address the guard approved, the port, and the address of
the lab's sink. The wrapper, active.py, starts ZAP with no oast service and
refuses to scan when one is set; this script is the test, never the wrapper.
It takes the wrapper's own start line and changes it in one place: the
service for scan rules becomes BOAST (BOAST Outpost for AppSec Testing, an
out of band server), with its server at the sink's address,
written as an address so no name lookup stands between ZAP and the guard.
The callback listener stays on loopback, as the wrapper sets it.

It then scans the approved origin with the three ascanrules rules that ask
oast for a payload (Log4Shell, blind server side template injection and XML
external entity), so ZAP asks the BOAST server at the sink to register, and
prints one JSON line: what ZAP read back for the service and its server,
the rules it kept on, how far the scan got, how many messages reached the
origin, oast's counters, any listener that is not on loopback, the lines of
ZAP's log that name BOAST, and each stack trace in that log from a failed
registration with the BOAST server.
"""

import importlib.util
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from types import SimpleNamespace

ACTIVE = "/opt/knight/active.py"
NO_SERVICE = "oast.activeScanService=None"
FORCED = "oast.activeScanService=BOAST"
SINK_PORT = 80  # the sink listens here, and the guard is open on the target's port alone
RULES = ("40043", "90023", "90036")  # the ascanrules rules that ask oast for a payload
POLICY = "oast-forced"
SCAN_SECONDS = 180
# Lines of ZAP's log that name BOAST, and the frame a registration with a BOAST server passes through.
TRIED = re.compile(r"BOAST", re.IGNORECASE)
FRAME = re.compile(r"\s+(at |\.\.\. )")
REGISTER = "oast.services.boast.BoastService.register"


def boast_uri(sink: str) -> str:
    return f"http://{sink}:{SINK_PORT}/events"


def register_failures(text: str) -> list[str]:
    """Each stack trace in ZAP's log that passes through BoastService.register, given as its first line and its
    Caused by lines: one per time ZAP tried to register with the BOAST server and failed."""
    found: list[str] = []
    head: list[str] = []
    registering = False
    for line in [*text.splitlines(), ""]:
        if FRAME.match(line):
            registering = registering or REGISTER in line
        elif line.startswith("Caused by") and head:
            head.append(line[:300])
        else:
            if registering:
                found.append(" | ".join(head))
            head, registering = [line[:300]], False
    return found


def forced(cmd: list[str], sink: str) -> list[str]:
    """The wrapper's start line with BOAST as the service for scan rules, its server at the sink, and nothing else changed."""
    if cmd.count(NO_SERVICE) != 1:
        raise SystemExit(f"the wrapper's start line does not hold {NO_SERVICE} once, so the probe cannot force the one change")
    line = [FORCED if word == NO_SERVICE else word for word in cmd]
    return [*line, "-config", f"oast.boast.uri={boast_uri(sink)}"]


def load_active():
    spec = importlib.util.spec_from_file_location("active", ACTIVE)
    assert spec is not None and spec.loader is not None
    active = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(active)
    return active


def main(host: str, address: str, port: int, sink: str) -> int:
    A = load_active()
    work = tempfile.mkdtemp(prefix="zap-", dir="/tmp")
    home = os.path.join(work, "home")
    key = secrets.token_hex(24)
    api = A.free_port()
    hosts = A.hosts_file(SimpleNamespace(host=host, address=address), work)
    cmd = forced(A.zap_command(work, home, hosts, api, key), sink)
    origin = f"http://{host}:{port}"
    out: dict[str, object] = {"rc": 1}
    zap = A.Zap(api, key)
    with open(os.path.join(work, "zap.out"), "wb") as log:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log)
        try:
            A.wait_up(zap, proc)
            out["service"] = zap.view("oast", "getActiveScanService").get("getActiveScanService")
            out["boast"] = zap.view("oast", "getBoastOptions")
            out["stray"] = A.stray_listeners(A.PROC_NET)
            zap.action("core", "accessUrl", url=origin + "/", followRedirects="false")
            zap.action("core", "accessUrl", url=origin + "/rest/products/search?q=apple", followRedirects="false")
            zap.action("ascan", "setOptionThreadPerHost", Integer=1)
            zap.action("ascan", "setOptionMaxRuleDurationInMins", Integer=1)
            zap.action("ascan", "setOptionMaxScanDurationInMins", Integer=2)
            zap.action("ascan", "addScanPolicy", scanPolicyName=POLICY)
            zap.action("ascan", "disableAllScanners", scanPolicyName=POLICY)
            zap.action("ascan", "enableScanners", ids=",".join(RULES), scanPolicyName=POLICY)
            listed = zap.view("ascan", "scanners", scanPolicyName=POLICY).get("scanners") or []
            out["rules"] = sorted(str(s.get("id")) for s in listed if str(s.get("enabled")).lower() == "true")
            scan_id = A.started_id(zap.action("ascan", "scan", url=origin + "/", recurse="true", scanPolicyName=POLICY), "active scan")
            out["scan_progress"], out["scan_stopped"] = A.wait_for(zap, "ascan", scan_id, SCAN_SECONDS)
            out["messages"] = int(zap.view("core", "numberOfMessages", baseurl=origin).get("numberOfMessages", "0"))
            out["counters"] = zap.view("stats", "stats", keyPrefix=A.OAST_COUNTERS)
            out["rc"] = 0
        except (A.ScanError, OSError, ValueError) as exc:
            out["error"] = str(exc)[:500]
        finally:
            try:
                zap.action("core", "shutdown")
            # ZAP may already be gone.
            except Exception:  # noqa: BLE001
                pass
            try:
                proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                proc.kill()
    text = ""
    for path in (os.path.join(work, "zap.out"), os.path.join(home, "zap.log")):
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                text += fh.read()
    out["tried"] = [line[:300] for line in text.splitlines() if TRIED.search(line) and not FRAME.match(line)][:40]
    out["register_failed"] = register_failures(text)[:20]
    if out["rc"] != 0:
        sys.stderr.write(text[-4000:])
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]))
