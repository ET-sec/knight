"""The nuclei build folder (containers/nuclei/): Knight's wrapper, the in-image template screen,
the source build and the reviewed template sets, one folder per nuclei profile.

The v3.11.1 release binary scanned with 26 fixable Critical or High rows, so nuclei is built from
source in naabu's and wcvs's gosumdb form. go.mod names nuclei's command as a tool and raises each flagged module past
nuclei's own pin, go.sum pins every module, the download is the one step that reaches the network, and the build
stops once nuclei pins a raised module itself. The templates are vendored in templates/<set>/, each upstream file
named in README.md by its commit and git blob id. The wrapper (containers/nuclei/scan.py) is the image's entrypoint: it takes the
seven flags a nuclei profile passes and nothing else, so no -dast, -fuzz, -code, -headless or any other nuclei flag
reaches nuclei from a call, and it runs one fixed command against the one set's read-only folder, asking the target by
its name pinned to the approved address. The screen (containers/nuclei/screen/,
a Go program) runs in the build over the sets with nuclei's own YAML reader and fails it on any
template that is not HTTP alone; its cases are Go tests.
"""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import math
import re
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest
import yaml

from knight import profile, supply, tools

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / "containers/nuclei"
WEB_SETS = ("detect", "default-logins", "file-read", "kev-verify")
SETS = (*WEB_SETS, "services")
# The words a call must never get to nuclei, each a nuclei flag that loads or runs something Knight does not run.
NEVER = ("-dast", "-fuzz", "-code", "-headless", "-file", "-esc", "-enable-self-contained", "-lfa",
         "-allow-local-file-access", "-ev", "-env-vars", "-ai", "-prompt", "-ut", "-update-templates", "-config",
         "-o", "-output", "-pd", "-dashboard", "-auth", "-project", "-resume", "-H", "-header")
GOOD = ["--set", "detect", "--checks", "all", "--sum", "0" * 64, "--address", "10.77.0.21", "--target", "grafana.knight-lab.test", "--port", "3000",
        "--scheme", "http", "--rate", "5", "--timeout", "10", "--wall", "600"]


def _load(name: str) -> types.ModuleType:
    """A script of the folder, fresh for each test. No __pycache__ lands in the build folder: the image hash would
    leave it out, so a build refuses it."""
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location(f"nuclei_{name}", FOLDER / f"{name}.py")
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    assert not (FOLDER / "__pycache__").exists()
    return mod


@pytest.fixture
def tool() -> types.ModuleType:
    """The wrapper, whose waits are recorded and take a hundredth of a second at most."""
    mod = _load("scan")
    assert (mod.TEMPLATES, mod.LIST) == ("/opt/knight/templates", "/opt/knight/templates.lock")
    mod.slept = []

    def sleep(seconds: float) -> None:
        mod.slept.append(seconds)
        time.sleep(min(seconds, 0.01))

    mod.time = types.SimpleNamespace(monotonic=time.monotonic, sleep=sleep)
    return mod


def _given(**changed: str) -> list[str]:
    flags = dict(zip(GOOD[0::2], GOOD[1::2], strict=True))
    flags.update({f"--{k.replace('_', '-')}": v for k, v in changed.items()})
    return [part for pair in flags.items() for part in pair]


def test_the_wrapper_runs_one_fixed_nuclei_command_for_a_folder_of_templates(tool):
    for name in WEB_SETS:
        argv = tool.command(tool.parse_flags(_given(set=name)), "/tmp/own/templates", "/tmp/own/log", "/tmp/own/replies", 0)
        assert argv == [tool.BINARY, "-duc", "-ni", "-nc", "-silent", "-jsonl", "-or", "-ot", "-hps", "-tlog", "/tmp/own/log",
                        "-sresp", "-srd", "/tmp/own/replies", "-rsr", str(tool.REPLY_BYTES),
                        "-t", "/tmp/own/templates", "-ud", f"{tool.TEMPLATES}/{name}",
                        "-u", "http://grafana.knight-lab.test:3000", "-dc", "-rl", "1", "-rld", "333334us", "-c", "1", "-bs", "1",
                        "-timeout", "10", "-retries", "0", "-nmhe",
                        # Every request carries one honest name, so whoever watches the service can tell the scan.
                        "-H", "User-Agent: knight-nuclei (authorized security test)"]
        # The one word of that list the command holds is the wrapper's own, with Knight's one name behind it and nothing of a call's.
        assert [word for word in argv if word in NEVER] == ["-H"] and argv[-2:] == ["-H", "User-Agent: knight-nuclei (authorized security test)"]
    # nuclei asks the target by its name, pinned to the approved address
    # by the wrapper's own hosts file, so the Host header and the TLS name are the target's and no -sni is passed.
    https = tool.command(tool.parse_flags(_given(scheme="https", port="8443")), "t", "l", "r", 0)
    assert https[https.index("-u") + 1] == "https://grafana.knight-lab.test:8443" and "-sni" not in https
    # A target written in capitals is the same name, whatever the family of its address.
    six = tool.command(tool.parse_flags(_given(address="2001:db8::21", target="Grafana.Knight-Lab.TEST", scheme="https")), "t", "l", "r", 0)
    assert six[six.index("-u") + 1] == "https://grafana.knight-lab.test:3000"
    # A target given as an IP address is asked by the approved address itself, an IPv6 one in brackets.
    for target, address, url in (("10.77.0.21", "10.77.0.21", "http://10.77.0.21:3000"),
                                 ("10.77.0.99", "10.77.0.21", "http://10.77.0.21:3000"),
                                 ("2001:db8::21", "2001:db8::21", "http://[2001:db8::21]:3000")):
        argv = tool.command(tool.parse_flags(_given(target=target, address=address)), "t", "l", "r", 0)
        assert argv[argv.index("-u") + 1] == url


# The URL keeps the port even at the scheme's own, 80 or 443, since
# nuclei's URL reader (projectdiscovery utils v0.11.1, url/parsers.go) takes a host with no dot and no port for a
# relative path. So a raw request marked unsafe would send its {{Hostname}} as the name and its port, where
# nuclei's other requests and Knight's other HTTP tools send the bare name; scan.py's docstring and containers/nuclei/README.md
# say so.
def test_the_url_keeps_the_port_at_the_schemes_own_since_nuclei_reads_a_name_with_no_dot_and_no_port_as_a_path(tool):
    for target, scheme, port in (("grafana", "http", "80"), ("grafana", "https", "443"),
                                 ("grafana.knight-lab.test", "https", "443")):
        argv = tool.command(tool.parse_flags(_given(target=target, scheme=scheme, port=port)), "t", "l", "r", 0)
        assert argv[argv.index("-u") + 1] == f"{scheme}://{target}:{port}"


@pytest.mark.parametrize("argv", [
    GOOD + ["-dast"],
    GOOD + ["--dast", "true"],
    ["-dast", "--set", "detect"] + GOOD[2:],
    GOOD[:-2],
    GOOD[:2] + GOOD,
    # A flag given twice with another left out, the same count of arguments.
    GOOD[:-2] + ["--set", "detect"],
    _given(set="dast"),
    _given(set="../detect"),
    _given(set="Detect"),
    _given(scheme="ftp"),
    _given(scheme="tcp"),
    _given(set="services"),
    _given(set="services", scheme="https"),
    _given(port="0"),
    _given(port="65536"),
    _given(port="080"),
    _given(port="3000 "),
    _given(rate="0"),
    _given(rate="100001"),
    _given(timeout="0"),
    _given(timeout="61"),
    _given(wall="59"),
    _given(wall="86401"),
    _given(checks=""),
    _given(checks="a,"),
    _given(checks=",a"),
    _given(checks="a,,b"),
    _given(checks="a, b"),
    _given(checks="a;b"),
    _given(checks="-t"),
    _given(checks="../a"),
    _given(set="services", scheme="tcp", checks="a"),
    _given(sum="0" * 63),
    _given(sum="A" * 64),
    _given(sum="../../etc/passwd"),
    _given(address="grafana.knight-lab.test"),
    _given(address="10.77.0.021"),
    _given(address="fe80::1%eth0"),
    _given(target="grafana_lab.test"),
    _given(target="grafana knight"),
    _given(target="-u"),
    _given(target="192.0.2.1.5"),
])
def test_the_wrapper_refuses_any_other_flag_or_value(tool, argv):
    with pytest.raises(tool.Refused):
        tool.parse_flags(argv)


def test_a_refusal_is_one_fixed_line_that_quotes_no_value(tool, capsys, monkeypatch):
    canary = "lab-canary-5d1c0e9f2b7a4c63"
    ran = []
    monkeypatch.setattr(tool.subprocess, "Popen", lambda *a, **k: ran.append(a))
    for argv in (GOOD + [canary], _given(target=canary + "_x"), _given(set=canary)):
        assert tool.main(argv) == 2
        out, err = capsys.readouterr()
        assert out == "" and err.count("\n") == 1 and err.startswith("nuclei-run: refused: ")
        assert canary not in err
    assert ran == []


# --- a stand-in for nuclei: a program that reads the folder it is given, asks what a plan says, and writes what nuclei writes --------

HEADING = "\n\x1b[1;34mTop Status Codes:\x1b[0m\n"
SITE = "http://grafana.knight-lab.test:3000"
FRONT = "<h1>Welcome</h1>"
# What the program does for each template of its folder, in the order of their paths, as nuclei does (pkg/catalog/loader/loader.go sorts
# them): one line of its request log for each request (pkg/output/output.go JSONLogRequest), one stored request and reply
# (pkg/protocols/http/request.go dumpResponse, WriteStoreDebugData), and a line for a match. Then the counts of -hps.
PROGRAM = '''#!{python} -IB
import json, os, sys, time
from pathlib import Path
argv = sys.argv
at = lambda flag: argv[argv.index(flag) + 1]
plan = json.loads(Path({plan!r}).read_text())
folder = Path(at("-t"))
files = sorted(path.relative_to(folder).as_posix() for path in folder.rglob("*.yaml"))
hosts = os.environ.get("HOSTS_PATH")
with open({seen!r}, "a") as seen:
    seen.write(json.dumps(dict(argv=argv, env=dict(os.environ), files=files, hosts=Path(hosts).read_text() if hosts else None,
                               mode=Path(hosts).parent.stat().st_mode & 0o777 if hosts else None)) + "\\n")
sys.stderr.write(plan.get("err", ""))
sent = plan.get("before", 0)
log = open(at("-tlog"), "w", buffering=1)
store = Path(at("-srd"), "http")
store.mkdir(parents=True, exist_ok=True)
for file in files:
    what = plan["templates"].get(file, dict())
    for path in what.get("asks", ["/"]):
        sent += 1
        lost = plan.get("lost_from") is not None and sent >= plan["lost_from"] or sent in plan.get("lost", [])
        log.write(plan.get("log") or json.dumps(dict(template=str(folder / file), type="http", input={site!r} + path, address="a:1",
                                                     error="i/o timeout" if lost else "none")) + "\\n")
        status, body, place, end = (plan["reply"].get(path) or plan["reply"].get("*") or [200, {front!r}, None, None]) if "reply" in plan else [404, "", None, None]
        moved = "\\r\\nLocation: " + place if place else ""
        if lost and plan.get("moved"):
            # nuclei stores the request alone when the step behind a redirect fails (v3.11.1, seen on 2026-12-31).
            with open(store / (file.replace("/", "_") + ".txt"), "a", newline="") as out:
                out.write("[%s] Dumped HTTP request for %s%s\\n\\n\\nGET %s HTTP/1.1\\r\\n\\r\\n\\n" % (file.split("/")[-1][:-5], {site!r}, path, path))
        if not lost:
            with open(store / (file.replace("/", "_") + ".txt"), "a", newline="") as out:
                out.write("[%s] Dumped HTTP request for %s%s\\n\\n\\nGET %s HTTP/1.1\\r\\n\\r\\n\\n" % (file.split("/")[-1][:-5], {site!r}, path, path)
                          + "[%s] Dumped HTTP response %s%s\\n\\nHTTP/1.1 %s X\\r\\nDate: %d%s%s%s\\n" % (
                              file.split("/")[-1][:-5], {site!r}, path, status, len(path), moved, end or "\\r\\n\\r\\n", body))
        time.sleep(plan.get("pause", 0))
    if "line" in what:
        print(what["line"], flush=True)
if plan.get("hangs"):
    sys.stdout.write('{{"template-id": "half a li')
    sys.stdout.flush()
    time.sleep(600)
sys.stdout.write(plan["counts"] if "counts" in plan else {heading!r} + "  404: %d\\n" % sent)
sys.exit(plan.get("status", 0))
'''


class Image:
    """A small image: a folder of templates, the list of them, and the stand-in for nuclei. `run` makes a call and reads what came out."""

    def __init__(self, tool: types.ModuleType, folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.tool, self.folder, self.capsys = tool, folder, capsys
        self.rows: list[str] = []
        self.asks: dict[str, list[str]] = {}
        self.plan, self.seen = folder / "plan.json", folder / "seen.jsonl"
        program = folder / "nuclei"
        program.write_text(PROGRAM.format(python=sys.executable, plan=str(self.plan), seen=str(self.seen), site=SITE, heading=HEADING, front=FRONT),
                           encoding="utf-8")
        program.chmod(0o755)
        tool.TEMPLATES, tool.LIST, tool.BINARY = str(folder / "templates"), str(folder / "templates.lock"), str(program)

    def add(self, name: str, asks: list[str] | None = None, severity: str = "info", hops: int = 0, set_: str = "detect",
            least: int | None = None, held: bool = False) -> None:
        path, asked = f"http/{name}.yaml", asks or ["/"]
        file = self.folder / "templates" / set_ / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(f"id: {name}\n", encoding="utf-8")
        self.asks[path] = asked
        self.rows.append("\t".join([set_, path, hashlib.sha256(file.read_bytes()).hexdigest(), name, severity, "-", "-",
                                    f"{least}-{len(asked)}" if least else str(len(asked)), f"held-{hops}" if held else str(hops), "-", "-"]))
        (self.folder / "templates.lock").write_text("".join(row + "\n" for row in sorted(self.rows)), encoding="ascii")

    def sum(self, checks: str = "all") -> str:
        return self.tool.list_sum(self.tool.picked(self.tool.listed("detect"), checks))

    def run(self, plan: dict | None = None, status: int = 0, lines: dict[str, str] | None = None, **changed: str) -> tuple[list[str], str]:
        """The lines printed and the standard error of one call, on a stand-in that does what `plan` says."""
        said = {path: {"asks": asks} | ({"line": lines[path]} if path in (lines or {}) else {}) for path, asks in self.asks.items()}
        self.plan.write_text(json.dumps({"templates": said} | (plan or {})), encoding="utf-8")
        self.seen.write_text("", encoding="utf-8")
        given = changed if "sum" in changed else changed | {"sum": self.sum(changed.get("checks", "all"))}
        assert self.tool.main(_given(**given)) == status
        out, err = self.capsys.readouterr()
        return out.splitlines(), err

    @property
    def starts(self) -> list[dict]:
        return [json.loads(line) for line in self.seen.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def image(tool, tmp_path, capsys, monkeypatch) -> Image:
    monkeypatch.setattr(tool, "LOOK_SECONDS", 0.01)
    # Nobody is asked for a front page here but by a test of its own.
    monkeypatch.setattr(tool, "answers", lambda call: False)
    return Image(tool, tmp_path, capsys)


def _summary(lines: list[str]) -> dict:
    return json.loads(lines[-2])["knight-summary"]


def _requests(lines: list[str]) -> dict | None:
    return json.loads(lines[-1])["knight-requests"]


WHOLE = {"lost": 0, "short": 0, "over": False, "stopped": None, "firewall": False}


def test_one_start_of_nuclei_runs_the_whole_list(image):
    for n in range(40):
        image.add(f"panel-{n:02}", ["/a", "/b"])
    lines, err = image.run()
    [start] = image.starts
    assert start["files"] == [f"http/panel-{n:02}.yaml" for n in range(40)] and err == ""
    assert [json.loads(line) for line in lines] == [
        {"knight-summary": {"picked": 40, "reached": 40} | WHOLE | {"codes": {"404": 80}}}, {"knight-requests": {"asked": 80, "unanswered": 0}}]
    # The folder of picked templates, the log and the replies are the wrapper's own, and gone.
    assert not Path(start["argv"][start["argv"].index("-t") + 1]).exists()


def test_templates_that_follow_redirects_run_apart_at_a_turn_that_keeps_the_rate(image):
    """nuclei counts a request against its rate and not the redirects it follows, so a request that may send four waits four turns."""
    image.add("still")
    image.add("moves", hops=3)
    image.add("moves-far", hops=10)
    lines, _ = image.run(rate="7")
    turns = {start["files"][0]: start["argv"][start["argv"].index("-rld") + 1] for start in image.starts}
    assert turns == {"http/still.yaml": "200000us", "http/moves.yaml": "800000us", "http/moves-far.yaml": "2200000us"}
    assert all(start["argv"][start["argv"].index("-rl") + 1] == "1" for start in image.starts)
    # A start waits a turn of its own after the one before it.
    assert _summary(lines)["reached"] == 3 and [pause for pause in image.tool.slept if pause > 0.01] == [0.8, 2.2]


def test_a_template_that_would_follow_a_redirect_anywhere_is_held_to_the_targets_own_host(image):
    """-fhr makes every request of a start follow on its own host, whatever its template says, and -mr sets the limit of each (nuclei v3.11.1,
    pkg/protocols/http/http.go and httpclientpool/clientpool.go). So a marked template runs with both, and beside no other kind."""
    image.add("still")
    image.add("moves", hops=2)
    image.add("held", hops=2, held=True)
    image.add("held-far", hops=10, held=True)
    lines, _ = image.run(rate="7")
    flags = {start["files"][0]: [word for word in start["argv"] if word in ("-fhr", "-mr")] for start in image.starts}
    assert flags == {"http/still.yaml": [], "http/moves.yaml": [], "http/held.yaml": ["-fhr", "-mr"], "http/held-far.yaml": ["-fhr", "-mr"]}
    limits = {start["files"][0]: start["argv"][start["argv"].index("-mr") + 1] for start in image.starts if "-mr" in start["argv"]}
    turns = {start["files"][0]: start["argv"][start["argv"].index("-rld") + 1] for start in image.starts}
    assert limits == {"http/held.yaml": "2", "http/held-far.yaml": "10"} and turns["http/held.yaml"] == turns["http/moves.yaml"] == "600000us"
    assert _summary(lines)["reached"] == 4


@pytest.mark.parametrize(("sent", "short"), [(1, 1), (2, 0), (3, 0), (4, 0)])
def test_a_template_with_a_flow_may_end_early_and_no_earlier_than_its_first_request(tool, tmp_path, sent, short):
    """A flow whose first request finds nothing sends no other. That run is whole; one that sent fewer than its first asks is not."""
    log = tool.Log("none", "/t")
    log.sent, log.last = {"a": sent}, "a"
    one = tool.Template("a", "0" * 64, "a", "info", 4, 0, 2, False)
    said = _summary(tool.told([one], [log], b"", tool.Pages(str(tmp_path)), False, None).splitlines())
    assert said["short"] == short and said["reached"] == 1 and said["over"] is False
    # One the wrapper cut off may have had the rest of its flow before it, so it counts as not reached.
    cut = json.loads(tool.told([one], [log], b"", tool.Pages(str(tmp_path)), False, "time").splitlines()[0])
    assert (cut == {"knight-not-reached": ["a"]}) is (sent < 4)


def test_the_list_says_what_a_flow_sends_at_least_and_what_the_wrapper_holds(image):
    image.add("plain", ["/a", "/b"], hops=1)
    image.add("both", ["/a", "/b", "/c"], hops=3, least=1, held=True)
    assert [(one.id, one.requests, one.least, one.hops, one.held) for one in image.tool.listed("detect")] == [("both", 3, 1, 3, True), ("plain", 2, 2, 1, False)]


# What nuclei does for one check of a service: a line of its log for each connection, with no error when it opened, one more with an error
# when the service then said nothing, and none for a talk that broke off (v3.11.1, pkg/protocols/network/request.go).
TALKER = """#!{python} -IB
import json, os, sys
from pathlib import Path
at = lambda flag: sys.argv[sys.argv.index(flag) + 1]
folder = Path(at("-t"))
[file] = [path.relative_to(folder).as_posix() for path in folder.rglob("*.yaml")]
hosts = os.environ.get("HOSTS_PATH")
with open({seen!r}, "a") as seen:
    seen.write(json.dumps(dict(argv=sys.argv, file=file, text=(folder / file).read_text(), hosts=Path(hosts).read_text() if hosts else None)) + "\\n")
what = json.loads(Path({plan!r}).read_text()).get(file, dict())
with open(at("-tlog"), "w") as log:
    for error in what.get("log", ["none"]):
        log.write(json.dumps(dict(template=str(folder / file), type="tcp", input="a:21", address="a:21", error=error)) + "\\n")
if "line" in what:
    print(what["line"])
sys.exit(what.get("status", 0))
"""


class Services:
    """A small services set, with the stand-in for nuclei above."""

    def __init__(self, tool: types.ModuleType, folder: Path, capsys: pytest.CaptureFixture[str]) -> None:
        self.tool, self.folder, self.capsys, self.rows = tool, folder, capsys, []
        self.plan, self.seen = folder / "plan.json", folder / "seen.jsonl"
        program = folder / "nuclei"
        program.write_text(TALKER.format(python=sys.executable, plan=str(self.plan), seen=str(self.seen)), encoding="utf-8")
        program.chmod(0o755)
        tool.TEMPLATES, tool.LIST, tool.BINARY = str(folder / "templates"), str(folder / "templates.lock"), str(program)

    def add(self, name: str, ports: str, requests: str = "1") -> None:
        path = f"network/{name}.yaml"
        file = self.folder / "templates" / "services" / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(f"id: {name}\n" + ("" if ports == "-" else f"tcp:\n  - inputs: []\n    port: {ports}\n"), encoding="utf-8")
        self.rows.append("\t".join(["services", path, hashlib.sha256(file.read_bytes()).hexdigest(), name, "info", "-", "-", requests, "0", "-", "-", ports]))
        (self.folder / "templates.lock").write_text("".join(row + "\n" for row in sorted(self.rows)), encoding="ascii")

    def run(self, plan: dict | None = None, status: int = 0, port: str = "21", **changed: str) -> tuple[list[str], list[dict]]:
        self.plan.write_text(json.dumps({f"network/{name}.yaml": what for name, what in (plan or {}).items()}), encoding="utf-8")
        self.seen.write_text("", encoding="utf-8")
        sum_ = self.tool.list_sum(self.tool.picked(self.tool.listed("services"), "all", int(port)))
        assert self.tool.main(_given(**({"set": "services", "scheme": "tcp", "port": port, "sum": sum_} | changed))) == status
        return self.capsys.readouterr().out.splitlines(), [json.loads(line) for line in self.seen.read_text(encoding="utf-8").splitlines()]


@pytest.fixture
def talks(tool, tmp_path, capsys, monkeypatch) -> Services:
    monkeypatch.setattr(tool, "LOOK_SECONDS", 0.01)
    held = Services(tool, tmp_path, capsys)
    for name, ports, requests in (("any", "-", "1"), ("ftp-a", "21", "1"), ("ftp-b", "21,2121", "1-2"), ("mail", "25", "1")):
        held.add(name, ports, requests)
    return held


def test_a_call_of_services_runs_the_checks_of_its_port_one_start_each_at_the_signed_rate(talks):
    """nuclei takes no turn of its limiter for a connection, so each check waits as long as the connections it may open take."""
    lines, starts = talks.run(rate="2")
    assert [start["file"] for start in starts] == ["network/any.yaml", "network/ftp-a.yaml", "network/ftp-b.yaml"]
    assert [pause for pause in talks.tool.slept if pause > 0.01] == [0.5, 1.0]
    [argv] = {tuple("-" if at in (start["argv"].index("-t") + 1, start["argv"].index("-tlog") + 1) else word for at, word in enumerate(start["argv"])) for start in starts}
    assert list(argv) == [talks.tool.BINARY, "-duc", "-ni", "-nc", "-silent", "-jsonl", "-or", "-ot", "-tlog", "-", "-t", "-", "-ud", f"{talks.tool.TEMPLATES}/services",
                          "-u", "grafana.knight-lab.test:21", "-dc", "-c", "1", "-bs", "1", "-timeout", "10", "-retries", "0", "-nmhe"]
    assert {start["hosts"] for start in starts} == {"10.77.0.21 grafana.knight-lab.test\n"}
    assert [json.loads(line) for line in lines] == [
        {"knight-summary": {"picked": 3, "reached": 3} | WHOLE | {"codes": None}}, {"knight-requests": {"asked": 3, "unanswered": 0}}]
    # Another port is another pick, so its sum is another too.
    assert [start["file"] for start in talks.run(port="25")[1]] == ["network/any.yaml", "network/mail.yaml"]
    assert talks.run(port="25", status=2, sum=talks.tool.list_sum(talks.tool.picked(talks.tool.listed("services"), "all", 21))) == ([], [])


def test_the_address_of_a_service_has_no_scheme_so_nuclei_keeps_the_calls_port(talks):
    for target, address, asked in (("Mail.Knight-Lab.TEST", "10.77.0.21", "mail.knight-lab.test:21"), ("10.77.0.21", "10.77.0.21", "10.77.0.21:21"),
                                   ("2001:db8::21", "2001:db8::21", "[2001:db8::21]:21")):
        _, starts = talks.run(target=target, address=address)
        assert {start["argv"][start["argv"].index("-u") + 1] for start in starts} == {asked}


@pytest.mark.parametrize(("log", "asked", "lost"), [
    (["none"], 1, 0), (["none", "i/o timeout"], 1, 0), ([], 1, 0), (["connection refused"], 1, 1), (["none", "connection refused"], 2, 1), (["none", "none"], 2, 0), (["none", "EOF", "connection refused"], 2, 1)],
    ids=["said", "opened-and-silent", "broke-off", "refused", "then-refused", "two-talks", "one-of-two"])
def test_a_service_that_opened_and_said_nothing_was_asked_and_one_that_refused_was_not(talks, log, asked, lost):
    lines, _ = talks.run({"ftp-b": {"log": log}})
    assert _requests(lines) == {"asked": 2 + asked, "unanswered": lost} and _summary(lines)["lost"] == bool(lost)
    assert _summary(lines)["reached"] == 3 and _summary(lines)["short"] == 0 and _summary(lines)["over"] is False


def test_nuclei_is_handed_a_check_that_names_the_calls_port_alone(talks):
    """For a list of ports nuclei opened one connection each, all at the call's one port and at once, and logged none: 33 where the count said 10."""
    texts = {start["file"]: start["text"] for start in talks.run()[1]}
    assert texts["network/ftp-b.yaml"] == "id: ftp-b\ntcp:\n  - inputs: []\n    port: 21\n" and texts["network/any.yaml"] == "id: any\n"
    # One whose port the wrapper does not find, though the list names one, is never run.
    talks.add("odd", "21")
    odd = talks.folder / "templates/services/network/odd.yaml"
    odd.write_text(odd.read_text(encoding="utf-8").replace("port: 21", 'port: "21"'), encoding="utf-8")
    talks.rows[-1] = talks.rows[-1].replace(talks.rows[-1].split("\t")[2], hashlib.sha256(odd.read_bytes()).hexdigest())
    (talks.folder / "templates.lock").write_text("".join(row + "\n" for row in sorted(talks.rows)), encoding="ascii")
    assert "network/odd.yaml" not in {start["file"] for start in talks.run(status=2)[1]}


def test_a_port_nobody_opens_ends_the_run_and_a_nuclei_that_fails_gives_no_summary(talks, monkeypatch):
    monkeypatch.setattr(talks.tool, "SILENT", 2)
    lines, starts = talks.run({name: {"log": ["connection refused"]} for name in ("any", "ftp-a", "ftp-b")})
    assert len(starts) == 2 and _requests(lines) == {"asked": 2, "unanswered": 2}
    assert json.loads(lines[0]) == {"knight-not-reached": ["ftp-b"]} and _summary(lines)["reached"] == 2
    lines, starts = talks.run({"ftp-a": {"status": 1}}, status=1)
    assert len(starts) == 2 and [json.loads(line) for line in lines] == [{"knight-requests": {"asked": 2, "unanswered": 0}}]


def test_a_service_checks_match_leaves_with_no_word_of_the_service(talks):
    said = {"template-id": "ftp-a", "type": "tcp", "matched-at": "a:21", "extracted-results": ["canary-word", "3.0.5"], "meta": {"canary": "x"}}
    lines, _ = talks.run({"ftp-a": {"line": json.dumps(said)}})
    assert "canary" not in "".join(lines) and json.loads(lines[0])["extracted-results"] == ["3.0.5"]


def test_the_turn_leaves_room_for_the_one_nuclei_keeps_in_hand(tool):
    """In the image a signed 5 put six requests into one second and a signed 50 fifty-two, with turns at the full rate: nuclei sends
    two at once after a slow answer. The turns are two a second fewer, and half of a rate that has no two to spare."""
    assert [tool.interval(rate, hops) for rate, hops in ((1, 0), (2, 0), (3, 0), (4, 0), (5, 0), (50, 0), (50, 2), (100000, 0))] == [
        "2000000us", "1000000us", "666667us", "500000us", "333334us", "20834us", "62500us", "11us"]
    # Two at once, then one more before the first whole turn, then a turn each: the most a second can hold keeps the rate from three on.
    for rate in range(3, 200):
        turn = int(tool.interval(rate, 0).removesuffix("us")) / 1_000_000
        assert 2 + math.floor(1 / turn) <= rate + (rate == 3), rate


def test_the_checks_pick_by_severity_that_word_and_up(image):
    for word in ("info", "low", "medium", "high", "critical", "unknown"):
        image.add(word, severity=word)
    picks = {}
    for checks in image.tool.CHECKS:
        lines, _ = image.run(checks=checks)
        picks[checks] = {Path(file).stem for start in image.starts for file in start["files"]}
        assert _summary(lines)["picked"] == len(picks[checks])
    assert picks == {"all": {"info", "low", "medium", "high", "critical", "unknown"}, "low": {"low", "medium", "high", "critical"},
                     "medium": {"medium", "high", "critical"}, "high": {"high", "critical"}, "critical": {"critical"}}


def test_a_call_that_lists_ids_runs_those_templates_and_no_other(image):
    for name in ("a", "b", "c"):
        image.add(name, severity="info")
    for checks, want in (("b", {"b"}), ("c,a", {"a", "c"}), ("a,b,c", {"a", "b", "c"})):
        image.starts.clear()
        lines, _ = image.run(checks=checks)
        assert {Path(file).stem for start in image.starts for file in start["files"]} == want and _summary(lines)["picked"] == len(want)
    image.starts.clear()
    for checks in ("a,x", "a,a", "info", "unknown"):
        assert image.run(status=2, checks=checks, sum="0" * 64) == ([], "nuclei-run: refused: the checks name a template the set does not hold, or one twice\n"), checks
    assert image.starts == []


def test_a_call_approved_for_another_list_starts_nothing(image):
    image.add("a", severity="high")
    image.add("b")
    for given in ({"sum": "0" * 64}, {"sum": image.sum("high")}, {"checks": "high", "sum": image.sum()}):
        assert image.run(status=2, **given) == ([], "nuclei-run: refused: the list is not the one the call was approved for\n")
    assert image.run(status=2, checks="critical", sum="0" * 64) == ([], "nuclei-run: refused: the set holds no template that severe\n")
    assert image.starts == []


def test_a_template_whose_bytes_are_not_the_lists_starts_nothing(image):
    image.add("a")
    sum_ = image.sum()
    (image.folder / "templates/detect/http/a.yaml").write_text("id: a \n", encoding="utf-8")
    assert image.run(status=2, sum=sum_) == ([], "nuclei-run: refused: a template is not the one the list names\n")
    assert image.starts == []


@pytest.mark.parametrize("text", ["", "detect\thttp/a.yaml\n", "other\thttp/a.yaml\t0\ta\tinfo\t-\t-\t1\t0\t-\n", "detect\thttp/a.yaml\t0\ta\tinfo\t-\t-\tx\t0\t-\n", None])
def test_a_list_that_cannot_be_read_ends_with_one_fixed_line(image, text):
    if text is not None:
        (image.folder / "templates.lock").write_text(text, encoding="ascii")
    lines, err = image.run(status=2, sum="0" * 64)
    assert lines == [] and err in ("nuclei-run: refused: the image's list of templates cannot be read\n", "nuclei-run: refused: the list names no template of the set\n")


# --- a target that stops answering, and a call that runs out of time ---------------------------------------------------------------


def test_a_target_that_falls_silent_ends_the_run_early_and_every_match_is_kept(image):
    """At ten seconds for each request with no answer, the four thousand templates would wait eleven hours for a silent target."""
    for n in range(60):
        image.add(f"panel-{n:02}")
    match = json.dumps({"template-id": "panel-03", "matched-at": SITE + "/"})
    lines, _ = image.run({"lost_from": 11, "pause": 0.02, "hangs": True}, lines={"http/panel-03.yaml": match})
    assert lines[0] == match
    missing = json.loads(lines[1])["knight-not-reached"]
    said, count = _summary(lines), _requests(lines)
    assert said["stopped"] == "silent" and said["codes"] == {"404": 10} and said["picked"] == 60
    # Twenty in a row with no answer, and the few nuclei sent while the wrapper looked.
    assert 20 <= count["unanswered"] < 45 and count["asked"] == count["unanswered"] + 10 and said["lost"] == count["unanswered"]
    assert said["reached"] == count["asked"] == 60 - len(missing) and missing == [f"panel-{n:02}" for n in range(count["asked"], 60)]


def test_answers_in_between_start_the_count_of_silence_again(image):
    for n in range(60):
        image.add(f"panel-{n:02}")
    # Nineteen lost, one answered, all through: a slow target and no silent one.
    lines, _ = image.run({"lost": [n for n in range(1, 61) if n % 20], "pause": 0.005})
    assert _summary(lines) == {"picked": 60, "reached": 60} | WHOLE | {"lost": 57, "codes": {"404": 3}}
    assert _requests(lines) == {"asked": 60, "unanswered": 57}


@pytest.mark.parametrize("asks", [[1] * 45, [45]], ids=["many-checks", "one-check-of-many-requests"])
def test_a_site_that_sends_every_request_to_a_place_nobody_answers_is_not_silent(image, monkeypatch, asks):
    """A site whose port 80 leads to its port 443, which the call may not reach: nuclei calls each request lost and keeps no answer, and a third
    of the list never ran. The front page tells such a site from one that is gone."""
    for n, many in enumerate(asks):
        image.add(f"panel-{n:02}", [f"/{n}/{m}" for m in range(many)], hops=2)
    plan, asked = {"lost_from": 1, "moved": True, "pause": 0.03}, []
    monkeypatch.setattr(image.tool, "answers", lambda call: asked.append(call.port) or True)
    said, count = _summary((lines := image.run(plan, rate="1000")[0])), _requests(lines)
    assert said["stopped"] is None and said["reached"] == len(asks) and count == {"asked": 45, "unanswered": 45} and said["looks"] == len(asked) == 2
    # One that does not answer there either is gone. An https target is never asked in the open, nor one whose checks follow nothing.
    monkeypatch.setattr(image.tool, "answers", lambda call: False)
    gone = _summary(image.run(plan, rate="1000")[0])
    assert (gone["stopped"], gone["looks"]) == ("silent", 1)
    monkeypatch.setattr(image.tool, "answers", lambda call: pytest.fail("an https target was asked in the open"))
    assert _summary(image.run(plan, rate="1000", scheme="https")[0])["stopped"] == "silent"
    image.rows.clear()
    image.asks.clear()
    image.add("still", [f"/{n}" for n in range(45)])
    assert _summary(image.run(plan, rate="1000")[0])["stopped"] == "silent"


@pytest.mark.parametrize(("reply", "heard"), [(b"HTTP/1.1 302 Found\r\nLocation: https://x/\r\n\r\n", True), (b"HTTP/1.0 500 no\r\n", True), (b"220 mail ready\r\n", False), (b"", False), (None, False)],
                         ids=["a-redirect", "an-error", "another-service", "closed-without-a-word", "nobody-there"])
def test_a_front_page_answers_with_any_status_and_nothing_else(tool, reply, heard):
    import socket
    import threading

    got: list[bytes] = []
    with socket.create_server(("127.0.0.1", 0)) as server:
        call = tool.parse_flags(_given(address="127.0.0.1", port=str(server.getsockname()[1]), timeout="2"))

        def one() -> None:
            line, _ = server.accept()
            with line:
                got.append(line.recv(4096))
                line.sendall(reply)

        if reply is None:
            server.close()
            assert tool.answers(call) is False
            return
        served = threading.Thread(target=one)
        served.start()
        assert tool.answers(call) is heard
        served.join(5)
    [sent] = got
    assert sent.startswith(b"GET / HTTP/1.1\r\nHost: grafana.knight-lab.test:") and b"User-Agent: knight-nuclei (authorized security test)\r\n" in sent


def test_a_front_page_that_drips_is_given_one_requests_time(tool, monkeypatch):
    """A server that sends one byte a moment and never ends the line held the look for a thousand reads after its time."""
    class Drip:
        reads = 0

        def __enter__(self):
            return self

        def __exit__(self, *_said: object) -> None:
            pass

        def sendall(self, _said: object) -> None:
            pass

        settimeout = sendall

        def recv(self, _size: int) -> bytes:
            Drip.reads += 1
            clock[0] += 1.0
            return b"H"

    clock = [100.0]
    monkeypatch.setattr(tool.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(tool.socket, "create_connection", lambda *_a, **_k: Drip())
    assert tool.answers(tool.parse_flags(_given(timeout="10"))) is False and Drip.reads == 10


def test_the_second_start_never_comes_after_a_silent_first(image):
    for n in range(30):
        image.add(f"panel-{n:02}", hops=n % 2)
    lines, _ = image.run({"lost_from": 1, "pause": 0.05}, rate="1000")
    # Fifteen lost requests end neither start alone, and the silence goes on from one to the next.
    assert _summary(lines)["stopped"] == "silent" and _requests(lines)["unanswered"] >= 20


def test_a_call_out_of_time_gives_its_matches_and_names_what_it_did_not_reach(image, monkeypatch):
    for n in range(6):
        image.add(f"panel-{n}", ["/a", "/b"])
    monkeypatch.setattr(image.tool, "SPARE_SECONDS", 1)
    match = json.dumps({"template-id": "panel-0", "matched-at": SITE + "/a"})
    lines, _ = image.run({"pause": 0.3}, lines={"http/panel-0.yaml": match}, wall="2")
    said = _summary(lines)
    assert lines[0] == match and said["stopped"] == "time" and 1 <= said["reached"] < 6
    assert len(json.loads(lines[1])["knight-not-reached"]) == 6 - said["reached"]


def test_half_a_line_nuclei_was_stopped_in_is_left_out(image):
    image.add("a")
    for n in range(25):
        image.add(f"b-{n:02}")
    lines, _ = image.run({"lost_from": 1, "hangs": True})
    assert not any("half a li" in line or line == image.tool.UNREAD for line in lines) and _summary(lines)["stopped"] == "silent"


# --- what a run says of itself -------------------------------------------------------------------------------------------------------


def test_a_template_that_matched_nothing_and_asked_less_is_counted(image):
    image.add("a", ["/1", "/2", "/3"])
    image.add("b", ["/1", "/2", "/3"])
    image.asks["http/a.yaml"] = image.asks["http/b.yaml"] = ["/1"]
    # One that stops at its first match asks less, and says so by its match.
    lines, _ = image.run(lines={"http/b.yaml": json.dumps({"template-id": "b", "matched-at": SITE})})
    assert _summary(lines) == {"picked": 2, "reached": 2} | WHOLE | {"short": 1, "codes": {"404": 2}}


def test_a_template_that_asked_more_than_the_list_says_is_told(image):
    image.add("a")
    image.asks["http/a.yaml"] = ["/1", "/2"]
    assert _summary(image.run()[0])["over"] is True


def test_every_status_the_target_answered_with_is_counted(image):
    image.add("a", ["/1", "/2", "/3"])
    image.add("Some_Panel-1.0", ["/4"], hops=1)
    reply = {f"/{n}": [status, "x", None, None] for n, status in enumerate((200, 403, 403, 503), 1)}
    assert _summary(image.run({"reply": reply})[0])["codes"] == {"200": 1, "403": 2, "503": 1}
    assert "unnamed" not in _summary(image.run({"reply": reply})[0])
    # A reply that names no status is told beside the others' counts, so what the target refused is not lost with it.
    said = _summary(image.run({"reply": reply | {"/4": [999, "x", None, None]}})[0])
    assert said["codes"] == {"200": 1, "403": 2} and said["unnamed"] == 1
    # None that names one, and none that came at all: there is no count to give.
    for none in ({"reply": {path: [999, "x", None, None] for path in reply}}, {"reply": reply, "lost_from": 1}):
        said = _summary(image.run(none)[0])
        assert said["codes"] is None and "unnamed" not in said


def _dumped(path: str, status: int) -> str:
    """One more reply as nuclei stores it, after the one before."""
    return f"\n[a] Dumped HTTP response {SITE}{path}\n\nHTTP/1.1 {status} X\r\n\r\n"


def test_a_redirect_that_was_followed_hides_no_reply_without_a_status(image):
    """The reply behind a redirect is one more than the requests nuclei's log counts, so a sum alone would come out even."""
    image.add("a", ["/1", "/2"], hops=1)
    said = _summary(image.run({"reply": {"/1": [302, _dumped("/b", 404), "/b", None], "/2": [999, "x", None, None]}})[0])
    assert said["codes"] == {"302": 1, "404": 1} and said["unnamed"] == 1


@pytest.mark.parametrize("more", [_dumped("/z", 200), _dumped("/z", 999), _dumped("/z", 302) * 5], ids=["a-status", "none", "redirects"])
def test_a_page_that_prints_replies_of_its_own_leaves_no_count(image, more):
    """A page may hold the very words nuclei puts before a reply it stores. There are then more replies than requests can have drawn."""
    image.add("a", ["/1", "/2"], hops=1)
    said = _summary(image.run({"reply": {"/1": [403, "no" + more, None, None], "/2": [403, "no", None, None]}})[0])
    assert said["codes"] is None and "unnamed" not in said


@pytest.mark.parametrize(("stopped", "kept"), [("silent", True), ("time", True), (None, False)])
def test_the_reply_nuclei_was_stopped_at_may_stand_without_its_line_in_the_log(tool, tmp_path, stopped, kept):
    (tmp_path / "a.txt").write_text("".join(_dumped(f"/{n}", 403) for n in range(3)), encoding="ascii")
    store, log = tool.Pages(str(tmp_path)), tool.Log("none", "/t")
    store.read(ended=True)
    log.sent = {"a": 2}
    lines = tool.told([tool.Template("a", "0" * 64, "a", "info", 2, 0, 2, False)], [log], b"", store, False, stopped).splitlines()
    assert _summary(lines)["codes"] == ({"403": 3} if kept else None)


@pytest.mark.parametrize(("counts", "walled"), [
    ("", False), (HEADING + "  404: 1\n", False), ("\n\x1b[1;31mTop Errors:\x1b[0m\n  WAF Detections: 2\n", False),
    (HEADING + "  404: 1\n\n\x1b[1;33mWAF Detections:\x1b[0m\n  Cloudflare: 2\n", True), ("\n\x1b[1;33mWAF Detections:\x1b[0m\n  Cloudflare: 2\n", True)])
def test_a_firewall_nuclei_knows_is_said_and_never_named(image, counts, walled):
    image.add("a")
    lines, _ = image.run({"counts": counts})
    assert _summary(lines)["firewall"] is walled and "Cloudflare" not in "".join(lines) and image.tool.UNREAD not in lines


@pytest.mark.parametrize("log", ["not json\n", "[]\n", '{"error":null}\n', "\n", "[" * 200000 + "\n", '{"error":"none","template":"/elsewhere/a.yaml"}\n', '{"error":"no'],
                         ids=["words", "list", "null-word", "blank", "deep", "elsewhere", "cut-line"])
def test_a_request_log_that_cannot_be_read_whole_is_no_count(image, log):
    image.add("a")
    lines, err = image.run({"log": log})
    assert _requests(lines) is None and _summary(lines)["reached"] is None and _summary(lines)["codes"] is None and err == ""


def test_a_nuclei_that_fails_ends_the_run_with_its_status_and_no_summary(image):
    image.add("a")
    image.add("b", hops=2)
    lines, _ = image.run({"status": 1}, status=1, rate="1000")
    assert [json.loads(line) for line in lines] == [{"knight-requests": {"asked": 1, "unanswered": 0}}] and len(image.starts) == 1


def test_a_line_that_is_neither_a_match_nor_a_count_leaves_nothing_and_the_parser_refuses_the_output(image):
    from knight import parse

    image.add("grafana-detect")
    for counts in ("a line of no known form\n" + HEADING + "  404: 1\n", HEADING + '  200: 2\n{"template-id":"grafana-detect"}\n'):
        lines, _ = image.run({"counts": counts})
        assert image.tool.UNREAD in lines and "no known form" not in "".join(lines) and "Status" not in "".join(lines)
        with pytest.raises(parse.ParseError, match="has no template-id"):
            parse.nuclei_jsonl_v1("\n".join(lines).encode() + b"\n")


# --- one page for every address ------------------------------------------------------------------------------------------------------

ASKED = ("/", "/login", "/api/v1/settings", "/.well-known/oauth-protected-resource", "/rest/settings")


def _site(front: tuple, others) -> dict:
    """What the stand-in answers each address: a status, a body, a redirect's place and what ends the head."""
    return {path: [*(front if path == "/" else others(path)), *[None] * 4][:4] for path in ASKED}


@pytest.mark.parametrize(("others", "named"), [
    (lambda path: (200, "Please wait"), True),
    # The page prints the address it was asked for, plain or escaped, and they still count as one reply.
    (lambda path: (200, f"{path} is not for you, see {SITE}{path}"), True),
    (lambda path: (302, "", "/gate?next=" + path.replace("/", "%2F")), True),
    # A page that links to one of the addresses asked for, and a gate that sends each to its own /login.
    (lambda path: (302, "", "https://gate.example/login"), True),
    (lambda path: (200, "Stopped. <a href=/login>Sign in</a>"), True),
    (lambda path: (200, f"Stopped: {path[1:]} by rule 7"), True),
    (lambda path: (200, "{'url': '" + path.replace("/", "\\/") + "'}"), True),
    (lambda path: (200, "Stopped: " + path.replace("/", "&#x2F;")), True),
    # An application that draws its pages in the browser gives its front page for every address (Juice Shop).
    (lambda path: (200, FRONT), False),
    # Two pages, or one address with a page of its own.
    (lambda path: (200, "a" if "api" in path else "b"), False),
    # An ordinary server gives one 404 page for what it does not hold, and a block is counted by its status.
    (lambda path: (404, "not here"), False),
    (lambda path: (403, "no"), False),
], ids=["one-200", "prints-the-address", "one-sign-in", "a-gates-login", "links-to-login", "prints-it-unslashed", "prints-it-in-json", "prints-it-escaped", "the-front-page",
        "two-pages", "one-404", "one-403"])
def test_one_reply_to_every_address_but_the_front_page_is_said_in_the_count_line(image, others, named):
    image.add("a", list(ASKED[:3]))
    image.add("b", list(ASKED[3:]))
    lines, _ = image.run({"reply": _site((200, FRONT), others)})
    assert _requests(lines) == {"asked": 5, "unanswered": 0} | ({"one-page": True} if named else {})


def test_replies_that_are_not_all_there_say_nothing_of_one_page(image, monkeypatch):
    image.add("a", list(ASKED))
    plain = {"asked": 5, "unanswered": 0}
    reply = _site((200, FRONT), lambda path: (200, "Please wait"))
    assert _requests(image.run({"reply": reply})[0]) == plain | {"one-page": True}
    assert _requests(image.run({"reply": reply, "lost": [2]})[0]) == plain | {"unanswered": 1}
    # A reply with no empty line after its head has no body to compare.
    assert _requests(image.run({"reply": reply | {"/login": [200, "Please wait", None, "\r\n"]}})[0]) == plain
    with monkeypatch.context() as gone:
        gone.setattr(image.tool.mmap, "mmap", lambda *a, **k: (_ for _ in ()).throw(OSError("no such file")))
        lines, _ = image.run({"reply": reply})
        assert _requests(lines) == plain and _summary(lines)["codes"] != {"200": 5}


def test_a_page_of_more_headings_than_requests_can_have_is_not_read(image, monkeypatch):
    """A page may hold the words nuclei puts before a reply it stores, a line each. Millions of them would fill the call's memory."""
    image.add("a", ["/a"])
    monkeypatch.setattr(image.tool, "MAX_HEADINGS", 10)
    said = _summary(image.run({"reply": {"/a": [200, "[a] Dumped HTTP request for x\n\n" * 11, None, None]}})[0])
    assert said["codes"] is None


def test_every_status_of_a_template_that_asks_much_is_counted_however_long_the_pages(image):
    """nuclei keeps all replies of one template in one file. A bound of eight million bytes on it lost the statuses of 64 such pages."""
    image.add("a", [f"/{n}" for n in range(64)])
    lines, _ = image.run({"reply": {"*": [404, "x" * 140_000, None, None]}}, rate="1000")
    assert _summary(lines)["codes"] == {"404": 64} and _requests(lines) == {"asked": 64, "unanswered": 0}


def test_a_templates_replies_go_as_soon_as_nuclei_is_at_the_next(image, monkeypatch):
    """Big pages from four thousand templates would fill /tmp, and nuclei's log and the call with it."""
    for n in range(12):
        image.add(f"panel-{n:02}")
    held = []
    read = image.tool.Pages.read

    def watch(self, ended=False):
        read(self, ended)
        held.append(len([path for path in Path(self.folder).rglob("*.txt")]))

    monkeypatch.setattr(image.tool.Pages, "read", watch)
    image.run({"reply": {"*": [200, "x" * 100_000, None, None]}, "pause": 0.05})
    assert held[-1] == 0 and max(held) <= 3 and len(held) > 12


# --- what goes in and what comes out -------------------------------------------------------------------------------------------------


def test_nuclei_gets_no_shell_no_input_and_three_words_of_environment(image):
    # A site served by name on a shared address answers only to its name, so nuclei asks by name, and the one line its dialer reads for
    # the name is the approved address.
    image.add("a")
    image.run()
    [seen] = image.starts
    assert seen["argv"][seen["argv"].index("-u") + 1] == SITE and seen["hosts"] == "10.77.0.21 grafana.knight-lab.test\n"
    env = {key: value for key, value in seen["env"].items() if key != "LC_CTYPE"}
    assert env == {"PATH": image.tool.PATH, "HOME": "/tmp", "HOSTS_PATH": seen["env"]["HOSTS_PATH"]}
    # In a folder of the wrapper's own, which it alone may read, and gone once the run ends.
    assert seen["mode"] == 0o700 and not Path(seen["env"]["HOSTS_PATH"]).parent.exists()
    image.run(address="2001:db8::21")
    assert image.starts[0]["hosts"] == "2001:db8::21 grafana.knight-lab.test\n"
    image.run(target="10.77.0.21")
    [seen] = image.starts
    assert seen["hosts"] is None and "HOSTS_PATH" not in seen["env"] and seen["argv"][seen["argv"].index("-u") + 1] == "http://10.77.0.21:3000"


def test_nucleis_standard_error_is_passed_on_cut_to_its_last_4096_bytes(image):
    image.add("a")
    assert image.run({"err": "a" * 100 + "b" * 4096})[1] == "b" * 4096


def test_a_run_that_cannot_start_ends_with_one_fixed_line(image, monkeypatch):
    image.add("a")

    def denied(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    said = ([], "nuclei-run: refused: the run could not start\n")
    with monkeypatch.context() as patch:
        patch.setattr(image.tool.tempfile, "TemporaryDirectory", denied)
        assert image.run(status=2) == said
    image.tool.BINARY = str(image.folder / "no-such-program")
    assert image.run(status=2) == said


def test_output_past_the_bound_ends_the_run_and_prints_none_of_it(image, monkeypatch):
    image.add("a")
    monkeypatch.setattr(image.tool, "MAX_OUTPUT", 1000)
    assert image.run({"counts": "x" * 1001}, status=2) == ([], "nuclei-run: refused: the output is over the bound\n")


def _run_printing(image, line: str) -> str:
    """What the wrapper makes of one line nuclei printed."""
    if not image.rows:
        image.add("grafana-detect")
    lines, _ = image.run({"counts": ""}, lines={"http/grafana-detect.yaml": line})
    assert len(lines) == 3
    return lines[0]


# An extractor can take a session's token or a card number out of an answer, so no value one takes out may stand in
# the stored output. The kinds are those of the nine templates of the pinned release that passed the screen and copied
# one out; every value is made up.
@pytest.mark.parametrize("value", [
    "eyJhbGciOiJub25lIn0.e30.lab", "do_key=0a1b2c", "lab wifi words", "postgres://lab:pw@db.test/x", "public", "9000 0000 0000 0000",
    "9000000000000000", "9000.0000.0000.0000", "9000.0000.0000", "20261223", "v8.2.6", "8.2.6 lab", "8.2.6\n", "8..2", ".8.2", "8.2.", "10.2.3.4.5", "12345.1",
    "\u0668.\u0662", None, 8.2, True, ["8.2.6"], {"version": "8.2.6"},
], ids=lambda value: ascii(value)[:24])
def test_no_extracted_value_but_a_version_leaves_the_wrapper(image, value):
    line = {"template-id": "grafana-detect", "extracted-results": ["8.2.6", value], "type": "http"}
    out = _run_printing(image, json.dumps(line))
    assert json.loads(out) == line | {"extracted-results": ["8.2.6"], "knight-withheld": 1}
    # No byte of it is left, alone or as the whole list.
    alone = _run_printing(image, json.dumps(line | {"extracted-results": [value]}))
    assert json.loads(alone) == line | {"extracted-results": [], "knight-withheld": 1}
    if isinstance(value, str) and len(value) > 5:
        assert value not in alone


@pytest.mark.parametrize("value", ["8.2.6", "0.5.7", "2.2.5", "1.0", "120.0.6099.109", ""])
def test_a_version_an_extractor_read_stays_and_its_line_moves_by_no_byte(image, value):
    line = '{"template-id":"grafana-detect", "matched-at":"http://a.test/?a=1&b=<2>",  "extracted-results":["%s"]}' % value
    assert _run_printing(image, line) == line


def test_the_recorded_outputs_pass_the_wrapper_byte_for_byte(tool):
    files = sorted((ROOT / "tests" / "fixtures" / "nuclei").glob("*.jsonl"))
    assert len(files) == 6
    for path in files:
        for line in path.read_text(encoding="utf-8").split("\n"):
            said = tool.withheld(line)
            if path.name in ("default-logins-grafana.jsonl", "kev-verify-grafana.jsonl") and line.strip():
                # nuclei writes what a template tried of its own list, a pair or a plugin's name, under `meta`: the wrapper takes it out
                # and says so.
                held = json.loads(line)
                assert held.pop("meta") and json.loads(said) == held | {"knight-withheld-keys": 1}
                continue
            assert said == line, path.name


# A key no recorded line has, such as the whole answer under response, never goes out.
def test_a_key_no_recorded_line_has_is_taken_out_with_its_value(image):
    recorded: set[str] = set()
    for path in (ROOT / "tests" / "fixtures" / "nuclei").glob("*.jsonl"):
        for text in path.read_text(encoding="utf-8").splitlines():
            if text.strip() and not text.startswith('{"knight-'):
                recorded |= json.loads(text).keys()
    # No recorded line is of a template with named matchers; nuclei gives the name of the one that matched under matcher-name.
    assert image.tool.LINE_KEYS == recorded - {"meta"} | {"matcher-name"} and "meta" in recorded and "matcher-name" not in recorded
    line = {"template-id": "grafana-detect", "extracted-results": ["8.2.6"]}
    more = {"response": "HTTP/1.1 200 OK\r\n\r\nlab-secret", "new-key": {"lab-secret": 1}}
    out = _run_printing(image, json.dumps(line | more))
    assert json.loads(out) == line | {"knight-withheld-keys": 2} and "lab-secret" not in out
    both = _run_printing(image, json.dumps(line | more | {"extracted-results": "lab-secret"}))
    assert json.loads(both) == {"template-id": "grafana-detect", "extracted-results": [], "knight-withheld": 1, "knight-withheld-keys": 2}
    # The wrapper's own two counts are its own: one nuclei printed is no recorded key either.
    assert json.loads(_run_printing(image, json.dumps(line | {"knight-withheld": 0}))) == line | {"knight-withheld-keys": 1}


@pytest.mark.parametrize("line", ['{"extracted-results":["lab-secret"]', '["lab-secret"]', '"lab-secret"', "lab-secret",
                                  '{"extracted-results":["lab-secret"],"extracted-results":["8.2.6"]}', "[" * 100000],
                         ids=["cut", "list", "text", "no-json", "key-twice", "deep"])
def test_a_line_the_wrapper_cannot_read_leaves_nothing_and_the_parser_refuses_the_output(image, line):
    from knight import parse

    out = _run_printing(image, line)
    assert out == image.tool.UNREAD
    with pytest.raises(parse.ParseError, match="has no template-id"):
        parse.nuclei_jsonl_v1((out + '\n{"knight-requests":{"asked":1,"unanswered":0}}\n').encode())


# The build's template screen is a Go program, containers/nuclei/screen/, which reads each template with
# gopkg.in/yaml.v3, the reader nuclei parses templates with. Its rules and every case of them are Go tests
# (containers/nuclei/screen/main_test.go), which the repo-checks job's Go steps vet and run.
SCREEN = FOLDER / "screen"


def test_the_screen_is_a_go_program_on_nucleis_yaml_reader_whose_tests_the_go_job_runs():
    assert sorted(p.name for p in SCREEN.iterdir()) == ["effect.go", "effect_test.go", "lay.go", "lay_test.go", "main.go", "main_test.go", "service.go", "service_test.go"]
    assert not (FOLDER / "screen.py").exists()
    assert '"gopkg.in/yaml.v3"' in (SCREEN / "main.go").read_text(encoding="utf-8")
    # A requirement of go.mod's own, since the screen imports it: go mod tidy moved it out
    # of the block of nuclei's indirect ones.
    assert re.search(r"(?m)^require gopkg\.in/yaml\.v3 v3\.0\.1$", (FOLDER / "go.mod").read_text(encoding="utf-8"))
    jobs = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))["jobs"]
    steps = [(step.get("working-directory"), step.get("run"), step.get("env")) for step in jobs["repo-checks"]["steps"]]
    for run in ("go vet ./...", "go test -race ./..."):
        assert ("containers/nuclei", run, {"GOTOOLCHAIN": "local"}) in steps, run


def test_the_screens_sets_are_the_ones_the_wrapper_runs(tool):
    # The Go screen holds the templates root to the sets the wrapper runs, one for each nuclei profile.
    found = re.search(r"(?m)^var sets = \[\]string\{([^}]*)\}$", (SCREEN / "main.go").read_text(encoding="utf-8"))
    assert found is not None
    assert tuple(json.loads(f"[{found.group(1)}]")) == tool.SETS == SETS


# The screen's second half (containers/nuclei/screen/effect.go) says what a template makes the target do, and each
# effect stands under the approval of the profile whose set may hold it: the class the gate reads from the catalog and
# its never-auto effects.
EFFECT_APPROVALS = {"looks": ("scan", []), "signs in": ("exploit", ["credential_use"]), "reads a file": ("exploit", [])}


def test_each_set_holds_the_effects_its_profile_is_approved_for_and_none_that_changes_or_runs_anything():
    source = (SCREEN / "effect.go").read_text(encoding="utf-8")
    words = dict(re.findall(r'(?m)^\t(\w+) += "([a-z ]+)"$', source))
    found = re.search(r"(?m)^var setEffects = map\[string\]\[\]string\{(.*)\}$", source)
    assert found is not None
    # The one set of services is named by its constant, the four others in quotes.
    named = dict(re.findall(r'(?m)^\t(\w+) += "([a-z-]+)"$', (SCREEN / "service.go").read_text(encoding="utf-8")))
    held = {quoted or named[constant]: [words[w] for w in effects.split(", ")] for quoted, constant, effects in re.findall(r'(?:"([a-z-]+)"|(\w+)): \{([^}]*)\}', found.group(1))}
    assert tuple(held) == SETS
    entry = tools.catalog()["nuclei"]
    for name, effects in held.items():
        # Beside looks, a set holds the one effect its profile is approved for.
        assert effects[0] == "looks" and len(effects) <= 2 and set(effects) <= set(EFFECT_APPROVALS), name
        assert EFFECT_APPROVALS[effects[-1]] == (entry["profiles"][name], (entry.get("profile_never_auto") or {}).get(name, [])), name
    # The screen names these four and refuses them in every set.
    assert set(words.values()) - {e for effects in held.values() for e in effects} == {
        "changes something", "takes a secret", "runs a command", "cannot tell"}


# The three sets that do more than look are exploit class, so a call of any runs on a signed approval alone.
def test_the_three_sets_that_attack_are_exploit_class_and_signed():
    from knight import estimate

    catalog = tools.catalog()
    assert {name for name, cls in catalog["nuclei"]["profiles"].items() if cls == "exploit"} == {"default-logins", "file-read", "kev-verify"}
    for name in catalog["nuclei"]["profiles"]:
        assert (ROOT / "profiles" / "infra" / f"nuclei.{name}.yaml").exists() == (name in SETS), name
    for name in SETS:
        prof = profile.load("infra", "nuclei", catalog_profile=name)
        assert (prof.data["class"], prof.seccomp) == (catalog["nuclei"]["profiles"][name], "nuclei")
        call = {"lane": "infra", "tool": "nuclei", "profile": name, "target": "lab.test"}
        basis = estimate._approval(call, {"autonomy": {"level": "supervised"}}, catalog)["basis"]
        assert (basis == "none") is (name in ("detect", "services")), (name, basis)


NUCLEI_MODULE = "github.com/projectdiscovery/nuclei/v3"
NUCLEI_COMMAND = NUCLEI_MODULE + "/cmd/nuclei"
# Each module whose nuclei v3.11.1 pin carries a fixable Critical or High row, by that pin and its
# first fixed version (vuln.go.dev and GitHub's advisories, read 2026-12-15). go.mod requires each at that version or
# past it, when another raise needs more (golang.org/x/net v0.64.0 requires golang.org/x/crypto v0.60.0). Knight's
# pinned Grype found GO-2026-7051 and 7052 in golang.org/x/net v0.62.0 on 2026-12-16, both fixed in
# v0.64.0 (vuln.go.dev, read 2026-12-16).
RAISED = {
    "github.com/andybalholm/brotli": ("v1.2.0", "v1.2.7"),
    "golang.org/x/net": ("v0.56.0", "v0.64.0"),
    "golang.org/x/crypto": ("v0.53.0", "v0.56.0"),
    "google.golang.org/grpc": ("v1.82.1", "v1.83.2"),
    "github.com/klauspost/compress": ("v1.18.7", "v1.20.2"),
    "github.com/getkin/kin-openapi": ("v0.144.0", "v0.149.0"),
    "github.com/go-git/go-git/v5": ("v5.19.1", "v5.19.2"),
    "github.com/go-jose/go-jose/v4": ("v4.1.4", "v4.1.6"),
}
# The makers' templates as a Go module, and the commit its tag names.
TEMPLATES_MODULE = "github.com/projectdiscovery/nuclei-templates"
UPSTREAM = "f8b8b8dcd70d93826c3767e1829ef8243af9f03b"


def _lines() -> list[str]:
    text = re.sub(r"\\\n", " ", (FOLDER / "Dockerfile").read_text(encoding="utf-8"))
    return [" ".join(line.split()) for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def _requires(text: str) -> dict[str, str]:
    return dict(re.findall(r"(?m)^\s*(?:require\s+)?([a-z0-9][a-z0-9.\-_/]*) (v[0-9][^\s]*)", text))


def _semver(version: str) -> tuple[int, int, int]:
    match = re.match(r"v(\d+)\.(\d+)\.(\d+)", version)
    assert match is not None, version
    return int(match[1]), int(match[2]), int(match[3])


def test_the_nuclei_image_builds_from_source_offline_after_one_checked_download():
    lines = _lines()
    froms = [line for line in lines if line.startswith("FROM ")]
    # The Go builder is Go 1.27.5 by the digest of its multi-platform index: Knight's pinned Grype found
    # GO-2026-7037, 7038, 7051 and 7052 on 2026-12-16 in go1.27.3, naabu's builder, each fixed in Go 1.27.5. The image
    # Knight runs is on the python base wcvs runs on.
    assert froms[0] == "FROM golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868 AS build"
    assert froms[1] =="FROM python:3.15-slim-trixie@sha256:614f36057c9e5cc2d5e0f537d9e6986170e27bc010d05aefe969ab3e11da9f5f"
    # Nothing is fetched beside the modules: the makers' templates are one of them.
    assert len(froms) == 2 and not [line for line in lines if line.startswith("ADD ")]
    runs = [line for line in lines if line.startswith("RUN ")]
    # One step reaches the module proxy: the download, which go.sum checks.
    assert [line for line in runs if "--network=none" not in line] == ["RUN go mod download"]
    assert "ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org" in lines
    assert runs[runs.index("RUN go mod download") + 1] == "RUN --network=none cmp go.sum /knight/go.sum && go mod verify"
    [build] = [line for line in runs if "go build" in line]
    assert "GOPROXY=off" in build and build.endswith(f" {NUCLEI_COMMAND}") and "-trimpath" in build
    assert "COPY --from=build /out/nuclei /opt/knight/bin/nuclei" in lines
    # In the builder stage, with no network and before the build, the screen lays the listed files beside Knight's own, each held to its
    # line, and then judges the whole; the image takes its templates from there alone, makes them read-only before the
    # cleanup, and has the wrapper as its entrypoint.
    screen = (f"RUN --network=none release=\"$(go list -m -f '{{{{.Dir}}}}' {TEMPLATES_MODULE})\" && "
              "GOPROXY=off go run ./screen lay /src/templates.lock \"$release\" /src/templates /screened && GOPROXY=off go run ./screen /screened && "
              "cp \"$release/LICENSE.md\" /templates.LICENSE.md")
    copies = ["COPY screen/ ./screen/", "COPY templates/ /src/templates/", "COPY templates.lock /src/templates.lock"]
    assert [lines.index(line) for line in copies] == sorted(lines.index(line) for line in copies)
    assert lines.index(copies[-1]) < lines.index(screen) < lines.index(build)
    assert [line for line in lines if "templates" in line and line.startswith("COPY ")] == [
        *copies[1:], "COPY --from=build /screened/ /opt/knight/templates/", "COPY --from=build /templates.LICENSE.md /opt/knight/templates.LICENSE.md",
        "COPY --chmod=0444 templates.lock /opt/knight/templates.lock"]
    assert "RUN --network=none chmod -R a-w,a+rX /opt/knight/templates" in lines and not [line for line in lines if "screen.py" in line]
    assert lines[-3:] == ["COPY --chmod=0555 scan.py /opt/knight/scan.py", "USER 65534:65534", 'ENTRYPOINT ["/opt/knight/scan.py"]']


def test_the_build_stops_once_nuclei_pins_a_raised_module_itself():
    # The Dockerfile reads the go.mod of the nuclei module it downloaded and stops unless it still requires each raised
    # module at nuclei's own pin. A bump to a release that raised one itself stops the build, and this test then fails
    # until the raise is dropped or moved past the new pin, so no raise rots.
    text = (FOLDER / "Dockerfile").read_text(encoding="utf-8").replace("\\.", ".")
    checked = dict(re.findall(r"\^\[\[:space:\]\]\+([a-z0-9][a-z0-9./_-]*) (v[0-9.]+)\(", text))
    assert checked == {module: pins[0] for module, pins in RAISED.items()}
    requires = _requires((FOLDER / "go.mod").read_text(encoding="utf-8"))
    for module, (pin, fixed) in RAISED.items():
        assert _semver(requires[module]) >= _semver(fixed) > _semver(pin), module


def test_go_mod_names_the_nuclei_command_as_a_tool_at_v3_11_1_and_the_lock_its_go_sum_line():
    mod = (FOLDER / "go.mod").read_text(encoding="utf-8")
    assert re.search(r"(?m)^module knight/nuclei$", mod) and re.search(r"(?m)^go 1\.27\.3$", mod)
    assert re.search(rf"(?m)^tool {re.escape(NUCLEI_COMMAND)}$", mod)
    assert _requires(mod)[NUCLEI_MODULE] == "v3.11.1"
    lock = json.loads((FOLDER / "tool.lock").read_text(encoding="utf-8"))
    naabu = json.loads((ROOT / "containers/naabu" / "tool.lock").read_text(encoding="utf-8"))
    assert (lock["tool"], lock["folder"], lock["version"], lock["format"], lock["tier"]) == ("nuclei", "nuclei", "3.11.1", "knight-tool-lock/1", "repo")
    assert lock["signer"] == naabu["signer"] and lock["signature"] == ""
    [artifact] = lock["artifacts"]
    assert (artifact["name"], artifact["path"], artifact["version"]) == ("module", NUCLEI_MODULE, "v3.11.1")
    assert f"{NUCLEI_MODULE} v3.11.1 {artifact['h1']}" in (FOLDER / "go.sum").read_text(encoding="utf-8").splitlines()
    assert [problem for problem in supply.lock_problems() if "nuclei" in problem] == []


def test_the_trust_row_is_the_go_checksum_database_and_nuclei_is_not_exempt():
    rows = {row.tool: row for row in supply.trust_rows()}
    row = rows["nuclei"]
    assert (row.kind, row.identity, row.cooldown_days) == ("gosumdb", rows["naabu"].identity, 7)
    assert set(row.hosts) == set(rows["naabu"].hosts) == {"proxy.golang.org", "sum.golang.org"}
    assert "nuclei" not in supply.NO_IDENTITY_EXEMPT and "nuclei" not in supply.EXEMPT_WORDS


# The catalog's nuclei entry, whole: its wrapper is the folder that holds Knight's code around nuclei (scan.py and the screen,
# screen/); each set has its file, so the grandfathered key is off; single_port names all four,
# since each reaches the one port its call names.
ENTRY = {
    "lanes": ["infra"],
    "class": "scan",
    "status": "current",
    "origin": "third_party",
    "license": "MIT",
    "upstream": "https://github.com/projectdiscovery/nuclei",
    "wrapper": "nuclei/",
    "profiles": {"detect": "scan", "default-logins": "exploit", "file-read": "exploit", "kev-verify": "exploit", "services": "scan"},
    "profile_never_auto": {"default-logins": ["credential_use"]},
    "single_port": ["detect", "default-logins", "file-read", "kev-verify", "services"],
    "last_reviewed": datetime.date(2026, 10, 13),
}


def test_the_catalog_entry_takes_the_grandfathered_key_off_and_names_each_profile_one_port():
    entry = tools.catalog()["nuclei"]
    assert entry == ENTRY and "code" not in entry and "grandfathered" not in entry
    # Read as plain YAML too, so a key the catalog reader would drop cannot hide.
    raw = yaml.safe_load((ROOT / "catalog" / "tools.yaml").read_text(encoding="utf-8"))["catalog"]["tools"]["nuclei"]
    assert set(raw) == set(ENTRY)


def _tracked(*patterns: str) -> list[Path]:
    out = subprocess.run(["git", "ls-files", "-z", "--", *patterns], cwd=ROOT, capture_output=True, check=True)
    return [ROOT / name for name in out.stdout.decode().split("\0") if name]


def test_the_three_profiles_alone_name_nuclei_and_no_compose_file_does():
    profiles = sorted(p for p in (ROOT / "profiles").rglob("*") if p.is_file())
    assert profiles, "no profile files were read"
    naming = [p.relative_to(ROOT).as_posix() for p in profiles if "nuclei" in p.read_text(encoding="utf-8").lower() or "nuclei" in p.name.lower()]
    assert naming == [f"profiles/infra/nuclei.{name}.yaml" for name in sorted(SETS)]
    composes = _tracked("*compose*.yml", "*compose*.yaml")
    assert ROOT / "lab" / "compose.yaml" in composes
    for path in composes:
        assert "nuclei" not in path.read_text(encoding="utf-8").lower(), path


# profile.py holds each nuclei profile to one of the sets the image holds
# (profile.NUCLEI_SETS), the wrapper runs one of them (SETS) and the build's Go screen reads them (its var sets): the
# three are one list.
def test_the_profile_sets_are_the_ones_the_wrapper_runs_and_the_screen_reads(tool):
    found = re.search(r"(?m)^var sets = \[\]string\{([^}]*)\}$", (SCREEN / "main.go").read_text(encoding="utf-8"))
    assert found is not None
    assert profile.NUCLEI_SETS == tool.SETS == tuple(json.loads(f"[{found.group(1)}]"))


# Each profile's command, filled as the harness fills it for each scheme and both address families, is one the wrapper
# takes, and names the profile's own set: so no nuclei call the gate allows is one scan.py refuses for its form.
@pytest.mark.parametrize("name", SETS)
def test_each_profiles_filled_command_is_one_the_wrapper_takes_for_its_own_set(tool, name):
    prof = profile.load("infra", "nuclei", catalog_profile=name)
    for scheme in ("http", "https") if name in WEB_SETS else ("tcp",):
        for family, address in ((4, "172.18.0.2"), (6, "fd00:db8::2")):
            slots = {"resolved_ip": address, "target": "grafana.knight-lab.test", "limits.requests_per_second_per_target": "50"}
            argv = prof.argv({"scheme": scheme, "port": 3000}, slots, family=family)
            assert argv[0] == "nuclei"
            call = tool.parse_flags(argv[1:])
            assert (call.set, call.address, call.target, call.port, call.scheme, call.rate) == (name, address, "grafana.knight-lab.test", 3000, scheme, 50)
            assert (call.checks, call.wall) == ("all", prof.timeout_seconds)


def test_the_folder_holds_no_template_of_the_makers_but_the_list_that_names_them():
    files = sorted(p.relative_to(FOLDER / "templates").as_posix() for p in (FOLDER / "templates").rglob("*") if p.is_file())
    assert len(files) == 6 and all(name.startswith("detect/knight/") for name in files)
    head = [line for line in (FOLDER / "templates.lock").read_text(encoding="ascii").splitlines() if line.startswith("#")]
    readme = (FOLDER / "README.md").read_text(encoding="utf-8")
    mod, sums = ((FOLDER / name).read_text(encoding="utf-8").splitlines() for name in ("go.mod", "go.sum"))
    assert f"require {TEMPLATES_MODULE} v10.5.0+incompatible" in mod and len([line for line in sums if line.startswith(f"{TEMPLATES_MODULE} v10.5.0+incompatible")]) == 2
    assert UPSTREAM in "".join(head) and UPSTREAM in readme and "(MIT)" in "".join(head)
