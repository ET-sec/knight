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
template that is not HTTP alone; its cases are Go tests. Each test failed before the commit that made it: containers/nuclei/ held
a Dockerfile and six templates and nothing else before.
"""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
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
SETS = ("detect", "default-logins", "kev-verify")
# The words a call must never get to nuclei, each a nuclei flag that loads or runs something Knight does not run.
NEVER = ("-dast", "-fuzz", "-code", "-headless", "-file", "-esc", "-enable-self-contained", "-lfa",
         "-allow-local-file-access", "-ev", "-env-vars", "-ai", "-prompt", "-ut", "-update-templates", "-config",
         "-o", "-output", "-pd", "-dashboard", "-auth", "-project", "-resume", "-H", "-header")
GOOD = ["--set", "detect", "--address", "10.77.0.21", "--target", "grafana.knight-lab.test", "--port", "3000",
        "--scheme", "http", "--rate", "5", "--timeout", "10"]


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
    """The wrapper, reading the repository's own templates in place of the image's copy, whose waits are kept, not waited."""
    mod = _load("scan")
    assert mod.TEMPLATES == "/opt/knight/templates"
    mod.TEMPLATES = str(FOLDER / "templates")
    mod.slept = []
    mod.time = types.SimpleNamespace(monotonic=time.monotonic, sleep=mod.slept.append)
    return mod


def _given(**changed: str) -> list[str]:
    flags = dict(zip(GOOD[0::2], GOOD[1::2], strict=True))
    flags.update({f"--{k.replace('_', '-')}": v for k, v in changed.items()})
    return [part for pair in flags.items() for part in pair]


def test_the_wrapper_runs_one_fixed_nuclei_command_for_each_template_of_a_set(tool):
    # One command for each template, so the status codes nuclei counts are that template's own.
    for name in SETS:
        argv = tool.command(tool.parse_flags(_given(set=name)), "/a/template.yaml", "/tmp/own/0.log")
        # The detect set alone keeps the replies, in the wrapper's own folder, to tell whether they are one page.
        kept = ["-sresp", "-srd", "/tmp/own/0.log.replies", "-rsr", str(tool.REPLY_BYTES)] if name == "detect" else []
        assert argv == [tool.BINARY, "-duc", "-ni", "-nc", "-silent", "-jsonl", "-or", "-ot", "-hps", "-tlog", "/tmp/own/0.log", *kept,
                        "-t", "/a/template.yaml", "-ud", f"{tool.TEMPLATES}/{name}",
                        "-u", "http://grafana.knight-lab.test:3000", "-rl", "5", "-c", "1", "-bs", "1", "-timeout", "10", "-retries", "0", "-nmhe",
                        "-H", "User-Agent: knight-nuclei (authorized security test)"]
        # The one header of Knight's own says who asks, on every request of every set.
        assert [word for word in argv if word in NEVER] == ["-H"] and argv[-2:] == ["-H", "User-Agent: knight-nuclei (authorized security test)"]
    # nuclei asks the target by its name, pinned to the approved address
    # by the wrapper's own hosts file, so the Host header and the TLS name are the target's and no -sni is passed.
    https = tool.command(tool.parse_flags(_given(scheme="https", port="8443")), "t", "l")
    assert https[https.index("-u") + 1] == "https://grafana.knight-lab.test:8443" and "-sni" not in https
    # A target written in capitals is the same name, whatever the family of its address.
    six = tool.command(tool.parse_flags(_given(address="2001:db8::21", target="Grafana.Knight-Lab.TEST", scheme="https")), "t", "l")
    assert six[six.index("-u") + 1] == "https://grafana.knight-lab.test:3000"
    # A target given as an IP address is asked by the approved address itself, an IPv6 one in brackets.
    for target, address, url in (("10.77.0.21", "10.77.0.21", "http://10.77.0.21:3000"),
                                 ("10.77.0.99", "10.77.0.21", "http://10.77.0.21:3000"),
                                 ("2001:db8::21", "2001:db8::21", "http://[2001:db8::21]:3000")):
        argv = tool.command(tool.parse_flags(_given(target=target, address=address)), "t", "l")
        assert argv[argv.index("-u") + 1] == url


# The URL keeps the port even at the scheme's own, 80 or 443, since
# nuclei's URL reader (projectdiscovery utils v0.11.1, url/parsers.go) takes a host with no dot and no port for a
# relative path. So kev-verify's raw request, marked unsafe, sends its {{Hostname}} as the name and its port, where
# nuclei's other requests and Knight's other HTTP tools send the bare name; scan.py's docstring and containers/nuclei/README.md
# say so.
def test_the_url_keeps_the_port_at_the_schemes_own_since_nuclei_reads_a_name_with_no_dot_and_no_port_as_a_path(tool):
    for target, scheme, port in (("grafana", "http", "80"), ("grafana", "https", "443"),
                                 ("grafana.knight-lab.test", "https", "443")):
        argv = tool.command(tool.parse_flags(_given(target=target, scheme=scheme, port=port)), "t", "l")
        assert argv[argv.index("-u") + 1] == f"{scheme}://{target}:{port}"


@pytest.mark.parametrize("argv", [
    GOOD + ["-dast"],
    GOOD + ["--dast", "true"],
    ["-dast", "--set", "detect"] + GOOD[2:],
    GOOD[:-2],
    GOOD[:2] + GOOD,
    # A flag given twice with another left out, the same count of arguments.
    GOOD[:-2] + ["--set", "kev-verify"],
    _given(set="dast"),
    _given(set="../detect"),
    _given(set="Detect"),
    _given(scheme="ftp"),
    _given(port="0"),
    _given(port="65536"),
    _given(port="080"),
    _given(port="3000 "),
    _given(rate="0"),
    _given(rate="100001"),
    _given(timeout="0"),
    _given(timeout="61"),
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
    monkeypatch.setattr(tool.subprocess, "run", lambda *a, **k: ran.append(a))
    for argv in (GOOD + [canary], _given(target=canary + "_x"), _given(set=canary)):
        assert tool.main(argv) == 2
        out, err = capsys.readouterr()
        assert out == "" and err.count("\n") == 1 and err.startswith("nuclei-run: refused: ")
        assert canary not in err
    assert ran == []


# One line of nuclei's own request log (-tlog, v3.11.1 pkg/output/output.go JSONLogRequest) for a request the target
# answered, whose error word is none, and for one it did not.
ANSWERED = b'{"template":"/opt/knight/templates/detect/t.yaml","type":"http","input":"http://10.77.0.21:3000/","address":"10.77.0.21:3000","error":"none"}\n'
UNANSWERED = b'{"template":"/opt/knight/templates/detect/t.yaml","type":"http","input":"http://10.77.0.21:3000/","address":"10.77.0.21:3000","error":"i/o timeout","kind":"network-temporary-error"}\n'


def _logs(argv, data: bytes = ANSWERED * 20) -> None:
    """Write nuclei's request log where the command names it, as nuclei does."""
    Path(argv[argv.index("-tlog") + 1]).write_bytes(data)


def _counted(asked: int, unanswered: int) -> str:
    return f'{{"knight-requests":{{"asked":{asked},"unanswered":{unanswered}}}}}\n'


def _ended(asked: int, unanswered: int, answers: str = "null") -> str:
    """The wrapper's own two lines after a run of default-logins, whose set is one template: what the target answered
    it, then the count of requests, the last line of all."""
    return f'{{"knight-summary":{{"grafana-default-login":{answers}}}}}\n' + _counted(asked, unanswered)


# Each template of the set runs in a nuclei of its own, whose -hps status
# counts and -tlog request log say what the target answered that template's own requests. Each test below failed before:
# the wrapper ran the whole set once and printed one blank line when nothing matched.
LOGIN = _given(set="default-logins")
HEADING = b"\n\x1b[1;34mTop Status Codes:\x1b[0m\n"


def _logged(*errors: str) -> bytes:
    """nuclei's trace log, one line a request, as v3.11.1's output.JSONLogRequest writes it."""
    return b"".join(json.dumps({"template": "/opt/knight/templates/x.yaml", "type": "http", "input": "http://grafana.knight-lab.test:3000/login",
                                "address": "grafana.knight-lab.test:3000", "error": error}).encode() + b"\n" for error in errors)


def _nuclei(tool, monkeypatch, answer):
    """Stand in for nuclei: `answer(argv)` gives its standard output, its trace log and its exit status."""
    ran = []

    def fake(argv, **kwargs):
        out, log, status = answer(argv)
        Path(argv[argv.index("-tlog") + 1]).write_bytes(log)
        ran.append(dict(kwargs, argv=argv))
        return subprocess.CompletedProcess(argv, status, stdout=out, stderr=b"")

    monkeypatch.setattr(tool.subprocess, "run", fake)
    return ran


def _summary(out: str) -> dict:
    said, count = (json.loads(line) for line in out.splitlines()[-2:])
    assert list(said) == ["knight-summary"] and list(count) == ["knight-requests"]
    return said["knight-summary"]


def test_the_run_passes_json_lines_through_and_ends_with_its_summary_and_its_count(tool, capsys, monkeypatch):
    line = json.dumps({"template-id": "grafana-default-login", "matched-at": "http://10.77.0.21:3000/login"}).encode() + b"\n"
    ran = _nuclei(tool, monkeypatch, lambda argv: (line + HEADING + b"  200: 1\n  401: 1\n", _logged("none", "none"), 0))
    assert tool.main(LOGIN) == 0
    assert capsys.readouterr().out == line.decode() + _ended(2, 0, '{"200":1,"401":1}')
    # Nothing on standard input, no shell, and an environment of PATH, HOME and the hosts file's path alone.
    (seen,) = ran
    assert seen["stdin"] is subprocess.DEVNULL and seen.get("shell") in (None, False)
    assert set(seen["env"]) == {"PATH", "HOME", "HOSTS_PATH"} and (seen["env"]["PATH"], seen["env"]["HOME"]) == (tool.PATH, "/tmp")
    # A last line of nuclei's with no line feed never runs into the wrapper's own.
    _nuclei(tool, monkeypatch, lambda argv: (line.rstrip(b"\n"), _logged("none", "none"), 0))
    assert tool.main(LOGIN) == 0
    assert capsys.readouterr().out == line.decode() + _ended(2, 0)
    # No match is the wrapper's two lines alone, so no output is empty (the frame reader refuses an empty one).
    _nuclei(tool, monkeypatch, lambda argv: (HEADING + b"  404: 2\n", _logged("none", "none"), 0))
    assert tool.main(LOGIN) == 0
    assert capsys.readouterr().out == _ended(2, 0, '{"404":2}')


def test_each_template_of_the_set_runs_alone_a_second_apart_and_is_named_by_its_own_id(tool, capsys, monkeypatch):
    ran = _nuclei(tool, monkeypatch, lambda argv: (HEADING + b"  404: 1\n", _logged("none"), 0))
    assert tool.main(GOOD) == 0
    out = capsys.readouterr().out
    said = _summary(out)
    # One count for the call, over the seven runs' logs.
    assert out.endswith(_counted(7, 0))
    files = [seen["argv"][seen["argv"].index("-t") + 1] for seen in ran]
    assert files == sorted(str(p) for p in (FOLDER / "templates" / "detect").rglob("*.yaml")) and len(files) == 7
    assert list(said) == [yaml.safe_load(Path(f).read_text(encoding="utf-8"))["id"] for f in files]
    # nuclei's rate limiter opens with a whole second's requests, so two runs with no gap would pass the signed rate.
    assert tool.slept == [1] * 6 and tool.PAUSE_SECONDS == 1
    # Each run's log is its own and in the wrapper's folder, which is gone.
    logs = [seen["argv"][seen["argv"].index("-tlog") + 1] for seen in ran]
    assert len(set(logs)) == 7 and not any(Path(p).parent.exists() for p in logs)


@pytest.mark.parametrize("counts, log", [
    (b"", b""),                                                                                  # it said nothing
    (HEADING + b"  404: 2\n", b""),                                                              # no log to hold it to
    (HEADING + b"  404: 2\n", _logged("none")),                                                  # more replies than requests
    (HEADING + b"  404: 2\n", _logged("none", "none", "none")),                                  # a request with no reply read
    (HEADING + b"  404: 2\n", _logged("none", "connection refused")),                            # a request that failed
    (HEADING + b"  404: 2\n", b"not json\n" * 2),
    (HEADING + b"  404: 2\n", b"[]\n[]\n"),
    (b"\n\x1b[1;31mTop Errors:\x1b[0m\n  connection refused: 2\n", _logged("none", "none")),
    (HEADING + b"  404: 2\n\n\x1b[1;31mTop Errors:\x1b[0m\n  timeout: 1\n", _logged("none", "none")),
    (HEADING + b"  404: 2\n\n\x1b[1;33mWAF Detections:\x1b[0m\n  Cloudflare: 2\n", _logged("none", "none")),  # a firewall's mark
    (HEADING + b"  404: 1\n  404: 1\n", _logged("none", "none")),
    (HEADING + b"  999: 2\n", _logged("none", "none")),
    # nuclei prints its six commonest codes, so a seventh is missing from the sum.
    (HEADING + b"".join(b"  40%d: 1\n" % n for n in range(6)), _logged(*["none"] * 7)),
], ids=["silent", "no-log", "too-many", "too-few", "failed-request", "log-not-json", "log-not-objects", "errors-alone", "errors",
        "firewall", "code-twice", "no-status", "seventh-code"])
def test_a_run_whose_every_request_is_not_known_answered_says_null(tool, capsys, monkeypatch, counts, log):
    _nuclei(tool, monkeypatch, lambda argv: (counts, log, 0))
    assert tool.main(LOGIN) == 0
    out = capsys.readouterr().out
    assert _summary(out) == {"grafana-default-login": None} and out.count("\n") == 2


def test_what_is_neither_a_match_nor_nucleis_counts_leaves_nothing_and_the_parser_refuses_the_output(tool, capsys, monkeypatch):
    # The judge's wrapper passed such a line on as it stood; now no byte of a line it cannot read goes out.
    from knight import parse

    _nuclei(tool, monkeypatch, lambda argv: (b"a line of no known form\n" + HEADING + b"  404: 1\n", _logged("none"), 0))
    assert tool.main(LOGIN) == 0
    out = capsys.readouterr().out
    assert "no known form" not in out and "Status" not in out and out.startswith(tool.UNREAD + "\n") and out.endswith(_ended(1, 0))
    with pytest.raises(parse.ParseError, match="has no template-id"):
        parse.nuclei_jsonl_v1(out.encode())


# Failed before: what nuclei printed after its counts was cut off with them, so a match there vanished
# with no reason and the call was filed as whole.
def test_a_match_after_nucleis_counts_refuses_the_output_and_never_vanishes(tool, capsys, monkeypatch):
    from knight import parse

    match = (ROOT / "tests" / "fixtures" / "nuclei" / "default-logins-grafana.jsonl").read_bytes().splitlines()[0] + b"\n"
    _nuclei(tool, monkeypatch, lambda argv: (HEADING + b"  200: 2\n" + match, _logged("none", "none"), 0))
    assert tool.main(LOGIN) == 0
    out = capsys.readouterr().out
    assert _summary(out) == {"grafana-default-login": None} and tool.UNREAD in out.splitlines()
    with pytest.raises(parse.ParseError, match="has no template-id"):
        parse.nuclei_jsonl_v1(out.encode())


# Failed before: the summary's reader of the request log ended in a traceback on a line nested too deep,
# where the count's reader says the log cannot be read.
def test_a_request_log_nested_too_deep_is_no_count_and_no_answer(tool, capsys, monkeypatch):
    _nuclei(tool, monkeypatch, lambda argv: (HEADING + b"  200: 1\n", b"[" * 200000 + b"\n", 0))
    assert tool.main(LOGIN) == 0
    assert capsys.readouterr().out == '{"knight-summary":{"grafana-default-login":null}}\n{"knight-requests":null}\n'


# Every address but the front page got one and the same reply, another
# than the front page's. The replies are the files nuclei -sresp writes (v3.11.1, pkg/protocols/http/request.go dumpResponse and
# pkg/output/output.go WriteStoreDebugData). Failed before: the wrapper kept no reply and said nothing of them.
ASKED = {"grafana-detect": ("/login", "/graph/login"), "knight-agent-flowise": ("/", "/api/v1/settings", "/api/v1/version"),
         "knight-agent-langflow": ("/api/v1/version", "/api/v1/version", "/"), "knight-agent-mcp-endpoint": ("/.well-known/oauth-protected-resource",),
         "knight-agent-mcp-inspector": ("/",), "knight-agent-n8n": ("/", "/rest/settings"), "knight-agent-ollama": ("/", "/api/version")}
SITE = "http://grafana.knight-lab.test:3000"


def _stored(template: str, path: str, status: int, body: str, place: str | None = None, end: str = "\r\n\r\n") -> str:
    """One request and its reply as nuclei stores them: a heading, an empty line, the text and a line feed."""
    moved = f"\r\nLocation: {place}" if place else ""
    return (f"[{template}] Dumped HTTP request for {SITE}{path}\n\n\nGET {path} HTTP/1.1\r\nHost: grafana.knight-lab.test:3000\r\n\r\n\n"
            f"[{template}] Dumped HTTP response {SITE}{path}\n\nHTTP/1.1 {status} X\r\nDate: {len(path)}{moved}{end}{body}\n")


def _detect(tool, capsys, monkeypatch, reply, lose=0, unanswered=False, room=None, spoil=None) -> dict:
    """The count line of a detect run whose target answers `reply(path)`, a status, a body and maybe a place. `room` is the
    bytes the folder holds: past them nuclei writes no reply and a broken log, as on a full disk. `spoil` changes a run's folder."""
    names = {file: name for name, file in tool.templates(tool.parse_flags(_given(set="detect"))).items()}
    assert set(names.values()) == set(ASKED)

    def answer(argv):
        name, folder = names[argv[argv.index("-t") + 1]], Path(argv[argv.index("-srd") + 1])
        (folder / "http").mkdir(parents=True)
        # nuclei names the file by what it asked, so a request and its reply may stand in two files.
        (folder / "http" / f"{name}.txt").write_text("".join(_stored(name, path, *reply(path)) for path in ASKED[name][lose:]), encoding="utf-8", newline="")
        held = sum(path.stat().st_size for path in folder.parent.rglob("*") if path.is_file())
        log = _logged(*["i/o timeout" if unanswered else "none"] * len(ASKED[name])) if room is None or held <= room else b"{"
        if spoil:
            spoil(folder)
        return b"", log, 0

    ran = _nuclei(tool, monkeypatch, answer)
    assert tool.main(_given(set="detect")) == 0 and len(ran) == len(ASKED)
    return json.loads(capsys.readouterr().out.splitlines()[-1])["knight-requests"]


FRONT = "<h1>Welcome</h1>"
ONE = {"asked": 14, "unanswered": 0, "one-page": True}


@pytest.mark.parametrize(("reply", "named"), [
    (lambda path: (200, FRONT) if path == "/" else (200, "Please wait"), True),
    # The page prints the address it was asked for, plain or escaped: one reply, not seven.
    (lambda path: (200, FRONT) if path == "/" else (200, f"{path} is not for you, see {SITE}{path}"), True),
    (lambda path: (200, FRONT) if path == "/" else (302, "", "/gate?next=" + path.replace("/", "%2F")), True),
    # A page that links to one of the addresses asked for, and a gate that sends each to its own /login.
    (lambda path: (200, FRONT) if path == "/" else (200, "Stopped. <a href=/login>Sign in</a>"), True),
    (lambda path: (200, FRONT) if path == "/" else (302, "", "https://gate.example/login"), True),
    # A filter that prints the address it stopped, whole, unslashed or in the way a script writes it.
    (lambda path: (200, FRONT) if path == "/" else (200, f"Stopped: {SITE}{path} by rule 7"), True),
    (lambda path: (200, FRONT) if path == "/" else (200, f"Stopped: {path[1:]} by rule 7"), True),
    (lambda path: (200, FRONT) if path == "/" else (200, "{'url': '" + path.replace("/", "\\/") + "'}"), True),
    (lambda path: (200, FRONT) if path == "/" else (200, "Stopped: " + path.replace("/", "&#x2F;")), True),
    # An application that draws its pages in the browser gives its front page for every address (Juice Shop).
    (lambda path: (200, FRONT), False),
    (lambda path: (200, f"you asked for {path}"), False),
    # Two pages, or one address with a page of its own.
    (lambda path: (200, FRONT) if path == "/" else (200, "a" if "api" in path else "b"), False),
    # An ordinary server gives one 404 page for what it does not hold: a plain answer, so this rule says nothing of it.
    (lambda path: (200, FRONT) if path == "/" else (404, "not here"), False),
    # A block is counted by status already, and never by this rule.
    (lambda path: (200, FRONT) if path == "/" else (403, "no"), False),
], ids=["one-200", "prints-the-address", "one-sign-in", "links-to-login", "a-gates-login", "prints-it-whole", "prints-it-unslashed", "prints-it-in-json",
        "prints-it-escaped", "the-front-page", "the-front-page-prints-the-address", "two-pages", "one-404", "one-403"])
def test_one_reply_to_every_address_but_the_front_page_is_said_in_the_count_line(tool, capsys, monkeypatch, reply, named):
    assert _detect(tool, capsys, monkeypatch, reply) == (ONE if named else {"asked": 14, "unanswered": 0})


def test_replies_that_are_not_all_there_say_nothing_of_one_page(tool, capsys, monkeypatch):
    blocked = lambda path: (200, FRONT) if path == "/" else (200, "Please wait")  # noqa: E731
    assert _detect(tool, capsys, monkeypatch, blocked, lose=1) == {"asked": 14, "unanswered": 0}
    assert _detect(tool, capsys, monkeypatch, blocked, unanswered=True) == {"asked": 14, "unanswered": 14}
    # A reply with no empty line after its head has no body to compare.
    assert _detect(tool, capsys, monkeypatch, lambda path: (*blocked(path), None, "\r\n")) == {"asked": 14, "unanswered": 0}
    # A form of nuclei's nobody read, and a file past the bound: nothing is said, and the run ends as it would have.
    with monkeypatch.context() as other:
        other.setattr(tool, "STORED", re.compile(rb"^never$"))
        assert _detect(tool, capsys, monkeypatch, blocked) == {"asked": 14, "unanswered": 0}
    with monkeypatch.context() as small:
        small.setattr(tool, "MAX_REPLIES", 10)
        assert _detect(tool, capsys, monkeypatch, blocked) == {"asked": 14, "unanswered": 0}


# The replies of all 14 requests lay together in /tmp, so big pages filled it, nuclei's log broke off and
# the whole detect call was lost, with every match. Failed before.
def test_big_pages_never_cost_the_scan(tool, capsys, monkeypatch):
    page = "x" * 1_500_000
    assert 14 * len(page) > 16_000_000
    assert _detect(tool, capsys, monkeypatch, lambda path: (200, page + path), room=16_000_000) == {"asked": 14, "unanswered": 0}
    assert _detect(tool, capsys, monkeypatch, lambda path: (200, FRONT if path == "/" else page), room=16_000_000) == ONE


@pytest.mark.parametrize("spoil", [lambda folder: (folder / "http").chmod(0), lambda folder: [path.unlink() for path in (folder / "http").iterdir()],
                                   lambda folder: [path.chmod(0) for path in (folder / "http").iterdir()]], ids=["folder", "gone", "file"])
def test_a_store_that_cannot_be_read_gives_no_filter_line_and_never_a_lost_call(tool, capsys, monkeypatch, spoil):
    assert _detect(tool, capsys, monkeypatch, lambda path: (200, FRONT if path == "/" else "Please wait"), spoil=spoil) == {"asked": 14, "unanswered": 0}


def test_the_room_of_the_detect_profile_holds_the_replies_of_any_template(tool):
    """A template sends three requests at most, nuclei reads REPLY_BYTES of a reply and stores a binary one as a hex dump, five bytes
    for one; half the room is left for its headers and its log."""
    from knight import profile

    assert max(map(len, ASKED.values())) == 3
    assert 3 * 5 * tool.REPLY_BYTES <= profile.load("infra", "nuclei", catalog_profile="detect").tmp_mb * 1024 * 1024 // 2


def test_the_addresses_taken_out_of_a_page_are_the_ones_the_set_asks_for(tool):
    files = tool.templates(tool.parse_flags(_given(set="detect"))).values()
    assert tool.addresses(files) == sorted({path for paths in ASKED.values() for path in paths} - {"/"}, key=lambda path: (-len(path), path))


def test_an_extracted_secret_is_taken_out_beside_the_counts_too(tool, capsys, monkeypatch):
    line = {"template-id": "grafana-default-login", "extracted-results": ["lab-secret"]}
    _nuclei(tool, monkeypatch, lambda argv: (json.dumps(line).encode() + b"\n" + HEADING + b"  200: 2\n", _logged("none", "none"), 0))
    assert tool.main(LOGIN) == 0
    out = capsys.readouterr().out
    first, rest = out.split("\n", 1)
    assert json.loads(first) == line | {"extracted-results": [], "knight-withheld": 1} and "lab-secret" not in out
    assert rest == _ended(2, 0, '{"200":2}')


@pytest.mark.parametrize("bad, asked, unanswered", [(None, 14, 14), (3, 14, 2)], ids=["silent", "one-template-quiet"])
def test_the_count_and_the_summary_tell_one_story_over_the_set(tool, capsys, monkeypatch, bad, asked, unanswered):
    # Two requests a template, the detect set's seven: a template whose requests got no answer is null in the summary and
    # counted in the one count of the call, and the others keep their codes.
    files: list[str] = []

    def answer(argv):
        files.append(argv[argv.index("-t") + 1])
        quiet = bad is None or len(files) == bad
        return (b"", _logged("i/o timeout", "i/o timeout"), 0) if quiet else (HEADING + b"  404: 2\n", _logged("none", "none"), 0)

    _nuclei(tool, monkeypatch, answer)
    assert tool.main(GOOD) == 0
    out = capsys.readouterr().out
    assert out.endswith(_counted(asked, unanswered))
    assert [n for n, said in enumerate(_summary(out).values(), 1) if said is None] == (list(range(1, 8)) if bad is None else [bad])


def test_a_template_that_fails_ends_the_run_with_its_status_and_no_summary(tool, capsys, monkeypatch):
    ran = _nuclei(tool, monkeypatch, lambda argv: (b"", b"", 1 if argv[argv.index("-t") + 1].endswith("flowise.yaml") else 0))
    assert tool.main(GOOD) == 1
    # Its own count of what was asked until then, and no summary: a set that did not run whole says nothing of its templates.
    assert capsys.readouterr().out == _counted(0, 0) and len(ran) == 2


def test_a_set_with_no_template_or_one_that_names_no_one_id_ends_with_one_fixed_line(tool, capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(tool.subprocess, "run", lambda *a, **k: pytest.fail("nuclei ran"))
    tool.TEMPLATES = str(tmp_path)
    folder = tmp_path / "default-logins"
    folder.mkdir()
    assert tool.main(LOGIN) == 2
    for text in ("info: {}\n", "id: one\nid: two\n"):
        (folder / "t.yaml").write_text(text, encoding="utf-8")
        assert tool.main(LOGIN) == 2
    out, err = capsys.readouterr()
    assert out == "" and err == "nuclei-run: refused: the set holds no template that names its one id\n" * 3


def _run_printing(tool, capsys, monkeypatch, printed: bytes) -> str:
    """What the wrapper prints when nuclei prints this in a run of one template, its own two lines taken off."""
    monkeypatch.setattr(tool.subprocess, "run", lambda argv, **k: _logs(argv) or subprocess.CompletedProcess(argv, 0, stdout=printed, stderr=b""))
    assert tool.main(LOGIN) == 0
    out = capsys.readouterr().out
    assert out.endswith(_ended(20, 0))
    return out.removesuffix(_ended(20, 0))


# Failed before: each value an extractor took out of an answer stood in the stored
# output, a session's token and a card number among them, whatever words the screen went by. The kinds are those of the
# nine templates of the pinned release that passed the screen and copied one out; every value is made up.
@pytest.mark.parametrize("value", [
    "eyJhbGciOiJub25lIn0.e30.lab", "do_key=0a1b2c", "lab wifi words", "postgres://lab:pw@db.test/x", "public", "9000 0000 0000 0000",
    "9000000000000000", "9000.0000.0000.0000", "9000.0000.0000", "20261223", "v8.2.6", "8.2.6 lab", "8.2.6\n", "8..2", ".8.2", "8.2.", "10.2.3.4.5", "12345.1",
    "\u0668.\u0662", None, 8.2, True, ["8.2.6"], {"version": "8.2.6"},
], ids=lambda value: ascii(value)[:24])
def test_no_extracted_value_but_a_version_leaves_the_wrapper(tool, capsys, monkeypatch, value):
    line = {"template-id": "grafana-detect", "extracted-results": ["8.2.6", value], "type": "http"}
    out = _run_printing(tool, capsys, monkeypatch, json.dumps(line).encode() + b"\n")
    assert json.loads(out) == line | {"extracted-results": ["8.2.6"], "knight-withheld": 1}
    assert out.count("\n") == 1
    # No byte of it is left, alone or as the whole list.
    alone = _run_printing(tool, capsys, monkeypatch, json.dumps(line | {"extracted-results": [value]}).encode())
    assert json.loads(alone) == line | {"extracted-results": [], "knight-withheld": 1}
    if isinstance(value, str) and len(value) > 5:
        assert value not in alone


@pytest.mark.parametrize("value", ["8.2.6", "0.5.7", "2.2.5", "1.0", "120.0.6099.109", ""])
def test_a_version_an_extractor_read_stays_and_its_line_moves_by_no_byte(tool, capsys, monkeypatch, value):
    line = b'{"template-id":"grafana-detect", "matched-at":"http://a.test/?a=1&b=<2>",  "extracted-results":["%s"]}\n' % value.encode()
    assert _run_printing(tool, capsys, monkeypatch, line) == line.decode()


def test_the_recorded_outputs_pass_the_wrapper_byte_for_byte(tool):
    files = sorted((ROOT / "tests" / "fixtures" / "nuclei").glob("*.jsonl"))
    assert len(files) == 6
    for path in files:
        for line in path.read_text(encoding="utf-8").split("\n"):
            assert tool.withheld(line) == line, path.name


# Failed before: a key no recorded line has, such as the whole answer under response, went out as it stood.
def test_a_key_no_recorded_line_has_is_taken_out_with_its_value(tool, capsys, monkeypatch):
    recorded: set[str] = set()
    for path in (ROOT / "tests" / "fixtures" / "nuclei").glob("*.jsonl"):
        for text in path.read_text(encoding="utf-8").splitlines():
            if text.strip() and not text.startswith('{"knight-'):
                recorded |= json.loads(text).keys()
    assert tool.LINE_KEYS == recorded
    line = {"template-id": "grafana-detect", "extracted-results": ["8.2.6"]}
    more = {"response": "HTTP/1.1 200 OK\r\n\r\nlab-secret", "new-key": {"lab-secret": 1}}
    out = _run_printing(tool, capsys, monkeypatch, json.dumps(line | more).encode() + b"\n")
    assert json.loads(out) == line | {"knight-withheld-keys": 2} and "lab-secret" not in out
    both = _run_printing(tool, capsys, monkeypatch, json.dumps(line | more | {"extracted-results": "lab-secret"}).encode())
    assert json.loads(both) == {"template-id": "grafana-detect", "extracted-results": [], "knight-withheld": 1, "knight-withheld-keys": 2}
    # The wrapper's own two counts are its own: one nuclei printed is no recorded key either.
    assert json.loads(_run_printing(tool, capsys, monkeypatch, json.dumps(line | {"knight-withheld": 0}).encode())) == line | {"knight-withheld-keys": 1}


@pytest.mark.parametrize("line", ['{"extracted-results":["lab-secret"]', '["lab-secret"]', '"lab-secret"', "lab-secret",
                                  '{"extracted-results":["lab-secret"],"extracted-results":["8.2.6"]}', "[" * 100000],
                         ids=["cut", "list", "text", "no-json", "key-twice", "deep"])
def test_a_line_the_wrapper_cannot_read_leaves_nothing_and_the_parser_refuses_the_output(tool, capsys, monkeypatch, line):
    from knight import parse

    out = _run_printing(tool, capsys, monkeypatch, line.encode() + b"\n")
    assert out == tool.UNREAD + "\n"
    with pytest.raises(parse.ParseError, match="has no template-id"):
        parse.nuclei_jsonl_v1((out + _counted(20, 0)).encode())


# Failed before: nuclei drops a host after 30 errors in a row, or after one it holds permanent,
# such as a refused connection, and says nothing (v3.11.1 pkg/protocols/common/hosterrorscache), so a target that went
# quiet ended a run exactly as one that answered every request and matched nothing.
@pytest.mark.parametrize(("log", "asked", "unanswered"), [
    (ANSWERED * 20, 20, 0),
    (UNANSWERED * 1300, 1300, 1300),
    (ANSWERED * 7 + UNANSWERED * 13, 20, 13),
    (b"", 0, 0),
    # One lost reply in 1300 is one.
    (ANSWERED * 1299 + UNANSWERED, 1300, 1),
], ids=["all-answered", "silent", "went-quiet", "none-sent", "all-but-one"])
def test_the_run_counts_the_requests_no_answer_came_back_for(tool, capsys, monkeypatch, log, asked, unanswered):
    def fake(argv, **kwargs):
        _logs(argv, log)
        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(tool.subprocess, "run", fake)
    assert tool.main(LOGIN) == 0
    out, err = capsys.readouterr()
    # The two lines alone: no address, URL or error text of the log is passed on.
    assert out == _ended(asked, unanswered) and err == ""


# A log the script cannot read whole gives no count, and the line says so. What nuclei matched is
# still printed, so the harness can keep it and call the rest inconclusive.
@pytest.mark.parametrize("log", [None, b"x" * (16 * 1024 * 1024 + 1), ANSWERED + b'{"error":"no', ANSWERED + b"[]\n", b'{"error":null}\n', b"\xff\n", b"\n"],
                         ids=["missing", "past-the-bound", "cut-line", "list", "null-word", "bytes", "blank"])
def test_a_request_log_that_cannot_be_read_whole_is_printed_as_no_count(tool, capsys, monkeypatch, log):
    line = b'{"template-id":"grafana-detect"}\n'

    def fake(argv, **kwargs):
        if log is not None:
            _logs(argv, log)
        return subprocess.CompletedProcess(argv, 0, stdout=line, stderr=b"")

    monkeypatch.setattr(tool.subprocess, "run", fake)
    assert tool.main(LOGIN) == 0
    assert capsys.readouterr() == (line.decode() + '{"knight-summary":{"grafana-default-login":null}}\n{"knight-requests":null}\n', "")


# Failed before: nuclei asked the address by number, so its Host header
# was the address, and a site served by name on a shared address was never the one asked.
def test_the_wrapper_asks_by_the_targets_name_pinned_to_the_approved_address(tool, capsys, monkeypatch):
    seen = {}

    def fake(argv, **kwargs):
        hosts = kwargs["env"].get("HOSTS_PATH")
        seen.update(argv=argv, env=dict(kwargs["env"]), hosts=hosts,
                    text=Path(hosts).read_text(encoding="ascii") if hosts else None,
                    mode=Path(hosts).parent.stat().st_mode & 0o777 if hosts else None)
        _logs(argv)
        return subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=b"")

    monkeypatch.setattr(tool.subprocess, "run", fake)
    assert tool.main(LOGIN) == 0
    assert seen["argv"][seen["argv"].index("-u") + 1] == "http://grafana.knight-lab.test:3000"
    # The lines nuclei printed come out of a call by name too, whose hosts file is written in the same run.
    assert capsys.readouterr().out == _ended(20, 0)
    # The one line nuclei's dialer reads for the name is the approved address, and the environment names that file.
    assert seen["text"] == "10.77.0.21 grafana.knight-lab.test\n"
    assert seen["env"] == {"PATH": tool.PATH, "HOME": "/tmp", "HOSTS_PATH": seen["hosts"]}
    # In a folder of the wrapper's own, which it alone may read, and gone once the run ends.
    assert seen["mode"] == 0o700 and not Path(seen["hosts"]).parent.exists()
    # An IPv6 address is written as the address; a target given as an IP address needs no hosts file.
    assert tool.main(_given(address="2001:db8::21")) == 0 and seen["text"] == "2001:db8::21 grafana.knight-lab.test\n"
    assert tool.main(_given(target="10.77.0.21")) == 0
    assert seen["hosts"] is None and seen["env"] == {"PATH": tool.PATH, "HOME": "/tmp"}
    assert seen["argv"][seen["argv"].index("-u") + 1] == "http://10.77.0.21:3000"
    capsys.readouterr()


# What nuclei wrote to standard error is passed on cut to its last 4096 bytes.
def test_nucleis_standard_error_is_passed_on_cut_to_its_last_4096_bytes(tool, capsys, monkeypatch):
    err = b"a" * 100 + b"b" * 4096
    monkeypatch.setattr(tool.subprocess, "run", lambda argv, **k: _logs(argv) or subprocess.CompletedProcess(argv, 0, stdout=b"", stderr=err))
    assert tool.main(GOOD) == 0
    assert capsys.readouterr().err == "b" * 4096


# A temporary folder that cannot be written, or a nuclei that cannot start, ends the run with one fixed line rather than
# a traceback.
def test_a_run_that_cannot_start_ends_with_one_fixed_line(tool, capsys, monkeypatch):
    def denied(*args, **kwargs):
        raise PermissionError(13, "Permission denied")

    def missing(*args, **kwargs):
        raise FileNotFoundError(2, "No such file or directory")

    with monkeypatch.context() as patch:
        patch.setattr(tool.tempfile, "TemporaryDirectory", denied)
        assert tool.main(GOOD) == 2
    monkeypatch.setattr(tool.subprocess, "run", missing)
    assert tool.main(GOOD) == 2
    out, err = capsys.readouterr()
    assert out == "" and err == "nuclei-run: refused: the run could not start\n" * 2


def test_output_past_the_bound_ends_the_run_and_prints_none_of_it(tool, capsys, monkeypatch):
    big = b"x" * (tool.MAX_OUTPUT + 1)
    monkeypatch.setattr(tool.subprocess, "run", lambda argv, **k: subprocess.CompletedProcess(argv, 0, stdout=big, stderr=b""))
    assert tool.main(GOOD) == 2
    out, err = capsys.readouterr()
    assert out == "" and err == "nuclei-run: refused: the output is over the bound\n"


def test_a_run_past_its_wall_clock_ends_with_one_fixed_line_that_quotes_no_value(tool, capsys, monkeypatch):
    def slow(argv, **kwargs):
        # What is left of the whole run's bound, which every template shares.
        assert 3590 < kwargs["timeout"] <= tool.WALL_SECONDS == 3600
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"], output=b'{"partial": true}\n', stderr=b"grafana.knight-lab.test")

    monkeypatch.setattr(tool.subprocess, "run", slow)
    assert tool.main(GOOD) == 2
    out, err = capsys.readouterr()
    assert out == "" and err == "nuclei-run: refused: the run passed its time bound\n"


# The build's template screen is a Go program,
# containers/nuclei/screen/, which reads each template with gopkg.in/yaml.v3, the reader nuclei parses templates with. Its rules and
# every case of themare Go tests (containers/nuclei/screen/main_test.go), which the
# repo-checks job's Go steps vet and run. Failed before: the screen was nuclei/screen.py, a reader of lines.
SCREEN = FOLDER / "screen"


def test_the_screen_is_a_go_program_on_nucleis_yaml_reader_whose_tests_the_go_job_runs():
    assert sorted(p.name for p in SCREEN.iterdir()) == ["effect.go", "effect_test.go", "main.go", "main_test.go"]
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
    # The Go screen holds the templates root to the three sets the wrapper runs, one for each nuclei profile.
    found = re.search(r"(?m)^var sets = \[\]string\{([^}]*)\}$", (SCREEN / "main.go").read_text(encoding="utf-8"))
    assert found is not None
    assert tuple(json.loads(f"[{found.group(1)}]")) == tool.SETS == SETS


# The screen's second half (containers/nuclei/screen/effect.go) says what a template makes the target do, and
# each effect stands under the approval of the profile whose set may hold it: the class the gate reads from the catalog and its
# never-auto effects. Failed before: the screen knew no effect, and passed 236 of upstream's templates that run a command.
EFFECT_APPROVALS = {"looks": ("scan", []), "signs in": ("exploit", ["credential_use"]), "reads a file": ("exploit", [])}


def test_each_set_holds_the_effects_its_profile_is_approved_for_and_none_that_changes_or_runs_anything():
    source = (SCREEN / "effect.go").read_text(encoding="utf-8")
    words = dict(re.findall(r'(?m)^\t(\w+) += "([a-z ]+)"$', source))
    found = re.search(r"(?m)^var setEffects = map\[string\]\[\]string\{(.*)\}$", source)
    assert found is not None
    held = {name: [words[w] for w in effects.split(", ")] for name, effects in re.findall(r'"([a-z-]+)": \{([^}]*)\}', found.group(1))}
    assert tuple(held) == SETS
    entry = tools.catalog()["nuclei"]
    for name, effects in held.items():
        # Every set may hold a template that looks; the one other effect a set holds is what its profile's class is for.
        assert effects[0] == "looks" and len(effects) <= 2 and set(effects) <= set(EFFECT_APPROVALS), name
        assert EFFECT_APPROVALS[effects[-1]] == (entry["profiles"][name], (entry.get("profile_never_auto") or {}).get(name, [])), name
    # The screen names these four and refuses them in every set.
    assert set(words.values()) - {e for effects in held.values() for e in effects} == {"changes something", "takes a secret", "runs a command", "cannot tell"}


# A set that may do more than look at the target is exploit class, and the gate runs exploit class work of
# nuclei on its own signature alone, by that class and with no list of profiles, as the estimate says. Failed before: at
# level autonomous kev-verify ran unsigned, and so did default-logins where the scope lifts credential_use.
def test_each_set_that_does_more_than_look_is_signed_only():
    from knight import estimate

    source = (SCREEN / "effect.go").read_text(encoding="utf-8")
    found = re.search(r"(?m)^var setEffects = map\[string\]\[\]string\{(.*)\}$", source)
    assert found is not None
    more = {name for name, effects in re.findall(r'"([a-z-]+)": \{([^}]*)\}', found.group(1)) if effects != "looks"}
    assert more == {"default-logins", "kev-verify"}
    rego = (ROOT / "policy" / "gate.rego").read_text(encoding="utf-8")
    assert "\nsigned_only if nuclei_exploit\n" in rego
    assert '\nnuclei_exploit if {\n\tinput.tool == "nuclei"\n\tcall_class == "exploit"\n}\n' in rego
    catalog = tools.catalog()
    widest = {"autonomy": {"level": "autonomous", "allow_never_auto": ["credential_use", "data_change", "off_plan", "persistence", "privilege_escalation"]}}
    for name, cls in catalog["nuclei"]["profiles"].items():
        assert (cls == "exploit") == (name in more), name
        call = {"lane": "infra", "tool": "nuclei", "profile": name, "target": "lab.test"}
        assert estimate._approval(call, widest, catalog)["basis"] == ("signature" if name in more else "none"), name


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
# The upstream files vendored in templates/, at the nuclei-templates commit its tag v10.5.4 names.
UPSTREAM = "e7a2f7f0267cc447568b0463bf398a85685e6793"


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
    assert len(froms) == 2 and not [line for line in lines if line.startswith("ADD ")]
    runs = [line for line in lines if line.startswith("RUN ")]
    # One step reaches the module proxy: the download, which go.sum checks.
    assert [line for line in runs if "--network=none" not in line] == ["RUN go mod download"]
    assert "ENV CGO_ENABLED=0 GOFLAGS=-mod=readonly GOTOOLCHAIN=local GOPROXY=https://proxy.golang.org" in lines
    assert runs[runs.index("RUN go mod download") + 1] == "RUN --network=none cmp go.sum /knight/go.sum && go mod verify"
    [build] = [line for line in runs if "go build" in line]
    assert "GOPROXY=off" in build and build.endswith(f" {NUCLEI_COMMAND}") and "-trimpath" in build
    assert "COPY --from=build /out/nuclei /opt/knight/bin/nuclei" in lines
    # The Go screen reads the sets in the builder stage, with no network and before the build, and copies them to
    # /screened only once it passes; the image takes its templates from there alone, makes them read-only before the
    # cleanup, and has the wrapper as its entrypoint.
    screen = "RUN --network=none GOPROXY=off go run ./screen /src/templates && cp -a /src/templates /screened"
    assert lines.index("COPY screen/ ./screen/") < lines.index("COPY templates/ /src/templates/") < lines.index(screen) < lines.index(build)
    assert "COPY --from=build /screened/ /opt/knight/templates/" in lines
    assert [line for line in lines if "templates" in line and line.startswith("COPY ")] == [
        "COPY templates/ /src/templates/", "COPY --from=build /screened/ /opt/knight/templates/"]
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


# The catalog's nuclei entry. Its key wrapper names the folder that holds Knight's code around nuclei (scan.py and the
# screen, screen/). Its three profiles have their files, so it holds no grandfathered key, and single_port names all three,
# since each reaches the one port its call names.
ENTRY = {
    "lanes": ["infra"],
    "class": "scan",
    "status": "current",
    "origin": "third_party",
    "license": "MIT",
    "upstream": "https://github.com/projectdiscovery/nuclei",
    "wrapper": "nuclei/",
    "profiles": {"detect": "scan", "default-logins": "exploit", "kev-verify": "exploit"},
    "profile_never_auto": {"default-logins": ["credential_use"]},
    "single_port": ["detect", "default-logins", "kev-verify"],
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


def test_the_three_infra_profiles_alone_name_nuclei_and_no_compose_file_does_until_its_lab_service():
    # One profile file for each catalog profile, and the lab service.
    profiles = sorted(p for p in (ROOT / "profiles").rglob("*") if p.is_file())
    assert profiles, "no profile files were read"
    naming = [p.relative_to(ROOT).as_posix() for p in profiles if "nuclei" in p.read_text(encoding="utf-8").lower() or "nuclei" in p.name.lower()]
    assert naming == [f"profiles/infra/nuclei.{name}.yaml" for name in ("default-logins", "detect", "kev-verify")]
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
@pytest.mark.parametrize("name", ["detect", "default-logins", "kev-verify"])
def test_each_profiles_filled_command_is_one_the_wrapper_takes_for_its_own_set(tool, name):
    prof = profile.load("infra", "nuclei", catalog_profile=name)
    for scheme in ("http", "https"):
        for family, address in ((4, "172.18.0.2"), (6, "fd00:db8::2")):
            slots = {"resolved_ip": address, "target": "grafana.knight-lab.test", "limits.requests_per_second_per_target": "50"}
            argv = prof.argv({"scheme": scheme, "port": 3000}, slots, family=family)
            assert argv[0] == "nuclei"
            call = tool.parse_flags(argv[1:])
            assert (call.set, call.address, call.target, call.port, call.scheme, call.rate) == (name, address, "grafana.knight-lab.test", 3000, scheme, 50)


def _blob(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def test_the_readme_names_each_vendored_file_by_its_upstream_commit_and_blob_id():
    # The templates are vendored, held by the folder hash and the review, with each file's upstream commit
    # and git blob id in the folder's README. A vendored file whose bytes move no longer matches its row.
    readme = (FOLDER / "README.md").read_text(encoding="utf-8")
    vendored = sorted(p for p in (FOLDER / "templates").rglob("*") if p.is_file() and "knight" not in p.relative_to(FOLDER / "templates").parts)
    assert [p.relative_to(FOLDER / "templates").as_posix() for p in vendored] == [
        "default-logins/grafana-default-login.yaml", "detect/grafana-detect.yaml", "kev-verify/CVE-2021-43798.yaml",
        "kev-verify/helpers/wordlists/grafana-plugins.txt"]
    for path in vendored:
        row = [line for line in readme.splitlines() if f"`{path.relative_to(FOLDER / 'templates').as_posix()}`" in line]
        assert len(row) == 1, path
        assert UPSTREAM in row[0] and _blob(path.read_bytes()) in row[0], path
