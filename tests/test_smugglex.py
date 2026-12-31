"""Knight's smugglex wrapper (containers/smugglex/smuggle.py), run in this process with this interpreter.

The wrapper is the image's entrypoint: it checks each flag Knight's profile hands it, runs smugglex once for each of the
four checks with nothing on standard input, and prints one document joined from the four reports, or nothing. Over https
smugglex speaks to Knight's https pipe, which checks the certificate first. No test here needs Docker or smugglex itself:
the run tests point the wrapper at a small stand-in script that records what it was given, and at a listener.
"""

from __future__ import annotations

import json
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml
import imagescript
from tlsstandin import Authority, PlainHTTP, TLSStandIn

from knight import parse, run

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "containers/smugglex" / "smuggle.py"
PROFILE = ROOT / "profiles" / "web" / "smugglex.scan.yaml"
# Every smugglex flag the brief keeps out of any call: a proxy, a raw request, every exploit mode, a header, a cookie,
# a file written or read, the trust store and TLS checks, verbose output, the fuzzer and the fingerprinter.
NEVER = {"x", "proxy", "raw-request", "raw-request-proto", "e", "exploit", "smuggle-request", "H", "header", "cookies",
         "o", "output", "export-payloads", "cacert", "k", "insecure", "V", "verbose", "fuzz", "fuzz-seed", "fingerprint"}


@pytest.fixture
def smuggle():
    return imagescript.load(SCRIPT, "tlspipe")


def flags(**over: str) -> list[str]:
    given = {"address": "10.89.0.23", "host-header": "edge.lab.test", "port": "8080", "scheme": "http", "rate": "10",
             "max-payloads": "20", "timeout": "5", **{k.replace("_", "-"): v for k, v in over.items()}}
    return [part for key, value in given.items() for part in (f"--{key}", value)]


def argv_of(smuggle, check: str = "cl-te", **over: str) -> list[str]:
    """The command line of one check of the call these flags name, at the address smugglex dials over http."""
    call = smuggle.parse_flags(flags(**over))
    return smuggle.command(call, check, call.origin)


def _names(argv: list[str]) -> set[str]:
    return {arg.split("=", 1)[0].lstrip("-") for arg in argv if arg.startswith("-")}


def test_the_wrapper_builds_exactly_the_smugglex_argv_and_refuses_a_bad_address_or_host_header(smuggle):
    for check in smuggle.CHECKS:
        assert argv_of(smuggle, check) == [
            "/opt/knight/bin/smugglex", "http://10.89.0.23:8080/", "--vhost", "edge.lab.test:8080", "--json",
            "-c", check, "-t", "5", "-d", "5600", "--max-payloads", "20", "--baseline-count", "1", "--no-color"]
    assert smuggle.CHECKS == parse.SMUGGLEX_CHECKS == ("cl-te", "te-cl", "te-te", "cl-edge")
    # An IPv6 address goes in brackets, in its compressed form.
    assert argv_of(smuggle, address="fd00:0:0::17")[1] == "http://[fd00::17]:8080/"
    # The delay is sized for two of the longest runs smugglex sends with no pause, the run the harness holds to the
    # scope's rate: 2 x 28 requests at the scope's rate, as whole milliseconds, rounded up.
    assert smuggle.UNPACED == run.SMUGGLEX_UNPACED == 28
    for rate, delay in (("1", "56000"), ("3", "18667"), ("10", "5600"), ("28", "2000"), ("50", "1120"), ("999", "57"),
                        ("1000", "56"), ("9000", "7"), ("10000", "6")):
        argv = argv_of(smuggle, rate=rate)
        assert argv[argv.index("-d") + 1] == delay, rate
    for address in ("edge.lab.test", "10.89.0.23 ", " 10.89.0.23", "10.089.0.23", "fe80::1%eth0", "[fd00::17]",
                    "10.89.0.23:80", "", "lab-canary"):
        with pytest.raises(smuggle.Refused) as caught:
            smuggle.parse_flags(flags(address=address))
        assert str(caught.value) == "the address is not an IP address", address
    for host in ("edge lab.test", "edge.lab.test\r\nX-Injected: 1", "edge\t.lab.test", "edge.lab.test\x00", "edge\x7f",
                 "édge.lab.test", "", "-x", "--proxy=http://lab-canary", "a" * 256, "edge.lab.test:8080", "http://edge.lab.test", "edge_lab.test",
                 "edge.lab.test..", "[fd00::17]", "fe80::1%eth0", "10.089.0.23", "10.89.0"):
        with pytest.raises(smuggle.Refused) as caught:
            smuggle.parse_flags(flags(host_header=host))
        assert str(caught.value) == "the target is not a host name or an IP address", host


# smugglex 0.4.0 writes --vhost into the Host line of every request as it stands and never adds the port (main.rs, scan_one_target),
# so the wrapper writes it. Seven of the ten cases failed before the fix, and the three with a name or an IPv4 address on port
# 80 passed: on any other port a front end that picks its site by name and port was probed as another site.
@pytest.mark.parametrize("target, port, header", [
    ("edge.lab.test", "80", "edge.lab.test"), ("edge.lab.test", "8080", "edge.lab.test:8080"), ("edge.lab.test", "443", "edge.lab.test:443"),
    ("10.89.0.23", "80", "10.89.0.23"), ("10.89.0.23", "8080", "10.89.0.23:8080"),
    ("fd00:0:0::17", "80", "[fd00::17]"), ("fd00::17", "8080", "[fd00::17]:8080"),
    # As the gate spells a target: lower case, no trailing dot, an IPv4-mapped address as its IPv4 one.
    ("Edge.Lab.Test.", "8080", "edge.lab.test:8080"), ("::ffff:10.89.0.23", "8080", "10.89.0.23:8080"), ("edge", "80", "edge"),
])
def test_the_host_header_names_the_target_and_its_port_when_it_is_not_80(smuggle, target, port, header):
    argv = argv_of(smuggle, host_header=target, port=port)
    assert argv[argv.index("--vhost") + 1] == header and argv[1] == f"http://10.89.0.23:{port}/"


@pytest.mark.parametrize("target, port, header", [
    ("edge.lab.test", "443", "edge.lab.test"), ("edge.lab.test", "8443", "edge.lab.test:8443"), ("edge.lab.test", "80", "edge.lab.test:80"),
    ("fd00::17", "443", "[fd00::17]"), ("10.89.0.23", "8443", "10.89.0.23:8443"),
])
def test_over_https_the_host_header_leaves_out_443_alone(smuggle, target, port, header):
    assert smuggle.parse_flags(flags(host_header=target, port=port, scheme="https")).host == header


def test_no_second_carries_more_requests_than_the_rate_at_any_rate_the_harness_lets_run(smuggle):
    # Every run smugglex sends between two sleeps is at most 28 requests, and at --max-payloads 2 every one is 28. The
    # sleeps between the runs a second touches lie inside that second, so it touches at most ceil(1000 / delay) runs.
    # Sized for a step of 9 and one run of 28, the delay let a second touch two runs of 28 at every rate from 38 to 55,
    # and three from 75 to 83, so this failed before the fix.
    for rate in range(run.SMUGGLEX_UNPACED, smuggle.MAX_RATE + 1):
        argv = argv_of(smuggle, rate=str(rate))
        delay = int(argv[argv.index("-d") + 1])
        assert smuggle.UNPACED * -(-1000 // delay) <= rate, rate


def test_no_built_argv_ever_holds_a_forbidden_flag_and_the_profile_forbids_every_one(smuggle):
    built = [argv_of(smuggle, check, **over) for check in smuggle.CHECKS for over in (
        {}, {"address": "fd00::17"}, {"rate": "1"}, {"max_payloads": "78", "timeout": "10"},
        {"host_header": "fd00::17"}, {"port": "1", "rate": "10000"}, {"scheme": "https"})]
    for argv in built:
        assert not _names(argv) & NEVER, argv
        assert _names(argv) == {"vhost", "json", "c", "t", "d", "max-payloads", "baseline-count", "no-color"}
    # The profile lists each forbidden flag, so a profile template that named one would be refused when it is read.
    forbidden = {str(f).lstrip("-") for f in yaml.safe_load(PROFILE.read_text(encoding="utf-8"))["forbidden_flags"]}
    assert NEVER <= forbidden


@pytest.mark.parametrize("argv", [
    flags(port="0"), flags(port="65536"), flags(port="080"), flags(port="+80"), flags(port="8O"),
    flags(scheme="HTTPS"), flags(scheme="HTTP"), flags(scheme="ftp"), flags(scheme=""),
    flags(rate="0"), flags(rate="10001"), flags(rate="1.5"), flags(rate="-1"), flags(rate="٣"),
    flags(max_payloads="0"), flags(max_payloads="79"), flags(timeout="0"), flags(timeout="11"),
    flags()[:-2], flags() + ["--timeout", "5"], flags() + ["--proxy", "http://lab-canary"], flags() + ["-x"],
    ["--address=10.89.0.23", *flags()[2:]], ["--addr", *flags()[1:]], flags()[:-1], [],
])
def test_any_flag_out_of_form_is_refused_in_fixed_words(smuggle, argv):
    with pytest.raises(smuggle.Refused) as caught:
        smuggle.parse_flags(argv)
    assert "lab-canary" not in str(caught.value) and "10.89.0.23" not in str(caught.value)


# The stand-in for smugglex: it adds one line to a log with what it was given, then runs `body`. `report(...)` prints one
# report in smugglex's shape for the check it was asked for, and `ask(...)` sends one request to the address it was given.
STAND_IN = """#!{python}
import json, os, signal, socket, sys, time
args = sys.argv[1:]
url, check, host = args[0], args[args.index("-c") + 1], args[args.index("--vhost") + 1]
with open({log!r}, "a") as out:
    out.write(json.dumps({{"argv": args, "stdin": sys.stdin.read()}}) + "\\n")


def ask(text=None, wait=10):
    at, port = url.removeprefix("http://").rstrip("/").rsplit(":", 1)
    with socket.create_connection((at.strip("[]"), int(port)), timeout=wait) as sock:
        sock.sendall((text or "POST /%s HTTP/1.1\\r\\nHost: %s\\r\\n\\r\\n" % (check, host)).encode())
        got = b""
        while chunk := sock.recv(65536):
            got += chunk
        return got


def report(found=(), target=None, top=None, more=None, **over):
    one = {{"check_type": check, "vulnerable": check in found, "payload_index": 0 if check in found else None,
           "normal_status": "HTTP/1.1 200 OK", "attack_status": "Connection Timeout" if check in found else None,
           "normal_duration_ms": 1, "attack_duration_ms": 5000 if check in found else None, "timestamp": "t-" + check}}
    if check in found:
        one.update(payload="POST / HTTP/1.1\\r\\nHost: %s\\r\\n\\r\\n" % host, confidence="low", detection_signals=["connection_timeout"])
    one.update(over)
    n = int(one["vulnerable"])
    doc = {{"smugglex_version": "0.4.0", "timestamp": "T-" + check,
           "results": [{{"target": target or url, "method": "POST", "timestamp": "R-" + check, "checks": [one], **(more or {{}})}}],
           "summary": {{"total_targets": 1, "vulnerable_targets": n, "total_checks": 1, "vulnerable_checks": n}}, **(top or {{}})}}
    sys.stdout.write(json.dumps(doc, indent=2) + "\\n")
    sys.stdout.flush()
    sys.exit(1 if n else 0)


{body}
"""


def stand_in(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "smugglex"
    path.write_text(STAND_IN.format(python=sys.executable, log=str(tmp_path / "seen.jsonl"), body=body), encoding="utf-8")
    path.chmod(0o755)
    return path


def seen(tmp_path: Path) -> list[dict]:
    log = tmp_path / "seen.jsonl"
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []


@pytest.fixture
def go(smuggle, tmp_path, monkeypatch, capfdbinary):
    """main() with `body` in smugglex's place: its exit code, standard output and standard error."""
    def ran(body: str, **over: str) -> tuple[int, bytes, bytes]:
        monkeypatch.setattr(smuggle, "BINARY", str(stand_in(tmp_path, body)))
        code = smuggle.main(flags(**over))
        out, err = capfdbinary.readouterr()
        return code, out, err
    return ran


def test_the_four_checks_run_one_after_another_and_their_reports_join_into_one(smuggle, go, tmp_path):
    code, out, err = go("sys.stderr.write('lab-canary warning'); report(found=('te-cl', 'cl-edge'))")
    assert code == 0 and err == b"" and b"lab-canary" not in out
    assert seen(tmp_path) == [{"argv": argv_of(smuggle, check)[1:], "stdin": ""} for check in smuggle.CHECKS]
    doc = json.loads(out)
    # smugglex's own shape and no key more: the first report's words, the checks in order, the summary over all four.
    assert set(doc) == {"smugglex_version", "timestamp", "results", "summary"} and doc["timestamp"] == "T-cl-te"
    assert doc["summary"] == {"total_targets": 1, "vulnerable_targets": 1, "total_checks": 4, "vulnerable_checks": 2}
    assert [c["timestamp"] for c in doc["results"][0]["checks"]] == ["t-cl-te", "t-te-cl", "t-te-te", "t-cl-edge"]
    both = parse.smugglex_summarized_v1(out)
    assert both["summary"] == {} and [(r["check"], r["vulnerable"]) for r in both["records"]] == [
        ("cl-te", False), ("te-cl", True), ("te-te", False), ("cl-edge", True)]
    assert {(r["scheme"], r["host"], r["port"]) for r in both["records"]} == {("http", "10.89.0.23", 8080)}


@pytest.mark.parametrize(("body", "words"), [
    ("sys.exit(2)", "smugglex failed"),
    ("sys.stdout.write('lab-canary not json'); sys.exit(0)", "smugglex printed no JSON object"),
    ("sys.stdout.write('[]'); sys.exit(0)", "smugglex printed no JSON object"),
    ("sys.stdout.write('[' * 200000); sys.exit(0)", "smugglex printed no JSON object"),
    ("sys.stdout.write('{\"results\": [], \"results\": []}'); sys.exit(0)", "smugglex printed no JSON object"),
    ("sys.exit(0)", "smugglex printed no JSON object"),
    ("sys.stdout.write('x' * (5 * 1024 * 1024)); sys.exit(0)", "smugglex printed more than"),
    # The cap is the call's, not a check's: two reports of 2.5 MiB are over it together.
    ("report(diagnostics=['x' * (5 * 512 * 1024)])", "smugglex printed more than"),
    ("os.kill(os.getpid(), 9)", "smugglex failed"),
    # A later check that fails fails the call, as one run of four did.
    ("sys.exit(2) if check == 'te-te' else report()", "smugglex failed"),
    ("report(check_type='te-te')", "smugglex's report is not of the one check"),
    ("report(target='http://lab-canary/')", "smugglex's report is not of the one check"),
    ("report(top={'knight_run': {}})", "smugglex's report is not of the one check"),
    ("report(top={'summary': {'total_targets': 1, 'vulnerable_targets': 1, 'total_checks': 1, 'vulnerable_checks': 1}})",
     "smugglex's report does not agree with its own summary"),
])
def test_the_wrapper_prints_nothing_and_one_fixed_line_when_smugglex_fails(go, body, words):
    code, out, err = go(body)
    assert code == 2 and out == b""
    assert err.decode().startswith(f"smuggle: {words}") and err.count(b"\n") == 1 and b"lab-canary" not in err


# --- a call the clock stopped ------------------------------------------------------------------------------------------


def cut(smuggle, monkeypatch, seconds: float = 1.5) -> None:
    monkeypatch.setattr(smuggle, "WALL_SECONDS", seconds)


def test_a_call_the_clock_stopped_keeps_the_checks_that_ended_and_names_the_others(smuggle, go, monkeypatch, tmp_path):
    cut(smuggle, monkeypatch)
    started = time.monotonic()
    code, out, err = go("time.sleep(30) if check == 'te-te' else report(found=('te-cl',))")
    assert time.monotonic() - started < 15 and code == 0 and err == b""
    assert json.loads(out)["knight_run"] == {"ended": ["cl-te", "te-cl"], "stopped": "te-te", "not_run": ["cl-edge"], "pipe": {}}
    assert [each["argv"][each["argv"].index("-c") + 1] for each in seen(tmp_path)] == ["cl-te", "te-cl", "te-te"]
    both = parse.smugglex_summarized_v1(out)
    # The stopped check has no record, so nothing of it can read as clean.
    assert [(r["check"], r["run"], r["vulnerable"]) for r in both["records"]] == [("cl-te", "ran", False), ("te-cl", "ran", True)]
    assert both["summary"] == {"ended": ["cl-te", "te-cl"], "stopped": "te-te", "not_run": ["cl-edge"], "pipe": {}}


def test_a_call_stopped_in_its_first_check_says_that_none_ended(smuggle, go, monkeypatch):
    cut(smuggle, monkeypatch, 0.5)
    code, out, err = go("sys.stdout.write('{\"half\": '); sys.stdout.flush(); time.sleep(30)")
    assert code == 0 and err == b"" and b"half" not in out
    said = {"ended": [], "stopped": "cl-te", "not_run": ["te-cl", "te-te", "cl-edge"], "pipe": {}}
    assert json.loads(out) == {"knight_run": said}
    assert parse.smugglex_summarized_v1(out) == {"records": [], "summary": said}


def test_a_clock_that_runs_out_between_two_checks_starts_no_other(smuggle, go, monkeypatch, tmp_path):
    # The clock as the wrapper reads it: past its end from the second check on.
    now = time.monotonic()
    monkeypatch.setattr(smuggle.time, "monotonic", lambda: now + (smuggle.WALL_SECONDS if len(ended) else 0))
    ended: list[bytes] = []
    real = smuggle._printed
    monkeypatch.setattr(smuggle, "_printed", lambda *a: ended.append(real(*a)) or ended[-1])
    code, out, _err = go("report()")
    assert code == 0 and len(seen(tmp_path)) == 1
    assert json.loads(out)["knight_run"] == {"ended": ["cl-te"], "stopped": None, "not_run": ["te-cl", "te-te", "cl-edge"], "pipe": {}}


# --- https: the certificate first, and no address of the pipe's in the report ---------------------------------------------


OK = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


@pytest.fixture
def authority(smuggle, tmp_path, monkeypatch):
    made = Authority(tmp_path)
    monkeypatch.setattr(smuggle.tlspipe, "BUNDLE", str(made.bundle))
    return made


@pytest.fixture
def site():
    made = []

    def serve(context) -> TLSStandIn:
        made.append(TLSStandIn(context, lambda _message, _raw: OK))
        return made[-1]

    yield serve
    for each in made:
        each.close()


def over_https(go, port: int, body: str, **over: str) -> tuple[int, bytes, bytes]:
    return go(body, address="127.0.0.1", port=str(port), scheme="https", **over)


def test_over_https_each_check_goes_through_the_pipe_and_the_report_names_the_approved_origin(smuggle, authority, site, go, tmp_path):
    s = site(authority.leaf("edge.lab.test")[0])
    code, out, err = over_https(go, s.port, "ask(); report(found=('te-cl',), diagnostics=['asked ' + url])")
    assert code == 0 and err == b"", err
    assert [r.split(b"\r\n")[:2] for r in s.requests] == [
        [f"POST /{check} HTTP/1.1".encode(), f"Host: edge.lab.test:{s.port}".encode()] for check in smuggle.CHECKS]
    # smugglex was handed the pipe, a loopback address on a port of its own, and nothing it printed still says so.
    urls = [each["argv"][0] for each in seen(tmp_path)]
    assert all(url.startswith("http://127.0.0.1:") for url in urls) and f"http://127.0.0.1:{s.port}/" not in urls
    assert not any(url.removeprefix("http://").rstrip("/").encode() in out for url in urls)
    doc = json.loads(out)
    assert doc["results"][0]["target"] == f"https://127.0.0.1:{s.port}/"
    # The stand-in closes with no TLS close message, as many servers do, and the document counts each such close.
    assert doc["knight_run"] == {"ended": list(smuggle.CHECKS), "stopped": None, "not_run": [], "pipe": {c: {"cut": 1} for c in smuggle.CHECKS}}
    assert {(r["scheme"], r["host"], r["port"]) for r in parse.smugglex_json_v1(out)} == {("https", "127.0.0.1", s.port)}


@pytest.mark.parametrize(("case", "word"), [("name", "cert_name"), ("expired", "cert_expired"), ("self_signed", "cert_untrusted"),
                                            ("other_authority", "cert_untrusted")])
def test_a_certificate_that_fails_ends_the_call_with_its_word_and_no_byte_sent(authority, site, go, tmp_path, case, word):
    signer = authority
    if case == "other_authority":
        (tmp_path / "other").mkdir()
        signer = Authority(tmp_path / "other", "Another test authority")
    context, _ = signer.leaf("other.lab.test" if case == "name" else "edge.lab.test", expired=case == "expired", self_signed=case == "self_signed")
    s = site(context)
    started = time.monotonic()
    # smugglex reads the pipe's reset as an error and would go on: the wrapper stops it, and starts no other check.
    code, out, err = over_https(go, s.port, "try:\n    ask()\nexcept OSError:\n    pass\ntime.sleep(30)\nreport()")
    assert time.monotonic() - started < 15 and code == 0 and err == b""
    assert json.loads(out) == {"knight_run": {"refused": word, "opened": 0}}
    assert s.settled(1) and s.requests == [] and len(seen(tmp_path)) == 1
    assert parse.smugglex_summarized_v1(out) == {"records": [], "summary": {"refused": word, "opened": 0}}


def test_a_certificate_that_fails_in_a_later_check_ends_the_call_and_says_how_many_connections_had_passed(authority, site, go):
    good, bad = authority.leaf("edge.lab.test")[0], authority.leaf("other.lab.test")[0]
    s = site(good)
    turned = []

    def turn(sock, _name, _context):
        turned.append(1)
        if len(turned) > 2:
            sock.context = bad

    good.sni_callback = turn
    code, out, _err = over_https(go, s.port, "ask(); report()")
    assert code == 0 and json.loads(out) == {"knight_run": {"refused": "cert_name", "opened": 2, "dropped": 2}}
    assert len(s.requests) == 2


def test_a_certificate_that_fails_in_a_later_check_says_how_many_finished_checks_go_with_it(authority, site, go):
    good, bad = authority.leaf("edge.lab.test")[0], authority.leaf("other.lab.test")[0]
    s = site(good)

    def turn(sock, _name, _context):
        if len(s.requests) >= 2:
            sock.context = bad

    good.sni_callback = turn
    # The first two checks end, one request each; the third meets the certificate.
    code, out, _err = over_https(go, s.port, "ask(); report()")
    said = {"refused": "cert_name", "opened": 2, "dropped": 2}
    assert code == 0 and json.loads(out) == {"knight_run": said} and parse.smugglex_summarized_v1(out) == {"records": [], "summary": said}


def test_a_check_whose_connections_the_pipe_could_not_make_is_named_with_their_count(smuggle, authority, go):
    plain = PlainHTTP()
    try:
        body = "for _ in range(2 if check == 'te-cl' else 0):\n    try:\n        ask()\n    except OSError:\n        pass\nreport()"
        code, out, _err = over_https(go, plain.port, body)
    finally:
        plain.close()
    assert code == 0
    # No verdict of a check the pipe failed reads as the whole check's word: the document says which, and how often.
    said = {"ended": list(smuggle.CHECKS), "stopped": None, "not_run": [], "pipe": {"te-cl": {"tls_failed": 2}}}
    assert json.loads(out)["knight_run"] == said and parse.smugglex_summarized_v1(out)["summary"] == said
    assert not any(b"POST" in read for read in plain.read)


def test_a_payload_that_names_the_pipe_is_refused(authority, site, go):
    s = site(authority.leaf("edge.lab.test")[0])
    code, out, err = over_https(go, s.port, "report(found=(check,), payload='Host: ' + url[7:-1])")
    assert code == 2 and out == b"" and err == b"smuggle: smugglex sent the https pipe's own address to the target\n"


def test_a_pipe_that_cannot_start_runs_nothing(smuggle, go, tmp_path, monkeypatch):
    monkeypatch.setattr(smuggle.tlspipe, "BUNDLE", str(tmp_path / "none.pem"))
    code, out, err = over_https(go, 8443, "report()")
    assert (code, out, err) == (2, b"", b"smuggle: the https pipe could not be started\n") and seen(tmp_path) == []


# --- no request more than one run of four sends --------------------------------------------------------------------------


class Listener:
    """A plain listener that keeps each request's first line and when it came."""

    def __init__(self) -> None:
        self.got: list[tuple[float, bytes]] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5)
                try:
                    self.got.append((time.monotonic(), conn.recv(65536).split(b"\r\n", 1)[0]))
                    conn.sendall(OK)
                except OSError:
                    pass

    def close(self) -> None:
        self.sock.close()


# What smugglex 0.4.0 sends for the checks its -c names, on a target that shows nothing, as run.SMUGGLEX_UNPACED counts it: two
# requests before a check, its payloads with the delay between two of them, and the eight of its second-request probe.
SENDS = """
delay, most = int(args[args.index("-d") + 1]) / 1000, int(args[args.index("--max-payloads") + 1])
for one in check.split(","):
    for kind in ("baseline", "method"):
        ask("GET /%s/%s HTTP/1.1\\r\\n\\r\\n" % (one, kind))
    for n in range(most):
        if n:
            time.sleep(delay)
        ask("GET /%s/%d HTTP/1.1\\r\\n\\r\\n" % (one, n))
    for n in range(8):
        ask("GET /%s/second-%d HTTP/1.1\\r\\n\\r\\n" % (one, n))
"""


def test_four_runs_of_one_check_send_the_requests_of_one_run_of_four_in_its_order_and_no_faster(smuggle, go, tmp_path):
    import subprocess

    payloads, rate = 2, "100"
    over = {"address": "127.0.0.1", "max_payloads": str(payloads), "rate": rate}
    lists = []
    for together in (True, False):
        listener = Listener()
        try:
            if together:
                call = smuggle.parse_flags(flags(port=str(listener.port), **over))
                binary = stand_in(tmp_path, SENDS)
                subprocess.run([binary, *smuggle.command(call, ",".join(smuggle.CHECKS), call.origin)[1:]], check=True, timeout=60, stdin=subprocess.DEVNULL)
            else:
                assert go(SENDS + "report()", port=str(listener.port), **over)[0] == 0
        finally:
            listener.close()
        lists.append(listener.got)
    one, four = ([line for _at, line in got] for got in lists)
    assert one == four and len(four) == 4 * (2 + payloads + 8)
    # Each run between two sleeps is within the run the harness holds to the rate, the end of one check and the start of the next
    # in it: the delay is 560 ms here, and no gap but the four between two payloads comes near it.
    gaps = [later - earlier for (earlier, _), (later, _) in zip(lists[1], lists[1][1:], strict=False)]
    slept = [n for n, gap in enumerate(gaps, 1) if gap >= 0.55]
    paced = [n for n, line in enumerate(four) if line.split(b" ")[1].endswith(b"/1")]
    assert set(paced) <= set(slept)
    edges = [0, *paced, len(four)]
    assert max(b - a for a, b in zip(edges, edges[1:], strict=False)) <= run.SMUGGLEX_UNPACED


def test_a_refused_flag_runs_nothing(smuggle, tmp_path, monkeypatch, capfdbinary):
    monkeypatch.setattr(smuggle, "BINARY", str(stand_in(tmp_path, "sys.exit(0)")))
    assert smuggle.main(flags(address="lab-canary.lab.test")) != 0
    out, err = capfdbinary.readouterr()
    assert out == b"" and err == b"smuggle: the address is not an IP address\n"
    assert seen(tmp_path) == []


def test_the_wall_clock_sits_under_the_profiles_timeout_and_the_profile_states_the_true_request_bound(smuggle):
    # The profile said 4 x (3 + max_payloads) requests,
    # all at the scope's rate. Each check sends one baseline, one method-matched probe, then per payload up to nine
    # requests (the payload, three confirmations, two controls, three follow-ups) and at its end up to eight for the
    # second-request probe, so a call sends at most 4 x (10 + 9 x max_payloads). At the caps that can outlast the
    # wrapper's wall clock, which stops it; the profile's timeout is above the wall clock, so Docker's stop never comes
    # first. This test failed before the fix: the profile named the old bound.
    spec = yaml.safe_load(PROFILE.read_text(encoding="utf-8"))
    assert smuggle.BASELINES == 1
    assert smuggle.MAX_PAYLOADS == spec["inputs"]["max_payloads"]["max"] and smuggle.MAX_TIMEOUT == spec["inputs"]["timeout"]["max"]
    assert smuggle.WALL_SECONDS < spec["timeout_seconds"]
    assert "4 x (10 + 9 x max_payloads)" in spec["estimate"]["more_when"]
