"""Knight's smugglex wrapper (containers/smugglex/smuggle.py), run in this process with this interpreter.

The wrapper is the image's entrypoint: it checks each flag Knight's profile hands it, runs smugglex once for each of the
four checks with nothing on standard input, and prints one document joined from the four reports, or nothing. smugglex
speaks to Knight's pipe, which holds the signed rate and over https checks the certificate first. No test here needs Docker or smugglex itself:
the run tests point the wrapper at a small stand-in script that records what it was given, and at a listener.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml
import imagescript
from tlsstandin import Authority, PlainHTTP, TLSStandIn

from knight import parse

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "containers/smugglex" / "smuggle.py"
PROFILE = ROOT / "profiles" / "web" / "smugglex.scan.yaml"
# Every smugglex flag the brief keeps out of any call: a proxy, a raw request, every exploit mode, a header, a cookie,
# a file written or read, the trust store and TLS checks, verbose output, the fuzzer and the fingerprinter.
NEVER = {"x", "proxy", "raw-request", "raw-request-proto", "e", "exploit", "smuggle-request", "H", "header", "cookies",
         "o", "output", "export-payloads", "cacert", "k", "insecure", "V", "verbose", "fuzz", "fuzz-seed", "fingerprint"}


@pytest.fixture
def smuggle():
    return imagescript.load(SCRIPT, "tlspipe", "visitor")


def flags(**over: str) -> list[str]:
    given = {"address": "10.89.0.23", "host-header": "edge.lab.test", "port": "8080", "scheme": "http", "every-ms": "100",
             "max-payloads": "20", "timeout": "5", **{k.replace("_", "-"): v for k, v in over.items()}}
    return [part for key, value in given.items() for part in (f"--{key}", value)]


PIPE_URL = "http://127.0.0.1:40001/?knightcb=cb123456789012"


def argv_of(smuggle, check: str = "cl-te", **over: str) -> list[str]:
    """The command line of one check of the call these flags name, at a pipe's address."""
    return smuggle.command(smuggle.parse_flags(flags(**over)), check, PIPE_URL)


def _names(argv: list[str]) -> set[str]:
    return {arg.split("=", 1)[0].lstrip("-") for arg in argv if arg.startswith("-")}


def test_the_wrapper_builds_exactly_the_smugglex_argv_and_refuses_a_bad_address_or_host_header(smuggle):
    for check in smuggle.CHECKS:
        assert argv_of(smuggle, check) == [
            "/opt/knight/bin/smugglex", PIPE_URL, "--vhost", "edge.lab.test:8080", "--json",
            "-c", check, "-t", "6", "-d", "0", "--max-payloads", "20", "--baseline-count", "1", "--no-color"]
    assert smuggle.CHECKS == parse.SMUGGLEX_CHECKS == ("cl-te", "te-cl", "te-te", "cl-edge")
    # An IPv6 address goes in brackets, in its compressed form, in the origin the report names.
    assert smuggle.parse_flags(flags(address="fd00:0:0::17")).origin == "http://[fd00::17]:8080/"
    # smugglex's own pause is 0 and its clock runs through the pipe's wait, so its timeout is the call's and that wait, in whole seconds.
    for every, timeout in (("1", "6"), ("200", "6"), ("1000", "6"), ("1001", "7"), ("60000", "65")):
        argv = argv_of(smuggle, every_ms=every)
        assert (argv[argv.index("-t") + 1], argv[argv.index("-d") + 1]) == (timeout, "0"), every
    # The word in the address is the run's own, of the form the parser and the cache scanner know.
    words = {smuggle.parse_flags(flags()).word for _ in range(20)}
    assert len(words) == 20 and all(re.fullmatch("cb[0-9]{12}", word) for word in words)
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
    assert argv[argv.index("--vhost") + 1] == header


@pytest.mark.parametrize("target, port, header", [
    ("edge.lab.test", "443", "edge.lab.test"), ("edge.lab.test", "8443", "edge.lab.test:8443"), ("edge.lab.test", "80", "edge.lab.test:80"),
    ("fd00::17", "443", "[fd00::17]"), ("10.89.0.23", "8443", "10.89.0.23:8443"),
])
def test_over_https_the_host_header_leaves_out_443_alone(smuggle, target, port, header):
    assert smuggle.parse_flags(flags(host_header=target, port=port, scheme="https")).host == header


def test_no_built_argv_ever_holds_a_forbidden_flag_and_the_profile_forbids_every_one(smuggle):
    built = [argv_of(smuggle, check, **over) for check in smuggle.CHECKS for over in (
        {}, {"address": "fd00::17"}, {"every_ms": "60000"}, {"max_payloads": "78", "timeout": "10"},
        {"host_header": "fd00::17"}, {"port": "1", "every_ms": "1"}, {"scheme": "https"})]
    for argv in built:
        assert not _names(argv) & NEVER, argv
        assert _names(argv) == {"vhost", "json", "c", "t", "d", "max-payloads", "baseline-count", "no-color"}
    # The profile lists each forbidden flag, so a profile template that named one would be refused when it is read.
    forbidden = {str(f).lstrip("-") for f in yaml.safe_load(PROFILE.read_text(encoding="utf-8"))["forbidden_flags"]}
    assert NEVER <= forbidden


@pytest.mark.parametrize("argv", [
    flags(port="0"), flags(port="65536"), flags(port="080"), flags(port="+80"), flags(port="8O"),
    flags(scheme="HTTPS"), flags(scheme="HTTP"), flags(scheme="ftp"), flags(scheme=""),
    flags(every_ms="0"), flags(every_ms="60001"), flags(every_ms="1.5"), flags(every_ms="-1"), flags(every_ms="٣"),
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
    at, port = url.removeprefix("http://").split("/")[0].rsplit(":", 1)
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
    """main() with `body` in smugglex's place: its exit code, standard output and standard error. The script's own looks at the page are
    left out but with `looks`, so a test of another thing counts its own requests alone."""
    def ran(body: str, looks: bool = False, **over: str) -> tuple[int, bytes, bytes]:
        monkeypatch.setattr(smuggle, "KEY_GAP", 0)
        if not looks:
            monkeypatch.setattr(smuggle.Visits, "first", lambda self: None)
            monkeypatch.setattr(smuggle.Visits, "again", lambda self, opened, ended: None)
        monkeypatch.setattr(smuggle, "BINARY", str(stand_in(tmp_path, body)))
        code = smuggle.main(flags(**over))
        out, err = capfdbinary.readouterr()
        return code, out, err
    return ran


def test_the_four_checks_run_one_after_another_and_their_reports_join_into_one(smuggle, go, tmp_path):
    code, out, err = go("sys.stderr.write('lab-canary warning'); report(found=('te-cl', 'cl-edge'))")
    assert code == 0 and err == b"" and b"lab-canary" not in out
    given = seen(tmp_path)
    urls = [each["argv"][0] for each in given]
    assert [each | {"argv": each["argv"][1:]} for each in given] == [{"argv": argv_of(smuggle, check)[2:], "stdin": ""} for check in smuggle.CHECKS]
    # Each check has a pipe of its own, and all four the run's one word in the address.
    assert all(re.fullmatch(r"http://127\.0\.0\.1:[0-9]+/\?knightcb=cb[0-9]{12}", url) for url in urls) and len({url.split("=")[1] for url in urls}) == 1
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


def cut(smuggle, monkeypatch, seconds: float = 6) -> None:
    # Half of it is the tool's: the last look at the page has its own time.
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
    cut(smuggle, monkeypatch, 1)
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


def over_https(go, port: int, body: str, **over) -> tuple[int, bytes, bytes]:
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
    assert not any(url.removeprefix("http://").split("/")[0].encode() in out for url in urls)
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


def asks_in_te_cl(times: int) -> str:
    return f"for _ in range({times} if check == 'te-cl' else 0):\n    try:\n        ask()\n    except OSError:\n        pass\nreport()"


def test_a_check_some_of_whose_connections_the_pipe_could_not_make_is_named_with_their_count(smuggle, authority, site, go):
    good, _ = authority.leaf("edge.lab.test")
    s = site(good)
    met = []

    def turn(_sock, _name, _context):
        met.append(1)
        # The first handshake passes. The server ends the next two itself, which says nothing of its certificate.
        return ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE if len(met) > 1 else None

    good.sni_callback = turn
    code, out, err = over_https(go, s.port, asks_in_te_cl(3))
    assert code == 0, err
    # No verdict of a check the pipe failed reads as the whole check's word: the document says which, and how often.
    said = json.loads(out)["knight_run"]
    assert (said["ended"], said["stopped"], said["not_run"], set(said["pipe"])) == (list(smuggle.CHECKS), None, [], {"te-cl"})
    assert said["pipe"]["te-cl"]["tls_failed"] == 2 and parse.smugglex_summarized_v1(out)["summary"] == said
    assert len(s.requests) == 1


def test_a_check_none_of_whose_connections_got_through_the_handshake_fails_the_call(authority, go):
    plain = PlainHTTP()
    try:
        code, out, err = over_https(go, plain.port, asks_in_te_cl(2))
    finally:
        plain.close()
    assert (code, out, err) == (2, b"", b"smuggle: no request of a check reached the target\n")
    assert plain.read and not any(b"POST" in read for read in plain.read)


def test_a_payload_that_names_the_pipe_is_refused(authority, site, go):
    s = site(authority.leaf("edge.lab.test")[0])
    code, out, err = over_https(go, s.port, "report(found=(check,), payload='Host: ' + url[7:].split('/')[0])")
    assert code == 2 and out == b"" and err == b"smuggle: smugglex sent the pipe's own address to the target\n"


def test_a_pipe_that_cannot_start_runs_nothing(smuggle, go, tmp_path, monkeypatch):
    monkeypatch.setattr(smuggle.tlspipe, "BUNDLE", str(tmp_path / "none.pem"))
    code, out, err = over_https(go, 8443, "report()")
    assert (code, out, err) == (2, b"", b"smuggle: the pipe could not be started\n") and seen(tmp_path) == []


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


# What smugglex 0.4.0 sends for the checks its -c names, on a target that shows nothing: two requests before a check, its payloads
# and the eight of its second-request probe, each as soon as the last was answered.
SENDS = """
most = int(args[args.index("--max-payloads") + 1])
for one in check.split(","):
    for kind in ("baseline", "method", *range(most), *("second-%d" % n for n in range(8))):
        ask("GET /%s/%s HTTP/1.1\\r\\n\\r\\n" % (one, kind))
"""


def test_four_runs_of_one_check_send_the_requests_of_one_run_of_four_in_its_order(smuggle, go, tmp_path):
    import subprocess

    over = {"address": "127.0.0.1", "max_payloads": "2", "every_ms": "1"}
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
        lists.append([line for _at, line in listener.got])
    assert lists[0] == lists[1] and len(lists[1]) == 4 * (2 + 2 + 8)


@pytest.mark.parametrize(("every", "asks"), [("1000", 3), ("200", 12), ("34", 45)])
def test_no_two_requests_come_closer_than_the_calls_share_of_the_signed_rate(go, every, asks):
    """At one, five and thirty a second. smugglex sends up to 28 in a row with no pause, so under a rate of 28 Knight refused the call,
    and a client's rate is five or ten. Failed before: every one of these came within milliseconds of the last."""
    listener = Listener()
    try:
        assert go(f"for _ in range({asks} if check == 'cl-te' else 0):\n    ask()\nreport()", address="127.0.0.1", port=str(listener.port), every_ms=every)[0] == 0
    finally:
        listener.close()
    came = [at for at, _line in listener.got]
    assert len(came) == asks
    # The pipe's wait is held; what the clock of this listener loses on a busy machine is allowed for.
    assert min(b - a for a, b in zip(came, came[1:], strict=False)) >= int(every) / 1000 - 0.02
    assert came[-1] - came[0] >= (asks - 1) * int(every) / 1000 - 0.02


def test_every_request_waits_the_same_so_no_answer_looks_late_beside_another(go, tmp_path):
    """smugglex starts its clock before it connects and calls an answer late beside its baseline. A wait that only filled up what was
    left of the gap would be none for a request that comes late by itself and a whole one for the next."""
    listener = Listener()
    body = ("took = []\nfor n in range(6 if check == 'cl-te' else 0):\n    time.sleep(0.3 * (n % 2))\n    began = time.monotonic()\n    ask()\n    took.append(time.monotonic() - began)\n"
            f"open({str(tmp_path / 'took.json')!r}, 'a').write(json.dumps(took) + '\\n')\nreport()")
    try:
        assert go(body, address="127.0.0.1", port=str(listener.port), every_ms="250")[0] == 0
    finally:
        listener.close()
    took = json.loads((tmp_path / "took.json").read_text().splitlines()[0])
    assert min(took) >= 0.25 and max(took) - min(took) < 0.2, took


def test_the_printed_durations_are_the_targets_and_not_the_pipes_wait(go):
    code, out, _err = go("report(found=('te-cl',), normal_duration_ms=1040, **({'attack_duration_ms': 6000} if check == 'te-cl' else {}))", every_ms="1000")
    assert code == 0
    assert [(c["normal_duration_ms"], c["attack_duration_ms"]) for c in json.loads(out)["results"][0]["checks"]] == [(40, None), (40, 5000), (40, None), (40, None)]


@pytest.mark.parametrize("target", ["closed", "dead"])
def test_a_target_no_request_reaches_fails_the_call_and_never_reads_as_four_clean_checks(go, target):
    """smugglex always reaches the pipe, and skips a request that is reset. Failed before the check on it: four checks that found nothing."""
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    if target == "closed":
        listener.close()
    else:
        def hang_up():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                # Once a byte of the request is here the target was reached for certain; a reset before it can pass for a refusal.
                conn.recv(1)
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\x01\0\0\0\0\0\0\0")
                conn.close()
        threading.Thread(target=hang_up, daemon=True).start()
    try:
        code, out, err = go("try:\n    ask()\nexcept OSError:\n    pass\nreport()", address="127.0.0.1", port=str(port), every_ms="1")
    finally:
        listener.close()
    if target == "closed":
        assert (code, out, err) == (2, b"", b"smuggle: no request of a check reached the target\n")
    else:
        assert code == 0  # it was reached, and what smugglex makes of a hang up is smugglex's: a baseline with no answer ends its check


# --- no page of the run left for a visitor --------------------------------------------------------------------------------


class Cached:
    """A site behind a cache that keeps `/` for every query (`keys` False) or for each (True), and says so in a header or not (`says`)."""

    def __init__(self, keys: bool = True, says: bool = True, page: bytes = b"front page", spoil: str = "", broken: int = 0, sends_on: bool = False) -> None:
        """`broken` is the one asking, by its number, that a gateway answers with 502; `sends_on` a front page that redirects with its query."""
        self.keys, self.says, self.page, self.spoil, self.piece = keys, says, page, spoil, 0
        self.broken, self.sends_on = broken, sends_on
        self.kept: dict[bytes, bytes] = {}
        self.asked: list[bytes] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _origin(self, line: bytes) -> bytes:
        status, more = b"200 OK", b""
        if self.sends_on:
            status, more = b"301 Moved Permanently", b"Location: https://edge.lab.test" + line.split(b" ")[1] + b"\r\n"
        body = self.page
        if self.piece and not line.startswith(b"POST"):
            self.piece, status = self.piece - 1, b"400 Bad Request"  # this request met the piece a hidden one left behind
        if line.startswith(b"POST"):
            self.piece = 2 if self.spoil == "piece" else 10**6 if self.spoil == "for good" else 0
            status, more = {"error": (b"400 Bad Request", b""), "circle": (b"301 Moved Permanently", b"Location: /\r\n")}.get(self.spoil, (status, more))
            body = line if self.spoil == "word" else body
        return b"HTTP/1.1 " + status + b"\r\n" + more + b"Date: day %d\r\nContent-Length: %d\r\nConnection: close\r\n" % (len(self.asked), len(body)) + b"<says>\r\n" + body

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                line = conn.recv(65536).split(b"\r\n", 1)[0]
                self.asked.append(line)
                if len(self.asked) == self.broken:
                    conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    continue
                where = line.split(b" ")[1]
                key = where if self.keys else b"/"
                # What a request of the tool's gets lands under its own address, or, with spoil, under the page every visitor asks for.
                if line.startswith(b"POST") and self.spoil in ("word", "error", "circle"):
                    self.kept[b"/"] = self._origin(line)
                    key = b"/"
                hit = key in self.kept
                answer = self.kept.setdefault(key, self._origin(line))
                said = (b"X-Cache: hit\r\n" if hit else b"X-Cache: miss\r\n") if self.says else b""
                conn.sendall(answer.replace(b"<says>\r\n", said + b"\r\n", 1))

    def close(self) -> None:
        self.sock.close()


@pytest.fixture
def cached():
    made: list[Cached] = []
    yield lambda **how: made.append(Cached(**how)) or made[-1]
    for each in made:
        each.close()


ASK_ONCE = "ask('POST ' + url[url.index('/', 8):] + ' HTTP/1.1\\r\\n\\r\\n'); report()"


def test_a_cache_that_keeps_the_runs_addresses_apart_is_tested_and_every_look_is_counted(smuggle, go, cached):
    site = cached()
    code, out, err = go(ASK_ONCE, looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    assert code == 0 and "knight_run" not in json.loads(out)
    # The run's word is said before the first request, and what the cache showed once it is known.
    word = site.asked[[line[:4] for line in site.asked].index(b"POST")].split(b"=")[1].split(b" ")[0].decode()
    assert err.decode().splitlines() == [f"smuggle: every request of this run asks for an address with knightcb={word} or another such word",
                                         "smuggle: what the target's cache showed: apart"]
    own = [line for line in site.asked if line.startswith(b"GET")]
    # The page and one address, the look at the cache, and after each check three addresses answered as before and the page.
    assert len(own) == 2 + 2 + 2 * smuggle.visitor.ROUNDS + 4 * (3 + 1) < smuggle.LOOKS == 66
    assert site.asked[0] == b"GET / HTTP/1.1"
    assert [line for line in own if line == b"GET / HTTP/1.1"] == [b"GET / HTTP/1.1"] * 5
    # Every request but the visitor's carries a word of the run, and smugglex's all carry the one.
    assert all(b"/?knightcb=cb" in line for line in site.asked if line != b"GET / HTTP/1.1")
    assert len({line for line in site.asked if line.startswith(b"POST")}) == 1


@pytest.mark.parametrize("says", [True, False], ids=["and says so", "and says nothing"])
def test_a_cache_that_gives_one_copy_to_every_address_ends_the_call_before_smugglex_starts(go, cached, tmp_path, says):
    """Failed before: smugglex asked for the bare page, and a broken answer the cache kept was every visitor's."""
    site = cached(keys=False, says=says)
    code, out, _err = go(ASK_ONCE, looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    said = json.loads(out)["knight_run"]
    assert code == 0 and (said["refused"], said["opened"]) == ("cache_shared", len(site.asked)) and seen(tmp_path) == []
    assert parse.smugglex_summarized_v1(out)["summary"] == said


@pytest.mark.parametrize("spoil", ["word", "error", "circle"])
def test_a_page_of_the_run_that_a_visitor_gets_ends_the_call_with_its_word(go, cached, tmp_path, spoil):
    """An address of the run's in the page, an error the cache kept, and a kept redirect to the page itself, on which every browser
    goes round in a circle and which holds no word of the run."""
    site = cached(spoil=spoil)
    code, out, _err = go(ASK_ONCE, looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    assert code == 0 and json.loads(out) == {"knight_run": {"refused": "page_left", "opened": len(site.asked), "dropped": 1}}
    assert len(seen(tmp_path)) == 1
    assert parse.smugglex_summarized_v1(out)["summary"]["refused"] == "page_left"


def test_the_look_at_the_page_never_plants_what_it_looks_for(go, cached):
    """A tool that hides a piece of a request may leave it for the next one, which is answered wrong. Failed before: that next one was the
    look at the page every visitor asks for, and the cache kept the broken answer there."""
    site = cached(spoil="piece")
    code, out, _err = go(ASK_ONCE, looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    assert code == 0 and "knight_run" not in json.loads(out)
    assert site.kept[b"/"].startswith(b"HTTP/1.1 200 OK") and sum(b" 400 " in answer.split(b"\r\n")[0] for answer in site.kept.values()) == 8


def test_a_site_that_does_not_answer_as_before_is_not_looked_at_and_the_call_says_so(go, cached):
    site = cached(spoil="for good")
    code, out, _err = go(ASK_ONCE, looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    assert code == 0 and json.loads(out)["knight_run"] == {"refused": "not_looked", "opened": len(site.asked), "dropped": 1}
    # A real hole is what most easily keeps a site from settling. Failed before: the check that found it was dropped without a word.
    site = cached(spoil="for good")
    code, out, _err = go(ASK_ONCE.replace("report()", "report(found=('cl-te',))"), looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    said = {"refused": "not_looked", "opened": len(site.asked), "dropped": 1, "reported": ["cl-te"]}
    assert code == 0 and json.loads(out) == {"knight_run": said} and parse.smugglex_summarized_v1(out) == {"records": [], "summary": said}
    assert site.asked.count(b"GET / HTTP/1.1") == 1 and site.kept[b"/"].startswith(b"HTTP/1.1 200 OK")


@pytest.mark.parametrize("says", [True, False], ids=["a cache that says so", "a cache that says nothing"])
@pytest.mark.parametrize("broken", [3, 4, 5, 6, 7, 8])
def test_a_look_at_the_cache_that_got_no_answer_ends_the_call_before_smugglex_starts(go, cached, tmp_path, says, broken):
    """Failed before: one 502 among the askings, and a cache that gives one copy to every address was not found out."""
    site = cached(keys=False, says=says, broken=broken)
    code, out, _err = go(ASK_ONCE, looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    said = json.loads(out)["knight_run"]
    # A look that had seen enough before that asking says what it saw. None starts the tool.
    assert code == 0 and said["refused"] in ("not_looked", "cache_shared") and said["opened"] == len(site.asked) and seen(tmp_path) == []
    assert broken != 3 or said["refused"] == "not_looked"


def test_a_front_page_that_sends_on_with_its_query_settles(go, cached):
    """The most common one, from http to https. Failed before: the word in its Location is new each time, so no call of it ever went on."""
    site = cached(sends_on=True)
    code, out, _err = go(ASK_ONCE, looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    assert code == 0 and "knight_run" not in json.loads(out)


@pytest.mark.parametrize(("ending", "why"), [
    ("sys.exit(2)", "smugglex failed"), ("sys.stdout.write('[]')", "smugglex printed no JSON object"), ("sys.stdout.write('[' * 200000)", "smugglex printed no JSON object"),
    ("report(payload='POST ' + url)", "smugglex sent the pipe's own address to the target")])
def test_a_check_that_fails_is_looked_after_too(go, cached, ending, why):
    """A hole is what most easily makes the tool fail. Failed before: the call ended with the tool's failure and nobody looked."""
    body = ASK_ONCE.replace("report()", ending)
    site = cached(spoil="word")
    code, out, _err = go(body, looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    assert code == 0 and json.loads(out) == {"knight_run": {"refused": "page_left", "opened": len(site.asked)}}
    site = cached()
    code, out, err = go(body, looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    assert (code, out) == (2, b"") and err.decode().splitlines()[-1].startswith(f"smuggle: {why}") and site.asked[-1] == b"GET / HTTP/1.1"
    site = cached(spoil="for good")
    code, out, err = go(body, looks=True, address="127.0.0.1", port=str(site.port), every_ms="1")
    assert (code, out) == (2, b"") and err.endswith(b"; and the page could not be looked at after it\n")


def test_a_page_that_gives_no_answer_before_the_run_ends_the_call_before_smugglex_starts(go, tmp_path):
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    code, out, err = go("report()", looks=True, address="127.0.0.1", port=str(port), every_ms="1")
    assert (code, out) == (2, b"") and err.endswith(b"smuggle: the page gave no answer before the run\n") and seen(tmp_path) == []


def test_a_site_with_no_cache_is_tested(go):
    listener = Listener()
    try:
        code, out, _err = go("report()", looks=True, address="127.0.0.1", port=str(listener.port), every_ms="1")
    finally:
        listener.close()
    assert code == 0 and "knight_run" not in json.loads(out)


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
