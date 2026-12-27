"""Knight's smugglex wrapper (containers/smugglex/smuggle.py), run in this process with this interpreter.

The wrapper is the image's entrypoint: it checks each flag Knight's profile hands it, builds
the one smugglex command line Knight allows, runs it with nothing on standard input and prints smugglex's JSON
unchanged, or nothing. No test here needs Docker or smugglex itself: the run tests point the wrapper at a small
stand-in script that records what it was given. Each test below failed before the fix: containers/smugglex/ had no smuggle.py.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest
import yaml

from knight import run

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "containers/smugglex" / "smuggle.py"
PROFILE = ROOT / "profiles" / "web" / "smugglex.scan.yaml"
# Every smugglex flag the brief keeps out of any call: a proxy, a raw request, every exploit mode, a header, a cookie,
# a file written or read, the trust store and TLS checks, verbose output, the fuzzer and the fingerprinter.
NEVER = {"x", "proxy", "raw-request", "raw-request-proto", "e", "exploit", "smuggle-request", "H", "header", "cookies",
         "o", "output", "export-payloads", "cacert", "k", "insecure", "V", "verbose", "fuzz", "fuzz-seed", "fingerprint"}


def _load():
    spec = importlib.util.spec_from_file_location("smuggle_under_test", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    # No __pycache__ in the build folder: the image hash leaves it out, and the binding refuses a folder that holds one.
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@pytest.fixture
def smuggle():
    return _load()


def flags(**over: str) -> list[str]:
    given = {"address": "10.89.0.23", "host-header": "edge.lab.test", "port": "8080", "scheme": "http", "rate": "10",
             "max-payloads": "20", "timeout": "5", **{k.replace("_", "-"): v for k, v in over.items()}}
    return [part for key, value in given.items() for part in (f"--{key}", value)]


def _names(argv: list[str]) -> set[str]:
    return {arg.split("=", 1)[0].lstrip("-") for arg in argv if arg.startswith("-")}


def test_the_wrapper_builds_exactly_the_smugglex_argv_and_refuses_a_bad_address_or_host_header(smuggle):
    assert smuggle.command(flags()) == [
        "/opt/knight/bin/smugglex", "http://10.89.0.23:8080/", "--vhost", "edge.lab.test:8080", "--json",
        "-c", "cl-te,te-cl,te-te,cl-edge", "-t", "5", "-d", "5600", "--max-payloads", "20", "--baseline-count", "1",
        "--no-color"]
    # An IPv6 address goes in brackets, in its compressed form.
    assert smuggle.command(flags(address="fd00:0:0::17"))[1] == "http://[fd00::17]:8080/"
    # The delay is sized for two of the longest runs smugglex sends with no pause, the run the harness holds to the
    # scope's rate: 2 x 28 requests at the scope's rate, as whole milliseconds, rounded up.
    assert smuggle.UNPACED == run.SMUGGLEX_UNPACED == 28
    for rate, delay in (("1", "56000"), ("3", "18667"), ("10", "5600"), ("28", "2000"), ("50", "1120"), ("999", "57"),
                        ("1000", "56"), ("9000", "7"), ("10000", "6")):
        argv = smuggle.command(flags(rate=rate))
        assert argv[argv.index("-d") + 1] == delay, rate
    for address in ("edge.lab.test", "10.89.0.23 ", " 10.89.0.23", "10.089.0.23", "fe80::1%eth0", "[fd00::17]",
                    "10.89.0.23:80", "", "lab-canary"):
        with pytest.raises(smuggle.Refused) as caught:
            smuggle.command(flags(address=address))
        assert str(caught.value) == "the address is not an IP address", address
    for host in ("edge lab.test", "edge.lab.test\r\nX-Injected: 1", "edge\t.lab.test", "edge.lab.test\x00", "edge\x7f",
                 "édge.lab.test", "", "-x", "--proxy=http://lab-canary", "a" * 256, "edge.lab.test:8080", "http://edge.lab.test", "edge_lab.test",
                 "edge.lab.test..", "[fd00::17]", "fe80::1%eth0", "10.089.0.23", "10.89.0"):
        with pytest.raises(smuggle.Refused) as caught:
            smuggle.command(flags(host_header=host))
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
    argv = smuggle.command(flags(host_header=target, port=port))
    assert argv[argv.index("--vhost") + 1] == header and argv[1] == f"http://10.89.0.23:{port}/"


def test_no_second_carries_more_requests_than_the_rate_at_any_rate_the_harness_lets_run(smuggle):
    # Every run smugglex sends between two sleeps is at most 28 requests, and at --max-payloads 2 every one is 28. The
    # sleeps between the runs a second touches lie inside that second, so it touches at most ceil(1000 / delay) runs.
    # Sized for a step of 9 and one run of 28, the delay let a second touch two runs of 28 at every rate from 38 to 55,
    # and three from 75 to 83, so this failed before the fix.
    for rate in range(run.SMUGGLEX_UNPACED, smuggle.MAX_RATE + 1):
        argv = smuggle.command(flags(rate=str(rate)))
        delay = int(argv[argv.index("-d") + 1])
        assert smuggle.UNPACED * -(-1000 // delay) <= rate, rate


def test_no_built_argv_ever_holds_a_forbidden_flag_and_the_profile_forbids_every_one(smuggle):
    built = [smuggle.command(flags(**over)) for over in (
        {}, {"address": "fd00::17"}, {"rate": "1"}, {"max_payloads": "78", "timeout": "10"},
        {"host_header": "fd00::17"}, {"port": "1", "rate": "10000"})]
    for argv in built:
        assert not _names(argv) & NEVER, argv
        assert _names(argv) == {"vhost", "json", "c", "t", "d", "max-payloads", "baseline-count", "no-color"}
    # The profile lists each forbidden flag, so a profile template that named one would be refused when it is read.
    forbidden = {str(f).lstrip("-") for f in yaml.safe_load(PROFILE.read_text(encoding="utf-8"))["forbidden_flags"]}
    assert NEVER <= forbidden


@pytest.mark.parametrize("argv", [
    flags(port="0"), flags(port="65536"), flags(port="080"), flags(port="+80"), flags(port="8O"),
    flags(scheme="https"), flags(scheme="HTTP"),
    flags(rate="0"), flags(rate="10001"), flags(rate="1.5"), flags(rate="-1"), flags(rate="٣"),
    flags(max_payloads="0"), flags(max_payloads="79"), flags(timeout="0"), flags(timeout="11"),
    flags()[:-2], flags() + ["--timeout", "5"], flags() + ["--proxy", "http://lab-canary"], flags() + ["-x"],
    ["--address=10.89.0.23", *flags()[2:]], ["--addr", *flags()[1:]], flags()[:-1], [],
])
def test_any_flag_out_of_form_is_refused_in_fixed_words(smuggle, argv):
    with pytest.raises(smuggle.Refused) as caught:
        smuggle.command(argv)
    assert "lab-canary" not in str(caught.value) and "10.89.0.23" not in str(caught.value)


STAND_IN = """#!{python}
import json, os, sys
with open({log!r}, "w") as out:
    json.dump({{"argv": sys.argv[1:], "stdin": sys.stdin.read()}}, out)
{body}
"""


def stand_in(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "smugglex"
    path.write_text(STAND_IN.format(python=sys.executable, log=str(tmp_path / "seen.json"), body=body), encoding="utf-8")
    path.chmod(0o755)
    return path


DOC = '{"results": [], "summary": {}}\n'


@pytest.mark.parametrize("code", [0, 1])
def test_the_wrapper_prints_the_json_unchanged_when_smugglex_exits_0_or_1(smuggle, tmp_path, monkeypatch, capfdbinary, code):
    monkeypatch.setattr(smuggle, "BINARY", str(stand_in(tmp_path, f"sys.stdout.write({DOC!r}); sys.stderr.write('lab-canary warning'); sys.exit({code})")))
    assert smuggle.main(flags()) == 0
    out, err = capfdbinary.readouterr()
    assert out == b'{"results": [], "summary": {}}\n' and err == b""
    seen = json.loads((tmp_path / "seen.json").read_text())
    assert seen["argv"] == smuggle.command(flags())[1:] and seen["stdin"] == ""


@pytest.mark.parametrize(("body", "words"), [
    (f"sys.stdout.write({DOC!r}); sys.exit(2)", "smugglex failed"),
    ("sys.stdout.write('lab-canary not json'); sys.exit(0)", "smugglex printed no JSON object"),
    ("sys.stdout.write('[]'); sys.exit(0)", "smugglex printed no JSON object"),
    ("sys.exit(0)", "smugglex printed no JSON object"),
    ("sys.stdout.write('x' * (5 * 1024 * 1024)); sys.exit(0)", "smugglex printed more than"),
    ("import os; os.kill(os.getpid(), 9)", "smugglex failed"),
])
def test_the_wrapper_prints_nothing_and_one_fixed_line_when_smugglex_fails(smuggle, tmp_path, monkeypatch, capfdbinary, body, words):
    monkeypatch.setattr(smuggle, "BINARY", str(stand_in(tmp_path, body)))
    assert smuggle.main(flags()) != 0
    out, err = capfdbinary.readouterr()
    assert out == b""
    assert err.decode().startswith(f"smuggle: {words}") and err.count(b"\n") == 1 and b"lab-canary" not in err


def test_the_wrapper_stops_smugglex_at_its_wall_clock(smuggle, tmp_path, monkeypatch, capfdbinary):
    monkeypatch.setattr(smuggle, "BINARY", str(stand_in(tmp_path, "import time; time.sleep(30)")))
    monkeypatch.setattr(smuggle, "WALL_SECONDS", 1)
    assert smuggle.main(flags()) != 0
    out, err = capfdbinary.readouterr()
    assert out == b"" and err.startswith(b"smuggle: smugglex ran past")


def test_a_refused_flag_runs_nothing(smuggle, tmp_path, monkeypatch, capfdbinary):
    monkeypatch.setattr(smuggle, "BINARY", str(stand_in(tmp_path, "sys.exit(0)")))
    assert smuggle.main(flags(address="lab-canary.lab.test")) != 0
    out, err = capfdbinary.readouterr()
    assert out == b"" and err == b"smuggle: the address is not an IP address\n"
    assert not (tmp_path / "seen.json").exists()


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
