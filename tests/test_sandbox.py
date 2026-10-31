"""The parser sandbox: a parser runs in a confined child, and the parent trusts nothing it says.

The wire and spec tests run everywhere. The rest need macOS, where the child runs under a seatbelt profile; each
denial has its control, the same probe called unconfined, where it succeeds, so a probe that failed for another
reason would not pass. On a Mac a self-test problem fails every test that needs the profile (the `confined`
fixture), never skips it; off macOS those tests skip.
"""
import ast
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import types
from pathlib import Path

import childenv
import pytest
from sandbox_fixtures import probes

from knight import parse, parsers, paths
from knight.parsers import Field, Parser

TESTS = Path(__file__).resolve().parent
FIXTURES = TESTS / "fixtures"
ROOTS = (TESTS,)
RESULT = {"result": Field("text", parse.MAX_FIELD)}

darwin = pytest.mark.skipif(sys.platform != "darwin", reason="the seatbelt backend runs only on macOS")


@pytest.fixture
def sandbox(real_sandbox):
    """The sandbox module with its real backend: every other test parses through the in-process stand-in (tests/conftest.py)."""
    from knight import sandbox

    return sandbox


@pytest.fixture
def confined(sandbox):
    """The sandbox module, for a test that needs the profile to hold: on macOS a self-test problem fails the test."""
    if sys.platform != "darwin":
        pytest.skip("the seatbelt backend runs only on macOS")
    if not sandbox.available():
        pytest.fail(f"the parser sandbox did not pass its self-test on this Mac: {sandbox.selftest()}")
    return sandbox


def probe(monkeypatch, name, fields=RESULT):
    """Register the probe `name` for this test alone, declared as a well-behaved probe would answer."""
    entry = Parser(name, "tool", getattr(probes, name), "probes", None, fields)
    monkeypatch.setitem(parsers.REGISTRY, name, entry)
    return entry


def _gone(pid):
    """Whether neither the process nor any member of its group is left."""
    for signal_to in (os.kill, os.killpg):
        try:
            signal_to(pid, 0)
        except ProcessLookupError:
            continue
        return False
    return True


def test_the_wire_decoder_refuses_duplicate_keys_nan_and_a_second_line(sandbox):
    assert issubclass(sandbox.SandboxViolation, parse.ParseError)
    assert not issubclass(sandbox.SandboxError, parse.ParseError)
    assert sandbox.decode(b'{"kind":"ok","records":[{"a":1,"b":[true,null,"x"]}]}\n') == {"kind": "ok", "records": [{"a": 1, "b": [True, None, "x"]}]}
    assert sandbox.decode(b'{"kind":"parse","message":"bad root tag"}\n') == {"kind": "parse", "message": "bad root tag"}
    assert sandbox.decode(b'{"kind":"denied"}\n') == {"kind": "denied"}
    deep = b'{"kind":"ok","records":[' + b"[" * 64 + b"]" * 64 + b"]}\n"
    deeper = b'{"kind":"ok","records":[' + b"[" * 5000 + b"]" * 5000 + b"]}\n"
    refused = [
        b'{"kind":"ok","kind":"ok","records":[]}\n',
        b'{"kind":"ok","records":[{"a":1,"a":2}]}\n',
        b'{"kind":"ok","records":[{"a":NaN}]}\n',
        b'{"kind":"ok","records":[{"a":Infinity}]}\n',
        b'{"kind":"ok","records":[{"a":-Infinity}]}\n',
        b'{"kind":"ok","records":[]}\n{"kind":"ok","records":[]}\n',
        b'{"kind":"ok","records":[]}\n\n',
        b'{"kind":"ok","records":[]}',
        b"",
        b"[]\n",
        b'"ok"\n',
        b'{"kind":"ok","records":[{"a":"\xff"}]}\n',
        b'{"kind":"ok","records":[{"a":1.5}]}\n',
        b'{"kind":"won","records":[]}\n',
        b'{"kind":"ok"}\n',
        b'{"kind":"ok","records":{}}\n',
        b'{"kind":"ok","records":[],"message":"x"}\n',
        b'{"kind":"parse","message":7}\n',
        b'{"kind":"denied","message":"the child says"}\n',
        b'{"kind":"ok","records":[' + b"9" * 5000 + b"]}\n",
        deep,
        deeper,
    ]
    for raw in refused:
        with pytest.raises(sandbox.SandboxError):
            sandbox.decode(raw)


def _knight_named(function, qualname):
    """A copy of `function` that claims to live in knight.parse under `qualname`."""
    copy = types.FunctionType(function.__code__, function.__globals__, qualname)
    copy.__module__, copy.__qualname__ = "knight.parse", qualname
    return copy


def test_the_spec_is_built_from_the_registry_entry_and_refuses_a_local_function(sandbox):
    assert sandbox.spec(parsers.get("nmap_xml_v1")) == "knight.parse:nmap_xml_v1"
    for name, entry in parsers.REGISTRY.items():
        assert sandbox.spec(entry) == f"knight.parse:{name}"

    def local(data):
        return []

    def entry(function):
        return Parser("probe", "tool", function, "probes", None, RESULT)

    refused = [
        local,
        lambda data: [],
        _knight_named(local, "<lambda>"),
        _knight_named(local, "nmap_xml_v1.<locals>.inner"),
        _knight_named(local, "Parser.parse"),
        # Named like a registry parser, but not the function that name holds.
        _knight_named(local, "nmap_xml_v1"),
        _knight_named(local, "no_such_parser"),
        # A module outside Knight, with no test root that holds it.
        probes.probe_env,
    ]
    for function in refused:
        with pytest.raises(sandbox.SandboxError):
            sandbox.spec(entry(function))
    for function in (local, lambda data: []):
        with pytest.raises(sandbox.SandboxError):
            sandbox.spec(entry(function), extra_roots=ROOTS)
    # A test root that holds the fixture module lets a test name it.
    assert sandbox.spec(entry(probes.probe_env), extra_roots=ROOTS) == "sandbox_fixtures.probes:probe_env"
    with pytest.raises(sandbox.SandboxError):
        sandbox.spec(entry(probes.probe_env), extra_roots=(FIXTURES,))


def test_run_py_calls_no_parser_directly():
    # Every tool parse in the run loop goes through sandbox.parse, so no parser runs in Knight's process where a
    # backend exists. osint.py and its osint_parse.py readers stay in process until the second pull request of 3.10.
    source = Path(parsers.__file__).with_name("run.py")
    tree = ast.parse(source.read_text(encoding="utf-8"), str(source))
    parser_names = {"parse", "run_parser", *parse.PARSERS}
    direct, through = [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in ("knight.parsers", "knight.parse"):
            direct += [f"line {node.lineno}: from {node.module} import {a.name}" for a in node.names if a.name in parser_names]
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute) or not isinstance(node.func.value, ast.Name):
            continue
        owner, name = node.func.value.id, node.func.attr
        if owner in ("parsers", "parse") and name in parser_names:
            direct.append(f"line {node.lineno}: {owner}.{name}(...)")
        if (owner, name) == ("sandbox", "parse"):
            through.append(node.lineno)
    assert direct == []
    assert len(through) == 1


@darwin
def test_the_child_environment_holds_no_knight_variable(confined, monkeypatch):
    monkeypatch.setenv("DOPPLER_PROJECT", "knight-test")
    monkeypatch.setenv("KNIGHT_TEST_MARKER", "1")
    monkeypatch.setenv("HOME", os.environ.get("HOME", "/nonexistent"))
    entry = probe(monkeypatch, "probe_env", {"names": Field("list")})
    # The control: this process has each variable the child must not.
    unconfined = probes.probe_env(b"")[0]["names"]
    assert {"DOPPLER_PROJECT", "KNIGHT_TEST_MARKER", "HOME"} <= set(unconfined) and any(n.startswith("KNIGHT_") and n != "KNIGHT_TEST_MARKER" for n in unconfined)
    names = confined.parse(entry, b"", extra_roots=ROOTS)[0]["names"]
    assert "PATH" in names
    assert [n for n in names if n.startswith(("KNIGHT_", "DOPPLER_")) or n == "HOME"] == []


@darwin
def test_a_parser_that_connects_to_a_loopback_listener_is_denied(confined, monkeypatch):
    entry = probe(monkeypatch, "probe_connect")
    with socket.create_server(("127.0.0.1", 0)) as server:
        target = f"127.0.0.1:{server.getsockname()[1]}".encode()
        assert probes.probe_connect(target) == [{"result": "connected"}]
        server.accept()[0].close()
        with pytest.raises(confined.SandboxViolation):
            confined.parse(entry, target, extra_roots=ROOTS)
        server.setblocking(False)
        with pytest.raises(BlockingIOError):
            server.accept()


@darwin
def test_a_parser_that_binds_a_socket_is_denied(confined, monkeypatch):
    entry = probe(monkeypatch, "probe_bind")
    assert probes.probe_bind(b"127.0.0.1") == [{"result": "bound"}]
    with pytest.raises(confined.SandboxViolation):
        confined.parse(entry, b"127.0.0.1", extra_roots=ROOTS)


@darwin
def test_a_parser_that_connects_to_a_path_socket_is_denied(confined, monkeypatch):
    entry = probe(monkeypatch, "probe_unix")
    # Short, under the system's temporary folder: a path socket's name holds at most 104 bytes on macOS.
    folder = tempfile.mkdtemp()
    try:
        path = os.path.join(folder, "s")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
            server.bind(path)
            server.listen()
            assert probes.probe_unix(path.encode()) == [{"result": "connected"}]
            server.accept()[0].close()
            with pytest.raises(confined.SandboxViolation):
                confined.parse(entry, path.encode(), extra_roots=ROOTS)
            server.setblocking(False)
            with pytest.raises(BlockingIOError):
                server.accept()
    finally:
        shutil.rmtree(folder)


@darwin
def test_a_parser_that_reads_a_file_under_knight_home_is_denied(confined, monkeypatch):
    entry = probe(monkeypatch, "probe_read", {"result": Field("text", 1 << 20)})
    planted = paths.home() / "approvals.db"
    planted.write_text("the home holds this", encoding="utf-8")
    assert probes.probe_read(str(planted).encode()) == [{"result": "the home holds this"}]
    with pytest.raises(confined.SandboxViolation) as refused:
        confined.parse(entry, str(planted).encode(), extra_roots=ROOTS)
    assert "the home holds this" not in str(refused.value)
    # A file the profile lets the child read comes back whole, so the denial above is the home's and no other.
    allowed = TESTS / "childenv.py"
    assert confined.parse(entry, str(allowed).encode(), extra_roots=ROOTS) == probes.probe_read(str(allowed).encode())


@darwin
def test_a_parser_that_writes_a_file_is_denied_and_nothing_appears(confined, monkeypatch, tmp_path):
    entry = probe(monkeypatch, "probe_write")
    assert probes.probe_write(str(tmp_path / "control.txt").encode()) == [{"result": "written"}]
    assert (tmp_path / "control.txt").read_text(encoding="utf-8") == "written"
    out = tmp_path / "out"
    out.mkdir()
    with pytest.raises(confined.SandboxViolation):
        confined.parse(entry, str(out / "written.txt").encode(), extra_roots=ROOTS)
    assert list(out.iterdir()) == []


@darwin
def test_a_parser_that_starts_a_process_is_denied(confined, monkeypatch):
    entry = probe(monkeypatch, "probe_exec")
    # The control runs in a Python of its own, since the probe replaces the process that calls it.
    env = childenv.child_env(paths.home())
    env["PYTHONPATH"] += os.pathsep + str(TESTS)
    unconfined = subprocess.run([sys.executable, "-c", "from sandbox_fixtures import probes; probes.probe_exec(b'/bin/echo')"],
                                env=env, capture_output=True, timeout=60, check=False)
    assert unconfined.stdout == b"escaped\n"
    with pytest.raises(confined.SandboxViolation):
        confined.parse(entry, b"/bin/echo", extra_roots=ROOTS)


@darwin
def test_the_kernel_agrees_the_child_is_sandboxed(confined, monkeypatch):
    from knight import confine

    entry = probe(monkeypatch, "probe_read")
    planted = Path(os.path.realpath(paths.home() / "approvals.db"))
    planted.write_text("the home holds this", encoding="utf-8")
    allowed = os.path.realpath(os.__file__)
    # The control: this process is not sandboxed, and the kernel lets it read the planted file.
    assert not confine._sandboxed(os.getpid())
    assert not confine._sandbox_denies(os.getpid(), "file-read-data", str(planted))
    session = confined.Session.open(entry, extra_roots=ROOTS)
    try:
        deadline = time.monotonic() + 10
        while not confine._sandboxed(session.pid) and time.monotonic() < deadline:
            time.sleep(0.01)
        assert confine._sandboxed(session.pid)
        assert confine._sandbox_denies(session.pid, "file-read-data", str(planted))
        assert not confine._sandbox_denies(session.pid, "file-read-data", allowed)
        session.feed(str(planted).encode())
        with pytest.raises(confined.SandboxViolation):
            session.finish()
    finally:
        session.close()


@darwin
def test_a_child_that_answers_past_the_cap_is_killed_with_its_group(confined, monkeypatch):
    entry = probe(monkeypatch, "probe_big")
    count = b"50000"
    # The control: unconfined, the probe's answer is past the cap and within the record cap.
    answer = probes.probe_big(count)
    assert len(json.dumps(answer)) > parsers.MAX_WIRE and len(answer) <= parsers.MAX_RECORDS
    session = confined.Session.open(entry, extra_roots=ROOTS)
    pid = session.pid
    session.feed(count)
    with pytest.raises(confined.SandboxError, match="cap") as refused:
        session.finish()
    assert not isinstance(refused.value, parse.ParseError)
    assert _gone(pid)


@darwin
def test_a_child_that_never_answers_is_killed_at_the_deadline(confined, monkeypatch):
    entry = probe(monkeypatch, "probe_sleep")
    assert probes.probe_sleep(b"0") == []
    assert confined.parse(entry, b"0", extra_roots=ROOTS) == []
    monkeypatch.setattr(confined, "DEADLINE", 3.0)
    start = time.monotonic()
    session = confined.Session.open(entry, extra_roots=ROOTS)
    pid = session.pid
    session.feed(b"600")
    with pytest.raises(confined.SandboxError, match="deadline"):
        session.finish()
    assert time.monotonic() - start < 3.0 + 10
    assert _gone(pid)


@darwin
def test_a_child_that_returns_an_undeclared_field_is_refused_by_the_parent(confined, monkeypatch):
    entry = probe(monkeypatch, "probe_lie")
    lie = [{"result": "fine", "extra": "undeclared"}]
    assert probes.probe_lie(b"") == lie
    checked = []
    check = parsers.check_records

    def witness(name, records):
        checked.append((name, records))
        check(name, records)

    monkeypatch.setattr(parsers, "check_records", witness)
    with pytest.raises(parsers.FieldError, match="has a field no declaration names: 'extra'"):
        confined.parse(entry, b"", extra_roots=ROOTS)
    # The child handed the lie over, and the parent's own check refused it.
    assert checked == [("probe_lie", lie)]


def _samples():
    """Each parser's recorded tool output in tests/fixtures, and one input each parser refuses."""
    globs = {"nmap_xml_v1": "nmap/*.xml", "naabu_json_v1": "naabu/*.jsonl", "scrapling_crawl_v1": "scrapling/*.jsonl",
             "zap_json_v1": "zap/*.json", "replay_v1": "replay/*.jsonl"}
    samples = {name: [p.read_bytes() for p in sorted(FIXTURES.glob(pattern))] + [b"\xff\xfe not this"] for name, pattern in globs.items()}
    assert set(samples) == set(parse.PARSERS) and all(len(s) > 1 for s in samples.values())
    return samples


@darwin
def test_the_five_parsers_confined_return_what_they_return_in_process(confined):
    for name, inputs in _samples().items():
        entry = parsers.get(name)
        for data in inputs:
            try:
                expected = parsers.parse(name, data)
            except parsers.FieldError:
                raise
            except parse.ParseError as exc:
                with pytest.raises(parse.ParseError) as refused:
                    confined.parse(entry, data)
                assert type(refused.value) is parse.ParseError and str(refused.value) == str(exc)
            else:
                assert confined.parse(entry, data) == expected, name


@darwin
def test_a_selftest_answered_under_the_stand_in_does_not_skip_the_enforcement_tests(request):
    from knight import sandbox

    # Under the in-process stand-in the self-test finds no backend, and the answer is cached for the process.
    assert sandbox.selftest() == ["no parser sandbox is written for darwin"]
    # A test of the sandbox that comes after it on the same worker still meets the real self-test, and passes it.
    request.getfixturevalue("real_sandbox")
    confined = request.getfixturevalue("confined")
    assert confined.selftest() == [] and confined.available()


@darwin
def test_the_selftest_fails_closed_when_the_profile_cannot_be_applied(sandbox, monkeypatch, tmp_path):
    naabu = (FIXTURES / "naabu" / "connect-scan.jsonl").read_bytes()
    sandbox._selftest.cache_clear()
    try:
        # The real profile holds on this Mac: a problem here fails this test, it never skips it.
        assert sandbox.selftest() == []
        assert sandbox.backend() == "seatbelt" and sandbox.available()
        assert sandbox.parse(parsers.get("naabu_json_v1"), naabu) == parsers.parse("naabu_json_v1", naabu)
        # A sandbox-exec that cannot apply the profile, as inside another sandbox.
        refuses = tmp_path / "refuses"
        refuses.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        # One that runs the program and silently drops the profile.
        ignores = tmp_path / "ignores"
        ignores.write_text('#!/bin/sh\nwhile [ "$1" != "-p" ]; do shift; done\nshift 2\nexec "$@"\n', encoding="utf-8")
        for fake in (refuses, ignores):
            fake.chmod(0o755)
            monkeypatch.setattr(sandbox, "SANDBOX_EXEC", str(fake))
            sandbox._selftest.cache_clear()
            problems = sandbox.selftest()
            assert problems and all(isinstance(p, str) and p for p in problems), fake.name
            assert not sandbox.available()
            assert sandbox.backend() == "seatbelt"
            with pytest.raises(sandbox.SandboxError, match="self-test"):
                sandbox.parse(parsers.get("naabu_json_v1"), naabu)
            with pytest.raises(sandbox.SandboxError, match="self-test"):
                sandbox.Session.open(parsers.get("naabu_json_v1"))
            if fake is ignores:
                # Every probe the profile should have stopped is named.
                text = " ".join(problems)
                for probe_name in ("loopback connect", "path socket", "bind", "hidden file", "write", "/bin/echo"):
                    assert probe_name in text, (probe_name, problems)
    finally:
        monkeypatch.undo()
        sandbox._selftest.cache_clear()
