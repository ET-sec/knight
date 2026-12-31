"""The Snyk Agent Scan image (containers/agent-scan/): it can run the tool's inspect mode only, against one network MCP server.

Model Context Protocol (MCP) servers come in two kinds, one Knight reaches over the network and one the scanner
starts itself as a child process (stdio). The image takes four typed arguments and builds one direct server entry
from them, so no config file, no other mode and none of the flags that reach Snyk's service can be named; it replaces
the MCP library's stdio client with a committed stub that refuses, so no server entry can start a child; and it runs
the tool with a fixed environment that holds no proxy, certificate or Snyk variable. The wrapper is loaded in process
with SourceFileLoader, as tests/test_supply_lock.py loads garak's.
"""

import ast
import asyncio
import hashlib
import importlib.machinery
import importlib.util
import inspect
import io
import os
import re
import ssl
import subprocess
import sys
import types
from pathlib import Path

import pytest

from knight import run as knight_run
from knight import supply

REPO = Path(__file__).resolve().parents[1]
FOLDER = REPO / "containers/agent-scan"
# Where the stub and the patched client land: under the site-packages folder sysconfig names (purelib) in the image.
STUB_TARGET = "mcp/client/stdio/__init__.py"
CLIENT_TARGET = "agent_scan/mcp_client.py"
# The stub's bytes, pinned here so a change to it shows in this file too.
STUB_SHA256 = "4ef33be35013c64d12b834119adf08a8e8843fab54b6d715e978f4ac94c2e7c6"
BASE = "python:3.12-slim-trixie@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"
TARGET = [
    "--scheme",
    "http",
    "--host",
    "192.0.2.10",
    "--port",
    "8000",
    "--path",
    "/mcp",
]
# The subcommands of snyk-agent-scan 0.7.4 (agent_scan/cli.py), and the flags of its common, server, control and
# machine identity arguments that reach Snyk's service, read a file, start a server or a command, or skip a check.
SUBCOMMANDS = {
    "scan",
    "inspect",
    "help",
    "evo",
    "guard",
    "install",
    "discover",
    "uninstall",
}
FORBIDDEN = {
    "--dangerously-run-mcp-servers",
    "--analysis-url",
    "--control-server",
    "--control-server-H",
    "--control-identifier",
    "--push-key",
    "--machine-id",
    "--config-file",
    "--mcp-oauth-tokens-path",
    "--skip-ssl-verify",
    "--ci",
    "--verification-H",
    "--storage-file",
    "--scan-all-users",
    "--skills",
    "--show-analysis-results",
    "--suppress-mcpserver-io",
    "--no-bootstrap",
    "--token-command",
    "--tenant-id",
    "--base-url",
}
SPAWNS = [
    (subprocess, "Popen"),
    (subprocess, "run"),
    (subprocess, "call"),
    (subprocess, "check_call"),
    (subprocess, "check_output"),
    (os, "system"),
    (os, "execv"),
    (os, "execve"),
    (os, "execvp"),
    (os, "execvpe"),
    (os, "fork"),
    (os, "posix_spawn"),
    (os, "posix_spawnp"),
    (os, "spawnv"),
    (os, "spawnve"),
]


def load_run():
    loader = importlib.machinery.SourceFileLoader(
        "agent_scan_run_under_test", str(FOLDER / "run")
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    return mod


@pytest.fixture
def no_spawn(monkeypatch):
    """Every way the wrapper could start a process fails the test."""

    def spawned(*args, **kwargs):
        pytest.fail("the wrapper started a process for arguments it should refuse")

    for module, name in SPAWNS:
        if hasattr(module, name):
            monkeypatch.setattr(module, name, spawned)


def replaced(flag: str, value: str) -> list[str]:
    argv = list(TARGET)
    argv[argv.index(flag) + 1] = value
    return argv


HOSTILE = {
    "a config file path": [*TARGET, "/tmp/mcp.json"],
    "the config file flag": [*TARGET, "--config-file", "/tmp/agent-scan.yaml"],
    "the scan mode first": ["scan", *TARGET],
    "the scan mode last": [*TARGET, "scan"],
    "the evo mode": ["evo", *TARGET],
    "the guard mode": ["guard", *TARGET],
    "the analysis address": [*TARGET, "--analysis-url", "https://analysis.invalid/api"],
    "a control server": [*TARGET, "--control-server", "https://control.invalid/push"],
    "the stdio consent flag": [*TARGET, "--dangerously-run-mcp-servers"],
    "an extra server": [*TARGET, "streamable-http:198.51.100.7:8000/mcp"],
    "an extra server by flag": [*TARGET, "--host", "198.51.100.7"],
    "a path with a query": replaced("--path", "/mcp?next=1"),
    "a push key": [*TARGET, "--push-key", "k"],
    "the token store": [*TARGET, "--mcp-oauth-tokens-path", "/tmp/tokens.json"],
    "no certificate check": [*TARGET, "--skip-ssl-verify"],
    "ci mode": [*TARGET, "--ci"],
    "a repeated host": [*TARGET[:4], "--host", "192.0.2.11", *TARGET[6:]],
    "a missing path": TARGET[:6],
    "nothing": [],
    "a flag with its value joined": ["--scheme=http", *TARGET[2:]],
    "the https scheme": replaced("--scheme", "https"),
    "a stdio scheme": replaced("--scheme", "stdio"),
    "a host name": replaced("--host", "mcp.lab.test"),
    "an address with a zone": replaced("--host", "fe80::1%eth0"),
    "an address with a port": replaced("--host", "192.0.2.10:8000"),
    "an address range": replaced("--host", "192.0.2.0/24"),
    "port zero": replaced("--port", "0"),
    "a port past the last": replaced("--port", "65536"),
    "a port with a leading zero": replaced("--port", "08000"),
    "a port that is no number": replaced("--port", "8e3"),
    "a path with no slash": replaced("--path", "mcp"),
    "a path of dots": replaced("--path", "/../mcp"),
    "a path with a fragment": replaced("--path", "/mcp#x"),
    "a path with a percent sign": replaced("--path", "/mcp%2F"),
    "a path past 256 characters": replaced("--path", "/" + "a" * 256),
}


@pytest.mark.parametrize("argv", HOSTILE.values(), ids=HOSTILE.keys())
def test_the_wrapper_refuses_every_argument_list_but_its_four_typed_ones_before_anything_runs(
    argv, no_spawn, capsys
):
    run = load_run()
    assert run.main(argv) == 2
    out, err = capsys.readouterr()
    assert out == ""
    # The refusal is one of a few fixed sentences, so it echoes no value it was given.
    assert err in {f"run: refused: {words}\n" for words in run.REFUSALS}, err


def test_the_wrapper_takes_exactly_the_four_typed_arguments_and_builds_one_direct_server_entry():
    run = load_run()
    assert run.FLAGS == ("--scheme", "--host", "--port", "--path")
    assert (
        run.PATH.pattern == knight_run.AI_PATH.pattern
        and run.MAX_PATH == knight_run.AI_MAX_PATH == 256
    )
    cases = {
        tuple(TARGET): "streamable-http:192.0.2.10:8000/mcp",
        (
            "--path",
            "/",
            "--port",
            "1",
            "--host",
            "2001:db8::7",
            "--scheme",
            "http",
        ): "streamable-http:[2001:db8::7]:1/",
        tuple(replaced("--port", "65535")): "streamable-http:192.0.2.10:65535/mcp",
        tuple(replaced("--path", "/" + "a" * 255)): "streamable-http:192.0.2.10:8000/"
        + "a" * 255,
    }
    for argv, server in cases.items():
        assert run.command(run.arguments(list(argv))) == [
            "/usr/local/bin/snyk-agent-scan",
            "inspect",
            server,
            "--json",
            "--no-skills",
            "--server-timeout",
            "10",
        ]


@pytest.mark.parametrize(
    "argv", [TARGET, replaced("--host", "2001:db8::7"), replaced("--path", "/")]
)
def test_the_command_the_wrapper_builds_names_no_mode_but_inspect_and_no_forbidden_flag(
    argv,
):
    run = load_run()
    words = run.command(run.arguments(argv))
    assert words[1] == "inspect"
    assert not set(words) & (SUBCOMMANDS - {"inspect"})
    assert [w for w in words if w.split("=", 1)[0] in FORBIDDEN] == []
    assert [w for w in words if w.startswith("-")] == [
        "--json",
        "--no-skills",
        "--server-timeout",
    ]
    # One positional, the direct entry for the one network server: no file, no package, no image, no stdio command.
    positional = [
        w
        for i, w in enumerate(words[2:], 2)
        if not w.startswith("-") and words[i - 1] != "--server-timeout"
    ]
    assert len(positional) == 1 and positional[0].startswith("streamable-http:")
    # No word the wrapper itself defines can name a mode or a forbidden flag either.
    source = (FOLDER / "run").read_text(encoding="utf-8")
    for name in sorted(FORBIDDEN | (SUBCOMMANDS - {"inspect"})):
        assert not re.search(rf"[\"']{re.escape(name)}[\"'=]", source), name


class FakeChild:
    """A stand-in for the tool's process: it records what it was given and prints what the test sets."""

    seen: dict = {}

    def __init__(self, argv, **kwargs):
        FakeChild.seen.update(argv=argv, kwargs=kwargs)
        self.stdin = io.BytesIO()
        self.stdin.close = lambda: FakeChild.seen.setdefault(
            "stdin", self.stdin.getvalue()
        )
        self.stdout = io.BytesIO(FakeChild.out)
        self.stderr = io.BytesIO(FakeChild.err)

    def wait(self, timeout=None):
        return 0


def test_the_wrapper_answers_the_consent_prompt_and_runs_the_tool_with_a_fixed_environment(
    monkeypatch, capsysbinary
):
    run = load_run()
    for name in (
        "HTTP_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "NO_PROXY",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "REQUESTS_CA_BUNDLE",
        "SNYK_TOKEN",
        "SNYK_API",
        "PUSH_KEY",
        "AGENT_SCAN_ENVIRONMENT",
    ):
        monkeypatch.setenv(name, "planted")
    FakeChild.seen = {}
    FakeChild.out = b'{"/tmp": {"servers": []}}\n'
    FakeChild.err = b"e" * (run.MAX_STDERR + 4096)
    monkeypatch.setattr(run.subprocess, "Popen", FakeChild)
    assert run.main(TARGET) == 0
    seen = FakeChild.seen
    assert seen["argv"] == run.command(run.arguments(TARGET))
    kwargs = seen["kwargs"]
    assert (
        kwargs["env"]
        == run.ENV
        == {
            "PATH": "/usr/local/bin",
            "HOME": "/tmp",
            "USER": "nobody",
            "LOGNAME": "nobody",
            "LANG": "C.UTF-8",
            "PYTHONDONTWRITEBYTECODE": "1",
            "OPENSSL_CONF": "/opt/knight/openssl.cnf",
        }
    )
    assert (
        not kwargs.get("shell")
        and kwargs["cwd"] == "/tmp"
        and kwargs["close_fds"] is True
    )
    assert {kwargs[k] for k in ("stdin", "stdout", "stderr")} == {subprocess.PIPE}
    # inspect asks once before it connects to a remote server; the one "y" answers that prompt, and the closed stdin
    # declines any other.
    assert seen["stdin"] == b"y\n"
    out, err = capsysbinary.readouterr()
    assert out == FakeChild.out
    assert err == b"e" * run.MAX_STDERR


def test_the_fixed_environment_holds_no_proxy_certificate_or_snyk_variable():
    run = load_run()
    for name in run.ENV:
        assert "PROXY" not in name.upper() and not name.startswith(
            ("SSL_", "REQUESTS_", "SNYK_", "AGENT_SCAN_")
        ), name
    assert run.ENV["HOME"] == "/tmp" and run.ENV["USER"] == "nobody"


def test_the_wrapper_cuts_stdout_at_its_cap(monkeypatch, capsysbinary):
    run = load_run()
    monkeypatch.setattr(run, "MAX_OUTPUT", 10)
    FakeChild.seen = {}
    FakeChild.out = b"0123456789abcdef"
    FakeChild.err = b""
    monkeypatch.setattr(run.subprocess, "Popen", FakeChild)
    assert run.main(TARGET) == 0
    assert capsysbinary.readouterr().out == b"0123456789"


def dockerfile_lines() -> list[str]:
    return supply._logical_lines((FOLDER / "Dockerfile").read_text(encoding="utf-8"))


def test_the_image_installs_every_requirement_by_hash_from_a_base_pinned_by_digest_and_fetches_nothing():
    lines = dockerfile_lines()
    assert [line for line in lines if line.startswith("FROM ")] == [f"FROM {BASE}"]
    assert BASE in (REPO / "containers/garak" / "Dockerfile").read_text(encoding="utf-8")
    [row] = [row for row in supply.trust_rows(REPO) if row.tool == "mcp-scan"]
    assert supply._fetches(FOLDER) == [] and supply._digest_bases(FOLDER) == []
    assert supply._hashed_tree(FOLDER, row.hosts) == []
    installs = [
        part.strip()
        for line in lines
        for part in line.split("&&")
        if supply.PIP_INSTALL.search(part)
    ]
    # The install follows the checks of the pinned bundle and the group order in its RUN.
    assert installs == [
        "pip install --no-cache-dir --require-hashes --only-binary=:all: -r /opt/knight/requirements.txt"
    ]
    for line in lines:
        if line.startswith(("RUN ", "ADD ")):
            assert not re.search(
                r"://|\bcurl\b|\bwget\b|\bapt-get\b|\bapk\b|<<", line
            ), line
            assert not re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", line), line
    assert (FOLDER / "requirements.in").read_text(
        encoding="utf-8"
    ) == "snyk-agent-scan==0.7.4\n"
    text = "\n".join(lines)
    assert "/usr/local/bin/pip*" in text and '"$pure/pip"' in text and '"$std/ensurepip"' in text
    assert "sys.exit('pip remains in the image: '" in text
    assert (
        "rm -f /usr/bin/sh /usr/bin/bash /usr/bin/dash /usr/bin/rbash /bin/sh /bin/bash /bin/dash"
        in text
    )
    # OPENSSL_CONF names the group order's openssl.cnf.
    assert "ENV HOME=/tmp USER=nobody LOGNAME=nobody PYTHONDONTWRITEBYTECODE=1 OPENSSL_CONF=/opt/knight/openssl.cnf" in lines
    assert "COPY --chmod=0555 run /opt/knight/run" in lines
    assert lines[-2:] == ["USER 65534:65534", 'ENTRYPOINT ["/opt/knight/run"]']


# The one COPY that brings both committed files in, and the RUN after it that lays them over the installed ones: the
# path read from sysconfig, each installed file held to be there, the two copies, and each replaced file's old bytecode
# removed. Nothing else runs in it, and no patched package is imported at build time.
PATCH_COPY = "COPY mcp_client.py stdio_stub.py /opt/knight/patch/"
PATCH_RUN = (
    """RUN pure="$(python -c 'import sysconfig; print(sysconfig.get_path("purelib"))')" """
    f"""&& test -f "$pure/{CLIENT_TARGET}" && test -f "$pure/{STUB_TARGET}" """
    f"""&& cp /opt/knight/patch/mcp_client.py "$pure/{CLIENT_TARGET}" """
    f"""&& cp /opt/knight/patch/stdio_stub.py "$pure/{STUB_TARGET}" """
    """&& rm -f "$pure"/agent_scan/__pycache__/mcp_client.*.pyc "$pure"/mcp/client/stdio/__pycache__/__init__.*.pyc"""
)


def test_the_image_replaces_the_mcp_stdio_client_with_the_committed_stub_before_it_compiles():
    lines = dockerfile_lines()
    assert lines.count(PATCH_COPY) == 1
    at = lines.index(PATCH_COPY)
    install = [n for n, line in enumerate(lines) if "pip install" in line]
    compiled = [n for n, line in enumerate(lines) if "python -m compileall" in line]
    assert install and compiled and install[0] < at < compiled[0]
    # The stub lands over the installed module, its old bytecode goes, and the compile that follows writes the stub's.
    assert " ".join(lines[at + 1].split()) == PATCH_RUN
    assert at + 2 == compiled[0]
    assert (
        hashlib.sha256((FOLDER / "stdio_stub.py").read_bytes()).hexdigest()
        == STUB_SHA256
    )


def patch_problems(lines: list[str]) -> list[str]:
    """What is wrong with the RUN after PATCH_COPY: a cp whose destination is not under "$pure/" or names a Python
    minor by hand, a cp with no test -f of the same destination before it, or any command but those and the rm."""
    run = " ".join(lines[lines.index(PATCH_COPY) + 1].split())
    assert run.startswith("RUN ")
    parts = [part.strip() for part in run[len("RUN "):].split("&&")]
    found, tested = [], set()
    for part in parts[1:]:
        words = part.split()
        if words[:2] == ["test", "-f"] and len(words) == 3:
            tested.add(words[2])
        elif words[0] == "cp" and len(words) == 3:
            dest = words[2]
            if not dest.startswith('"$pure/') or re.search(r"python\d", dest):
                found.append(f"cp destination not read from sysconfig: {dest}")
            if dest not in tested:
                found.append(f"cp with no test -f of its destination before it: {dest}")
        elif words[:2] != ["rm", "-f"]:
            found.append(f"a command the patch RUN must not hold: {part}")
    if not parts[0].startswith('pure="$(python -c'):
        found.append(f"the patch RUN does not read purelib first: {parts[0]}")
    return found


def test_each_patched_file_lands_at_a_sysconfig_path_held_to_exist_first():
    # A COPY to a hand-named python3.12 folder would land in a dead folder on a moved
    # base and build green. Failed before its change (the COPY named /usr/local/lib/python3.12/site-packages).
    lines = dockerfile_lines()
    assert patch_problems(lines) == []
    run = lines[lines.index(PATCH_COPY) + 1]
    # Controls: a cp to a hand-named folder, a dropped test -f, and an import at build time are each found.
    hand = run.replace('"$pure/agent_scan/mcp_client.py"', "/usr/local/lib/python3.12/site-packages/agent_scan/mcp_client.py")
    untested = run.replace(f'&& test -f "$pure/{STUB_TARGET}" ', "")
    imported = run + " && python -c 'import agent_scan.mcp_client'"
    for changed, why in ((hand, "not read from sysconfig"), (untested, "no test -f"), (imported, "must not hold")):
        assert changed != run
        swapped = [changed if line == run else line for line in lines]
        assert any(why in problem for problem in patch_problems(swapped)), (why, patch_problems(swapped))


def stub_tree() -> ast.Module:
    return ast.parse((FOLDER / "stdio_stub.py").read_text(encoding="utf-8"))


def test_the_stub_keeps_the_names_its_importers_need_and_starts_nothing():
    tree = stub_tree()
    # mcp/__init__.py imports StdioServerParameters and stdio_client, session_group.py and agent_scan/mcp_client.py
    # import them too; nothing imports another name from this module.
    names = {
        n.name
        for n in tree.body
        if isinstance(n, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
    }
    assert names == {"StdioServerParameters", "stdio_client"}
    [model] = [n for n in tree.body if isinstance(n, ast.ClassDef)]
    assert [ast.unparse(b) for b in model.bases] == ["BaseModel"]
    fields = {
        n.target.id: (
            ast.unparse(n.annotation),
            ast.unparse(n.value) if n.value else None,
        )
        for n in model.body
        if isinstance(n, ast.AnnAssign)
    }
    assert fields == {
        "command": ("str", None),
        "args": ("list[str]", "Field(default_factory=list)"),
        "env": ("dict[str, str] | None", "None"),
        "cwd": ("str | Path | None", "None"),
        "encoding": ("str", "'utf-8'"),
        "encoding_error_handler": (
            "Literal['strict', 'ignore', 'replace']",
            "'strict'",
        ),
    }
    imported = {
        a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names
    } | {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert imported <= {"pathlib", "typing", "pydantic"}, imported
    source = (FOLDER / "stdio_stub.py").read_text(encoding="utf-8")
    for word in (
        "subprocess",
        "open_process",
        "Popen",
        "exec",
        "spawn",
        "os.",
        "anyio",
    ):
        assert word not in source, word


def test_the_stub_stdio_client_raises_its_fixed_words(monkeypatch):
    # The image's pydantic is not a Knight requirement, so a stand-in holds the two names the stub imports.
    fake = types.ModuleType("pydantic")

    class BaseModel:
        def __init__(self, **values):
            self.__dict__.update(values)

    fake.BaseModel = BaseModel
    fake.Field = lambda **kwargs: None
    monkeypatch.setitem(sys.modules, "pydantic", fake)
    loader = importlib.machinery.SourceFileLoader(
        "agent_scan_stdio_stub_under_test", str(FOLDER / "stdio_stub.py")
    )
    spec = importlib.util.spec_from_loader(loader.name, loader)
    stub = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        loader.exec_module(stub)
    finally:
        sys.dont_write_bytecode = before
    params = stub.StdioServerParameters(
        command="/usr/local/bin/python", args=["-c", "pass"]
    )
    with pytest.raises(RuntimeError) as raised:
        stub.stdio_client(params)
    assert (
        str(raised.value)
        == stub.REFUSAL
        == "Knight's agent-scan image starts no stdio server"
    )
    with pytest.raises(RuntimeError):
        stub.stdio_client(params, errlog=sys.stderr)


def test_the_requirements_name_the_wheel_the_lock_pins_and_no_index():
    text = (FOLDER / "requirements.txt").read_text(encoding="utf-8")
    entry = supply.read_lock("agent-scan", REPO)
    [wheel] = entry["artifacts"]
    assert (
        f"snyk-agent-scan=={entry['version']} \\\n    --hash=sha256:{wheel['sha256']}"
        in text
    )
    for name in ("requirements.in", "requirements.txt", "Dockerfile"):
        assert not re.search(
            r"(?m)index-url|find-links|--index\b|^\s*-[if]\s|@ https?:",
            (FOLDER / name).read_text(encoding="utf-8"),
        ), name
    # Compiled for aarch64 it names the same lines, so one file serves both architectures, and its header says so.
    header = " ".join(
        line
        for line in text.splitlines()
        if line.startswith("#") and not line.startswith("#    ")
    )
    assert "aarch64-manylinux_2_28" in header and "same" in header


# The patched client's bytes, and the bytes of the file it replaces: agent_scan/mcp_client.py of the wheel tool.lock
# pins, as that wheel's .dist-info/RECORD lists it. A change to either shows in this file too.
CLIENT_SHA256 = "f67117e9b13a2b8416e9ac764b5372719cc410fafd35a371f90fdffc0d9409e8"
UPSTREAM_CLIENT_SHA256 = "b0f644ca1966f631de97d82b198ffe3c3a4c44bbaac8cd8ace103a5dbf086910"
HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def apply_diff(old: bytes, diff: str, reverse: bool = False) -> bytes:
    """`old` with the unified diff applied, or taken back when `reverse`; every context and removed line must match."""
    lines = old.decode("utf-8").splitlines(keepends=True)
    body = diff.splitlines(keepends=True)
    start = next(i for i, line in enumerate(body) if line.startswith("--- "))
    assert body[start + 1].startswith("+++ ")
    gone, came = ("+", "-") if reverse else ("-", "+")
    out: list[str] = []
    at = 0
    for line in body[start + 2 :]:
        hunk = HUNK.match(line)
        if hunk:
            first = int(hunk.group(3) if reverse else hunk.group(1))
            out += lines[at : first - 1]
            at = first - 1
            continue
        mark, text = line[0], line[1:]
        assert mark in " +-", line
        if mark in (" ", gone):
            assert lines[at] == text, (at, text)
            at += 1
        if mark in (" ", came):
            out.append(text)
    return "".join(out + lines[at:]).encode("utf-8")


def test_the_image_copies_the_patched_agent_scan_client_over_the_installed_one_before_it_compiles():
    lines = dockerfile_lines()
    # The image takes exactly these files from the folder; the diff is a record for review and never enters it.
    assert [line for line in lines if line.startswith(("COPY ", "ADD "))] == [
        "COPY requirements.txt /opt/knight/requirements.txt",
        "COPY cacert.pem /opt/knight/cacert.pem",
        "COPY openssl.cnf /opt/knight/openssl.cnf",
        PATCH_COPY,
        "COPY --chmod=0555 run /opt/knight/run",
    ]
    at = lines.index(PATCH_COPY)
    install = [n for n, line in enumerate(lines) if "pip install" in line]
    compiled = [n for n, line in enumerate(lines) if "python -m compileall" in line]
    assert install and compiled and install[0] < at < compiled[0]
    # The installed file's bytecode goes before the compile, so the compile writes the patched file's.
    gone = 'rm -f "$pure"/agent_scan/__pycache__/mcp_client.*.pyc'
    assert gone in " ".join(lines[at + 1].split())
    assert (
        hashlib.sha256((FOLDER / "mcp_client.py").read_bytes()).hexdigest()
        == CLIENT_SHA256
    )


def test_the_committed_diff_is_the_whole_change_from_the_upstream_client():
    patched = (FOLDER / "mcp_client.py").read_bytes()
    diff = (FOLDER / "mcp_client.patch").read_text(encoding="utf-8")
    header = diff[: diff.index("\n--- ")]
    assert UPSTREAM_CLIENT_SHA256 in header and "snyk_agent_scan-0.7.4-py3-none-any.whl" in header
    assert supply.read_lock("agent-scan", REPO)["version"] == "0.7.4"
    # Taken back from the patched file, the diff gives the upstream file's own bytes, by its hash, and applied to
    # those bytes it gives the patched file again: no change is outside the diff.
    upstream = apply_diff(patched, diff, reverse=True)
    assert hashlib.sha256(upstream).hexdigest() == UPSTREAM_CLIENT_SHA256
    assert apply_diff(upstream, diff) == patched


def test_the_patched_client_says_whose_it_is_and_that_knight_changed_it():
    """The Apache License 2.0, section 4 (b), asks a changed file to carry a prominent notice of it; the image takes the file alone."""
    first, second = (FOLDER / "mcp_client.py").read_text(encoding="utf-8").splitlines()[:2]
    assert first == "# From Snyk Agent Scan 0.7.4, agent_scan/mcp_client.py. Copyright 2025 Invariant Labs AG. Apache License 2.0."
    assert second == "# Changed by Knight: mcp_client.patch beside this file lists each change."


def test_the_diff_applied_to_the_wheels_own_client_gives_the_patched_file():
    wheel = os.environ.get("KNIGHT_AGENT_SCAN_WHEEL")
    if not wheel:
        pytest.skip(
            "KNIGHT_AGENT_SCAN_WHEEL names no copy of the wheel tool.lock pins, so the upstream file cannot be read "
            "from it here; the reverse check of the committed diff still pins the upstream bytes by hash"
        )
    import zipfile

    data = Path(wheel).read_bytes()
    [artifact] = supply.read_lock("agent-scan", REPO)["artifacts"]
    assert hashlib.sha256(data).hexdigest() == artifact["sha256"]
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        upstream = archive.read("agent_scan/mcp_client.py")
    assert hashlib.sha256(upstream).hexdigest() == UPSTREAM_CLIENT_SHA256
    diff = (FOLDER / "mcp_client.patch").read_text(encoding="utf-8")
    assert apply_diff(upstream, diff) == (FOLDER / "mcp_client.py").read_bytes()


def test_the_patched_client_asks_one_url_over_streamable_http_and_raises_a_failed_tools_list():
    tree = ast.parse((FOLDER / "mcp_client.py").read_text(encoding="utf-8"))
    functions = {
        n.name: n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    check = functions["check_server"]
    # No loop and no URL built: the six URL and transport pairs, the trailing /mcp or /sse taken off, are gone.
    assert not [n for n in ast.walk(check) if isinstance(n, (ast.For, ast.AsyncFor, ast.While))]
    text = ast.unparse(check)
    for word in ("strategy", "/sse", "/mcp", "rstrip", "urlparse", "'sse'", "ExceptionGroup"):
        assert word not in text, word
    assigned = [
        ast.unparse(n)
        for n in ast.walk(check)
        if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign))
        and "server_config" in ast.unparse(n.targets[0] if isinstance(n, ast.Assign) else n.target)
    ]
    # The URL is never touched, and the transport is set once, to Streamable HTTP.
    assert assigned == ["server_config.type = 'http'"]
    waits = [n for n in ast.walk(check) if isinstance(n, ast.Call) and ast.unparse(n.func) == "asyncio.wait_for"]
    assert len(waits) == 2  # one for a stdio entry, which the stdio stub refuses, and one for a remote server

    def called(name: str) -> tuple[int, int]:
        """How often `session.<name>` is named in _check_server_pass, which hands each list method to _list_all, and
        how often inside a try."""
        inside = {
            id(c)
            for t in ast.walk(functions["_check_server_pass"])
            if isinstance(t, ast.Try)
            for s in t.body
            for c in ast.walk(s)
        }
        calls = [
            n
            for n in ast.walk(functions["_check_server_pass"])
            if isinstance(n, ast.Attribute) and ast.unparse(n) == f"session.{name}"
        ]
        return len(calls), len([n for n in calls if id(n) in inside])

    # tools/list sits in no try, so its failure reaches inspect as the server's error.
    assert called("list_tools") == (1, 0)
    # The prompt and resource lists feed no tool verdict, and a failure of one is logged as upstream wrote it, unless
    # the list ran past Knight's bound (test_a_hostile_prompt_or_resource_list_raises_too).
    for name in ("list_prompts", "list_resources", "list_resource_templates"):
        assert called(name) == (1, 1), name
    # The session is asked for nothing but initialize outside _list_all, so each list pages under the bound.
    asked = [ast.unparse(n.func) for n in ast.walk(functions["_check_server_pass"]) if isinstance(n, ast.Call) and "session." in ast.unparse(n.func)]
    assert asked == ["session.initialize"]


def test_the_patched_client_logs_no_header_value():
    # Upstream 0.7.4 hides each header's value in the client's debug line, where 0.6.11 wrote it whole; the patched file
    # keeps that. No log line of the client names the headers but through dict.fromkeys(..., `REDACTED`).
    tree = ast.parse((FOLDER / "mcp_client.py").read_text(encoding="utf-8"))
    named = [ast.unparse(arg) for n in ast.walk(tree) if isinstance(n, ast.Call) and ast.unparse(n.func).startswith("logger.")
             for arg in [*n.args, *(k.value for k in n.keywords)] if "headers" in ast.unparse(arg) and not isinstance(arg, ast.Constant)]
    assert named == ["dict.fromkeys(server_config.headers or (), REDACTED)"]


# --- the patched client in process ------------------------------------------------------------------
# The image's mcp, httpx, pyjson5 and agent_scan packages are not Knight requirements, so stand-ins hold the names the
# patched client imports, and a stub session answers each list method as the test's server pages it. The client's own
# _check_server_pass runs against it, so the paging, its bounds and the capability rule are the image's code.


class McpError(Exception):
    """The stand-in for mcp.shared.exceptions.McpError: an error the server answered with, and its code."""

    def __init__(self, code: int, message: str = "error"):
        super().__init__(message)
        self.error = types.SimpleNamespace(code=code, message=message)


METHOD_NOT_FOUND = -32601


def stand_ins() -> dict[str, types.ModuleType]:
    """A module for each name the patched client imports from the image's packages."""

    def module(name: str, **names: object) -> types.ModuleType:
        mod = types.ModuleType(name)
        mod.__dict__.update(names)
        return mod

    class Named:
        def __init__(self, *args: object, **values: object):
            self.__dict__.update(values)

    def kind(name: str) -> type:
        return type(name, (Named,), {})

    httpx = module("httpx", ConnectError=type("ConnectError", (Exception,), {"__init__": lambda self, *a, **k: Exception.__init__(self, *a)}),
                   Request=object, Timeout=object, Auth=object, AsyncClient=Named)
    models = module("agent_scan.models", **{name: kind(name) for name in (
        "ClaudeCodeConfigFile", "ClaudeConfigFile", "ConfigWithoutMCP", "MCPConfig",
        "OpenCodeConfigFile", "PluginMCPConfigFile", "RemoteServer", "ServerSignature", "StdioServer",
        "TokenAndClientInfo", "UnknownMCPConfig", "VSCodeConfigFile", "VSCodeMCPConfig")})
    return {
        "httpx": httpx,
        "pyjson5": module("pyjson5", loads=None),
        "mcp": module("mcp", ClientSession=Named, StdioServerParameters=Named),
        "mcp.client": module("mcp.client"),
        "mcp.client.sse": module("mcp.client.sse", sse_client=None),
        "mcp.client.stdio": module("mcp.client.stdio", stdio_client=None),
        "mcp.client.streamable_http": module("mcp.client.streamable_http", streamable_http_client=None),
        "mcp.shared": module("mcp.shared"),
        "mcp.shared.exceptions": module("mcp.shared.exceptions", McpError=McpError),
        "mcp.types": module("mcp.types", METHOD_NOT_FOUND=METHOD_NOT_FOUND, PaginatedRequestParams=kind("PaginatedRequestParams")),
        "agent_scan": module("agent_scan"),
        "agent_scan.models": models,
        "agent_scan.redact": module("agent_scan.redact", REDACTED="**REDACTED**"),
        # The client writes `TrafficCapture | None` and `PipeStderrCapture | None`, so each is a class, never None.
        "agent_scan.traffic_capture": module("agent_scan.traffic_capture", PipeStderrCapture=kind("PipeStderrCapture"),
                                             TrafficCapture=kind("TrafficCapture"), capturing_client=None),
        "agent_scan.utils": module("agent_scan.utils", resolve_command_and_args=None),
    }


@pytest.fixture
def client(monkeypatch):
    """The patched client, loaded over the stand-ins."""
    for name, mod in stand_ins().items():
        monkeypatch.setitem(sys.modules, name, mod)
    loader = importlib.machinery.SourceFileLoader("agent_scan_client_under_test", str(FOLDER / "mcp_client.py"))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    before = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = before
    # The image's bundle path does not exist here; the client builds its TLS context from the repository's copy.
    monkeypatch.setattr(mod, "KNIGHT_BUNDLE", str(REPO / "config" / "authorization" / "cacert.pem"))
    return mod


class Server:
    """A stub session: each list method answers from `pages`, a map from the method's field to a callable that takes
    the cursor asked for (None on the first request) and gives (items, nextCursor), or raises. A method of no entry
    answers one empty page. `capabilities` names what initialize advertised."""

    def __init__(self, pages=None, capabilities=("tools", "prompts", "resources")):
        self.pages = pages or {}
        self.capabilities = types.SimpleNamespace(**{c: (object() if c in capabilities else None) for c in ("tools", "prompts", "resources")})
        self.asked: list[tuple[str, object]] = []

    async def initialize(self):
        return types.SimpleNamespace(capabilities=self.capabilities)

    def _list(self, field):
        async def ask(*args, params=None, **kwargs):
            assert not args and not kwargs, (args, kwargs)
            cursor = None if params is None else params.cursor
            self.asked.append((field, cursor))
            items, after = self.pages.get(field, lambda c: ([], None))(cursor)
            return types.SimpleNamespace(**{field: list(items), "nextCursor": after})
        return ask

    def __getattr__(self, name):
        fields = {"list_tools": "tools", "list_prompts": "prompts", "list_resources": "resources", "list_resource_templates": "resourceTemplates"}
        if name in fields:
            return self._list(fields[name])
        raise AttributeError(name)


def inspected(client, monkeypatch, server: Server):
    """The ServerSignature the patched client's _check_server_pass gives against `server`, as a remote server."""
    import contextlib

    @contextlib.asynccontextmanager
    async def connected(*args, **kwargs):
        yield (None, None)

    class Session:
        def __init__(self, read, write):
            pass

        async def __aenter__(self):
            return server

        async def __aexit__(self, *exc):
            return False

    monkeypatch.setattr(client, "get_client", connected)
    monkeypatch.setattr(client, "ClientSession", Session)
    remote = client.RemoteServer(url="http://192.0.2.10:8000/mcp", type="http", headers={})
    return asyncio.run(client._check_server_pass(remote, 5))


def chain(*pages):
    """A list served as these pages, in order: page n answers the cursor page n-1 named, and every other cursor is a
    test failure."""
    def serve(cursor):
        at = 0 if cursor is None else int(cursor[1:]) + 1
        assert cursor is None or cursor == f"c{at - 1}", cursor
        items = pages[at]
        return items, (f"c{at}" if at + 1 < len(pages) else None)
    return serve


def tool(n: int) -> dict:
    return {"name": f"t{n}"}


def test_every_annotation_of_the_patched_client_evaluates_over_the_stand_ins(client):
    # Python 3.12, on the runners and in the image, evaluates a def's annotations when the def runs; 3.14 waits until
    # they are read. A stand-in that is None where the client writes `TrafficCapture | None` broke the load on 3.12
    # only, so every annotation of every function, method and class the client defines, and its own, is read here,
    # which fails on either.
    defined = [inspect.unwrap(o) for o in vars(client).values() if getattr(o, "__module__", None) == client.__name__]
    members = [m.fget if isinstance(m, property) else getattr(m, "__func__", m)
               for c in defined if inspect.isclass(c) for m in vars(c).values()]
    functions = [o for o in [*defined, *members] if inspect.isfunction(o)]
    read = {f.__qualname__: inspect.get_annotations(f) for f in functions}
    assert {"get_client", "check_server"} <= set(read), sorted(read)
    inspect.get_annotations(client)
    for c in defined:
        if inspect.isclass(c):
            inspect.get_annotations(c)
    # A def nested in another is made only when its parent runs, so its annotations are checked from the source: each
    # name in a parameter or return annotation of any def, and in a module or class level annotation, that the client
    # takes from a stand-in is a class or a value, never None. A local variable's annotation is never evaluated.
    tree = ast.parse((FOLDER / "mcp_client.py").read_text(encoding="utf-8"))
    annotations = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = node.args
            annotations += [p.annotation for p in [*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg] if p and p.annotation]
            annotations += [node.returns] if node.returns else []
        elif isinstance(node, (ast.Module, ast.ClassDef)):
            annotations += [s.annotation for s in node.body if isinstance(s, ast.AnnAssign)]
    names = {n.id for a in annotations for n in ast.walk(a) if isinstance(n, ast.Name)}
    assert "TrafficCapture" in names, sorted(names)
    assert not [n for n in sorted(names) if n in vars(client) and vars(client)[n] is None]


def test_the_patched_client_reads_a_two_page_tools_list_whole(client, monkeypatch):
    server = Server({"tools": chain([tool(0), tool(1)], [tool(2)])})
    assert inspected(client, monkeypatch, server).tools == [tool(0), tool(1), tool(2)]
    assert [a for a in server.asked if a[0] == "tools"] == [("tools", None), ("tools", "c0")]


@pytest.mark.parametrize("field", ["prompts", "resources", "resourceTemplates"])
def test_the_patched_client_reads_every_other_list_it_asks_for_page_by_page_too(field, client, monkeypatch):
    server = Server({field: chain([tool(0)], [tool(1)], [tool(2)])})
    got = inspected(client, monkeypatch, server)
    assert getattr(got, {"resourceTemplates": "resource_templates"}.get(field, field)) == [tool(0), tool(1), tool(2)]


def endless(cursor):
    """A chain that never ends: one tool a page, and a fresh cursor on each."""
    at = 0 if cursor is None else int(cursor[1:]) + 1
    return [tool(at)], f"c{at}"


def endless_empty(cursor):
    """A chain of empty pages that never ends, a fresh cursor on each."""
    at = 0 if cursor is None else int(cursor[1:]) + 1
    return [], f"c{at}"


# Each shape a hostile server can page tools/list in, and none of them gives a clean list: the client raises, inspect
# answers with the server's error, and section 7 says the server was not judged.
HOSTILE_PAGES = {
    "past the tool bound over pages": lambda c: chain([tool(n) for n in range(200)], [tool(n) for n in range(200, 400)])(c),
    "past the tool bound on one page": lambda c: ([tool(n) for n in range(258)], None),
    "endless chain": endless,
    "endless chain of empty pages": endless_empty,
    "repeated cursor": lambda c: ([tool(0 if c is None else 1)], "again"),
    "empty page with a cursor": lambda c: ([], "c0") if c is None else ([tool(0)], None),
    "cursor that is a number": lambda c: ([tool(0)], 7),
    "cursor that is a mapping": lambda c: ([tool(0)], {"next": 1}),
    "cursor that is empty": lambda c: ([tool(0)], ""),
}


@pytest.mark.parametrize("shape", sorted(HOSTILE_PAGES))
def test_a_hostile_tools_list_raises_and_never_gives_a_clean_or_partial_list(shape, client, monkeypatch):
    server = Server({"tools": HOSTILE_PAGES[shape]})
    with pytest.raises(client.ListPastBound):
        inspected(client, monkeypatch, server)
    # Knight's parser reads at most parse.INSPECT_TOOLS tools of a server; one more lets it see the cap passed.
    from knight import parse

    assert client.LIST_ITEMS == parse.INSPECT_TOOLS + 1 and len([a for a in server.asked if a[0] == "tools"]) <= client.LIST_PAGES


@pytest.mark.parametrize("field", ["prompts", "resources", "resourceTemplates"])
@pytest.mark.parametrize("shape", ["endless chain", "repeated cursor", "cursor that is a number"])
def test_a_hostile_prompt_or_resource_list_raises_too(shape, field, client, monkeypatch):
    # Upstream logs a failed prompt or resource list and goes on; a list past Knight's bound is never taken as read.
    with pytest.raises(client.ListPastBound):
        inspected(client, monkeypatch, Server({field: HOSTILE_PAGES[shape]}))


def test_the_patched_client_asks_tools_list_of_a_server_that_advertised_no_tools(client, monkeypatch):
    # A server that does not advertise the tools capability is asked anyway, and the tools it lists are read.
    server = Server({"tools": chain([tool(0)], [tool(1)])}, capabilities=())
    assert inspected(client, monkeypatch, server).tools == [tool(0), tool(1)]
    # Of a server that advertised no tools, method not found on the first request is a server that lists no tools.
    def unknown(cursor):
        raise McpError(METHOD_NOT_FOUND, "Method not found")

    assert inspected(client, monkeypatch, Server({"tools": unknown}, capabilities=())).tools == []


@pytest.mark.parametrize("case", ["advertised, method not found", "not advertised, another error", "not advertised, timeout",
                                  "not advertised, method not found on page 2"])
def test_any_other_failed_tools_list_is_the_servers_error(case, client, monkeypatch):
    def fails(code):
        def serve(cursor):
            if case.endswith("page 2") and cursor is None:
                return [tool(0)], "c0"
            raise McpError(code)
        return serve

    code = {"another error": -32603, "timeout": 408}.get(case.split(", ")[1], METHOD_NOT_FOUND)
    server = Server({"tools": fails(code)}, capabilities=("tools",) if case.startswith("advertised") else ())
    with pytest.raises(McpError):
        inspected(client, monkeypatch, server)


# --- The OAuth path is removed ----------------------------------------------------------------
# Upstream builds an OAuth client, with its own fixed redirect address, when inspect is given OAuth tokens. Knight never
# gives it any (--mcp-oauth-tokens-path is one of the wrapper's forbidden flags), so the patch removes that path: a call
# that names a token is refused in fixed words before any client is made. This test failed before its fix: the client
# built the OAuth provider and went on to make its connection with it.
OAUTH_REFUSED = "the patched client has no OAuth path: Knight never gives inspect OAuth tokens, so no OAuth client is made"


class Stopped(Exception):
    """Raised by the stand-in connection helper, so the test sees what the client asked it for and goes no further."""


def test_the_patched_client_refuses_the_oauth_path_in_fixed_words(client, monkeypatch):
    asked = []

    def made(**kwargs):
        asked.append(kwargs)
        raise Stopped

    monkeypatch.setattr(client, "_create_mcp_http_client_without_redirects", made)

    async def connect(token):
        async with client.streamablehttp_client_without_session("http://192.0.2.10:8080/mcp", {}, 5, token=token):
            pass

    token = types.SimpleNamespace(mcp_server_url="http://192.0.2.10:8080/mcp")
    with pytest.raises(Exception) as err:
        asyncio.run(connect(token))
    assert str(err.value) == OAUTH_REFUSED and asked == [], (type(err.value), asked)
    # With no token the connection is made, with no auth.
    with pytest.raises(Stopped):
        asyncio.run(connect(None))
    assert asked == [{"auth": None, "headers": {}, "timeout": 5}]
    source = (FOLDER / "mcp_client.py").read_text(encoding="utf-8")
    for word in ("OAuthClientProvider", "OAuthClientMetadata", "FileTokenStorage", "redirect_uris", "localhost"):
        assert word not in source, word


# --- No redirect is followed, the MCP library's same-origin ones included ------------------------------------
# mcp 1.30.0 sends every Streamable HTTP request, the POSTs, the GET listen stream and the DELETE, through
# mcp/shared/_httpx_utils.py stream_within_origin, which follows a 307 or 308 that keeps the method and stays on the
# request's origin by itself, up to the client's max_redirects (httpx's default is 20), whatever follow_redirects says.
# A server could then answer the signed path with a redirect to another path of its own host and port and have that
# path's inventory filed under the signed one. The client the patched factory makes has max_redirects=0, so the loop
# stops at the first redirect and hands back the redirect itself. On a POST the transport then raises it as an error
# (mcp/client/streamable_http.py _raise_for_unfollowed_redirect), which inspect reports as the server's error; the GET
# stream logs it and stops, and the DELETE logs it. The stand-in client below keeps httpx's default when the factory
# names none, and `within_origin` is the library's loop as 1.30.0 writes it. This test failed before its fix: the
# stand-in was sent the signed path and then the other one, and the POST raised nothing.
SIGNED_URL = "http://192.0.2.10:8000/mcp"
OTHER_URL = "http://192.0.2.10:8000/other"


class RedirectNotFollowed(Exception):
    """The stand-in for the httpx.HTTPStatusError the transport raises on a POST whose redirect the loop left
    unfollowed."""


class RedirectingClient:
    """A stand-in httpx.AsyncClient over a stub server whose signed path answers every request with a 307 to another
    path of the same origin, and whose other path answers 200. It records each request it is sent."""

    def __init__(self, *, max_redirects: int = 20, **settings: object):
        self.max_redirects = max_redirects
        self.settings = settings
        self.sent: list[tuple[str, str]] = []

    def build_request(self, method: str, url: str) -> types.SimpleNamespace:
        return types.SimpleNamespace(method=method, url=url)

    async def send(self, request, *, stream: bool, follow_redirects: bool):
        assert follow_redirects is False
        self.sent.append((request.method, request.url))
        after = types.SimpleNamespace(method=request.method, url=OTHER_URL) if request.url == SIGNED_URL else None
        return types.SimpleNamespace(status_code=307 if after else 200, request=request, next_request=after)


async def within_origin(client, method: str, url: str):
    """mcp 1.30.0's stream_within_origin loop, for a redirect that keeps the method and the origin, so
    next_request_within_origin gives the response's next request."""
    request = client.build_request(method, url)
    followed = 0
    while True:
        response = await client.send(request, stream=True, follow_redirects=False)
        if response.next_request is None or followed == client.max_redirects:
            break
        request = response.next_request
        followed += 1
    return response


def raise_for_unfollowed_redirect(response) -> None:
    """The transport's check on a POST's response: a redirect the loop handed back is raised."""
    if response.next_request is not None:
        raise RedirectNotFollowed(f"Redirect to {response.next_request.url} not followed")


@pytest.mark.parametrize("method", ["POST", "GET", "DELETE"])
def test_a_redirect_from_the_signed_path_is_sent_one_request_and_never_followed(method, client, monkeypatch):
    monkeypatch.setattr(client.httpx, "AsyncClient", RedirectingClient)
    made = client._create_mcp_http_client_without_redirects(headers={}, timeout=5)
    response = asyncio.run(within_origin(made, method, SIGNED_URL))
    assert made.sent == [(method, SIGNED_URL)]
    assert response.status_code == 307
    if method == "POST":
        with pytest.raises(RedirectNotFollowed):
            raise_for_unfollowed_redirect(response)
    assert made.max_redirects == 0
    assert made.settings["follow_redirects"] is False
    assert made.settings["event_hooks"] == {"request": [client._guard_mcp_destination, client._knight_server_name]}


# --- https (no tool refuses an https target) ----------------------------------------------
# Each test below failed before it: the wrapper took http alone and built only a streamable-http entry, and the patched
# client named no trust list, so httpx read certifi's, and no server name.

NAME = "ledgerline.lab.test"
HTTPS = [*replaced("--scheme", "https"), "--server-name", NAME]


def test_an_https_run_builds_a_streamable_https_entry_and_hands_the_client_the_server_name():
    run = load_run()
    target = run.arguments(HTTPS)
    assert run.command(target)[2] == "streamable-https:192.0.2.10:8000/mcp"
    assert run.environment(target) == {**run.ENV, "KNIGHT_SERVER_NAME": NAME}
    # An http run names the server too when the harness gives it, and hands the client nothing more.
    plain = run.arguments([*TARGET, "--server-name", NAME])
    assert run.command(plain)[2] == "streamable-http:192.0.2.10:8000/mcp" and run.environment(plain) == run.ENV


@pytest.mark.parametrize("argv", [replaced("--scheme", "https"), [*TARGET, "--server-name", "Ledgerline.lab.test"],
                                  [*TARGET, "--server-name", "ledgerline.lab.test."], [*TARGET, "--server-name", "127.000.0.1"],
                                  [*TARGET, "--server-name", ""], [*HTTPS, "--server-name", NAME]])
def test_an_https_run_with_no_server_name_or_one_outside_the_scope_form_is_refused(argv, no_spawn, capsys):
    run = load_run()
    assert run.main(argv) == 2
    assert capsys.readouterr().err in {f"run: refused: {words}\n" for words in (run.SERVER_NAME_WORDS, run.SHAPE)}


def test_the_patched_client_checks_the_certificate_against_the_pinned_bundle_alone(client, monkeypatch, tmp_path):
    from tlsstandin import Authority
    authority = Authority(tmp_path)
    monkeypatch.setattr(client, "KNIGHT_BUNDLE", str(authority.bundle))
    monkeypatch.setenv("SSL_CERT_FILE", str(REPO / "config" / "authorization" / "cacert.pem"))
    made = client._create_mcp_http_client_without_redirects()
    context = made.verify
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
    # The one authority the bundle holds, and none of the machine's or the environment's.
    assert len(context.get_ca_certs()) == 1
    assert made.event_hooks == {"request": [client._guard_mcp_destination, client._knight_server_name]}
    assert made.follow_redirects is False and made.max_redirects == 0


class Request:
    def __init__(self, scheme: str, port: int | None):
        self.url = types.SimpleNamespace(scheme=scheme, port=port)
        self.extensions: dict = {}
        self.headers: dict = {"Host": f"192.0.2.10:{port}"}


@pytest.mark.parametrize("port, host", [(443, NAME), (None, NAME), (8443, f"{NAME}:8443")])
def test_an_https_request_sends_the_server_name_as_sni_and_host(client, monkeypatch, port, host):
    monkeypatch.setenv("KNIGHT_SERVER_NAME", NAME)
    request = Request("https", port)
    asyncio.run(client._knight_server_name(request))
    assert request.extensions == {"sni_hostname": NAME} and request.headers["Host"] == host


# The run script sets KNIGHT_SERVER_NAME on an https run
# alone, so a request in clear while it is set is the tool going around the scheme the scope signed; it is refused
# before it connects, whatever the scanner made of its entry. An http run sets no name, and its requests go as they
# did. Failed before: the hook let any http request through.
def test_a_request_in_clear_on_an_https_run_is_refused_and_one_on_an_http_run_goes_as_it_was(client, monkeypatch):
    monkeypatch.setenv("KNIGHT_SERVER_NAME", NAME)
    with pytest.raises(client.httpx.ConnectError) as refused:
        asyncio.run(client._knight_server_name(Request("http", 8000)))
    assert str(refused.value) == client.KNIGHT_NOT_HTTPS
    monkeypatch.delenv("KNIGHT_SERVER_NAME")
    plain = Request("http", 8000)
    asyncio.run(client._knight_server_name(plain))
    assert plain.extensions == {} and plain.headers["Host"] == "192.0.2.10:8000"


def test_an_https_request_with_no_server_name_is_refused_before_it_connects(client, monkeypatch):
    monkeypatch.delenv("KNIGHT_SERVER_NAME", raising=False)
    with pytest.raises(client.httpx.ConnectError) as refused:
        asyncio.run(client._knight_server_name(Request("https", 443)))
    assert str(refused.value) == client.KNIGHT_NO_NAME


def test_the_image_ships_the_pinned_bundle_and_the_group_order_and_checks_both_before_it_installs():
    lines = dockerfile_lines()
    [install] = [line for line in lines if line.startswith("RUN ") and "pip install" in line]
    bundle = install.index("chmod 0444 /opt/knight/cacert.pem && echo")
    order = install.index("chmod 0444 /opt/knight/openssl.cnf && echo")
    assert bundle < order < install.index("pip install")
    [env] = [line for line in lines if line.startswith("ENV ")]
    assert "OPENSSL_CONF=/opt/knight/openssl.cnf" in env.split()


def test_the_cleanup_run_checks_the_pinned_bundle_again_as_the_other_https_images_do():
    # The other five images check the bundle in the RUN that compiles and removes pip; this one installs
    # and lays its patch in earlier RUNs, so its cleanup names the same check first.
    lines = dockerfile_lines()
    [cleanup] = [line for line in lines if line.startswith("RUN ") and "python -m compileall" in line]
    assert cleanup.startswith(
        'RUN chmod 0444 /opt/knight/cacert.pem && echo "796f1389bfea13c0ed78f663b765baaff54a508e5483786bd6ece73c5e3e3cbe '
        '/opt/knight/cacert.pem" | /usr/bin/sha256sum -c - && std="$(python -c '
    )


# On the lab network the client reads the pinned bundle with the lab authority after it, and
# the authority's name constraint holds in this client: a lab name verifies, a name outside lab.test is refused (47).
def test_the_lab_bundles_name_constraint_holds_in_this_client(client, monkeypatch, tmp_path):
    from tlsstandin import LabBundle

    case = LabBundle(tmp_path)
    monkeypatch.setattr(client, "KNIGHT_BUNDLE", str(case.bundle))
    assert case.verdicts(client._knight_tls_context) == (None, 47)
